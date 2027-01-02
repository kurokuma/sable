"""ジョブの受付から終端状態まで。安全条件の判断はここに集め、確認できなければ実行しない。"""

from __future__ import annotations

import base64
import hashlib
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Literal

from .. import __version__
from ..backends import Backend
from ..processing import archive, pipeline
from ..processing.run import analyze, worker_available
from .fetch import FetchError, fetch
from .fixtures import (
    MAX_UPLOAD_BYTES,
    UPLOAD,
    Allowlist,
    FixtureError,
    Resolved,
    RunOptions,
    Uploaded,
    file_type,
    why_not_runnable,
)
from .models import (
    TERMINAL,
    Artifact,
    Basis,
    Capabilities,
    Event,
    ExecutionResult,
    Job,
    JobState,
    Limits,
    Origin,
    Problem,
    Profile,
    Report,
    utcnow,
)  # fmt: skip
from .policy import PolicyViolation, check_points
from .store import Store, StoreError

NOT_PERMITTED = "投入した検体の実行は、この機器では承認されていない（sable execution allow）"


class Rejected(Exception):
    """受付前の拒否。ジョブは作られない。"""


class _Stop(Exception):
    def __init__(self, state: JobState, reason: str) -> None:
        super().__init__(reason)
        self.state, self.reason = state, reason


class Controller:
    def __init__(self, store: Store, allowlist: Allowlist, backend: Backend | None = None, workers: int = 2) -> None:
        self.store, self.allowlist, self.backend = store, allowlist, backend
        self.allow_url = False  # 外部への接続は、起動時に明示したときだけ
        self._pool = ThreadPoolExecutor(workers, thread_name_prefix="job")
        self._vm_lock = threading.Lock()  # 動的ジョブは一つずつ。緊急停止の判定と起動の間に割り込ませない
        self._cancel: dict[str, threading.Event] = {}
        self._futures: dict[str, Future[None]] = {}
        store.recover()
        if backend is not None:
            for failure in backend.recover():
                store.lock_down(f"前回のVMを破棄できない: {failure}")

    def close(self) -> None:
        for event in list(self._cancel.values()):
            event.set()
        self._pool.shutdown(wait=True)

    def health(self) -> dict[str, Any]:
        worker = worker_available()
        caps = self.capabilities()
        lock = self.store.lockdown()
        reasons = ([f"安全事故により停止中: {lock}"] if lock else []) + (
            caps.limitations if caps and not caps.architectures else []
        )
        return {"version": __version__, "static_analysis": worker is None, "static_reason": worker,
                "dynamic_analysis": not reasons and caps is not None,
                "dynamic_reasons": reasons or ([] if caps else ["実行バックエンドがない"]), "lockdown": lock,
                "policy": {"execute_samples": self.store.execution_permitted(), "url_fetch": self.allow_url,
                           "external_network": False, "host_shares": False,
                           "max_upload_bytes": MAX_UPLOAD_BYTES}}  # fmt: skip

    def capabilities(self) -> Capabilities | None:
        return self.backend.capabilities() if self.backend else None

    def submit(self, fixture_id: str, variant: str | None, profile: Profile, points: list[str] | None = None) -> Job:
        """points は diagnostic で観測する公開関数。省くと、そのfixtureに登録したものすべて。"""
        try:
            sample = self.allowlist.resolve(fixture_id, variant)
            chosen = check_points(profile, list(sample.fixture.points), points)
        except (FixtureError, PolicyViolation, OSError) as e:
            self.store.audit("submission_rejected", fixture_id=fixture_id[:64], profile=profile, reason=str(e))
            raise Rejected(str(e)) from None
        job = Job(fixture_id=fixture_id, variant=sample.variant, sample_sha256=sample.sha256, profile=profile,
                  file_type=file_type(sample.read(), sample.name),
                  points=chosen)  # fmt: skip
        self.store.add_job(job, sample.size)
        self.store.audit("accepted", job.job_id, fixture=fixture_id, sha256=sample.sha256, profile=profile,
                         points=chosen, catalog=self.allowlist.digest)  # fmt: skip
        return self._start(job, sample)

    def _start(self, job: Job, sample: Resolved | Uploaded) -> Job:
        self._cancel[job.job_id] = threading.Event()
        self._futures[job.job_id] = self._pool.submit(self._run, job, sample)
        return job

    def submit_bytes(
        self,
        name: str,
        data: bytes,
        password: str = "",
        source: Literal["upload", "url"] = "upload",
        origin: str = "",
        execute: bool = False,
        options: RunOptions | None = None,
    ) -> list[Job]:
        """利用者の検体を解析に回す。暗号化ZIPは中のファイルごとに一件とする。

        VMで実行するのは、この機器での実行が承認されていて、さらに execute で頼まれたときだけ。
        """
        name = name.replace("\\", "/").rsplit("/", 1)[-1] or "sample"
        try:
            if execute and not self.store.execution_permitted():
                raise Rejected(NOT_PERMITTED)
            samples = self._unpack(name, data, password, source, origin)
            if execute:
                samples = self._runnable(samples, options or RunOptions())
        except Rejected as e:
            self.store.audit("submission_rejected", name=name[:512], source=source, reason=str(e))
            raise
        jobs = []
        for s in samples:
            job = Job(fixture_id=UPLOAD, variant=s.variant, name=s.name, source=s.source, sample_sha256=s.sha256,
                      file_type=file_type(s.read(), s.name),
                      profile=Profile.standard if s.execute else Profile.static)  # fmt: skip
            self.store.add_job(job, s.size)
            self.store.audit("accepted", job.job_id, sha256=s.sha256, profile=job.profile, name=s.name,
                             source=s.source, origin=s.origin,
                             run=s.run.model_dump() if s.execute else None)  # fmt: skip
            jobs.append(self._start(job, s))
        return jobs

    @staticmethod
    def _runnable(samples: list[Uploaded], run: RunOptions) -> list[Uploaded]:
        """実行できるものだけに印を付ける。ZIPの中の残りは静的解析に回す。"""
        why = [why_not_runnable(s.read(), s.name) for s in samples]
        if all(why):
            raise Rejected(f"VMで実行できない: {why[0]}")
        out = [Uploaded(s.name, s.read(), s.source, s.origin, None if w else run)
               for s, w in zip(samples, why, strict=True)]  # fmt: skip
        if run.entry and not any(s.library for s in out):
            raise Rejected("呼ぶ関数を指定できるのはDLLだけ")
        return out

    def _unpack(
        self, name: str, data: bytes, password: str, source: Literal["upload", "url"], origin: str
    ) -> list[Uploaded]:
        if not data:
            raise Rejected("ファイルが空")
        if len(data) > MAX_UPLOAD_BYTES:
            raise Rejected(f"大きさが上限（{MAX_UPLOAD_BYTES >> 20}MB）を超える")
        if len(password.encode()) > 1024:
            raise Rejected("パスワードが長すぎる")
        if data[:2] == b"PK":
            o = analyze("archive", archive.pack(password, data))
            if o.status != "ok":
                raise Rejected(o.message.removeprefix("archive: ").removeprefix("ValueError: "))
            if o.result["encrypted"]:
                inner = [Uploaded(f["name"], base64.b64decode(f["data"]), "archive", origin or name)
                         for f in o.result["files"]]  # fmt: skip
                if not any(s.size for s in inner):
                    raise Rejected("ZIPに解析できるファイルがない")
                return [s for s in inner if s.size]
        return [Uploaded(name, data, source, origin)]

    def submit_url(
        self, url: str, password: str = "", execute: bool = False, options: RunOptions | None = None
    ) -> list[Job]:
        if not self.allow_url:
            raise Rejected("URLからの取得は無効。sable serve --allow-url で起動すると使える")
        if execute and not self.store.execution_permitted():  # 実行できないと分かっているなら、取りに行かない
            raise Rejected(NOT_PERMITTED)
        try:
            name, data, final = fetch(url, MAX_UPLOAD_BYTES)
        except FetchError as e:
            self.store.audit("fetch_rejected", url=url[:4096], reason=str(e))
            raise Rejected(str(e)) from None
        self.store.audit("fetched", url=url[:4096], final=final[:4096], size=len(data))
        return self.submit_bytes(name, data, password, "url", final, execute, options)

    def wait(self, job_id: str, timeout: float | None = None) -> Job:
        if future := self._futures.get(job_id):
            future.result(timeout)
        return self.store.get_job(job_id)

    def cancel(self, job_id: str) -> Job:
        job = self.store.get_job(job_id)
        if job.state not in TERMINAL and (event := self._cancel.get(job_id)):
            self.store.audit("cancel_requested", job_id)
            event.set()
        return job

    # --- 実行 ---
    def _run(self, job: Job, sample: Resolved | Uploaded) -> None:
        cancel = self._cancel[job.job_id]
        try:
            self._steps(job, sample, cancel)
        except _Stop as s:
            self.store.transition(job.job_id, s.state, s.reason)
        except Exception as e:  # noqa: BLE001 どの失敗でも終端状態へ
            self.store.audit("internal_error", job.job_id, error=f"{type(e).__name__}: {e}"[:2000])
            if self.store.get_job(job.job_id).state not in TERMINAL:
                self.store.transition(job.job_id, JobState.failed, f"内部エラー: {type(e).__name__}")
        finally:
            self._cancel.pop(job.job_id, None)

    def _steps(self, job: Job, sample: Resolved | Uploaded, cancel: threading.Event) -> None:
        def check_cancel() -> None:
            if cancel.is_set():
                raise _Stop(JobState.cancelled, "利用者による中止")

        jid, to = job.job_id, self.store.transition
        limits = sample.limits
        to(jid, JobState.validating)
        if job.profile not in sample.profiles:
            raise _Stop(JobState.rejected, f"{job.fixture_id}は{job.profile}プロファイルの対象外")
        companions: list[Resolved] = []
        if job.profile.dynamic:
            companions = self._admit_dynamic(job, sample, limits)
            if sample.library:
                sample = self._choose_entry(job, sample)
        check_cancel()
        to(jid, JobState.queued)
        execution: ExecutionResult | None = None
        if job.profile.dynamic:
            with self._vm_lock:
                check_cancel()
                self._admit_dynamic(job, sample, limits)  # 待っている間の緊急停止や差替えを見逃さない
                to(jid, JobState.running)
                execution = self._execute(job, sample, companions, limits, cancel)
        check_cancel_after = cancel.is_set()
        final = JobState.complete
        reason = ""
        if execution:
            if execution.cleanup.status != "vm_destroyed":
                raise _Stop(JobState.failed, "VMの破棄を確認できない。新規の動的ジョブを停止した")
            submitted = isinstance(sample, Uploaded)
            lost = submitted and execution.stop_reason == "runner_error" and execution.started
            if lost:  # 検体がゲストを巻き込んで止まることはありうる。それまでの記録は捨てない
                final, reason = JobState.partial, "ゲストが途中で応答しなくなった"
            elif execution.stop_reason in ("runner_error", "not_started"):
                raise _Stop(JobState.failed, f"実行基盤の失敗: {execution.cleanup.detail}")
            if execution.stop_reason in ("timeout", "cancelled"):
                final = JobState.timed_out if execution.stop_reason == "timeout" else JobState.cancelled
                reason = "時間上限" if final is JobState.timed_out else "利用者による中止"
            elif execution.stop_reason == "limit":
                final, reason = JobState.partial, "出力量の上限"
        elif check_cancel_after:
            check_cancel()

        to(jid, JobState.processing)
        data = sample.read()
        found = pipeline.process(sample.kind, jid, data, cancel.is_set)
        if execution is None:
            check_cancel()
        else:
            pipeline.observe(jid, execution, found, sample.network)
            pipeline.dropped(jid, sample.sha256, execution, limits.max_artifacts, found)
            pipeline.screens(jid, execution, found)
            pipeline.calls(jid, execution, found)
            pipeline.scripts(jid, sample.sha256, execution, found)
            pipeline.memories(jid, execution, found)
            pipeline.signatures(found)
            pipeline.cape_signatures(jid, sample.name, data, found)
            pipeline.debugger(job.points, found)
            if isinstance(sample, Uploaded):
                pipeline.not_synthetic(found, stored=False)
            if execution.cut:
                message = f"上限に達し、途中までの記録: {', '.join(execution.cut)}"
                found.errors.append(Problem(component="runner", kind="limit", message=message))
        to(jid, JobState.reporting)
        if final is JobState.complete and any(e.kind != "unsupported" for e in found.errors):
            final, reason = JobState.partial, "一部の処理が失敗または上限に達した"
        report = self._report(job, sample, limits, found, execution)
        report.network, report.screenshots = found.network, found.screenshots
        report.memory, report.debug = found.memory, found.debug
        report.scripts, report.imports = found.scripts, found.imports
        report.job = self.store.get_job(jid).model_copy(update={"state": final, "reason": reason, "updated": utcnow()})
        self.store.put_blob(data)
        for blob in found.blobs:
            self.store.put_blob(blob)
        self.store.save_events(jid, report.behavior)
        digest = self.store.save_report(report)
        self.store.audit("report", jid, sha256=digest)
        to(jid, final, reason)

    def _choose_entry(self, job: Job, sample: Resolved | Uploaded) -> Resolved | Uploaded:
        """DLLのどの関数を呼ぶか。なければ1番とし、読み込まれた時の処理だけを見る。"""
        o = analyze("pe", sample.read())
        entries = o.result["pe"]["library_entries"] if o.status == "ok" else []
        wanted = sample.run.entry if isinstance(sample, Uploaded) else ""
        entry = next((e for e in entries if not wanted or wanted in (e["name"], f"#{e['ordinal']}")), None)
        if wanted and not entry:
            raise _Stop(JobState.rejected, f"DLLに、呼べる関数 {wanted[:100]} がない")
        self.store.audit("library_entry", job.job_id, entry=entry)
        ordinal = entry["ordinal"] if entry else 1
        if isinstance(sample, Resolved):
            return sample.model_copy(update={"ordinal": ordinal})
        sample.ordinal = ordinal
        return sample

    def _admit_dynamic(self, job: Job, sample: Resolved | Uploaded, limits: Limits) -> list[Resolved]:
        reasons: list[str] = []
        companions: list[Resolved] = []
        if lock := self.store.lockdown():
            reasons.append(f"安全事故により停止中: {lock}")
        if self.backend is None:
            reasons.append("実行バックエンドがない")
        else:
            reasons += self.backend.preflight(sample, limits)
        if isinstance(sample, Uploaded):
            if not self.store.execution_permitted():
                reasons.append(NOT_PERMITTED)
            if not sample.execute:
                reasons.append("この検体の実行は頼まれていない")
            if why := why_not_runnable(sample.read(), sample.name):
                reasons.append(why)
        else:
            try:
                self.allowlist.resolve(job.fixture_id, job.variant)
                companions = [self.allowlist.resolve(c, sample.variant) for c in sample.fixture.companions]
            except (FixtureError, OSError) as e:
                reasons.append(str(e))
        self.store.audit("preflight", job.job_id, passed=not reasons, reasons=reasons)
        if reasons:  # 別の方法（ホストやコンテナでの直接実行）に切り替えない
            raise _Stop(JobState.rejected, " / ".join(reasons))
        return companions

    def _execute(
        self,
        job: Job,
        sample: Resolved | Uploaded,
        companions: list[Resolved],
        limits: Limits,
        cancel: threading.Event,
    ) -> ExecutionResult:
        assert self.backend is not None
        self.store.audit("vm_start", job.job_id, environment=self.backend.environment(), sha256=sample.sha256)
        try:
            result = self.backend.execute(sample, companions, limits, cancel, job.points)
        except Exception as e:
            # 破棄されたか分からない以上、事故として扱う
            self.store.lock_down(f"ジョブ{job.job_id}: 実行中の例外 {type(e).__name__}")
            raise
        self.store.audit("vm_end", job.job_id, stop_reason=result.stop_reason, cleanup=result.cleanup.status,
                         detail=result.cleanup.detail)  # fmt: skip
        if result.cleanup.status != "vm_destroyed":
            self.store.lock_down(f"ジョブ{job.job_id}: VMの破棄を確認できない ({result.cleanup.detail})")
        return result

    def _report(
        self,
        job: Job,
        sample: Resolved | Uploaded,
        limits: Limits,
        found: pipeline.Result,
        execution: ExecutionResult | None,
    ) -> Report:
        jid = job.job_id
        registered = isinstance(sample, Resolved)
        report = Report(
            job=job, fixture_mode=registered,
            sample={"fixture_id": job.fixture_id, "name": sample.name, "variant": job.variant,
                    "sha256": sample.sha256, "size": sample.size, "kind": sample.kind,
                    "synthetic": registered, "source": job.source}
            | ({"origin": sample.origin} if isinstance(sample, Uploaded) and sample.origin else {}),
            engine_versions={"sable": __version__} | found.engines,
            environment=self.backend.environment() if execution and self.backend else {"execution": "none"},
            policy={"allowlist_sha256": self.allowlist.digest, "limits": limits.model_dump(),
                    "external_network": False, "host_shares": False},
            static=found.static, behavior=found.events, artifacts=found.artifacts, configs=found.configs,
            matches=found.matches, attack_mapping=found.attack, ioc_candidates=found.iocs, coverage=found.coverage,
            errors=found.errors,
        )  # fmt: skip
        if execution:
            self._add_execution(report, jid, execution)
            if sample.library:
                entries = (found.static.get("pe") or {}).get("library_entries") or []
                entry = next((e for e in entries if e["ordinal"] == sample.ordinal), None)
                assert report.execution is not None
                report.execution["library"] = {"host": "rundll32.exe", "export": entry and entry["name"],
                                               "ordinal": sample.ordinal}  # fmt: skip
            if isinstance(sample, Uploaded):
                assert report.execution is not None
                report.execution["requested"] = sample.run.model_dump()
                if sample.script_host:
                    report.execution["script"] = {"host": sample.script_host}
        else:
            report.coverage["execution"] = "not_executed"
        refs = {r for m in report.matches for r in m.evidence_refs}
        refs |= {r for c in report.configs for r in c.evidence_refs}
        report.evidence_index = {r: r.split(":", 1)[1][:64] for r in sorted(refs) if r.startswith(("blob:", "capa:"))}
        return report

    def _add_execution(self, report: Report, jid: str, x: ExecutionResult) -> None:
        refs = {}
        for name in ("stdout", "stderr", "trace", "events", "pcap"):
            if data := getattr(x, name):
                refs[name] = self.store.put_blob(data)
                report.artifacts.append(Artifact(job_id=jid, sha256=refs[name], size=len(data), kind=name, name=name,
                                                 method="guest_channel", basis=Basis.observed))  # fmt: skip
        report.execution = {
            "started": x.started, "stop_reason": x.stop_reason, "exit_code": x.exit_code, "truncated": x.truncated,
            "cut": x.cut,
            "stdout": x.stdout[:4096].decode("utf-8", "replace"), "stdout_sha256": hashlib.sha256(x.stdout).hexdigest(),
            "vm_start_ms": x.vm_start_ms, "metrics": x.metrics, "cleanup": x.cleanup.model_dump(), "evidence": refs,
        }  # fmt: skip

        def runner(action: str, clock: tuple[int, int] | None, **parameters: Any) -> Event:
            return Event(job_id=jid, seq=0, origin=Origin.runner, category="runner", action=action, outcome="success",
                         monotonic_ns=clock and clock[0], parameters=parameters, observed_or_inferred=Basis.observed,
                         backend="pocketnt", coverage="partial")  # fmt: skip

        first = [runner("guest_start", x.clock_start)] if x.started else []
        last = [runner("guest_stop", x.clock_end, stop_reason=x.stop_reason, exit_code=x.exit_code)] if first else []
        report.behavior = [*first, *report.behavior, *last]
        for n, e in enumerate(report.behavior):
            e.seq = n
        seen = report.coverage["observation"]
        level = "supported" if seen["complete"] else "partial" if "events" in seen else "unsupported"
        nt = "unsupported" if level == "unsupported" else "partial"  # 主要な呼出しだけを記録するため
        report.coverage |= {
            "execution": x.stop_reason,
            "nt_events": nt,
            "win32_api_events": "partial" if x.apis else "unsupported",
        }
        report.coverage |= dict.fromkeys(("process", "file", "registry", "network"), level)
        kept = report.coverage["memory"]
        report.coverage["memory_read"] = (
            "supported" if kept["complete"] else "partial" if kept["count"] else "unsupported"
        )
        report.coverage["debugger_observation"] = report.coverage["debugger"]["status"]
        shots = report.coverage["screenshots"]
        report.coverage["screenshot"] = (
            "supported" if shots["complete"] else "partial" if shots["count"] else "unsupported"
        )
        if x.truncated:
            report.errors.append(Problem(component="runner", kind="limit", message="ゲスト出力の上限"))


__all__ = ["Controller", "Rejected", "StoreError"]
