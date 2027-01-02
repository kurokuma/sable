"""PocketNTバックエンド。上流の版を固定し、専用VMの中でだけ動かす。"""

from __future__ import annotations

import platform
import shutil
import tempfile
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..core.fixtures import Resolved, Uploaded
from ..core.models import Availability, Capabilities, ExecutionResult, Limits
from ..core.policy import DriveSpec, VMSpec, check_host, check_spec
from ..runners import jail, protocol, qemu
from ..runners.images import GuestFiles, ImageError, load_base, load_guest

VERSION = "0.6.1"
COMMIT = "8b2bb724510be2ce4b52c4f07e7e26afa8883ca7"
ARCHIVE_SHA256 = {
    "x64": "c58e43980c0685afff99504fda9875267e7426b7bb407924b8e47c9f8fab22a1",
    "arm64": "ac17386b69286150810ba31409add62defe16c492defdce6eaba96eb101d3a04",
}
# runtime/patch の内容。変更したら tests/unit/test_runtime_patch.py が正しい値を示す
OBSERVER_SHA256 = "274b89aff6ac0dea663220381f237be9bbe61372862f5b553ecaa57a5c504063"
RESERVE = 512 << 20


class PocketNT:
    def __init__(self, runtime: Path, guest_dir: Path, base_dir: Path) -> None:
        self.runtime, self.guest_dir, self.base_dir = runtime, guest_dir, base_dir
        runtime.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.qemu = shutil.which("qemu-system-x86_64")

    def capabilities(self) -> Capabilities:
        blocked = self._blocked()
        # Linux x86_64のKVMで、P0、P2と画面の試験に合格した範囲（docs/status.md）。それ以外は _blocked が除く
        state = Availability.unsupported if blocked else Availability.supported
        try:
            image = load_base(self.base_dir)[1].sha256
        except (ImageError, ValueError, OSError):
            image = None
        return Capabilities(
            backend="pocketnt", backend_version=f"{VERSION} ({COMMIT[:12]})", guest_image_id=image,
            platform=f"{platform.system()} {platform.machine()}", architectures=[] if blocked else ["x64", "x86"],
            process=state, file=state, registry=state, network=state, screenshot=state, memory_read=state,
            nt_events=Availability.unsupported if blocked else Availability.partial,
            win32_api_events=Availability.unsupported if blocked else Availability.partial,
            debugger_observation=Availability.unsupported if blocked else Availability.partial,
            limitations=[*blocked, "NTイベントは主要なファイル・レジストリ・プロセス・通信の呼出しだけを記録する",
                         "Win32 APIは、表にある関数を検体自身のコードから呼んだものだけを、回数の上限まで記録する。"
                         "システムコールを直接呼ぶものや、自前で写したDLLを通るものは、ここには出ない",
                         "スクリプトの内容は、PowerShell、JScript、VBScript、.NETが検査へ渡したものだけ。cmd.exeは渡さない",
                         "プロセスインジェクションは試みを記録するが、ほかのプロセスでのスレッドの開始は実行部品が対応していない",
                         "デバッガ観測は、diagnosticで、登録済みfixtureの決まった公開関数に着いたことを読み取るだけ。"
                         "命令トレースと、Prism（macOS ARM64）経由の観測には対応しない"],
        )  # fmt: skip

    def _blocked(self) -> list[str]:
        bad = check_host()
        if platform.machine() != "x86_64":
            bad.append("実行ランナーはLinux x86_64のみ実装済み")
        if self.qemu is None:
            bad.append("qemu-system-x86_64がない")
        if not bad:
            bad += jail.check(self.qemu)
        try:
            load_guest(self.guest_dir)
        except (ImageError, ValueError, OSError) as e:
            bad.append(str(e))
        try:
            _, info = load_base(self.base_dir)
            if info.arch != "x64" or info.backend_version != VERSION or info.observer_sha256 != OBSERVER_SHA256:
                bad.append("基底イメージの実行部品が固定した版と異なる。prepare_windows.shで作り直す")
        except (ImageError, ValueError, OSError) as e:
            bad.append(str(e))
        return bad

    def recover(self) -> list[str]:
        failed = []
        for job in self.runtime.glob("vm-*"):
            if (c := qemu.destroy(job)).status != "vm_destroyed":
                failed.append(f"{job.name}: {c.detail}")
        return failed

    def preflight(self, sample: Resolved | Uploaded, limits: Limits) -> list[str]:
        bad = self._blocked()
        if sample.variant not in ("x64", "x86"):
            bad.append(f"{sample.variant}版の実行は未対応")
        if sample.library and not 1 <= sample.ordinal <= 0xFFFF:
            bad.append("DLLの、呼び出す関数の番号が範囲外")
        if shutil.disk_usage(self.runtime).free < (limits.scratch_mib << 20) + RESERVE:
            bad.append("空き容量が不足している")
        return bad

    def _prepare(
        self, job: Path, sample: Resolved | Uploaded, companions: list[Resolved], limits: Limits, points: Sequence[str]
    ) -> VMSpec:
        guest: GuestFiles = load_guest(self.guest_dir)
        base, _ = load_base(self.base_dir)
        files = [(r.guest_name, r.read()) for r in [sample, *companions]]
        flags = {"none": 0, "mock": protocol.FLAG_MOCK_NETWORK, "simulated": protocol.FLAG_SIMULATED_NETWORK}[
            sample.network
        ]
        if not set(points) <= set(sample.points):
            raise ImageError("fixtureに登録されていない観測点")
        if points and sample.variant != "x64":
            raise ImageError("デバッガ観測はx64版だけ")
        flags |= protocol.point_flags(points)
        if sample.library:
            flags |= protocol.library_flags(sample.variant, sample.ordinal)
        words: list[str] = []
        if isinstance(sample, Uploaded):
            words = sample.run.words
            if sample.script_host:
                flags |= protocol.script_flags(sample.script_host)
        fixture, scratch = job / "fixture.img", job / "scratch.img"
        fixture.write_bytes(protocol.fixture_disk(files, limits.wall_timeout_seconds, flags=flags, words=words))
        with scratch.open("wb") as f:
            f.truncate(limits.scratch_mib << 20)
        return VMSpec(
            qemu=self.qemu or "", kernel=guest.kernel, initrd=guest.initrd,
            job_dir=str(job), limits=limits,
            drives=[DriveSpec(role="base", path=str(base), readonly=True),
                    DriveSpec(role="fixture", path=str(fixture), readonly=True),
                    DriveSpec(role="scratch", path=str(scratch), readonly=False)],
        )  # fmt: skip

    def execute(
        self,
        sample: Resolved | Uploaded,
        companions: list[Resolved],
        limits: Limits,
        cancel: threading.Event,
        points: Sequence[str] = (),
    ) -> ExecutionResult:
        job = Path(tempfile.mkdtemp(prefix="vm-", dir=self.runtime))
        try:
            spec = self._prepare(job, sample, companions, limits, points)
            if bad := check_spec(spec):
                raise ImageError(" / ".join(bad))
        except Exception as e:  # VMを起動する前の失敗でも、作りかけの領域を必ず消す
            cleanup = qemu.destroy(job)
            if cleanup.status != "failed":
                cleanup = cleanup.model_copy(update={"detail": f"準備に失敗: {e}"[:4000]})
            return ExecutionResult(started=False, stop_reason="runner_error", cleanup=cleanup)
        return qemu.run(spec, cancel)

    def environment(self) -> dict[str, Any]:
        out: dict[str, Any] = {"backend": "pocketnt", "backend_version": VERSION, "backend_commit": COMMIT,
                               "host_kernel": platform.release(), "cpu": platform.machine(),
                               "cpu_translation": "none"}  # fmt: skip
        try:
            guest = load_guest(self.guest_dir)
            out |= {"guest_kernel": guest.kernel_version, "guest_digests": guest.digests}
            _, base = load_base(self.base_dir)
            out |= {
                "windows_build": base.windows_build,
                "guest_image_id": base.sha256,
                "runtime_sha256": base.backend_sha256,
                "observer_sha256": base.observer_sha256,
            }
        except (ImageError, ValueError, OSError) as e:
            out["image_error"] = str(e)
        return out
