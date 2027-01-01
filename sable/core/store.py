"""SQLite (WAL) と内容アドレスの証拠ストア。"""

from __future__ import annotations

import json
import os
import platform
import shutil
import sqlite3
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from .fixtures import sha256
from .models import TERMINAL, TRANSITIONS, Artifact, Event, Job, JobState, Report, utcnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS job(job_id TEXT PRIMARY KEY, state TEXT NOT NULL, created TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sample(sha256 TEXT PRIMARY KEY, fixture_id TEXT NOT NULL, size INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS event_index(job_id TEXT NOT NULL REFERENCES job ON DELETE CASCADE, seq INTEGER NOT NULL,
  category TEXT NOT NULL, action TEXT NOT NULL, origin TEXT NOT NULL, offset INTEGER NOT NULL, length INTEGER NOT NULL,
  PRIMARY KEY(job_id, seq));
CREATE TABLE IF NOT EXISTS artifact(artifact_id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES job ON DELETE CASCADE,
  sha256 TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS config(job_id TEXT NOT NULL REFERENCES job ON DELETE CASCADE, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rule_match(job_id TEXT NOT NULL REFERENCES job ON DELETE CASCADE, engine TEXT, rule TEXT,
  status TEXT, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS report(job_id TEXT PRIMARY KEY REFERENCES job ON DELETE CASCADE, sha256 TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS summary(job_id TEXT NOT NULL REFERENCES job ON DELETE CASCADE, key TEXT NOT NULL,
  lang TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(job_id, key));
CREATE TABLE IF NOT EXISTS backend(name TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at TEXT NOT NULL, job_id TEXT, kind TEXT NOT NULL,
  detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS lockdown(id INTEGER PRIMARY KEY CHECK(id=1), at TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS execution_permit(id INTEGER PRIMARY KEY CHECK(id=1), at TEXT NOT NULL, host TEXT NOT NULL,
  note TEXT NOT NULL);
PRAGMA user_version=1;
"""

VERSION = 1


class StoreError(Exception):
    pass


def this_host() -> str:
    """この機器の識別。元の番号は残さない。"""
    try:
        name = Path("/etc/machine-id").read_text().strip()
    except OSError:
        name = ""
    return sha256(b"sable-host:" + (name or platform.node()).encode())


class Store:
    def __init__(self, root: Path, max_bytes: int = 4 << 30) -> None:
        self.root, self.max_bytes = root, max_bytes
        self.blobs, self.events_dir = root / "blobs", root / "events"
        for d in (root, self.blobs, self.events_dir):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(root / "sable.db", check_same_thread=False, isolation_level=None)
        if self._db.execute("PRAGMA user_version").fetchone()[0] > VERSION:
            self._db.close()
            raise StoreError("この保存先は、新しい版のSABLEが作ったもの。古い版では開けない")
        self._db.executescript("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;" + SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def _rows(self, sql: str, *args: Any) -> list[Any]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    # --- 監査と緊急停止 ---
    def audit(self, kind: str, job_id: str | None = None, **detail: Any) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT INTO audit(at,job_id,kind,detail) VALUES(?,?,?,?)",
                (utcnow().isoformat(), job_id, kind, json.dumps(detail, ensure_ascii=False, default=str)[:16384]),
            )

    def audit_log(self, job_id: str | None = None) -> list[dict[str, Any]]:
        where, args = ("WHERE job_id=?", [job_id]) if job_id else ("", [])
        rows = self._rows(f"SELECT at,job_id,kind,detail FROM audit {where} ORDER BY id", *args)  # noqa: S608
        return [{"at": a, "job_id": j, "kind": k, "detail": json.loads(d)} for a, j, k, d in rows]

    def lock_down(self, reason: str) -> None:
        """安全事故。再起動しても解除されない。"""
        with self._tx() as db:
            db.execute("INSERT OR IGNORE INTO lockdown VALUES(1,?,?)", (utcnow().isoformat(), reason))
        self.audit("safety_incident", reason=reason)

    def lockdown(self) -> str | None:
        rows = self._rows("SELECT reason FROM lockdown")
        return str(rows[0][0]) if rows else None

    def release_lockdown(self, operator_note: str) -> None:
        if not operator_note.strip():
            raise StoreError("解除には確認内容の記録が必要")
        with self._tx() as db:
            db.execute("DELETE FROM lockdown")
        self.audit("lockdown_released", note=operator_note)

    # --- 投入した検体を実行してよい機器か。利用者の承認で、別の機器へ保存データを移しても引き継がない ---
    def permit_execution(self, operator_note: str) -> None:
        if not operator_note.strip():
            raise StoreError("承認には確認内容の記録が必要")
        with self._tx() as db:
            db.execute("INSERT OR REPLACE INTO execution_permit VALUES(1,?,?,?)",
                       (utcnow().isoformat(), this_host(), operator_note))  # fmt: skip
        self.audit("execution_permitted", note=operator_note)

    def forbid_execution(self) -> None:
        with self._tx() as db:
            db.execute("DELETE FROM execution_permit")
        self.audit("execution_forbidden")

    def execution_permitted(self) -> bool:
        rows = self._rows("SELECT host FROM execution_permit")
        return bool(rows) and rows[0][0] == this_host()

    # --- blob ---
    def used_bytes(self) -> int:
        return sum(p.stat().st_size for p in self.root.rglob("*") if p.is_file())

    def put_blob(self, data: bytes) -> str:
        digest = sha256(data)
        path = self.blobs / digest[:2] / digest
        if path.exists():
            return digest
        if self.used_bytes() + len(data) > self.max_bytes:
            raise StoreError("保存量の上限を超える")
        path.parent.mkdir(exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o400)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return digest

    def get_blob(self, digest: str) -> bytes:
        if len(digest) != 64 or set(digest) - set("0123456789abcdef"):
            raise StoreError("不正な参照")
        data = (self.blobs / digest[:2] / digest).read_bytes()
        if sha256(data) != digest:
            raise StoreError("保存内容がハッシュと一致しない")
        return data

    # --- job ---
    def add_job(self, job: Job, size: int) -> None:
        with self._tx() as db:
            db.execute("INSERT OR IGNORE INTO sample VALUES(?,?,?)", (job.sample_sha256, job.fixture_id, size))
            db.execute(
                "INSERT INTO job VALUES(?,?,?,?)",
                (job.job_id, job.state, job.created.isoformat(), job.model_dump_json()),
            )

    def get_job(self, job_id: str) -> Job:
        rows = self._rows("SELECT body FROM job WHERE job_id=?", job_id)
        if not rows:
            raise KeyError(job_id)
        return Job.model_validate_json(rows[0][0])

    def list_jobs(self, limit: int = 50, offset: int = 0) -> list[Job]:
        rows = self._rows("SELECT body FROM job ORDER BY created DESC LIMIT ? OFFSET ?", limit, offset)
        return [Job.model_validate_json(r[0]) for r in rows]

    def search(self, word: str, limit: int = 50, offset: int = 0) -> list[Job]:
        """名前、ハッシュ、派生物、抽出した設定、一致したルールに、その文字列を含むジョブ。"""
        rows = self._rows(
            """SELECT body FROM job WHERE instr(lower(json_extract(body,'$.name')), ?1)
             OR instr(lower(json_extract(body,'$.fixture_id')), ?1) OR instr(json_extract(body,'$.sample_sha256'), ?1)
             OR job_id IN (SELECT job_id FROM artifact
                             WHERE instr(sha256, ?1) OR instr(lower(json_extract(body,'$.name')), ?1)
                           UNION SELECT c.job_id FROM config c, json_tree(c.body) t
                             WHERE instr(lower(t.atom), ?1) AND json_extract(c.body,'$.status') IN ('ok','partial')
                           UNION SELECT job_id FROM rule_match WHERE status='match' AND instr(lower(rule), ?1))
             ORDER BY created DESC LIMIT ?2 OFFSET ?3""",
            word.lower(), limit, offset,
        )  # fmt: skip
        return [Job.model_validate_json(r[0]) for r in rows]

    def transition(self, job_id: str, to: JobState, reason: str = "") -> Job:
        with self._tx() as db:
            row = db.execute("SELECT body FROM job WHERE job_id=?", (job_id,)).fetchone()
            if row is None:
                raise KeyError(job_id)
            job = Job.model_validate_json(row[0])
            if to not in TRANSITIONS[job.state]:
                raise StoreError(f"許可されない状態遷移: {job.state} -> {to}")
            job.state, job.updated = to, utcnow()
            if reason:
                job.reason = reason[:4096]
            db.execute("UPDATE job SET state=?, body=? WHERE job_id=?", (to, job.model_dump_json(), job_id))
        self.audit("state", job_id, to=to, reason=reason)
        return job

    def recover(self) -> list[Job]:
        """前回の異常終了で残ったジョブを失敗として閉じる。"""
        stale = [Job.model_validate_json(r[0]) for r in self._rows("SELECT body FROM job")]
        out = []
        for job in stale:
            if job.state not in TERMINAL:
                out.append(self.transition(job.job_id, JobState.failed, "コントローラーの異常終了から復旧"))
        return out

    # --- 結果 ---
    def save_events(self, job_id: str, events: list[Event]) -> None:
        rows, offset = [], 0
        path = self.events_dir / f"{job_id}.jsonl"
        with path.open("wb") as f:
            for e in events:
                line = e.model_dump_json().encode() + b"\n"
                f.write(line)
                rows.append((job_id, e.seq, e.category, e.action, e.origin, offset, len(line)))
                offset += len(line)
        with self._tx() as db:
            db.executemany("INSERT INTO event_index VALUES(?,?,?,?,?,?,?)", rows)

    def events(self, job_id: str, category: str | None = None, limit: int = 100, offset: int = 0) -> list[Event]:
        rows = self._rows(
            "SELECT offset,length FROM event_index WHERE job_id=? AND (? IS NULL OR category=?)"
            " ORDER BY seq LIMIT ? OFFSET ?",
            job_id, category, category, limit, offset,
        )  # fmt: skip
        if not rows:
            return []
        out = []
        with (self.events_dir / f"{job_id}.jsonl").open("rb") as f:
            for start, length in rows:
                f.seek(start)
                out.append(Event.model_validate_json(f.read(length)))
        return out

    def save_report(self, report: Report) -> str:
        job_id = report.job.job_id
        digest = self.put_blob(report.model_dump_json(indent=1).encode())
        with self._tx() as db:
            db.executemany(
                "INSERT INTO artifact VALUES(?,?,?,?)",
                [(a.artifact_id, job_id, a.sha256, a.model_dump_json()) for a in report.artifacts],
            )
            db.executemany("INSERT INTO config VALUES(?,?)", [(job_id, c.model_dump_json()) for c in report.configs])
            db.executemany(
                "INSERT INTO rule_match VALUES(?,?,?,?,?)",
                [(job_id, m.engine, m.rule, m.status, m.model_dump_json()) for m in report.matches],
            )
            db.execute("INSERT INTO report VALUES(?,?)", (job_id, digest))
        return digest

    def get_report(self, job_id: str) -> Report:
        rows = self._rows("SELECT sha256 FROM report WHERE job_id=?", job_id)
        if not rows:
            raise KeyError(job_id)
        return Report.model_validate_json(self.get_blob(rows[0][0]))

    def report_digest(self, job_id: str) -> str:
        rows = self._rows("SELECT sha256 FROM report WHERE job_id=?", job_id)
        if not rows:
            raise KeyError(job_id)
        return str(rows[0][0])

    # LLMの文。canonicalレポートとは別に持ち、解析結果としては扱わない
    def save_summary(self, job_id: str, key: str, lang: str, body: dict[str, Any]) -> None:
        with self._tx() as db:
            db.execute("DELETE FROM summary WHERE job_id=? AND key=?", (job_id, key))
            db.execute("INSERT INTO summary VALUES(?,?,?,?)", (job_id, key, lang, json.dumps(body, ensure_ascii=False)))

    def get_summary(self, job_id: str, key: str) -> dict[str, Any] | None:
        rows = self._rows("SELECT body FROM summary WHERE job_id=? AND key=?", job_id, key)
        return dict(json.loads(rows[0][0])) if rows else None

    def last_summary(self, job_id: str, lang: str) -> dict[str, Any] | None:
        """最後に作った文。"""
        rows = self._rows(
            "SELECT body FROM summary WHERE job_id=? AND lang=? ORDER BY rowid DESC LIMIT 1", job_id, lang)  # fmt: skip
        return dict(json.loads(rows[0][0])) if rows else None

    def screens(self, report: Report) -> dict[str, bytes]:
        return {s.sha256: self.get_blob(s.sha256) for s in report.screenshots}

    def get_artifact(self, job_id: str, artifact_id: str) -> Artifact:
        rows = self._rows("SELECT body FROM artifact WHERE artifact_id=? AND job_id=?", artifact_id, job_id)
        if not rows:
            raise KeyError(artifact_id)
        return Artifact.model_validate_json(rows[0][0])

    def delete_job(self, job_id: str) -> None:
        if self.get_job(job_id).state not in TERMINAL:
            raise StoreError("実行中のジョブは削除できない")
        with self._tx() as db:
            db.execute("DELETE FROM job WHERE job_id=?", (job_id,))
            db.execute("DELETE FROM sample WHERE sha256 NOT IN (SELECT json_extract(body,'$.sample_sha256') FROM job)")
            keep = {r[0] for r in db.execute("SELECT sha256 FROM report UNION SELECT sha256 FROM artifact")}
            keep |= {r[0] for r in db.execute("SELECT sha256 FROM sample")}
        (self.events_dir / f"{job_id}.jsonl").unlink(missing_ok=True)
        for path in self.blobs.glob("*/*"):
            if path.name not in keep:
                path.unlink(missing_ok=True)
        self.audit("job_deleted", job_id)

    def prune(self, before: datetime) -> list[str]:
        """この時刻より前に終わったジョブと、その結果を消す。"""
        old = [Job.model_validate_json(r[0]) for r in self._rows("SELECT body FROM job")]
        gone = [j.job_id for j in old if j.state in TERMINAL and j.updated < before]
        for job_id in gone:
            self.delete_job(job_id)
        return gone

    def verify(self) -> list[str]:
        """DBの整合性と、参照しているファイルの内容を確かめる。問題の説明を返す。"""
        bad = [f"DB: {r[0]}" for r in self._rows("PRAGMA integrity_check") if r[0] != "ok"]
        bad += [f"DB: 参照先がない行 {r[0]}" for r in self._rows("PRAGMA foreign_key_check")]
        for (digest,) in self._rows("SELECT sha256 FROM report UNION SELECT sha256 FROM artifact"):
            try:
                self.get_blob(digest)
            except (OSError, StoreError) as e:
                bad.append(f"blob {digest[:12]}: {type(e).__name__}")
        for job_id, end in self._rows("SELECT job_id, MAX(offset+length) FROM event_index GROUP BY job_id"):
            path = self.events_dir / f"{job_id}.jsonl"
            if not path.is_file() or path.stat().st_size != end:
                bad.append(f"イベントの記録が欠けている: {job_id}")
        return bad

    def backup(self, target: Path) -> None:
        """DBとファイルの整合点を取る。書込みロック中にDB、イベント、blobを複製する。"""
        target.mkdir(parents=True)
        with self._lock:
            copy = sqlite3.connect(target / "sable.db")
            try:
                self._db.backup(copy)
            finally:
                copy.close()
            shutil.copytree(self.blobs, target / "blobs")
            shutil.copytree(self.events_dir, target / "events")


class ReadOnlyStore(Store):
    """保存済みの結果を読むだけ。ほかのプロセスが書込み中でも開ける。"""

    def __init__(self, root: Path) -> None:
        self.root, self.max_bytes = root, 0
        self.blobs, self.events_dir = root / "blobs", root / "events"
        self._lock = threading.RLock()
        if not (root / "sable.db").is_file():
            raise StoreError("保存データがない")
        uri = (root / "sable.db").resolve().as_uri() + "?mode=ro"
        self._db = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA query_only=ON")
        if self._db.execute("PRAGMA user_version").fetchone()[0] != VERSION:
            self._db.close()
            raise StoreError("保存データの版が違う")

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        raise StoreError("読み取り専用で開いている")
        yield self._db

    def put_blob(self, data: bytes) -> str:
        raise StoreError("読み取り専用で開いている")

    def save_events(self, job_id: str, events: list[Event]) -> None:
        raise StoreError("読み取り専用で開いている")


def restore(source: Path, root: Path) -> None:
    """バックアップを新しい保存先へ戻す。今の保存先は上書きしない。内容を確かめてから置く。"""
    if root.exists() and any(root.iterdir()):
        raise StoreError(f"保存先が空ではない: {root}")
    if not (source / "sable.db").is_file():
        raise StoreError("バックアップではない")
    root.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    work = Path(tempfile.mkdtemp(dir=root.parent, prefix="restore-"))
    try:
        shutil.copytree(source, work, dirs_exist_ok=True)
        try:
            store = Store(work)
            try:
                bad = store.verify()
            finally:
                store.close()
        except sqlite3.DatabaseError as e:
            bad = [f"DB: {e}"]
        if bad:
            raise StoreError("バックアップが壊れている: " + " / ".join(bad[:5]))
        if root.exists():
            root.rmdir()
        os.replace(work, root)
    finally:
        shutil.rmtree(work, ignore_errors=True)
