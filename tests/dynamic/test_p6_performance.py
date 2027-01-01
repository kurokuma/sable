"""T60-07: 起動から破棄までの時間と資源。ほかの処理がない状態で単独で動かす（SABLE_PERF=1）。

cold は基底イメージなどをファイルキャッシュから追い出した直後、warm は残っている状態。
"""

import json
import os
import platform
import statistics
from datetime import datetime
from pathlib import Path

import pytest

from sable.backends.pocketnt import PocketNT
from sable.core.controller import Controller
from sable.core.models import JobState, Profile

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_PERF"), reason="性能計測は単独で実行する")
ROOT = Path(__file__).resolve().parents[2]
COLD, WARM = 5, 20


def evict(paths):
    for p in paths:
        fd = os.open(p, os.O_RDONLY)
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        finally:
            os.close(fd)


def measure(c, store):
    job = c.wait(c.submit("F04", "x64", Profile.standard).job_id, 60)
    r = store.get_report(job.job_id)
    assert job.state is JobState.complete and r.coverage["observation"]["complete"], (job.reason, r.execution)
    actions = {e.parameters.get("operation") for e in r.behavior if "marker.txt" in str(e.parameters.get("path"))}
    assert {"create", "read", "write", "delete"} <= actions, actions  # 速くても記録が欠けていれば合格にしない
    at = {
        e["detail"]["to"]: datetime.fromisoformat(e["at"]) for e in store.audit_log(job.job_id) if e["kind"] == "state"
    }
    times = [e.monotonic_ns for e in r.behavior]
    return {"vm_start_ms": r.execution["vm_start_ms"], "first_event_ms": (times[1] - times[0]) // 1_000_000,
            **r.execution["metrics"],
            "report_ms": round((at["complete"] - at["processing"]).total_seconds() * 1000),
            "total_ms": round((at["complete"] - at["validating"]).total_seconds() * 1000),
            "events": len(r.behavior), "trace_bytes": sum(a.size for a in r.artifacts if a.kind == "trace"),
            "artifact_bytes": sum(a.size for a in r.artifacts)}  # fmt: skip


@pytest.mark.case("T60-07", "L5")
def test_measure(allow, store, tmp_path):
    home = Path(os.environ["SABLE_HOME"])
    backend = PocketNT(tmp_path / "rt", home / "guest", home / "base")
    c = Controller(store, allow, backend)
    images = [home / "base/base.squashfs", home / "guest/vmlinuz", home / "guest/initrd"]
    rows = {"cold": [], "warm": []}
    try:
        measure(c, store)  # イメージのハッシュ照合（コントローラーごとに一度）を除く
        for _ in range(COLD):
            evict(images)
            rows["cold"].append(measure(c, store))
        measure(c, store)
        for _ in range(WARM):
            rows["warm"].append(measure(c, store))
    finally:
        c.close()
    summary = {
        kind: {k: {"median": statistics.median(x[k] for x in found),
                   "p95": sorted(x[k] for x in found)[max(0, -(-len(found) * 95 // 100) - 1)],
                   "max": max(x[k] for x in found)} for k in found[0]}
        for kind, found in rows.items()
    }  # fmt: skip
    (ROOT / "results/data/performance.json").write_text(json.dumps({
        "fixture": "F04", "platform": platform.platform(), "cpus": os.cpu_count(),
        "runs": {k: len(v) for k, v in rows.items()},
        "note": "p95は最近順位法。標本が少ないので参考値", "environment": backend.environment(),
        "summary": summary, "rows": rows,
    }, ensure_ascii=False, indent=1, default=str), "utf-8")  # fmt: skip
    assert {"peak_rss_kib", "cpu_ms", "destroy_ms", "run_ms"} <= set(rows["warm"][0])
