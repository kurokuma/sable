"""取得ファイルの記録。検体の書込みと対応するものだけを検体の成果物とし、途中までの記録を完全としないこと。"""

import json

from sable.core.models import Cleanup, ExecutionResult
from sable.processing import files, pipeline

PATH = "/Users/user/AppData/Local/Temp/a.txt"


def record(body, path=PATH, ns=500, full=None):
    name = path.encode()
    return files.HEAD.pack(ns, len(name), len(body) if full is None else full, len(body)) + name + body


def dropped(data, limit=8, end=(900, 10900), t=300):
    rows = [dict(n=0, t=100, p=8, h=4, c="ProcessStart", path="\\??\\C:\\sable\\a.exe"),
            dict(n=1, t=t, p=8, h=4, c="NtWriteFile", s="00000000",
                 path="\\??\\C:" + PATH.replace("/", "\\"))]  # fmt: skip
    log = b"".join(json.dumps(r).encode() + b"\n" for r in rows)
    x = ExecutionResult(started=True, stop_reason="exited", events=log, files=data, clock_start=(0, 10000),
                        clock_end=end, cleanup=Cleanup(status="vm_destroyed"))  # fmt: skip
    r = pipeline.Result()
    pipeline.observe("j", x, r)
    pipeline.dropped("j", "a" * 64, x, limit, r)
    return r


def test_written_file_has_provenance_and_is_analyzed():
    r = dropped(record(b"SAFE_FIXTURE_CONFIG_V1 SABLE") + record(b"x", "/Windows/system.ini")
                + record(b"y", "/Windows/System32/config/SOFTWARE"))  # fmt: skip
    mine, other = r.artifacts
    assert (mine.kind, mine.name, mine.parent_sha256) == ("dropped", "C:" + PATH.replace("/", "\\"), "a" * 64)
    assert mine.evidence_refs == [f"event:{r.events[1].event_id}"] and r.blobs[0].endswith(b"SABLE")
    assert (other.kind, other.parent_sha256, other.evidence_refs) == ("guest_file", None, [])
    assert any(m.engine == "yara" and m.status == "match" and mine.sha256 in m.evidence_refs[0] for m in r.matches)
    assert r.coverage["files"] == {"count": 2, "omitted": 0, "complete": True, "method": "guest_close_write"}


def test_later_write_is_not_evidence():
    assert dropped(record(b"x"), t=800).artifacts[0].kind == "guest_file"


def test_limits_and_broken_records_are_partial():
    good = record(b"x")
    for data in (good + files.HEAD.pack(1, 0, 0, 0), good + good[:9], good + record(b"zz")[:-1], good + b"\xff" * 40):
        r = dropped(data)
        assert r.coverage["files"]["complete"] is False and len(r.artifacts) == 1 and r.errors
    r = dropped(good + record(b"y") + good, limit=1)
    assert (r.coverage["files"]["count"], r.coverage["files"]["omitted"]) == (1, 1)
    assert dropped(good, end=None).coverage["files"]["complete"] is False
    assert "先頭だけ" in dropped(record(b"x", full=9)).artifacts[0].method
