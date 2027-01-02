"""実行の直前に検査へ渡された内容の読取り。VMは使わず、記録を組み立てて渡す。"""

import sys

import pytest

from sable.core.models import Cleanup, ExecutionResult
from sable.processing import pipeline, scripts

linux = pytest.mark.skipif(sys.platform != "linux", reason="隔離ワーカーはLinuxだけ")
PARENT = "0" * 64


def record(body=b"", app="PowerShell_x", name="", kind=0, full=None, pid=4, ns=5):
    a, n = app.encode("utf-16-le"), name.encode("utf-16-le")
    head = scripts.HEAD.pack(b"SCAN", kind, ns, pid, 8, len(a), len(n), len(body) if full is None else full, len(body))
    return head + a + n + body


def wide(text):
    return text.encode("utf-16-le")


def observed(data, **more):
    r = pipeline.Result()
    x = ExecutionResult(started=True, stop_reason="exited", scripts=data, clock_start=(0, 0), clock_end=(9, 9),
                        cleanup=Cleanup(status="vm_destroyed"), **more)  # fmt: skip
    pipeline.scripts("j", PARENT, x, r)
    return r


@pytest.mark.case("SCR-05", "L0")
def test_records_are_read_as_text_or_kept_as_bytes():
    data = record(wide("Write-Output 1")) + record(b"MZ\x90\0" * 8, app="DotNet") + record(wide("日本語"), kind=1)
    data += record(b"Sub A()\r\nEnd Sub")
    out = scripts.run(data, [])
    assert [i["text"] for i in out["items"]] == [True, False, True, True] and not out["problem"]
    start, size = out["items"][1]["at"]
    assert data[start : start + size] == record(b"MZ\x90\0" * 8, app="DotNet")


@pytest.mark.case("SCR-05", "L0")
@pytest.mark.parametrize(
    "data", [record(b"ab")[:-1], record(b"ab")[:20], b"X" * 64, record(kind=9), record(app="a" * 501)]
)
def test_broken_records_are_reported(data):
    out = scripts.run(record(wide("ok!")) + data, [])
    assert len(out["items"]) == 1 and out["problem"]


@pytest.mark.case("SCR-05", "L0")
def test_cut_and_changed_are_told_apart():
    out = scripts.run(record(wide("abc"), full=99) + record(kind=3, pid=7) + record(kind=4, pid=9), [])
    assert (out["items"][0]["complete"], out["limited"], out["changed"]) == (False, [7], [9])


@linux
@pytest.mark.case("SCR-05", "L0")
def test_contents_reach_the_report():
    module = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules\\M\\M.psm1"
    asked = record(wide("iwr https://hidden.example.invalid/x"))
    r = observed(asked + record(wide("x https://own.example.invalid/"), name=module) + record(wide("$global:?")))
    (s,) = r.scripts
    assert s["text"].startswith("iwr ") and s["event_id"] == r.events[0].event_id
    values = {i.value for i in r.iocs}
    assert "https://hidden.example.invalid/x" in values and not [v for v in values if "own." in v]
    assert r.coverage["scripts"]["complete"] is True and r.coverage["scripts"]["windows_own"] == 2 and not r.errors


@linux
@pytest.mark.case("SCR-05", "L0")
def test_gaps_are_not_hidden():
    for data, more in ((record(kind=4), {}), (record(kind=3), {}), (record(wide("a"), full=9), {}),
                       (record(wide("abc")) + b"x", {}), (b"", {"cut": ["scripts"]})):  # fmt: skip
        r = observed(data, **more)
        assert r.coverage["scripts"]["complete"] is False, data


@linux
@pytest.mark.case("SCR-05", "L0")
def test_rule_match_points_to_its_script(monkeypatch):
    body = wide("one")
    found = {"matches": [{"rule": "R", "description": "d", "fixture": False, "cape": False,
                          "strings": [{"offset": 3 + len(pipeline.debug.GAP) + 1, "length": 2}]}]}  # fmt: skip
    real = pipeline.analyze
    monkeypatch.setattr(pipeline, "analyze",
                        lambda t, d, *a: pipeline.Outcome("ok", found) if t == "yara" else real(t, d, *a))  # fmt: skip
    r = observed(record(body) + record(wide("two")))
    assert [s["rules"] for s in r.scripts] == [[], ["R"]]
    assert r.matches[0].evidence_refs == [r.scripts[1]["evidence_ref"]]
