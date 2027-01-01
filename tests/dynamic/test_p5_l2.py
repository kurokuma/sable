"""P5のL2試験。自作プログラムの公開関数に着いたことを、動作を変えずに読み取る。"""

import os

import pytest

from sable.core.models import Profile

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")
MARKER = b"SABLE_F13_POINT_MARKER_5c20d8"


@pytest.mark.case("T50-01", "L2")
def test_registered_points_are_recorded(lab, store):
    _, r, detail = lab("F13", Profile.diagnostic)
    assert r.execution["stdout"] == "SABLE_F13_OK\r\n" and r.execution["exit_code"] == 0, detail
    names = ["sable_point_begin", *["sable_point_value"] * 3, "sable_point_end"]
    assert [d["point"] for d in r.debug] == names, r.errors
    assert r.debug[0]["arguments"][0] == "0x3"
    values = r.debug[1:4]
    assert [d["arguments"][1:3] for d in values] == [[hex(len(MARKER)), hex(n)] for n in (1, 2, 3)]
    assert r.debug[4]["arguments"][0] == hex(sum(MARKER) * 6 + 3)
    log = store.get_blob(r.execution["evidence"]["events"])
    for d in values:
        assert bytes.fromhex(d["data_hex"]) == MARKER and d["rules"] == ["SABLE_Fixture_Point"]
        start, size = map(int, d["evidence_ref"].split("@")[1].split("+"))
        assert d["address"].encode() in log[start : start + size]
    assert r.coverage["debugger_observation"] == "supported" and not r.coverage["debugger"]["not_placed"]
    assert all(e.origin == "debugger" for e in r.behavior if e.action == "debug_point")
    assert not any(d["synthetic"] for d in r.debug)


@pytest.mark.case("T50-02", "L2")
def test_observation_does_not_change_the_program(lab):
    _, off, _ = lab("F13")
    assert not off.debug and off.coverage["debugger_observation"] == "not_requested"
    _, one, _ = lab("F13", Profile.diagnostic, ["sable_point_end"])
    assert [d["point"] for d in one.debug] == ["sable_point_end"]
    _, on, _ = lab("F13", Profile.diagnostic)
    for other in (one, on):
        for key in ("stdout", "exit_code", "stop_reason"):
            assert other.execution[key] == off.execution[key]
        assert other.job.state == off.job.state == "complete"

    def calls(r):
        return [(e.action, e.parameters.get("path")) for e in r.behavior if e.origin == "direct_nt"]

    assert calls(on) == calls(one) == calls(off)
