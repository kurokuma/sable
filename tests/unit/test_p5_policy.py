"""T50-07: 決められた観測点の読取り以外の要求を、ジョブを作る前に拒否する。"""

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_p0_safety import FakeBackend, done

from sable.core.controller import Controller, Rejected
from sable.core.models import Profile
from sable.runners import protocol
from sable.web.server import create_app


@pytest.fixture
def lab(allow, store):
    backend = FakeBackend(done())
    c = Controller(store, allow, backend)
    yield c, backend
    c.close()


@pytest.mark.case("T50-07", "L0")
@pytest.mark.parametrize(
    "request_", ["f13.exe+1000", "ntdll.dll+RtlRaiseException", "0x140001000", "write:0x140001000=90", "set rip",
                 "rerun", "sable_point_begin,ntdll.dll+NtClose", ""],
)  # fmt: skip
def test_control_requests_are_refused_and_audited(lab, store, request_):
    c, backend = lab
    with pytest.raises(Rejected, match="登録されていない観測点または制御"):
        c.submit("F13", "x64", Profile.diagnostic, ["sable_point_begin", request_])
    assert backend.executed == 0 and not store.list_jobs()
    assert store.audit_log()[-1]["kind"] == "submission_rejected"


@pytest.mark.case("T50-07", "L0")
def test_points_need_diagnostic_and_a_registered_fixture(lab):
    c, backend = lab
    with pytest.raises(Rejected, match="standard"):
        c.submit("F13", "x64", Profile.standard, ["sable_point_begin"])
    with pytest.raises(Rejected):
        c.submit("F00", "x64", Profile.diagnostic, ["sable_point_begin"])
    assert c.wait(c.submit("F00", "x64", Profile.diagnostic).job_id, 60).state == "rejected"
    assert backend.executed == 0


@pytest.mark.case("T50-07", "L0")
def test_api_refuses_controls(lab, store):
    c, backend = lab
    client = TestClient(create_app(c, "t", {"testserver"}), headers={"Authorization": "Bearer t"})
    body = {"fixture_id": "F13", "variant": "x64", "profile": "diagnostic"}
    assert client.post("/api/v1/jobs", json=body | {"points": ["ntdll.dll+NtClose"]}).status_code == 422
    assert client.post("/api/v1/jobs", json=body | {"action": "continue"}).status_code == 422
    assert backend.executed == 0


def test_registered_points_reach_the_backend(lab, store):
    c, backend = lab
    job = c.wait(c.submit("F13", "x64", Profile.diagnostic, ["sable_point_end"]).job_id, 60)
    assert backend.points == job.points == ["sable_point_end"]
    c.wait(c.submit("F13", "x64", Profile.standard).job_id, 60)
    assert backend.points == []
    # 記録が届かなければ、着かなかったのではなく観測できなかったと示す
    assert store.get_report(job.job_id).coverage["debugger_observation"] == "unsupported"


def test_guest_has_the_same_points():
    source = (Path(__file__).parents[2] / "runners/linux/guest/init.c").read_text("utf-8")
    table = re.search(r"POINTS\[\] = \{([^}]*)\}", source)[1]
    assert tuple(re.findall(r'"(\w+)"', table)) == protocol.POINTS
    assert f"POINT_SHIFT = {protocol.POINT_SHIFT}" in source
    assert protocol.point_flags(["sable_point_begin", "sable_point_end"]) == 0x500
    with pytest.raises(ValueError):
        protocol.point_flags(["ntdll.dll+NtClose"])
