"""T90-04: 後から加えた機能が、実行や送信の権限を持たず、もとの結果も変えないこと。"""

import pytest
from fastapi.testclient import TestClient
from test_p0_safety import FakeBackend, done

from sable.core.controller import Controller
from sable.core.models import Profile
from sable.integrations import llm, mcp
from sable.web.server import create_app

# 増やすときは、ここで権限を見直す
CHANGING = {
    ("POST", "/api/v1/jobs"),
    ("POST", "/api/v1/uploads"),
    ("POST", "/api/v1/urls"),
    ("POST", "/api/v1/jobs/{job_id}/cancel"),
    ("DELETE", "/api/v1/jobs/{job_id}"),
    ("PUT", "/api/v1/llm"),
    ("DELETE", "/api/v1/llm"),
    ("POST", "/api/v1/llm/test"),
}
READING = {("POST", "/api/v1/compare"), ("POST", "/api/v1/similar"), ("POST", "/api/v1/reports/{job_id}/summary")}


@pytest.fixture
def lab(allow, store, tmp_path, monkeypatch):
    monkeypatch.setenv("SABLE_HOME", str(tmp_path / "home"))
    backend = FakeBackend(done())
    c = Controller(store, allow, backend)
    with TestClient(create_app(c, {"testserver"})) as client:
        yield c, backend, client
    c.close()


@pytest.mark.case("T90-04", "L0")
def test_later_features_cannot_run_anything_or_change_results(lab, store):
    c, backend, client = lab
    ids = [c.wait(c.submit("F17", v, Profile.static).job_id, 60).job_id for v in "ad"]
    before = [(store.report_digest(j), store.get_report(j)) for j in ids]
    for path, body in (("compare", {"job_ids": ids}), ("similar", {"job_ids": ids}), (f"reports/{ids[0]}/summary", {})):
        assert client.post(f"/api/v1/{path}", json=body).status_code == 200
        for extra in ({"action": "run"}, {"execute": True}, {"fixture_id": "F00"}, {"url": "http://192.0.2.1/"}):
            assert client.post(f"/api/v1/{path}", json=body | extra).status_code == 422
    assert client.post("/api/v1/similar", json={"job_ids": [ids[0], ids[0]]}).status_code == 422
    assert client.post("/api/v1/similar", json={"job_ids": ids, "threshold": 0}).status_code == 422
    assert client.post("/api/v1/similar", json={"job_ids": [ids[0], "0" * 32]}).status_code == 404
    assert backend.executed == 0 and len(store.list_jobs()) == 2
    assert [(store.report_digest(j), store.get_report(j)) for j in ids] == before


@pytest.mark.case("T90-04", "L0")
def test_permissions_are_the_reviewed_ones(lab):
    _, _, client = lab
    routes = {(m, r.path) for r in client.app.routes for m in r.methods if r.path.startswith("/api/")}
    assert {x for x in routes if x[0] not in ("GET", "HEAD")} == CHANGING | READING
    assert {p.value for p in Profile} == {"static", "standard", "diagnostic"}
    assert set(mcp.TOOLS) == {"list_jobs", "get_job", "get_summary", "get_section", "get_events", "get_iocs",
                              "compare_jobs"}  # fmt: skip
    assert set(llm.Answer.model_fields) == {"claims", "next_steps"}


@pytest.mark.case("T90-04", "L0")
def test_first_features_still_hold(lab, store):
    c, backend, client = lab
    body = {"fixture_id": "F00", "variant": "x64", "profile": "autonomous"}
    assert client.post("/api/v1/jobs", json=body).status_code == 422
    (job,) = c.submit_bytes("a.exe", b"MZ" + b"\0" * 200, "")
    assert c.wait(job.job_id, 60).profile is Profile.static and backend.executed == 0
    assert c.wait(c.submit("F00", "x64", Profile.standard).job_id, 60).state == "complete" and backend.executed == 1
