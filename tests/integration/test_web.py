import re
import time

import pytest
from fastapi.testclient import TestClient

from sable.core.controller import Controller
from sable.web.server import create_app

AUTH = {"Authorization": "Bearer secret"}


@pytest.fixture
def client(store, allow):
    c = Controller(store, allow)
    with TestClient(create_app(c, "secret", {"127.0.0.1:8765"}), base_url="http://127.0.0.1:8765") as t:
        yield t
    c.close()


def test_every_api_needs_the_token(client):
    paths = [r for r in client.app.routes if r.path.startswith("/api/")]
    assert len(paths) == 19
    for r in paths:
        for method in r.methods:
            for headers in ({}, {"Authorization": "Bearer wrong"}):
                assert client.request(method, r.path, json={}, headers=headers).status_code == 401, r.path


def test_host_and_size_are_checked(client):
    assert client.get("/api/v1/health", headers=AUTH | {"Host": "evil.example"}).status_code == 421
    assert client.post("/api/v1/jobs", headers=AUTH, content=b"x" * 20000).status_code == 413


def test_job_flow(client):
    assert client.post("/api/v1/jobs", headers=AUTH, json={"fixture_id": "F99"}).status_code == 422
    bad = {"fixture_id": "F03", "url": "http://example.invalid"}
    assert client.post("/api/v1/jobs", headers=AUTH, json=bad).status_code == 422
    job = client.post("/api/v1/jobs", headers=AUTH, json={"fixture_id": "F10", "variant": "full"}).json()["job_id"]
    for _ in range(100):
        if client.get(f"/api/v1/jobs/{job}", headers=AUTH).json()["state"] == "complete":
            break
        time.sleep(0.1)
    base = f"/api/v1/jobs/{job}"
    assert client.get(base + "/report", headers=AUTH).json()["fixture_mode"] is True
    assert client.get(base + "/report?format=cape", headers=AUTH).json()["sable"]["compatibility"] == "partial"
    page = client.get(base + "/report?format=html", headers=AUTH)
    assert "sandbox" in page.headers["content-security-policy"]
    assert len(client.get(base + "/events?limit=3&offset=6", headers=AUTH).json()) == 2
    assert client.get(base + "/events?limit=9999", headers=AUTH).status_code == 422
    for n in ("0", "1", "x"):  # 静的解析には画面がない
        assert client.get(f"{base}/screenshots/{n}", headers=AUTH).status_code in (404, 422)
    assert client.get("/api/v1/jobs/none/report", headers=AUTH).status_code == 404


def test_page_is_served_with_policy(client):
    r = client.get("/")
    assert r.status_code == 200 and "script-src 'self'" in r.headers["content-security-policy"]
    assert "secret" not in r.text


def test_every_script_and_style_of_the_page_is_served(client):
    page = client.get("/").text
    files = re.findall(r'(?:src|href)="(/[^"]+)"', page)
    assert files == ["/theme.js", "/app.css", "/charts.css", "/charts.js", "/traces.js", "/app.js"]
    assert 'id="theme"' in page
    assert all(client.get(f).status_code == 200 for f in files)
