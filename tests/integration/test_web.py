import re
import time

import pytest
from fastapi.testclient import TestClient

from sable.core.controller import Controller
from sable.web.server import create_app


@pytest.fixture
def client(store, allow):
    c = Controller(store, allow)
    with TestClient(create_app(c, {"127.0.0.1:8765"}), base_url="http://127.0.0.1:8765") as t:
        yield t
    c.close()


def test_other_sites_cannot_use_the_api(client):
    """認証がないので、利用者のブラウザーが開いた別のサイトからの要求は、すべての経路で断る。"""
    paths = [r for r in client.app.routes if r.path.startswith("/api/")]
    assert len(paths) == 20  # 機能の19件と、仕様（openapi.json）
    foreign = [
        {"Origin": o} for o in ("https://evil.example", "http://127.0.0.1:9999", "https://127.0.0.1:8765", "null")
    ]
    foreign += [{"Sec-Fetch-Site": s} for s in ("cross-site", "same-site")]
    for r in paths:
        for method in r.methods - {"HEAD"}:
            for headers in foreign:
                assert client.request(method, r.path, headers=headers, content=b"").status_code in (403, 413), r.path
                assert client.request(method, r.path, headers=headers, content=b"{}").status_code == 403, r.path
    assert client.get("/api/v1/jobs").json() == []
    own = {"Origin": "http://127.0.0.1:8765", "Sec-Fetch-Site": "same-origin"}
    assert client.get("/api/v1/health").status_code == client.get("/api/v1/health", headers=own).status_code == 200
    assert client.get("/", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 200  # 画面へのリンクは開ける


def test_contract_is_published(client):
    spec = client.get("/api/v1/openapi.json").json()
    assert len(spec["paths"]) == 16 and "/api/v1/uploads" in spec["paths"]


def test_host_and_size_are_checked(client):
    assert client.get("/api/v1/health", headers={"Host": "evil.example"}).status_code == 421
    assert client.post("/api/v1/jobs", content=b"x" * 20000).status_code == 413


def test_job_flow(client):
    assert client.post("/api/v1/jobs", json={"fixture_id": "F99"}).status_code == 422
    bad = {"fixture_id": "F03", "url": "http://example.invalid"}
    assert client.post("/api/v1/jobs", json=bad).status_code == 422
    job = client.post("/api/v1/jobs", json={"fixture_id": "F10", "variant": "full"}).json()["job_id"]
    for _ in range(100):
        if client.get(f"/api/v1/jobs/{job}").json()["state"] == "complete":
            break
        time.sleep(0.1)
    base = f"/api/v1/jobs/{job}"
    assert client.get(base + "/report").json()["fixture_mode"] is True
    assert client.get(base + "/report?format=cape").json()["sable"]["compatibility"] == "partial"
    page = client.get(base + "/report?format=html")
    assert "sandbox" in page.headers["content-security-policy"]
    assert len(client.get(base + "/events?limit=3&offset=6").json()) == 2
    assert client.get(base + "/events?limit=9999").status_code == 422
    for n in ("0", "1", "x"):  # 静的解析には画面がない
        assert client.get(f"{base}/screenshots/{n}").status_code in (404, 422)
    assert client.get("/api/v1/jobs/none/report").status_code == 404


def test_page_is_served_with_policy(client):
    r = client.get("/")
    assert r.status_code == 200 and "script-src 'self'" in r.headers["content-security-policy"]


def test_every_script_and_style_of_the_page_is_served(client):
    page = client.get("/").text
    files = re.findall(r'(?:src|href)="(/[^"]+)"', page)
    assert files == ["/theme.js", "/app.css", "/charts.css", "/charts.js", "/traces.js", "/app.js"]
    assert 'id="theme"' in page
    assert all(client.get(f).status_code == 200 for f in files)
