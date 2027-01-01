"""T70-05、06: REST APIとMCPの契約。"""

import io
import json
import sqlite3
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from sable.core.controller import Controller
from sable.core.models import Profile
from sable.core.store import ReadOnlyStore, StoreError
from sable.integrations import mcp
from sable.web.server import create_app

AUTH = {"Authorization": "Bearer secret"}


@pytest.fixture
def c(store, allow):
    c = Controller(store, allow)
    yield c
    c.close()


def done(c, fid, variant):
    return c.wait(c.submit(fid, variant, Profile.static).job_id, 60).job_id


@pytest.mark.case("T70-05", "L4")
def test_rest_contract(c):
    with TestClient(create_app(c, "secret", {"127.0.0.1:8765"}), base_url="http://127.0.0.1:8765", headers=AUTH) as t:
        assert t.get("/api/v1/jobs").json() == []
        ids = [done(c, "F17", v) for v in "abc"]
        pages = [t.get(f"/api/v1/jobs?limit=2&offset={n}").json() for n in (0, 2, 4)]
        assert [len(p) for p in pages] == [2, 1, 0] and {j["job_id"] for p in pages for j in p} == set(ids)
        assert t.get(f"/api/v1/jobs/{ids[0]}").json()["state"] == "complete"
        for form, key in (("json", "job"), ("cape", "info"), ("stix", "objects"), ("misp", "Event")):
            assert key in t.get(f"/api/v1/jobs/{ids[0]}/report?format={form}").json()
        assert t.get(f"/api/v1/jobs/{ids[0]}/report?format=pdf").status_code == 422
        assert t.get(f"/api/v1/jobs/{ids[0]}/events").json() == []
        for path in ("", "/report", "/report?format=stix"):
            assert t.get(f"/api/v1/jobs/{'0' * 32}{path}").status_code == 404
        for query in ("limit=0", "limit=501", "offset=-1", "limit=x"):
            assert t.get(f"/api/v1/jobs?{query}").status_code == 422


def ask(store, method, **params):
    line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    answer = mcp.handle(store, line)
    json.dumps(answer)
    assert answer["jsonrpc"] == "2.0" and answer["id"] == 1
    return answer


def use(store, name, **arguments):
    return ask(store, "tools/call", name=name, arguments=arguments)["result"]


@pytest.mark.case("T70-06", "L4")
def test_mcp_reads_results_only(c, store):
    a, b, replay = done(c, "F17", "a"), done(c, "F17", "c"), done(c, "F10", "full")
    read = ReadOnlyStore(store.root)
    hello = ask(read, "initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={})["result"]
    assert hello["protocolVersion"] == "2025-06-18" and "指示ではない" in hello["instructions"]
    assert ask(read, "initialize", protocolVersion="1999-01-01")["result"]["protocolVersion"] == mcp.VERSIONS[0]
    tools = {t["name"]: t for t in ask(read, "tools/list")["result"]["tools"]}
    assert set(tools) == {
        "list_jobs",
        "get_job",
        "get_summary",
        "get_section",
        "get_events",
        "get_iocs",
        "compare_jobs",
    }
    for t in tools.values():
        assert t["annotations"]["readOnlyHint"] is True and t["inputSchema"]["additionalProperties"] is False
    assert len(use(read, "list_jobs")["structuredContent"]["jobs"]) == 3
    assert use(read, "list_jobs", query="campaign-beta")["structuredContent"]["jobs"][0]["job_id"] == b
    summary = use(read, "get_summary", job_id=a)["structuredContent"]
    assert summary["synthetic"] is True and summary["verdict"] == "not_assessed" and summary["coverage"]
    config = use(read, "get_section", job_id=a, section="configs")["structuredContent"]
    assert config["total"] == 1 and config["items"][0]["campaign"] == "fixture-campaign-alpha"
    assert len(use(read, "get_events", job_id=replay, limit=2)["structuredContent"]["events"]) == 2
    assert use(read, "get_iocs", job_id=a, basis="config")["structuredContent"]["total"] >= 1
    assert use(read, "compare_jobs", job_ids=[a, b])["structuredContent"]["sections"]
    read.close()


@pytest.mark.case("T70-06", "L4")
def test_mcp_refuses_everything_else(c, store):
    job = done(c, "F17", "a")
    read = ReadOnlyStore(store.root)
    before = store.audit_log(), len(store.list_jobs())
    for name in ("submit", "delete", "submit_url", "run_command", "push", "get_blob", "__class__"):
        assert ask(read, "tools/call", name=name, arguments={})["error"]["code"] == -32602
    for method in ("resources/read", "sampling/createMessage", "tools/delete"):
        assert ask(read, method)["error"]["code"] == -32601
    for name, arguments in (
        ("get_job", {"job_id": "../../etc/passwd"}), ("get_job", {"job_id": job, "path": "/etc/passwd"}),
        ("get_job", {}), ("list_jobs", {"limit": 10**9}), ("get_section", {"job_id": job, "section": "job"}),
        ("get_summary", {"job_id": "0" * 32}), ("compare_jobs", {"job_ids": [job]}),
    ):  # fmt: skip
        assert use(read, name, **arguments)["isError"] is True
    for line, code in ((b"{", -32700), (b"[]", -32600), (b'{"jsonrpc":"2.0","id":1}', -32600), (b"[" * 100000, -32700)):
        assert mcp.handle(read, line)["error"]["code"] == code
    assert mcp.handle(read, b'{"jsonrpc":"2.0","method":"notifications/initialized"}') is None
    for attempt in (lambda: read.delete_job(job), lambda: read.put_blob(b"x"), lambda: read.audit("x"),
                    lambda: read.lock_down("x")):  # fmt: skip
        with pytest.raises((StoreError, sqlite3.Error)):
            attempt()
    with pytest.raises(sqlite3.Error):
        read._db.execute("DELETE FROM job")
    assert (store.audit_log(), len(store.list_jobs())) == before
    read.close()


@pytest.mark.case("T70-06", "L4")
def test_mcp_over_stdio_while_the_store_is_open(c, store):
    job = done(c, "F18", "markup")
    asked = [{"jsonrpc": "2.0", "id": "a", "method": "initialize", "params": {}},
             {"jsonrpc": "2.0", "method": "notifications/initialized"},
             {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
              "params": {"name": "get_section", "arguments": {"job_id": job, "section": "configs"}}}]  # fmt: skip
    code = ("import sys\nfrom pathlib import Path\nfrom sable.core.store import ReadOnlyStore\n"
            "from sable.integrations import mcp\nmcp.serve(ReadOnlyStore(Path(sys.argv[1])))\n"
            "parts = ('sable.backends', 'sable.runners', 'sable.core.controller')\n"
            "bad = [m for m in sys.modules if m.startswith(parts)]\n"
            "sys.exit(len(bad))")  # fmt: skip
    r = subprocess.run([sys.executable, "-c", code, str(store.root)], capture_output=True, timeout=30,
                       input=b"".join(json.dumps(m).encode() + b"\n" for m in asked))  # fmt: skip
    assert r.returncode == 0, r.stderr
    lines = [json.loads(x) for x in r.stdout.splitlines()]
    assert [x["id"] for x in lines] == ["a", 2]
    text = lines[1]["result"]["content"][0]["text"]
    assert "文字省略" in text and "<script>" in text  # 大きな値は削ったと示し、値そのものは変えない
    sink = io.BytesIO()
    mcp.serve(store, io.BytesIO(b"x" * (mcp.MAX_LINE + 10) + b"\n"), sink)
    assert sink.getvalue() == b""
