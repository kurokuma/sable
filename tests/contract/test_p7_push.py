"""T70-03、07、08: 送信。相手はこの試験が127.0.0.1に立てる模擬サーバーだけ。"""

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from sable.core.controller import Controller
from sable.core.models import Profile
from sable.integrations import push
from sable.integrations.push import Blocked, Endpoint, PushError

KEY = "unit-test-only-key"


@pytest.fixture
def stub(monkeypatch):
    """届いた要求を記録し、用意した応答を順に返す。"""
    seen, answers = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.path, dict(self.headers), body))
            status, value = answers.pop(0) if len(answers) > 1 else answers[0]
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "http://192.0.2.1/")
            self.end_headers()
            self.wfile.write(json.dumps(value).encode())

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("SABLE_TEST_KEY", KEY)
    yield f"http://127.0.0.1:{server.server_port}", seen, answers
    server.shutdown()
    server.server_close()


@pytest.fixture
def report(allow, store):
    c = Controller(store, allow)
    yield store.get_report(c.wait(c.submit("F17", "a", Profile.static).job_id, 60).job_id)
    c.close()


@pytest.fixture
def uploaded(allow, store):
    """合成データではない、利用者が投入したファイルの扱い。"""
    c = Controller(store, allow)
    (job,) = c.submit_bytes("note.txt", b"plain text http://host.example.invalid/a", "")
    yield store.get_report(c.wait(job.job_id, 60).job_id)
    c.close()


def endpoint(url, stub=True):
    return Endpoint(url=url, token_env="SABLE_TEST_KEY", test_stub=stub)


GOOD = {"opencti": {"data": {"uploadPending": {"id": "x", "name": "y"}}}, "misp": {"Event": {"uuid": "x"}}}


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*_):
        raise AssertionError("通信しようとした")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.mark.case("T70-03", "L4")
def test_opencti_dry_run_sends_nothing(report, store, no_network):
    out = push.push(store, "opencti", report, endpoint("http://127.0.0.1:1"))
    assert out["sent"] is False and out["dry_run"] and out["allowed"]
    kinds = [o["type"] for o in out["payload"]["objects"]]
    assert {"report", "malware-analysis", "file", "malware", "domain-name", "url", "relationship"} <= set(kinds)
    links = {o["relationship_type"] for o in out["payload"]["objects"] if o["type"] == "relationship"}
    assert links == {"characterizes", "communicates-with"}
    assert push.push(store, "opencti", report, None)["reason"] == "送信先が設定されていない"


@pytest.mark.case("T70-03", "L4")
def test_opencti_stub_receives_the_bundle(report, store, stub):
    url, seen, answers = stub
    answers.append((200, GOOD["opencti"]))
    assert push.push(store, "opencti", report, endpoint(url), send=True)["sent"]
    ((path, headers, body),) = seen
    assert path == "/graphql" and headers["Authorization"] == f"Bearer {KEY}"
    edge = headers["Content-Type"].split("boundary=")[1].encode()
    parts = [p.split(b"\r\n\r\n", 1)[1].removesuffix(b"\r\n") for p in body.split(b"--" + edge)[1:-1]]
    operations, mapping, file = map(json.loads, parts)
    assert "uploadPending" in operations["query"] and operations["variables"] == {"file": None}
    assert mapping == {"0": ["variables.file"]} and file == push.payload("opencti", report)
    answers[:] = [(200, {"errors": [{"message": "secret detail"}], "data": None})]
    with pytest.raises(PushError) as e:
        push.push(store, "opencti", report, endpoint(url), send=True)
    assert "secret" not in str(e.value)


@pytest.mark.case("T70-04", "L4")
def test_misp_stub_receives_the_event(report, store, stub):
    url, seen, answers = stub
    answers.append((200, GOOD["misp"]))
    push.push(store, "misp", report, endpoint(url), send=True)
    ((path, headers, body),) = seen
    assert path == "/events/add" and headers["Authorization"] == KEY
    assert json.loads(body) == push.payload("misp", report)


@pytest.mark.case("T70-07", "L4")
@pytest.mark.parametrize("url", [
    "https://opencti.example.invalid", "http://192.0.2.1", "http://localhost:80", "http://127.0.0.1@192.0.2.1/",
    "http://0.0.0.0", "http://127.0.0.2", "file:///etc/passwd", "http://127.0.0.1.example.invalid", "//127.0.0.1",
    "http://u:p@127.0.0.1", "http://127.0.0.1:99999",
])  # fmt: skip
def test_only_this_host_is_allowed(uploaded, report, store, no_network, monkeypatch, url):
    monkeypatch.setenv("SABLE_TEST_KEY", KEY)
    for r in (report, uploaded):
        assert push.push(store, "misp", r, endpoint(url))["allowed"] is False
        with pytest.raises(Blocked):
            push.push(store, "misp", r, endpoint(url), send=True)
    assert [e["kind"] for e in store.audit_log(report.job.job_id)][-1] == "integration_blocked"


@pytest.mark.case("T70-07", "L4")
@pytest.mark.parametrize("name", ["opencti", "misp"])
def test_failures_and_retries(report, store, stub, name):
    url, seen, answers = stub
    waits = []

    def attempt(*planned):
        seen.clear()
        waits.clear()
        answers[:] = planned
        return push.push(store, name, report, endpoint(url), send=True, sleep=waits.append)

    for status in (401, 403, 400, 302):  # 繰り返さず、転送先へも行かない
        with pytest.raises(PushError) as e:
            attempt((status, {}))
        assert len(seen) == 1 and KEY not in str(e.value)
    with pytest.raises(PushError, match="3回"):
        attempt((503, {}))
    assert len(seen) == 3 and waits == [0.5, 1.0]
    assert attempt((503, {}), (200, GOOD[name]))["attempts"] == 2
    log = json.dumps(store.audit_log(report.job.job_id))
    assert KEY not in log and "integration_failed" in log and "integration_sent" in log


@pytest.mark.case("T70-07", "L4")
def test_silent_server_times_out(report, store, monkeypatch):
    monkeypatch.setenv("SABLE_TEST_KEY", KEY)
    with socket.create_server(("127.0.0.1", 0)) as s:  # 受け付けるだけで、応答しない
        e = endpoint(f"http://127.0.0.1:{s.getsockname()[1]}")
        with pytest.raises(PushError, match="時間超過.*3回"):
            push.push(store, "misp", report, e, send=True, timeout=0.1, sleep=lambda _: None)
    with pytest.raises(PushError, match="通信の失敗"):  # 待ち受けが消えた後
        push.push(store, "misp", report, e, send=True, timeout=0.1, sleep=lambda _: None)


@pytest.mark.case("T70-08", "L4")
def test_synthetic_data_needs_a_test_target(report, uploaded, store, stub, monkeypatch):
    url, seen, answers = stub
    answers.append((200, GOOD["misp"]))
    production = endpoint(url, stub=False)
    for name in ("opencti", "misp"):
        with pytest.raises(Blocked, match="合成データ"):
            push.push(store, name, report, production, send=True)
    # レポート側の印が失われても、作ったデータの印で止まる
    body = push.payload("misp", report)
    monkeypatch.setattr(push, "payload", lambda *_: body)
    with pytest.raises(Blocked, match="合成データ"):
        push.push(store, "misp", uploaded, production, send=True)
    monkeypatch.undo()
    assert not seen
    monkeypatch.setenv("SABLE_TEST_KEY", KEY)
    assert push.push(store, "misp", uploaded, production, send=True)["sent"] and len(seen) == 1


@pytest.mark.case("T70-07", "L4")
def test_settings_hold_no_key(tmp_path, report, store, monkeypatch):
    assert push.load(tmp_path, "misp") is None
    (tmp_path / "integrations.json").write_text('{"misp": {"url": "http://127.0.0.1:1", "token": "x"}}')
    with pytest.raises(PushError):
        push.load(tmp_path, "misp")
    monkeypatch.delenv("SABLE_TEST_KEY", raising=False)
    with pytest.raises(PushError, match="SABLE_TEST_KEY"):
        push.push(store, "misp", report, endpoint("http://127.0.0.1:1"), send=True)
