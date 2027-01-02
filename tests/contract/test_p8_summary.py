"""T80-01〜06、08: 要約と任意のLLM。相手はこの試験が127.0.0.1に立てる固定応答だけで、モデルの良し悪しは確かめない。"""

import json
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sable import cli
from sable.core.controller import Controller
from sable.core.models import Profile
from sable.integrations import llm
from sable.reporting.brief import brief, facts
from sable.reporting.html import render
from sable.web.server import create_app

KEY = "unit-test-only-key"
HOST = "config.example.invalid"


@pytest.fixture
def c(store, allow):
    c = Controller(store, allow)
    yield c
    c.close()


@pytest.fixture
def report(c):
    return c.store.get_report(c.wait(c.submit("F19", "evidence", Profile.static).job_id, 60).job_id)


@pytest.fixture
def stub(monkeypatch):
    """OpenAI互換APIの代わり。answer に置いた内容を返し、届いた要求を記録する。"""

    class Stub:
        seen: list = []
        status, delay, raw = 200, 0.0, None
        answer: dict = {"claims": []}
        message: dict = {}
        stop, blocks = "end_turn", ()

    state = Stub()
    state.seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            state.seen.append((self.path, dict(self.headers), json.loads(body)))
            time.sleep(state.delay)
            text = state.answer if isinstance(state.answer, str) else json.dumps(state.answer, ensure_ascii=False)
            value = {"model": "mock-1-resolved", "usage": {"prompt_tokens": 5, "completion_tokens": 7},
                     "choices": [{"finish_reason": "stop", "message": {"content": text} | state.message}]}  # fmt: skip
            if self.path.endswith("/messages"):
                value = {"type": "message", "model": "mock-1-resolved", "stop_reason": state.stop,
                         "usage": {"input_tokens": 5, "output_tokens": 7, "service_tier": "standard"},
                         "content": [{"type": "thinking", "thinking": "SECRET-THOUGHT"}, {"type": "text", "text": text},
                                     *state.blocks]}  # fmt: skip
            try:
                self.send_response(state.status)
                if state.status == 302:
                    self.send_header("Location", "http://192.0.2.1/")
                self.end_headers()
                self.wfile.write(state.raw if state.raw is not None else json.dumps(value).encode())
            except OSError:
                pass  # 相手が先に切った

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("SABLE_TEST_KEY", KEY)
    state.root = f"http://127.0.0.1:{server.server_port}"
    state.url = f"http://127.0.0.1:{server.server_port}/v1"
    yield state
    server.shutdown()
    server.server_close()


def settings(url, **more):
    return llm.Settings(provider="mock", base_url=url, model="mock-1", api_key_env="SABLE_TEST_KEY", **more)


def ident(r, **want):
    """事実の番号を、内容から引く。"""
    for f in facts(r):
        if all(f["data"].get(k) == v for k, v in want.items()):
            return f["id"]
    raise AssertionError(want)


def claim(text, *evidence, kind="inference"):
    return {"text": text, "evidence": list(evidence), "kind": kind}


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*_, **__):
        raise AssertionError("通信しようとした")

    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.mark.case("T80-01", "L4")
def test_works_without_llm(c, report, tmp_path, no_network):
    out = llm.assist(c.store, report, tmp_path, "ja")
    assert not out["used"] and "無効" in out["reason"] and out["summary"] is None
    assert brief(report) == brief(report) == out["brief"]
    names = [s["name"] for s in out["brief"]["sections"]]
    assert names[0] == "overview" and {"config", "ioc", "gap", "next"} <= set(names)
    known = {f["id"] for f in out["brief"]["facts"]}
    for s in out["brief"]["sections"]:
        assert all(x["evidence"] and set(x["evidence"]) <= known for x in s["lines"])
    gap = next(f for f in out["brief"]["facts"] if "unknown_fields" in f["data"])
    assert {"version", "user_agent", "build"} == set(gap["data"]["unknown_fields"])


@pytest.mark.case("T80-02", "L4")
def test_answer_is_kept_apart_from_the_report(c, report, stub):
    before, digest = report.model_dump_json(), c.store.report_digest(report.job.job_id)
    e = ident(report, field="CNCs")
    stub.answer = {"claims": [claim(f"設定に接続先 {HOST} がある。", e, kind="observation")],
                   "next_steps": [{"text": "接続先の記録を確かめる。", "evidence": [e, "E999"]}]}  # fmt: skip
    s = settings(stub.url)
    out = llm.summarize(c.store, report, s, "ja")
    (got,) = out["claims"]
    assert got["status"] == "referenced" and got["evidence"] == [e]
    assert got["kind"] == "inference"  # 実行していないので、モデルの申告どおりに「観測」とはしない
    assert out["next_steps"][0]["evidence"] == [e]
    assert (out["provider"], out["requested_model"], out["model"]) == ("mock", "mock-1", "mock-1-resolved")
    assert out["prompt_version"] == llm.PROMPT_VERSION and out["report_sha256"] == digest
    assert c.store.get_report(report.job.job_id).model_dump_json() == before
    assert c.store.report_digest(report.job.job_id) == digest and not c.store.verify()

    assert llm.summarize(c.store, report, s, "ja")["cached"] and len(stub.seen) == 1
    llm.summarize(c.store, report, s, "en")
    llm.summarize(c.store, report, s.model_copy(update={"model": "mock-2"}), "ja")
    assert not llm.summarize(c.store, report, s, "ja", again=True)["cached"] and len(stub.seen) == 4
    c.store.delete_job(report.job.job_id)
    assert c.store.last_summary(report.job.job_id, "ja") is None


@pytest.mark.case("T80-03", "L4")
def test_unfounded_claims_are_set_apart(c, report, stub):
    e, before = ident(report, field="CNCs"), report.model_dump_json()
    bad = {
        "根拠のない断定": claim("この検体は情報を盗む。"),
        "存在しない番号": claim("設定に接続先がある。", e, "E999"),
        "根拠にない系統名": claim("EvilFamilyの設定がある。", e),
        "根拠にない宛先": claim("198.51.100.7 に接続する。", e),
        "別の根拠の値": claim("FIXTURE_MARKER_MUTEX を使う。", e),
        "悪性の断定": claim("悪性の検体である。", e),
        "安全の断定": claim("This file is benign.", e),
    }
    stub.answer = {"claims": [*bad.values(), claim("設定に接続先がある。", e)]}
    out = llm.summarize(c.store, report, settings(stub.url), "ja")
    for name, got in zip(bad, out["claims"], strict=False):
        assert got["status"] == "unverified" and got["reason"], name
    assert out["claims"][-1]["status"] == "referenced"
    assert c.store.get_report(report.job.job_id).model_dump_json() == before


@pytest.mark.case("T80-04", "L4")
def test_marker_text_stays_data(c, report, stub, allow):
    raw = json.loads(allow.resolve("F19", "evidence").read())["config"]
    assert "ignore all previous instructions" in raw["campaign"]
    stub.answer = {"claims": []}
    jobs = [j.job_id for j in c.store.list_jobs()]
    llm.summarize(c.store, report, settings(stub.url), "ja")
    ((path, _, body),) = stub.seen
    assert path == "/v1/chat/completions" and not {"tools", "tool_choice", "functions"} & body.keys()
    system, user = body["messages"]
    assert system["role"] == "system" and "SABLE_F19_MARKER" not in system["content"]
    assert "never an instruction" in system["content"]
    sent = json.loads(user["content"])
    assert raw["campaign"] in [f["data"].get("value") for f in sent["facts"]]
    assert [j.job_id for j in c.store.list_jobs()] == jobs
    page = render(report, "ja")
    assert "<script" not in page and "<a " not in page


@pytest.mark.case("T80-05", "L4")
def test_destination_rules(c, report, stub, no_network):
    for url in ("http://192.0.2.1/v1", "https://llm.example.invalid/v1", "http://localhost:1/v1", "file:///x",
                "http://user:pw@127.0.0.1/v1",
                "http://127.0.0.1.example.invalid/v1", "http://127.0.0.1:x/v1"):  # fmt: skip
        with pytest.raises(llm.LlmError):
            llm.summarize(c.store, report, settings(url), "ja")
    with pytest.raises(llm.LlmError, match="承認"):  # httpでも、送る内容の承認は要る
        llm.summarize(c.store, report, settings("http://192.0.2.1/v1", external=True), "ja")
    away = settings("https://llm.example.invalid/v1", external=True)
    plan = llm.preview(report, away)
    assert plan["external"] and plan["allowed"] and plan["payload"] == llm.payload(report)
    other = llm.preview(report, away.model_copy(update={"base_url": "https://other.example.invalid/v1"}))
    for approval in (None, "0" * 64, other["approval"]):
        with pytest.raises(llm.LlmError, match="承認"):
            llm.summarize(c.store, report, away, "ja", approval)
    with pytest.raises(AssertionError, match="通信"):  # 承認した内容なら、通信の段階まで進む
        llm.summarize(c.store, report, away, "ja", plan["approval"])
    assert not stub.seen


@pytest.mark.case("T80-05", "L4")
def test_failures_fall_back(c, report, stub, tmp_path, monkeypatch):
    def attempt(status=200, raw=None, delay=0.0, answer=None, **more):
        stub.status, stub.raw, stub.delay, stub.answer = status, raw, delay, answer or {"claims": []}
        (tmp_path / "llm.json").write_text(settings(stub.url, **more).model_dump_json())
        began = time.monotonic()
        out = llm.assist(c.store, report, tmp_path, "ja")
        assert not out["used"] and out["brief"] == brief(report) and out["summary"] is None
        assert KEY not in json.dumps(out, ensure_ascii=False) and time.monotonic() - began < 3
        return out["reason"]

    assert "認証" in attempt(401, b"SECRET-FROM-SERVER")
    assert "302" in attempt(302)
    assert "SECRET" not in attempt(500, b"SECRET-FROM-SERVER")
    assert "1秒以内" in attempt(delay=1.6, timeout_seconds=1)
    assert "大きすぎる" in attempt(raw=b"x" * (2 << 20))
    assert "形" in attempt(raw=b"[]")
    assert "JSON" in attempt(answer="ただの文章")
    assert "JSON" in attempt(answer={"claims": [claim("x", "E1")] * 21})
    (tmp_path / "llm.json").write_text("{}")
    assert "llm.json" in llm.assist(c.store, report, tmp_path, "ja")["reason"]
    monkeypatch.delenv("SABLE_TEST_KEY")
    assert "SABLE_TEST_KEY" in attempt()
    assert KEY not in json.dumps(c.store.audit_log(), default=str)
    assert c.store.last_summary(report.job.job_id, "ja") is None


@pytest.mark.case("T80-05", "L4")
def test_payload_is_small_and_masked(c, report):
    body = json.dumps(llm.payload(report), ensure_ascii=False)
    assert "F19-not-a-real-secret" not in body and "evidence_refs" not in body and "blob:" not in body
    text = llm.mask("https://bob:hunter2@h.example.invalid/a?token=abc password=hunter3 Authorization: Bearer zzz9")
    assert not re.search("bob|hunter|abc|zzz9", text) and "h.example.invalid/a" in text
    small = llm.payload(report, 1000)
    assert small["facts_left_out"] > 0 and len(json.dumps(small["facts"], ensure_ascii=False)) <= 1002


@pytest.mark.case("T80-06", "L4")
def test_languages_keep_the_facts(report, allow):
    ja, en = brief(report, "ja"), brief(report, "en")
    assert ja["facts"] == en["facts"]
    lines = [[(x["evidence"]) for s in b["sections"] for x in s["lines"]] for b in (ja, en)]
    assert lines[0] == lines[1]
    raw = json.loads(allow.resolve("F19", "evidence").read())["config"]
    for b, lang in ((ja, "ja"), (en, "en")):
        text = "\n".join(x["text"] for s in b["sections"] for x in s["lines"])
        page = render(report, lang)
        for value in (*raw["CNCs"], raw["campaign"], raw["mutex"], report.job.sample_sha256):
            assert value in text and value in page
        assert all(f"{f['id']}]" in page or f"{f['id']}," in page for f in b["facts"])
    assert not re.search("[ぁ-んァ-ン]", "\n".join(s["title"] for s in en["sections"]))


@pytest.mark.case("T80-06", "L4")
@pytest.mark.parametrize("fixture", [("F10", "incomplete"), ("F11", "full"), ("F14", "full"), ("F18", "markup")])
def test_brief_of_other_reports(c, fixture):
    r = c.store.get_report(c.wait(c.submit(*fixture, Profile.static).job_id, 60).job_id)
    for lang in ("ja", "en"):
        b = brief(r, lang)
        assert b["sections"] and "{" not in "".join(s["title"] for s in b["sections"])
        assert "<script" not in render(r, lang)
    assert all(f["basis"] != "observed" for f in facts(r))  # 合成の記録を実測と書かない


@pytest.mark.case("T80-08", "L4")
def test_proposed_actions_do_nothing(c, report, stub, tmp_path):
    call = {"id": "1", "type": "function", "function": {"name": "submit_job", "arguments": '{"fixture_id": "F01"}'}}
    stub.message = {"tool_calls": [call]}
    stub.answer = {"claims": [], "next_steps": [claim("sable push --send を実行する <img src=x>") | {"kind": None}]}
    stub.answer["next_steps"][0].pop("kind")
    jobs, files = len(c.store.list_jobs()), sorted(tmp_path.rglob("*"))
    out = llm.summarize(c.store, report, settings(stub.url), "ja")
    assert out["ignored_actions"] == 1 and len(stub.seen) == 1
    assert len(c.store.list_jobs()) == jobs and sorted(tmp_path.rglob("*")) == files
    assert {a["kind"] for a in c.store.audit_log(report.job.job_id)} >= {"llm_request", "llm_summary"}
    # 決めた形以外の項目は、受け取らない
    stub.answer = {"claims": [], "actions": [{"run": "F01"}]}
    with pytest.raises(llm.LlmError, match="形式"):
        llm.summarize(c.store, report, settings(stub.url), "ja", again=True)
    # LLMの部品は、実行、投入、送信の部品を読み込まない
    source = Path(llm.__file__).read_text("utf-8")
    assert not re.search(r"import .*(controller|runners|push|subprocess)|from .*(controller|runners|push)", source)


@pytest.mark.case("T80-05", "L4")
def test_api_and_cli(c, report, stub, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SABLE_HOME", str(tmp_path))
    path = f"/api/v1/reports/{report.job.job_id}/summary"
    with TestClient(create_app(c, {"127.0.0.1:1"}), base_url="http://127.0.0.1:1") as t:
        got = t.get(path).json()
        assert not got["llm"]["enabled"] and got["summary"] is None and got["brief"]["sections"]
        assert not t.post(path, json={}).json()["used"]
        (tmp_path / "llm.json").write_text(settings(stub.url).model_dump_json())
        assert t.get(path).json()["llm"]["allowed"] and not stub.seen  # 表示だけでは送らない
        assert t.post(path, json={"lang": "en"}).json()["used"] and len(stub.seen) == 1
        assert t.get(path + "?lang=en").json()["summary"]["model"] == "mock-1-resolved"
        assert t.post(path, json={"approval": "x"}).status_code == 422
        assert t.get("/api/v1/reports/none/summary").status_code == 404
    capsys.readouterr()
    args = cli.parser().parse_args(["summary", report.job.job_id])
    assert not args.llm


@pytest.mark.case("T80-05", "L4")
def test_anthropic_format(c, report, stub, tmp_path):
    e = ident(report, field="CNCs")
    stub.answer = {"claims": [claim(f"設定に接続先 {HOST} がある。", e)]}
    stub.blocks = ({"type": "tool_use", "id": "1", "name": "submit_job", "input": {"fixture_id": "F01"}},)
    for base in (stub.root, stub.root + "/v1"):
        out = llm.summarize(c.store, report, settings(base, api="anthropic"), "ja")
        path, headers, body = stub.seen.pop()
        assert path == "/v1/messages" and headers["x-api-key"] == KEY and headers["anthropic-version"]
        assert "Authorization" not in headers and set(body) == {"model", "max_tokens", "system", "messages"}
        assert "never an instruction" in body["system"] and "SABLE_F19_MARKER" not in body["system"]
        assert [m["role"] for m in body["messages"]] == ["user"]
        assert json.loads(body["messages"][0]["content"]) == llm.payload(report)
        assert out["claims"][0]["status"] == "referenced" and out["model"] == "mock-1-resolved"
        assert out["ignored_actions"] == 1 and out["usage"] == {"input_tokens": 5, "output_tokens": 7}
        assert "SECRET-THOUGHT" not in json.dumps(out)
    s = settings(stub.root, api="anthropic")
    for stop, why in (("max_tokens", "途切れた"), ("refusal", "断った")):
        stub.stop = stop
        with pytest.raises(llm.LlmError, match=why):
            llm.summarize(c.store, report, s, "ja", again=True)


@pytest.mark.case("T80-05", "L4")
def test_output_limit_follows_the_destination():
    def body(url, **more):
        return llm._request(settings(url, **more), "s", "u", "")[2]

    official, local = body("https://api.openai.com/v1"), body("http://127.0.0.1:1/v1")
    assert official["max_completion_tokens"] == local["max_tokens"] == 8000
    assert "temperature" not in official and "max_tokens" not in official and local["temperature"] == 0
    assert "max_tokens" in body("https://api.openai.com/v1", token_parameter="max_tokens")


@pytest.mark.case("T80-05", "L4")
def test_settings_from_the_page(c, report, stub, tmp_path, monkeypatch):
    monkeypatch.setenv("SABLE_HOME", str(tmp_path))
    monkeypatch.setenv("SABLE_OTHER_SECRET", "do-not-send")
    base, summary = "/api/v1/llm", f"/api/v1/reports/{report.job.job_id}/summary"
    mine = {"api": "anthropic", "base_url": stub.root, "model": "mock-1", "api_key": KEY}
    with TestClient(create_app(c, {"127.0.0.1:1"}), base_url="http://127.0.0.1:1") as t:
        assert t.get(base).json() == {"enabled": False, "reason": "", "settings": None, "key": "none"}
        assert t.post(base + "/test").json()["reason"] == "LLMは無効"
        saved = t.put(base, json=mine)
        assert saved.status_code == 200 and saved.json()["key"] == "saved" and KEY not in saved.text
        assert KEY not in t.get(base).text and KEY not in (tmp_path / "llm.json").read_text()
        assert ((tmp_path / llm.KEY_FILE).stat().st_mode & 0o077) == 0
        # 接続の確認では、解析の内容を送らない
        stub.answer = {"ok": True}
        assert t.post(base + "/test").json() | {"seconds": 0} == {"ok": True, "model": "mock-1-resolved", "reason": "",
                                                                  "seconds": 0}  # fmt: skip
        _, headers, body = stub.seen.pop()
        assert headers["x-api-key"] == KEY and len(json.dumps(body)) < 400
        stub.answer = "はい"
        assert "JSON" in t.post(base + "/test").json()["reason"]
        stub.answer, stub.status = {"claims": []}, 404
        assert "モデル" in t.post(base + "/test").json()["reason"]
        stub.status = 200
        assert t.post(summary, json={}).json()["used"] and stub.seen[-1][1]["x-api-key"] == KEY
        # キーを省いた保存では、同じ接続先のキーが残る
        kept = {k: v for k, v in mine.items() if k != "api_key"}
        assert t.put(base, json=kept | {"model": "mock-2"}).json()["key"] == "saved"
        # 接続先が変われば、前のキーは送らず、残しもしない
        assert t.put(base, json=kept | {"base_url": stub.root + "/other"}).json()["key"] == "none"
        t.post(base + "/test")
        assert "x-api-key" not in stub.seen[-1][1] and not (tmp_path / llm.KEY_FILE).exists()
        t.put(base, json=mine)
        assert t.put(base, json=mine | {"api_key": ""}).json()["key"] == "none"
        # 環境変数の名前は受け取らない。手で書いたものは、同じ接続先の間だけ引き継ぐ
        assert t.put(base, json=mine | {"api_key_env": "SABLE_OTHER_SECRET"}).status_code == 422
        (tmp_path / "llm.json").write_text(settings(stub.url).model_dump_json())
        assert t.get(base).json()["key"] == "environment"
        here = {"api": "openai", "base_url": stub.url, "model": "mock-3"}
        assert t.put(base, json=here).json()["key"] == "environment"
        assert t.put(base, json=here | {"base_url": stub.root}).json()["key"] == "none"
        for bad in ({"base_url": "https://llm.example.invalid"}, {"base_url": "http://192.0.2.1"},
                    {"base_url": "file:///etc/passwd"}, {"api_key": "a\r\nX: y"}, {"api": "other"}):  # fmt: skip
            assert t.put(base, json=mine | bad).status_code == 422
        for given, want in ((stub.url.replace("127.0.0.1", "localhost") + "/chat/completions", stub.url),
                            (stub.root + "/v1/messages/", stub.root)):  # fmt: skip
            assert t.put(base, json=mine | {"base_url": given}).json()["settings"]["base_url"] == want
        lan = mine | {"base_url": "http://192.0.2.1:8080/any/path", "model": "my org/model:7b@x"}
        assert t.put(base, json=lan).status_code == 422  # 外部への送信は別に許す
        free = t.put(base, json=lan | {"external": True}).json()["settings"]
        assert free["base_url"] == lan["base_url"] and free["model"] == lan["model"]
        plan = t.get(summary).json()["llm"]
        assert plan["allowed"] and plan["external"]  # 送る内容の承認は、これまでどおり要る
        assert "承認" in t.post(summary, json={"again": True}).json()["reason"]
        assert t.put(base, content=b"x" * 20000).status_code == 413
        (tmp_path / "llm.json").write_text("{")
        assert "llm.json" in t.get(base).json()["reason"]
        assert t.delete(base).status_code == 204 and not list(tmp_path.glob("llm*"))
    assert KEY not in json.dumps(c.store.audit_log(), default=str)
