"""投入した検体の実行。二段の許可、対象の限定、記録の突合せ。実行バックエンドはテストダブル。"""

import json
import struct
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from sable.core import store as storing
from sable.core.controller import Controller, Rejected
from sable.core.fixtures import RunOptions, file_type, why_not_runnable
from sable.core.models import Cleanup, ExecutionResult, Job, JobState
from sable.core.store import StoreError
from sable.processing import behavior
from sable.processing.integrity import check, decrypted
from sable.processing.pipeline import network_iocs
from sable.runners import protocol
from sable.web.server import create_app


class Recorder:
    """渡された検体を覚えるだけで、何も実行しない。"""

    def __init__(self, **result):
        self.ran, self.result = [], {"started": True, "stop_reason": "exited", "exit_code": 0} | result

    def recover(self):
        return []

    def capabilities(self):
        return None

    def environment(self):
        return {"backend": "fake"}

    def preflight(self, sample, limits):
        return []

    def execute(self, sample, companions, limits, cancel, points=()):
        self.ran.append((sample.guest_name, sample.sha256, companions, sample.network, list(points)))
        return ExecutionResult(**self.result, cleanup=Cleanup(status="vm_destroyed"))


@pytest.fixture
def lab(store, allow):
    made = []

    def build(**result):
        made.append(Controller(store, allow, Recorder(**result)))
        return made[-1]

    yield build
    for c in made:
        c.close()


@pytest.fixture
def exe(allow):
    return allow.resolve("F00", "x64").read()


@pytest.mark.case("EXEC-01", "L0")
def test_both_permits_are_needed(lab, store, exe, monkeypatch):
    c = lab()
    assert c.health()["policy"]["execute_samples"] is False
    with pytest.raises(Rejected, match="承認"):
        c.submit_bytes("a.exe", exe, execute=True)
    with pytest.raises(StoreError):
        store.permit_execution(" ")
    store.permit_execution("試験")
    (quiet,) = c.submit_bytes("a.exe", exe)  # 承認があっても、頼まれなければ静的解析だけ
    assert c.wait(quiet.job_id, 60).profile == "static" and not c.backend.ran
    (job,) = c.submit_bytes("a.exe", exe, execute=True)
    job = c.wait(job.job_id, 60)
    assert job.profile == "standard" and job.state is JobState.complete, job.reason
    assert c.backend.ran == [("sample.exe", job.sample_sha256, [], "simulated", [])]
    r = store.get_report(job.job_id)
    assert r.fixture_mode is False and r.execution and not any(i.synthetic for i in r.ioc_candidates)
    with monkeypatch.context() as m:  # 保存データを別の機器へ移しても、承認は移らない
        m.setattr(storing, "this_host", lambda: "other")
        assert store.execution_permitted() is False
    store.forbid_execution()
    with pytest.raises(Rejected):
        c.submit_bytes("a.exe", exe, execute=True)
    kinds = [e["kind"] for e in store.audit_log()]
    assert {"execution_permitted", "execution_forbidden", "vm_start", "submission_rejected"} <= set(kinds)


@pytest.mark.case("EXEC-01", "L0")
def test_permit_withdrawn_while_waiting(lab, store, exe):
    c = lab()
    store.permit_execution("試験")
    with c._vm_lock:
        (job,) = c.submit_bytes("a.exe", exe, execute=True)
        while store.get_job(job.job_id).state is not JobState.queued:
            pass
        store.forbid_execution()
    assert c.wait(job.job_id, 60).state is JobState.rejected and not c.backend.ran


@pytest.mark.case("EXEC-02", "L0")
def test_only_known_forms(lab, store, allow, exe):
    c = lab()
    store.permit_execution("試験")
    at = struct.unpack_from("<I", exe, 60)[0]
    driver, mixed = bytearray(exe), bytearray(exe)
    driver[at + 92] = 1
    mixed[at + 4 : at + 6] = b"\x4c\x01"  # CPUの種類とヘッダーの形式が合わない
    for data, why in ((allow.resolve("F00", "arm64").read(), "ARM64"), (bytes(mixed), "ARM64"),
                      (bytes(driver), "ドライバー"), (b"text" * 30, "PE"), (b"MZ" + b"\xff" * 200, "壊れて"),
                      (exe[:at + 10], "壊れて"), (b"MZ", "PE")):  # fmt: skip
        assert why in (why_not_runnable(data) or "")
        with pytest.raises(Rejected, match=why):
            c.submit_bytes("a.exe", data, execute=True)
    assert not c.backend.ran
    for fid, arch, name in (("F00", "x86", "sample.exe"), ("F27", "x64", "sample.dll"), ("F27", "x86", "sample.dll")):
        (job,) = c.submit_bytes("a", allow.resolve(fid, arch).read(), execute=True)
        job = c.wait(job.job_id, 60)
        assert (job.state, job.variant) == (JobState.complete, arch), job.reason
        assert c.backend.ran.pop()[0] == name


@pytest.mark.case("FMT-03", "L0")
def test_library_is_started_by_a_chosen_function(lab, store, allow):
    c = lab()
    store.permit_execution("試験")
    data = allow.resolve("F27", "x64").read()
    (job,) = c.submit_bytes("a.dll", data, execute=True)
    c.wait(job.job_id, 60)
    r = store.get_report(job.job_id)
    assert r.execution["library"] == {"host": "rundll32.exe", "export": "sable_f27_entry", "ordinal": 2}
    assert protocol.library_flags("x86", 2) == 4 | 8 | 2 << 16 and protocol.library_flags("x64", 1) == 4 | 1 << 16
    for bad in (0, 0x10000):
        with pytest.raises(ValueError):
            protocol.library_flags("x64", bad)


@pytest.mark.case("EXEC-01", "L0")
def test_web_needs_an_explicit_request(lab, store, exe):
    c = lab()
    with TestClient(create_app(c, {"127.0.0.1:8765"}), base_url="http://127.0.0.1:8765") as web:
        ask = {"X-SABLE-Execute": "1"}
        assert web.post("/api/v1/uploads", headers=ask, content=exe).status_code == 422
        c.allow_url = True
        refused = web.post("/api/v1/urls", json={"url": "https://a.invalid/", "execute": True})
        assert refused.status_code == 422 and "承認" in refused.json()["detail"]
        store.permit_execution("試験")
        for headers, profile in (({}, "static"), ({"X-SABLE-Execute": "yes"}, "static"), (ask, "standard")):
            (job,) = web.post("/api/v1/uploads", headers=headers, content=exe).json()
            assert job["profile"] == profile
            c.wait(job["job_id"], 60)
    assert len(c.backend.ran) == 1


@pytest.mark.case("EXEC-03", "L0")
def test_guest_that_dies_keeps_its_records(lab, store, exe):
    store.permit_execution("試験")
    c = lab(stop_reason="runner_error", exit_code=None, stdout=b"before", cut=["stdout"])
    (job,) = c.submit_bytes("a.exe", exe, execute=True)
    job = c.wait(job.job_id, 60)
    r = store.get_report(job.job_id)
    assert job.state is JobState.partial and "応答" in job.reason and r.execution["stdout"] == "before"
    assert any("stdout" in e.message for e in r.errors)
    assert (
        c.wait(c.submit("F00", "x64", "standard").job_id, 60).state is JobState.failed
    )  # 登録済みの検体では基盤の失敗
    assert store.lockdown() is None


@pytest.mark.case("SCR-02", "L0")
def test_scripts_are_known_by_their_names(lab, store, exe):
    c = lab()
    store.permit_execution("試験")
    for name, data, guest in (("A.BAT", b"@echo off", "sample.bat"), ("x.y.ps1", b"exit", "sample.ps1"),
                              ("a.js", b"1", "sample.js"), ("a.vbs", exe, "sample.exe")):  # fmt: skip
        (job,) = c.submit_bytes(name, data, execute=True)
        job = c.wait(job.job_id, 60)
        assert (job.state, job.variant) == (JobState.complete, "x64"), job.reason
        assert c.backend.ran.pop()[0] == guest
    assert store.get_report(job.job_id).execution.get("script") is None
    for name in ("a.hta", "bat", "a.docm", ".txt"):
        with pytest.raises(Rejected, match="スクリプト"):
            c.submit_bytes(name, b"text", execute=True)
    assert [protocol.script_flags(h) for h in protocol.HOSTS] == [16, 32, 48]


@pytest.mark.case("RUN-01", "L0")
def test_how_to_run_can_be_chosen(lab, store, allow, exe):
    c = lab()
    store.permit_execution("試験")
    assert RunOptions(arguments='/s "a b" c"d e"f ""').words == ["/s", "a b", "cd ef", ""]
    for bad in ({"arguments": 'a "b'}, {"arguments": "a\nb"}, {"arguments": "a " * 25}, {"arguments": "あ" * 2000},
                {"seconds": 61}, {"seconds": 4}, {"entry": "x" * 600}, {"mode": 1}):  # fmt: skip
        with pytest.raises(ValidationError):
            RunOptions(**bad)
    disk = protocol.fixture_disk([("sample.exe", b"MZ")], 5, words=["a", "b c"])
    assert protocol.DISK.unpack_from(disk)[2:] == (protocol.FLAG_ARGUMENTS, 5, 2) and b"a\0b c\0" in disk
    dll = allow.resolve("F27", "x64").read()
    for entry, state in (("#2", "complete"), ("sable_f27_entry", "complete"), ("nothing", "rejected")):
        (job,) = c.submit_bytes("a.dll", dll, execute=True, options=RunOptions(entry=entry, seconds=9))
        assert c.wait(job.job_id, 60).state == state
        if state == "complete":
            r = store.get_report(job.job_id)
            assert r.execution["library"]["ordinal"] == 2 and r.execution["requested"]["entry"] == entry
            assert r.policy["limits"]["wall_timeout_seconds"] == 9
    with pytest.raises(Rejected, match="DLLだけ"):
        c.submit_bytes("a.exe", exe, execute=True, options=RunOptions(entry="x"))
    with TestClient(create_app(c, {"127.0.0.1:8765"}), base_url="http://127.0.0.1:8765") as web:
        ask = {"X-SABLE-Execute": "1", "X-SABLE-Name": "a.exe"}
        given = quote(json.dumps({"arguments": "/日本語", "seconds": 7}))
        (job,) = web.post("/api/v1/uploads", headers=ask | {"X-SABLE-Options": given}, content=exe).json()
        c.wait(job["job_id"], 60)
        assert store.get_report(job["job_id"]).execution["requested"]["arguments"] == "/日本語"
        given = {"name": "b.exe", "execute": "true", "arguments": '/q "a b"', "seconds": 8}
        (job,) = web.post("/api/v1/uploads", params=given, content=exe).json()
        c.wait(job["job_id"], 60)
        assert store.get_report(job["job_id"]).execution["requested"]["arguments"] == '/q "a b"'
        waiting = Job(fixture_id="UPLOAD", variant="", sample_sha256="0" * 64, profile="static")
        store.add_job(waiting, 1)
        assert web.get(f"/api/v1/jobs/{waiting.job_id}/report").status_code == 409  # まだ終わっていない
        assert web.post("/api/v1/uploads", params=given | {"seconds": 900}, content=exe).status_code == 422
        for bad in ("{", "[]", quote('{"seconds": 900}')):
            assert web.post("/api/v1/uploads", headers=ask | {"X-SABLE-Options": bad}, content=exe).status_code == 422


@pytest.mark.case("TLS-02", "L1")
def test_decrypted_contents_belong_to_their_connection():
    tls = {"source": "192.0.2.2", "source_port": 4000, "destination": "198.18.0.1", "destination_port": 443,
           "tls": {"server_name": "a"}}  # fmt: skip
    inner = {"source": "127.0.0.2", "source_port": 4000, "destination": "127.0.0.2", "destination_port": 80}
    other = inner | {"source_port": 4001}
    assert decrypted([tls, inner, other], []) == {0: inner}
    mine = {"parameters": {"operation": "connect", "address": "[::ffff:127.0.0.2]:80"}}
    assert decrypted([tls, inner], [mine]) == {}


@pytest.mark.case("TLS-02", "L1")
def test_what_windows_itself_contacts_is_not_an_indicator():
    def flow(to, pid_is_background=False, name=None):
        dns = [
            {"questions": [{"name": name}], "answers": a, "evidence_ref": "d"}
            for a in ([], [{"type": "A", "value": to}])
        ]
        return {"protocol": "udp" if name else "tcp", "destination": "192.0.2.53" if name else to, "http": [],
                "dns": dns if name else [], "tls": None, "evidence_ref": "f",
                "background": pid_is_background}  # fmt: skip

    flows = [flow("198.18.0.1", name="mine"), flow("198.18.0.2", name="windows"), flow("198.18.0.3", name="unused"),
             flow("198.18.0.1"), flow("198.18.0.2", True)]  # fmt: skip
    assert {i.value for i in network_iocs(flows, "observed", True)} == {"mine", "unused"}
    flows.append(flow("198.18.0.2"))  # 検体も接続したなら入れる
    assert {i.value for i in network_iocs(flows, "observed", True)} == {"mine", "windows", "unused"}


# --- 記録の突合せ。偽の記録はすべて合成したもので、検体にVM内の記録を書き換えさせてはいない ---
def rows(*events):
    numbers = {}
    out = []
    for pid, call, more in events:
        n = more.pop("n", numbers.get(pid, 0))
        numbers[pid] = n + 1
        out.append(json.dumps({"n": n, "t": more.pop("t", 100), "p": pid, "h": 4, "c": call} | more).encode())
    return behavior.run(behavior.pack(b"\n".join(out), b""), [])["calls"]


START = (8, "ProcessStart", {"path": "a.exe"})
END = (8, "NtTerminateProcess", {"self": 1, "code": 0})
FLOW = {"protocol": "tcp", "destination": "192.0.2.10", "destination_port": 80}
SPAWN = (8, "NtCreateUserProcess", {"s": "00000000", "child": 12})
CHILD = (12, "ProcessStart", {"path": "b.exe"})
CONNECT = (8, "NtDeviceIoControlFile", {"op": 1, "socket": 4, "s": "00000103", "address": "[::ffff:192.0.2.10]:80"})


def copy(events):
    return [(p, c, dict(m)) for p, c, m in events]


@pytest.mark.case("EXEC-04", "L1")
@pytest.mark.parametrize("events,flows,code,why", [
    ([START, END, (8, "NtOpenKey", {"n": 1, "s": "00000000", "path": "k"})], [], 0, "通し番号"),
    ([START, (8, "NtOpenKey", {"t": 9999, "s": "00000000", "path": "k"}), END], [], 0, "時刻"),
    ([START, START, END], [], 0, "重複"),
    ([START, (16, "NtOpenKey", {"s": "00000000", "path": "k"}), END], [], 0, "開始の記録がない"),
    ([START, CHILD, END], [], 0, "起動した記録がない"),
    ([START, END], [FLOW], 0, "接続の記録がない"),
    ([START, END], [], 3, "終了コード"),
])  # fmt: skip
def test_forged_records_are_noticed(events, flows, code, why):
    got = check(rows(*copy(events)), flows, (0, 1000), code, False)
    assert got["status"] == "inconsistent" and why in "".join(got["findings"]) and "証拠にはならない" in got["note"]


@pytest.mark.case("EXEC-04", "L1")
def test_honest_records_are_consistent():
    events = copy([START, SPAWN, CHILD, CONNECT, END])
    assert check(rows(*events), [FLOW], (0, 1000), 0, False) | {"note": ""} == {
        "status": "consistent", "findings": [], "note": ""}  # fmt: skip
    # 途中までの記録では、ないことを食い違いと言わない
    assert check(rows(*copy([START, CHILD])), [FLOW], (0, 1000), 5, True)["status"] == "incomplete"


@pytest.mark.case("EXEC-04", "L1")
def test_cut_notice_is_a_known_frame():
    d = protocol.Decoder()
    frame = protocol.HEADER.pack(protocol.MAGIC, protocol.Kind.CUT, 0, 1) + bytes([protocol.Kind.EVENTS])
    assert d.feed(frame) == [(protocol.Kind.CUT, bytes([7]))]


@pytest.mark.case("FMT-04", "L0")
def test_kind_of_sample_is_named(allow):
    dll, exe = allow.resolve("F27", "x64").read(), allow.resolve("F00", "x86").read()
    assert file_type(dll, "a.exe") == "DLL（x64）" and file_type(exe) == "EXE（x86）"
    assert file_type(b"echo", "a.BAT") == "スクリプト（bat）" and file_type(b"echo", "a.txt") == "その他"
    assert file_type(b"PK\x03\x04", "a.zip") == "ZIP" and file_type(b"MZ") == "その他"
