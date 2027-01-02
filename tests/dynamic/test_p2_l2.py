"""P2のL2試験。無害なfixtureの操作が、実機のVMで実際に観測されること。再生データは使わない。"""

import os
import struct
import threading
import time
import zlib

import pytest

from sable.core.models import JobState, Profile
from sable.processing import apis
from sable.reporting.html import render

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")


def observed(outcome):
    """完了し、欠落がなく、すべて実測であるレポートから、Win32 APIの呼出しを除いたイベントを返す。"""
    job, report, detail = outcome
    assert job.state is JobState.complete, detail
    assert report.coverage["observation"]["complete"] is True, report.coverage
    assert {e.observed_or_inferred for e in report.behavior} == {"observed"}
    assert {e.origin for e in report.behavior} <= {"direct_nt", "direct_api", "runner", "pcap"}
    assert [e.seq for e in report.behavior] == list(range(len(report.behavior)))
    times = [e.monotonic_ns for e in report.behavior]
    assert None not in times and times == sorted(times)
    return [e for e in report.behavior if e.origin != "direct_api"]


def evidence(store, event):
    """イベントの根拠が、保存した原本の該当範囲を指していること。"""
    digest, span = event.evidence_refs[0].removeprefix("blob:").split("@")
    start, size = map(int, span.split("+"))
    return store.get_blob(digest)[start : start + size]


def on(events, suffix):
    return [e for e in events if str(e.parameters.get("path", "")).endswith(suffix)]


def operations(events):
    return [e.parameters["operation"] for e in events]


@pytest.mark.case("T20-01", "L2")
def test_process_start_and_end(lab):
    events = observed(lab("F00"))
    assert (events[0].action, events[-1].action) == ("guest_start", "guest_stop")
    start, end = [e for e in events if e.category == "process"]
    assert start.action == "process_start" and start.parameters["path"].endswith("\\sable\\F00.exe")
    assert end.action == "NtTerminateProcess" and end.parameters["code"] == events[-1].parameters["exit_code"] == 0
    assert start.subject.process_id == end.subject.process_id and start.subject.process_name == "F00.exe"
    assert abs(start.timestamp_utc.timestamp() - time.time()) < 120


@pytest.mark.case("T20-02", "L2")
def test_file_operations(lab, store):
    events = on(observed(lab("F04")), "\\fixture_scope\\marker.txt")
    assert {(e.category, e.outcome, e.origin) for e in events} == {("file", "success", "direct_nt")}
    assert operations(events) == ["create", "write", "open", "read", "open", "resize", "write", "open", "delete"]
    data = [e.parameters["data_text"] for e in events if "data_text" in e.parameters]
    assert data == ["SABLE_F04_MARKER_CREATED"] * 2 + ["SABLE_F04_MARKER_MODIFIED"]
    assert b'"c":"NtWriteFile"' in evidence(store, events[1]) and b"marker.txt" in evidence(store, events[1])


@pytest.mark.case("T20-03", "L2")
def test_registry_operations(lab, store):
    outcome = lab("F05")
    events = on(observed(outcome), "\\Software\\SableFixture")
    assert {(e.category, e.outcome, e.origin) for e in events} == {("registry", "success", "direct_nt")}
    seen = list(dict.fromkeys(operations(events)))
    assert seen == ["create", "set_value", "query_value", "delete_value", "open", "delete_key"]
    for e in events:
        if e.parameters["operation"] in ("set_value", "query_value"):
            assert (e.parameters["value"], e.parameters["data_text"]) == ("Marker", "SABLE_F05_VALUE")
            assert e.parameters["type"] == 1 and b"SableFixture" in evidence(store, e)
    assert outcome[1].execution["cleanup"]["status"] == "vm_destroyed"


@pytest.mark.case("T20-04", "L2")
def test_child_process(lab):
    events = [e for e in observed(lab("F06")) if e.category == "process"]
    (create,) = [e for e in events if e.action == "NtCreateUserProcess"]
    parent, child = [e for e in events if e.action == "process_start"]
    assert create.outcome == "success" and create.parameters["path"].endswith("\\sable\\F00.exe")
    assert create.subject.process_id == parent.subject.process_id and parent.subject.parent_ref is None
    assert create.parameters["child"] == child.subject.process_id
    assert child.subject.parent_ref == parent.subject.process_id and child.subject.process_name == "F00.exe"
    ends = [e.subject.process_id for e in events if e.action == "NtTerminateProcess"]
    assert ends == [child.subject.process_id, parent.subject.process_id]


@pytest.mark.case("T20-05", "L2")
@pytest.mark.parametrize("fid", ["F04", "F05"])
def test_nt_and_win32_events_are_told_apart(lab, fid):
    outcome = lab(fid)
    events, coverage = observed(outcome), outcome[1].coverage
    nt = {e.action for e in events if e.origin == "direct_nt"}
    assert nt and nt <= set(coverage["observation"]["observed_calls"]) and all(a.startswith("Nt") for a in nt)
    api = [e for e in outcome[1].behavior if e.action in apis.CALLS]
    assert api and {e.origin for e in api} == {"direct_api"} and len(api) == coverage["api"]["count"]
    assert len(api) + len(events) == len(outcome[1].behavior)
    assert coverage["win32_api_events"] == "partial" and coverage["nt_events"] == "partial"
    caps = lab.controller.capabilities()
    assert caps.win32_api_events == "partial" and caps.nt_events == "partial"


@pytest.mark.case("T20-06", "L2")
def test_network_and_pcap(lab, store):
    outcome = lab("F07")
    events, report = observed(outcome), outcome[1]
    calls = [e for e in events if e.category == "network" and e.origin == "direct_nt"]
    assert operations(calls) == ["bind", "connect", "send", "receive"]
    connect, send, receive = calls[1:]
    assert connect.parameters["address"] == "192.0.2.10:8080"
    assert send.parameters["data_text"] == "SABLE_F07_HELLO\n"
    # 応答より先に受信を要求すると、呼出しは保留で戻る。そのとき内容はパケットの記録にだけ残る
    got = (receive.outcome, receive.parameters.get("data_text"))
    assert got in (("success", "SABLE_MOCK_REPLY\n"), ("unknown", None))
    (flow,) = report.network
    assert (flow["source"], flow["destination"], flow["destination_port"]) == ("192.0.2.10", "192.0.2.10", 8080)
    assert (flow["sent_text"], flow["received_text"]) == ("SABLE_F07_HELLO\n", "SABLE_MOCK_REPLY\n")
    # 時刻の相関: 接続要求の後に最初のパケットが出て、送信より前
    (packet,) = [e for e in events if e.origin == "pcap"]
    assert connect.monotonic_ns < packet.monotonic_ns < send.monotonic_ns
    assert flow["related_event_id"] == connect.event_id and flow["relation_basis"] == "inferred"
    pcap = store.get_blob(report.execution["evidence"]["pcap"])
    assert struct.unpack_from("<IHH", pcap) == (0xA1B23C4D, 2, 4)
    assert pcap.count(b"SABLE_F07_HELLO\n") == pcap.count(b"SABLE_MOCK_REPLY\n") == 1


@pytest.mark.case("T20-07", "L2")
def test_state_and_coverage_are_shown(lab):
    _, report, detail = lab("F00")
    assert report.execution["stdout"] == "SABLE_F00_BASIC_PROBE_OK\r\n" and report.execution["stop_reason"] == "exited"
    assert report.coverage["execution"] == "exited", detail
    assert {report.coverage[k] for k in ("process", "file", "registry", "network")} == {"supported"}
    assert {"missing", "malformed", "omitted", "packets_lost"} <= set(report.coverage["observation"])
    page = render(report)
    for text in ("SABLE_F00_BASIC_PROBE_OK", "exited", "NtTerminateProcess", "win32_api_events", "packets_lost"):
        assert text in page


@pytest.mark.case("T20-08", "L2")
def test_timeout_keeps_partial_report(lab, store):
    job, report, detail = lab("F16")
    assert job.state is JobState.timed_out and report.execution["stop_reason"] == "timeout", detail
    processes = [e.action for e in report.behavior if e.category == "process"]
    assert processes == ["process_start"] and report.behavior[-1].parameters["stop_reason"] == "timeout"


@pytest.mark.case("T20-08", "L2")
def test_cancel_keeps_partial_report(lab, store, monkeypatch):
    started = threading.Event()
    execute = lab.backend.execute
    monkeypatch.setattr(lab.backend, "execute", lambda *a: started.set() or execute(*a))
    job = lab.controller.submit("F16", "x64", Profile.standard)
    assert started.wait(30)
    time.sleep(5)  # 起動(約2秒)の後、時間上限より前
    lab.controller.cancel(job.job_id)
    job = lab.controller.wait(job.job_id, 60)
    report = store.get_report(job.job_id)
    assert job.state is JobState.cancelled and report.execution["stop_reason"] == "cancelled", report.execution
    assert report.execution["cleanup"]["status"] == "vm_destroyed" and not list(lab.backend.runtime.iterdir())
    assert [e.action for e in report.behavior if e.category == "process"] == ["process_start"]
    assert report.coverage["observation"]["complete"] is False and report.coverage["process"] == "partial"


@pytest.mark.case("T60-02", "L2")
def test_screens_follow_the_window(lab, store):
    """A19のうち画面の記録。F15の三つの色が、実行順の別々のコマに写る。"""
    _, report, detail = lab("F15")
    assert report.execution["stdout"] == "SABLE_F15_OK\r\n", detail
    assert report.coverage["screenshots"]["complete"] is True and report.coverage["screenshot"] == "supported"
    times = [s.monotonic_ns for s in report.screenshots]
    assert times == sorted(times)
    colors = []
    for s in report.screenshots:
        data = store.get_blob(s.sha256)
        at = data.index(b"IDAT")
        rows = zlib.decompress(data[at + 4 : at + 4 + struct.unpack(">I", data[at - 4 : at])[0]])
        at = 300 * (s.width * 3 + 1) + 1 + 300 * 3  # ウィンドウの中央付近
        colors.append(tuple(rows[at : at + 3]))
    wanted = [(200, 40, 40), (40, 160, 40), (40, 40, 200)]
    assert [c for c in dict.fromkeys(colors) if c in wanted] == wanted
    assert render(report, images=store.screens(report)).count("<img ") == len(times)
