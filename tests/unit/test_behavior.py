"""観測データの解析。壊れた入力や欠落を、完全な観測として通さないこと。"""

import json
import struct

from sable.core.models import Cleanup, ExecutionResult
from sable.processing import behavior, pipeline


def line(n, call, pid=8, t=None, **more):
    return json.dumps({"n": n, "t": 100 + n if t is None else t, "p": pid, "h": 4, "c": call, **more}).encode() + b"\n"


def packet(ns, source, target, ports, body, flags=0x18):
    tcp = struct.pack(">HHIIBBHHH", *ports, 0, 0, 5 << 4, flags, 0, 0, 0) + body
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, bytes(source), bytes(target)) + tcp
    frame = b"\0" * 12 + b"\x08\x00" + ip
    return struct.pack("<4I", ns // 10**9, ns % 10**9, len(frame), len(frame)) + frame


HEAD = struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
START = line(0, "ProcessStart", path="\\??\\C:\\sable\\a.exe")


def observe(events, pcap=HEAD, end=(900, 10900), **more):
    x = ExecutionResult(started=True, stop_reason="exited", events=events, pcap=pcap, clock_start=(0, 10000),
                        clock_end=end, cleanup=Cleanup(status="vm_destroyed"), **more)  # fmt: skip
    r = pipeline.Result()
    pipeline.observe("j", x, r)
    return r, r.network


def test_operations_and_outcomes():
    rows = [
        (dict(call="NtCreateFile", s="00000000", path="a", result=2), ("create", "success")),
        (dict(call="NtCreateFile", s="c0000034", path="a"), ("open", "failed")),
        (dict(call="NtOpenKey", s="c0000022", path="k"), ("open", "denied")),
        (dict(call="NtSetInformationFile", s="00000000", path="a", delete=1), ("delete", "success")),
        (dict(call="NtSetInformationFile", s="00000000", path="a", target="b"), ("rename", "success")),
        (dict(call="NtDeviceIoControlFile", s="00000103", op=1, socket=4), ("connect", "unknown")),
        (dict(call="NtWriteFile", s="00000000", socket=4, data="41"), ("send", "success")),
        (dict(call="NtTerminateProcess", self=1, code=0), ("terminate", "unobserved")),
    ]
    data = START + b"".join(line(n + 1, **row) for n, (row, _) in enumerate(rows))
    r, _ = observe(data)
    assert [(e.parameters["operation"], e.outcome) for e in r.events[1:]] == [want for _, want in rows]
    assert r.coverage["observation"]["complete"] is True and not r.errors
    assert r.events[1].subject.process_name == "a.exe" and r.events[7].category == "network"


def test_gaps_and_garbage_are_partial():
    good = line(1, "NtOpenKey", s="00000000", path="k")
    for data, key in (
        (START + line(2, "NtOpenKey", s="00000000"), "missing"),
        (START + good + b"not json\n", "malformed"),
        (START + good + line(2, "NtMadeUpCall"), "malformed"),
        (START + good + b'{"n":2,"t":', "malformed"),
        (START + good + b"[" * 100000, "malformed"),
    ):
        r, _ = observe(data)
        assert r.coverage["observation"][key] == 1 and r.coverage["observation"]["complete"] is False, key
        assert r.errors and all(e.coverage == "partial" for e in r.events)
        assert "NtMadeUpCall" not in {e.action for e in r.events}
    for more in ({"end": None}, {"packets_lost": 1}, {"truncated": True}):
        assert observe(START, **more)[0].coverage["observation"]["complete"] is False


def test_flow_is_paired_and_related():
    a, b = (192, 0, 2, 1), (192, 0, 2, 10)
    connect = line(1, "NtDeviceIoControlFile", op=1, socket=4, s="00000103", address="192.0.2.10:80", t=300)
    pcap = HEAD + packet(10400, a, b, (5000, 80), b"", 2) + packet(10500, b, a, (80, 5000), b"yes")
    r, (flow,) = observe(START + connect, pcap + packet(10600, a, b, (5000, 80), b"ask"))
    assert (flow["sent_text"], flow["received_text"], flow["packets"], flow["duration_ns"]) == ("ask", "yes", 3, 200)
    event = next(e for e in r.events if e.origin == "pcap")
    assert event.monotonic_ns == 400 and flow["related_process_id"] == 8
    r, (flow,) = observe(START, pcap)  # 接続要求を観測していなければ、対応を作らない
    assert flow["related_event_id"] is None and flow["related_process_id"] is None


def test_broken_pcap():
    whole = packet(10400, (1, 1, 1, 1), (2, 2, 2, 2), (1, 2), b"x")
    for pcap in (b"", HEAD[:10], HEAD + whole[:30], HEAD + whole + b"\0" * 5, b"\0" * 24):
        assert observe(START, pcap)[0].coverage["observation"]["complete"] is False
    assert (
        behavior.run(behavior.pack(b"", HEAD + struct.pack("<4I", 0, 0, 3, 3) + b"abc"), [])["network"]["other_packets"]
        == 1
    )


def test_nothing_received_is_not_a_clean_result():
    r, flows = observe(b"", b"")
    assert r.coverage["observation"]["complete"] is False and not r.events and not flows
