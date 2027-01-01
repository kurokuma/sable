"""メモリ内のPEの組み直しと、模擬の通信相手の記録の扱い。"""

import struct

import pytest
from test_behavior import HEAD, START, line

from sable.core.models import Cleanup, ExecutionResult
from sable.processing import behavior, integrity, memory, pipeline

BASE = 0x20000


def dump(*pieces, whole=1):
    """(番地, 割当て, 内容, 保護, 印)"""
    out = memory.HEAD.pack(memory.MAGIC, 1, 8)
    for address, allocation, body, protect, flag in pieces:
        out += memory.PIECE.pack(address, allocation, 5, len(body), protect, BASE, flag) + body
    return out + memory.PIECE.pack(0, 0, 9, 0, 0, 0, whole)


@pytest.mark.case("UNP-05", "L1")
def test_program_in_memory_is_put_together_again():
    head, tail = b"MZ" + b"h" * 4094, b"t" * 4096
    data = dump((0x10000, 0x10000, head, 4, 1), (0x13000, 0x10000, tail, 4, 1), (0x50000, 0x50000, b"no" * 2048, 4, 0))
    found = memory.run(data, [])
    assert found["complete"] and [p["when"] for p in found["pieces"]] == ["made_executable", "made_executable", "exit"]
    ((address, when, body),) = memory.programs(data, found["pieces"])
    assert (address, when) == (0x10000, "made_executable") and body == head + bytes(0x2000) + tail


@pytest.mark.case("UNP-05", "L1")
def test_program_that_claims_too_much_is_not_built():
    far = 0x10000 + memory.MAX_PROGRAM
    data = dump((0x10000, 0x10000, b"MZ" + bytes(4094), 4, 1), (far, 0x10000, b"x" * 4096, 4, 1))
    assert memory.programs(data, memory.run(data, [])["pieces"]) == []
    assert memory.run(dump((0x10000, 0x10000, b"a" * 4096, 4, 9)), [])["pieces"][0]["when"] == "exit"  # 知らない印


def udp(ns, source, target, ports, body):
    datagram = struct.pack(">HHHH", *ports, 8 + len(body), 0) + body
    size = 20 + len(datagram)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, size, 0, 0, 64, 17, 0, bytes(source), bytes(target)) + datagram
    frame = b"\0" * 12 + b"\x08\x00" + ip
    return struct.pack("<4I", 0, ns, len(frame), len(frame)) + frame


def question(number, answer=b""):
    head = struct.pack(">6H", number, 0x8180 if answer else 0x100, 1, bool(answer), 0, 0)
    record = b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + answer if answer else b""
    return head + b"\x01a\x07invalid\0\0\x01\0\x01" + record


@pytest.mark.case("UNP-05", "L1")
def test_simulated_answers_are_not_reported_as_indicators():
    local, server, me = (127, 0, 0, 1), (192, 0, 2, 53), (192, 0, 2, 2)
    pcap = (HEAD + udp(10200, local, local, (5000, 6000), question(1)) + udp(10210, me, server, (5001, 53), question(2))
            + udp(10220, server, me, (53, 5001), question(2, bytes([198, 18, 0, 1]))))  # fmt: skip
    asked = line(1, "NtDeviceIoControlFile", s="00000000", op=8, socket=4, address="192.0.2.53:53", size=9)
    end = line(2, "NtTerminateProcess", self=1, code=0)
    x = ExecutionResult(started=True, stop_reason="exited", exit_code=0, events=START + asked + end, pcap=pcap,
                        clock_start=(0, 10000), clock_end=(900, 10900),
                        cleanup=Cleanup(status="vm_destroyed"))  # fmt: skip

    def seen(mode):
        r = pipeline.Result()
        pipeline.observe("j", x, r, mode)
        return r, {i.value for i in r.iocs if i.type == "ipv4"}

    r, addresses = seen("simulated")
    assert (
        not addresses and "a.invalid" in {i.value for i in r.iocs} and r.coverage["network_peer"]["mode"] == "simulated"
    )
    assert [f["relay"] for f in r.network] == [True, False]
    assert r.coverage["record_check"]["status"] == "consistent", r.coverage["record_check"]
    assert "198.18.0.1" in seen("none")[1]


@pytest.mark.case("UNP-05", "L1")
def test_only_the_same_question_counts_as_a_relay():
    def flow(target, port, sent):
        return {"protocol": "udp", "destination": target, "destination_port": port, "sent_hex": sent}

    real = flow("192.0.2.53", 53, "0002aabb")
    assert integrity.relayed([flow("127.0.0.1", 6000, "0001aabb"), real]) == [flow("127.0.0.1", 6000, "0001aabb")]
    assert not integrity.relayed([flow("127.0.0.1", 6000, "0001aacc"), flow("198.51.100.1", 9, "0001aabb"), real])


def calls(*rows):
    return behavior._calls(b"".join(line(*r[:2], pid=r[2], t=100 * n, **r[3]) for n, r in enumerate(rows)))


W = "\\??\\C:\\Windows\\System32\\"


@pytest.mark.case("UNP-05", "L1")
def test_services_are_told_apart_from_what_the_sample_started():
    got = calls(
        (0, "ProcessStart", 8, {"path": "\\??\\C:\\sable\\sample.exe"}),
        (1, "NtCreateUserProcess", 8, {"s": "00000000", "path": W + "svchost.exe", "child": 12}),
        (0, "ProcessStart", 12, {"path": W + "svchost.exe"}),  # 検体が起動したもの。中身を差し替える手口に使われる
        (1, "NtOpenKey", 12, {"s": "00000000", "path": "a"}),
        (0, "ProcessStart", 16, {"path": W + "services.exe"}),
        (1, "NtOpenKey", 16, {"s": "00000000", "path": "b"}),
        (2, "NtCreateUserProcess", 16, {"s": "00000000", "path": "x", "child": 20}),
        (0, "ProcessStart", 20, {"path": "\\??\\C:\\Temp\\evil.exe"}),  # サービスとして起動された、検体の置いたもの
        (1, "NtOpenKey", 20, {"s": "00000000", "path": "c"}),
        (2, "NtWriteFile", 8, {"s": "00000000", "path": W + "planted.exe"}),
        (0, "ProcessStart", 24, {"path": W + "planted.exe"}),
    )
    assert got["background"] == {"processes": [16], "events_not_shown": 1} and got["missing"] == 0
    assert [e["parameters"]["path"] for e in got["events"] if e["call"] == "NtOpenKey"] == ["a", "c"]
    found = integrity.check(got, [], None, None, False)["findings"]
    assert found == ["起動した記録がないプロセスがある: PID 24"]


@pytest.mark.case("UNP-05", "L1")
def test_first_process_is_never_hidden():
    got = calls(
        (0, "ProcessStart", 8, {"path": W + "svchost.exe"}), (1, "NtOpenKey", 8, {"s": "00000000", "path": "a"})
    )
    assert not got["background"]["processes"] and len(got["events"]) == 2


@pytest.mark.case("UNP-05", "L1")
def test_message_sends_count_as_network_use():
    got = calls(
        (0, "ProcessStart", 8, {"path": "a"}),
        (1, "NtDeviceIoControlFile", 8, {"s": "00000000", "op": 52, "socket": 4, "address": "198.51.100.1:9"}),
    )
    assert got["events"][1]["parameters"]["operation"] == "send_to" and not got["malformed"]


@pytest.mark.case("INJ-01", "L1")
def test_what_was_written_to_another_process_is_put_together():
    def given(address, body, target):
        return memory.PIECE.pack(address, 0, 5, len(body), 0, target, memory.GIVEN) + body

    head, tail = b"MZ" + b"h" * 1022, b"t" * 100
    data = memory.HEAD.pack(memory.MAGIC, 1, 8)
    data += given(0x401000, tail, 12) + given(0x400000, head, 12) + given(0x400000, b"other" * 20, 16)
    data += memory.PIECE.pack(0, 0, 9, 0, 0, 0, 1)
    found = memory.run(data, [])
    assert found["complete"] and [p["target"] for p in found["pieces"]] == [12, 12, 16]
    ((address, when, body),) = memory.programs(data, found["pieces"])
    assert (address, when) == (0x400000, "injected:12") and body == head + bytes(0x1000 - len(head)) + tail


@pytest.mark.case("INJ-01", "L1")
def test_service_that_was_written_to_is_shown():
    got = calls(
        (0, "ProcessStart", 8, {"path": "\\??\\C:\\sable\\sample.exe"}),
        (0, "ProcessStart", 16, {"path": W + "svchost.exe"}),
        (
            1,
            "NtWriteVirtualMemory",
            8,
            {"s": "00000000", "process": 16, "address": "0x10000", "size": 99, "data": "4d5a"},
        ),
        (2, "NtCreateThreadEx", 8, {"s": "c00000bb", "process": 16, "start": "0x10000"}),
        (1, "NtOpenKey", 16, {"s": "00000000", "path": "a"}),
    )
    assert got["background"] == {"processes": [], "events_not_shown": 0} and not got["malformed"]
    write, start = got["events"][2:4]
    assert write["parameters"]["operation"] == "write_process" and write["parameters"]["process"] == 16
    assert (start["parameters"]["operation"], start["outcome"]) == ("start_thread_in_process", "failed")
