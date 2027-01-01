"""P3の通信の後処理。合成PCAPだけを使い、どこにも送信しない。"""

import struct

import pytest

from sable.compatibility.cape.report import convert
from sable.core.controller import Controller
from sable.core.models import JobState, Profile
from sable.processing import behavior, netproto, suricata_scan
from sable.processing.run import analyze

NEEDS_SURICATA = pytest.mark.skipif(suricata_scan.binary() is None, reason="Suricataのある環境でのみ実行")


@pytest.fixture
def analyzed(allow, store):
    c = Controller(store, allow)

    def go(variant):
        job = c.wait(c.submit("F11", variant, Profile.static).job_id, 60)
        return job, store.get_report(job.job_id)

    yield go
    c.close()


@pytest.mark.case("T30-05", "L3")
def test_dns_http_tls_match_the_known_packets(analyzed, store):
    job, r = analyzed("full")
    assert job.state is JobState.complete and r.coverage["pcap"]["complete"] is True
    dns, web, tls = r.network
    question = [{"name": "fixture.example.invalid", "type": "A"}]
    assert [(m["id"], m["response"], m["questions"]) for m in dns["dns"]] == [
        (0x5AB1, False, question),
        (0x5AB1, True, question),
    ]
    assert dns["dns"][1]["answers"] == [{"name": "fixture.example.invalid", "type": "A", "value": "192.0.2.10"}]
    assert (dns["protocol"], dns["source"], dns["destination"], dns["destination_port"]) == (
        "udp", "198.51.100.5", "192.0.2.10", 53)  # fmt: skip
    (got,) = web["http"]
    assert got == {"method": "GET", "uri": "/marker?id=1", "host": "fixture.example.invalid", "status": 200,
                   "user_agent": "FixtureProbe/1.0", "request_body_bytes": 0, "content_type": "text/plain",
                   "response_body_bytes": 15}  # fmt: skip
    assert (web["destination"], web["destination_port"], web["payload_cut"]) == ("192.0.2.10", 80, False)
    assert (tls["destination"], tls["destination_port"], tls["tls"]) == (
        "192.0.2.20", 443, {"server_name": "tls.example.invalid"})  # fmt: skip
    found = {(i.type, i.value) for i in r.ioc_candidates if i.basis == "replay"}
    assert found == {
        ("domain", "fixture.example.invalid"), ("domain", "tls.example.invalid"), ("ipv4", "192.0.2.10"),
        ("ipv4", "192.0.2.20"), ("user_agent", "FixtureProbe/1.0"),
        ("url", "http://fixture.example.invalid/marker?id=1"),
    }  # fmt: skip
    assert all(i.synthetic for i in r.ioc_candidates) and not any(i.basis == "observed" for i in r.ioc_candidates)
    assert {(e.origin, e.observed_or_inferred) for e in r.behavior} == {("fixture_replay", "synthetic")}
    digest, span = dns["dns"][0]["evidence_ref"].removeprefix("blob:").split("@")
    start, size = map(int, span.split("+"))
    assert b"\x07fixture" in store.get_blob(digest)[start : start + size]
    network = convert(r)["network"]
    assert len(network["dns"]) == 2 and network["http"] == [got] and len(network["tls"]) == 1


@pytest.mark.case("T30-05", "L3")
def test_truncated_capture_is_partial(analyzed):
    job, r = analyzed("truncated")
    assert job.state is JobState.partial and r.coverage["pcap"]["complete"] is False
    assert r.network[1]["http"][0]["host"] == "quiet.example.invalid"


@pytest.mark.case("T30-06", "L3")
@NEEDS_SURICATA
def test_fixture_rules_alert_and_stay_quiet(analyzed):
    _, r = analyzed("full")
    got = {m.rule: m for m in r.matches if m.engine == "suricata"}
    assert {n: m.status for n, m in got.items()} == {
        "SABLE_Fixture_DNS_Marker": "match", "SABLE_Fixture_HTTP_Marker": "match",
        "SABLE_Fixture_Absent_Marker": "no_match"}  # fmt: skip
    assert all(m.synthetic for m in got.values()) and got["SABLE_Fixture_HTTP_Marker"].evidence_refs
    assert r.coverage["suricata"] == "supported" and r.engine_versions["suricata"][0].isdigit()
    _, r = analyzed("quiet")
    got = {m.rule: m.status for m in r.matches if m.engine == "suricata"}
    assert len(got) == 3 and set(got.values()) == {"no_match"}


@NEEDS_SURICATA
def test_suricata_failure_is_not_a_clean_result(allow):
    whole = allow.resolve("F11", "full").read()
    for data in (b"", b"not a capture" * 10, whole[:24], whole[:30]):
        assert analyze("suricata", data).status == "error", data[:5]
    # 途中で切れた記録は、完全なパケットまでを調べる
    o = analyze("suricata", whole[:-5])
    assert o.status == "ok" and [bool(r["alerts"]) for r in o.result["rules"]] == [True, True, False]


def test_missing_suricata_is_reported(analyzed, monkeypatch):
    monkeypatch.setattr(suricata_scan, "binary", lambda: None)
    job, r = analyzed("full")
    assert job.state is JobState.complete and r.coverage["suricata"] == "unsupported"
    assert not any(m.engine == "suricata" for m in r.matches)
    assert any(e.component == "suricata" and e.kind == "unsupported" for e in r.errors)


def test_hostile_packets_do_not_loop_or_invent():
    head = struct.pack(">6H", 1, 0, 1, 0, 0, 0)
    loop = head + b"\xc0\x0c" + struct.pack(">2H", 1, 1)
    for data in (b"", head, loop, head + b"\x3f" * 40, head + b"\xff", head + b"\x01a\x00"):
        assert netproto.dns(data) is None
    for data in (b"", b"\x16", b"\x16\x03\x01\xff\xff\x01", b"\x16\x03\x01\x00\x30\x01" + b"\xff" * 60):
        assert (netproto.tls(data) or {"server_name": None})["server_name"] is None
    assert netproto.http(b"GET / HTTP/1.1\r\nHost: a\r\n", b"") == []
    assert netproto.http(b"\x00\x01 / HTTP/1.1\r\n\r\n", b"") == []
    (row,) = netproto.http(b"POST /x HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\nab", b"")
    assert row["request_body_bytes"] == 2 and row["host"] is None


def test_reordered_segments_and_gaps():
    assert behavior._stream([(100, b"ab"), (104, b"ef"), (102, b"cd"), (102, b"cd")]) == b"abcdef"
    assert behavior._stream([(100, b"ab"), (104, b"ef")]) == b"ab"
    assert behavior._stream([(0xFFFFFFFF, b"ab"), (1, b"cd")]) == b"abcd"
