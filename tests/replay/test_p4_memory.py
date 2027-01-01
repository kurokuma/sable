"""P4のうち動的実行を必要としない試験。合成ダンプの結果は、実測の代わりにならない。"""

import json

import pytest

from sable.core.controller import Controller
from sable.core.models import Capabilities, JobState, Profile
from sable.processing import memory
from sable.processing.run import analyze


@pytest.fixture
def analyzed(allow, store):
    c = Controller(store, allow)

    def go(fid, variant):
        job = c.wait(c.submit(fid, variant, Profile.static).job_id, 60)
        return job, store.get_report(job.job_id)

    yield go
    c.close()


@pytest.mark.case("T40-02", "L3")
def test_config_in_a_dump_has_its_address(analyzed, allow, store):
    job, r = analyzed("F12", "full")
    truth = json.loads(allow.resolve("F03", "json").read())
    assert job.state is JobState.complete and r.coverage["memory"]["complete"] is True
    assert [c.status for c in r.configs] == ["ok", "duplicate"]
    assert (r.configs[0].CNCs, r.configs[0].campaign) == (truth["CNCs"], truth["campaign"])
    assert [a.name for a in r.artifacts if a.kind == "extracted"] == ["memory-0x20001040", "memory-0x30000000"]
    (dump,) = r.memory
    assert dump["process_id"] == 4242 and [p["address"] for p in dump["pieces"]] == [0x10000000, 0x20001000, 0x30000000]
    assert store.get_blob(dump["sha256"])[dump["pieces"][0]["offset"] :].startswith(b"SABLE_F12_MEMORY_TEXT")


@pytest.mark.case("T40-06", "L3")
def test_original_is_kept_apart_from_derived_data(analyzed, allow, store):
    original = allow.resolve("F12", "full")
    _, r = analyzed("F12", "full")
    assert store.get_blob(original.sha256) == original.read()
    for a in [a for a in r.artifacts if a.kind == "extracted"]:
        assert a.parent_sha256 == original.sha256 and a.sha256 != original.sha256 and a.basis == "derived"
        assert store.get_blob(a.sha256) == original.read()[a.source_offset : a.source_offset + a.size]


@pytest.mark.case("T40-07", "L3")
def test_stored_dump_is_not_shown_as_observed(analyzed):
    _, r = analyzed("F12", "full")
    assert r.memory[0]["synthetic"] is True and r.memory[0]["method"] == r.coverage["memory"]["method"] == "stored_dump"
    assert "memory_read" not in r.coverage and not r.behavior
    job, r = analyzed("F12", "partial")
    assert job.state is JobState.partial and r.coverage["memory"]["complete"] is False
    assert any(e.component == "memory" for e in r.errors)


@pytest.mark.case("T40-03", "L1")
def test_container_members_and_duplicates(analyzed, store):
    _, r = analyzed("F09", "zip")
    members = {m["name"]: m for m in r.static["containers"][0]["members"]}
    assert (
        len(members) == 4 and members["copy-of-readme.txt"]["duplicate"] and not members["readme.txt"].get("duplicate")
    )
    (text,) = [a for a in r.artifacts if a.name == "readme.txt"]
    assert store.get_blob(text.sha256) == b"SABLE_F09_CONTAINER_TEXT\n" * 8
    assert any(e.kind == "limit" and e.component == "container" for e in r.errors)


@pytest.mark.case("T40-04", "L1")
def test_broken_containers_fail_safely(analyzed):
    for variant in ("truncated_zip", "truncated_config"):
        job, r = analyzed("F18", variant)
        assert job.state is JobState.partial and r.errors and not [a for a in r.artifacts if a.kind == "extracted"]


@pytest.mark.case("T40-05", "L1")
def test_pe_structure_matches_and_input_is_unchanged(analyzed, allow, store):
    sample = allow.resolve("F01", "x64")
    _, r = analyzed("F01", "x64")
    known = sample.fixture.expected.static
    pe = r.static["pe"]
    assert known["section"] in {s["name"] for s in pe["sections"]}
    got = {k.lower(): sorted(v) for k, v in pe["imports"].items()}
    assert got == {k.lower(): sorted(v) for k, v in known["imports"].items()}
    data = sample.read()
    for s in pe["sections"]:
        assert s["rva"] and s["raw_size"] <= len(data)
    assert store.get_blob(sample.sha256) == data


@pytest.mark.case("T40-08", "L0")
def test_unpacking_is_not_claimed(analyzed):
    caps = Capabilities(backend="mock", backend_version="0", platform="none")
    assert caps.advanced_unpacking == "unsupported"
    from sable.backends.pocketnt import PocketNT

    assert "advanced_unpacking" not in __import__("inspect").getsource(PocketNT.capabilities)
    _, r = analyzed("F01", "x64")
    assert not any("unpack" in k for k in (*r.coverage, *r.static))


def test_hostile_dumps():
    head = memory.HEAD.pack(memory.MAGIC, 1, 7)
    assert analyze("memory", b"SABLEMEM").status == "error"
    assert analyze("memory", memory.HEAD.pack(memory.MAGIC, 2, 7)).status == "error"
    for body in (b"", b"\xff" * 39, b"\xff" * 400, memory.PIECE.pack(0, 0, 0, 0, 0, 0, 0)):
        o = analyze("memory", head + body)
        assert o.status == "ok" and o.result["complete"] is False, body[:8]
    whole = memory.PIECE.pack(0, 0, 0, 0, 0, 0, 1)
    assert analyze("memory", head + whole).result["complete"] is True
    assert analyze("memory", head + whole + b"x").result["complete"] is False
    size = (4).to_bytes(4, "little")
    assert memory.split(size + b"abcd" + size + b"ef") == ([b"abcd"], False)
    assert memory.split(b"\0" * 4) == ([], False) and memory.split(b"") == ([], True)
