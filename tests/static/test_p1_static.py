import hashlib

import pytest

from sable.core.controller import Controller
from sable.core.models import JobState, Profile
from sable.processing.pipeline import process
from sable.processing.run import analyze


def read(allow, fid, variant):
    return allow.resolve(fid, variant).read()


@pytest.mark.case("T10-01", "L1")
@pytest.mark.parametrize("arch,form", [("x64", "PE32+"), ("x86", "PE32"), ("arm64", "PE32+")])
def test_pe_metadata(allow, arch, form):
    sample = allow.resolve("F01", arch)
    expected = sample.fixture.expected.static
    data = sample.read()
    got = analyze("pe", data).result
    pe = got["pe"]
    assert got["hashes"]["sha256"] == sample.sha256 and got["hashes"]["size"] == sample.size
    assert (pe["format"], pe["machine"], pe["timestamp"]) == (form, arch, 0)
    section = next(s for s in pe["sections"] if s["name"] == expected["section"])
    body = data[section["offset"] : section["offset"] + section["raw_size"]]
    assert body.startswith(b"SABLE_F01_SECTION_MARKER_V1") and section["sha256"] == hashlib.sha256(body).hexdigest()
    resource = next(r for r in pe["resources"] if r["id"] == expected["resource_id"])
    assert data[resource["offset"] :][: resource["size"]].decode() == expected["resource_text"]
    assert {k: sorted(v) for k, v in pe["imports"].items()} == expected["imports"]
    assert pe["signature"] == {"present": False, "verified": None}


@pytest.mark.case("T10-02", "L1")
def test_yara_positive_and_negative(allow):
    hits = analyze("yara", read(allow, "F01", "x64")).result["matches"]
    assert [h["rule"] for h in hits] == ["SABLE_Fixture_Marker"]
    data, s = read(allow, "F01", "x64"), hits[0]["strings"][0]
    assert data[s["offset"] : s["offset"] + s["length"]] == b"SABLE_FIXTURE_YARA_MARKER_7f3a91"
    for negative in ("F00", "F02", "F04"):
        assert analyze("yara", read(allow, negative, "x64")).result["matches"] == []


@pytest.mark.case("T10-03", "L1")
def test_strings_with_offsets(allow):
    data = read(allow, "F02", "x64")
    found = {(s["encoding"], s["value"]): s["offset"] for s in analyze("strings", data).result["strings"]}
    for encoding, value in (("ascii", "SABLE_F02_ASCII_MARKER"), ("utf-16le", "SABLE_F02_WIDE_MARKER")):
        offset = found[encoding, value]
        assert data[offset:].startswith(value.encode(encoding))
    assert not any("DECODED" in value for _, value in found)  # 平文では見えない


@pytest.mark.slow
@pytest.mark.case("T10-03", "L1")
def test_floss_decodes(allow):
    o = analyze("floss", read(allow, "F02", "x64"))
    if o.status == "unsupported":
        pytest.skip(o.message)
    assert allow.by_id["F02"].expected.static["decoded"] in [s["value"] for s in o.result["decoded"]]


@pytest.mark.slow
@pytest.mark.case("T10-04", "L1")
def test_capa_known_capability(allow):
    o = analyze("capa", read(allow, "F01", "x64"))
    if o.status == "unsupported":
        pytest.skip(o.message)
    assert o.status == "ok", o.message
    names = {m["rule"] for m in o.result["matches"]}
    assert set(allow.by_id["F01"].expected.static["capa"]) <= names, names
    # 無害なfixtureに対し、通信・注入・永続化などの機能を誤って報告しない
    bad = ("communication/", "persistence/", "host-interaction/process/inject", "anti-analysis/")
    assert not [m for m in o.result["matches"] if m["namespace"].startswith(bad)]


@pytest.mark.case("T10-05", "L1")
@pytest.mark.parametrize("variant", ["truncated_pe", "truncated_config", "bad_json", "truncated_zip"])
def test_malformed_input_is_contained(allow, store, variant):
    c = Controller(store, allow)
    job = c.wait(c.submit("F18", variant, Profile.static).job_id, 60)
    report = store.get_report(job.job_id)
    assert job.state is JobState.partial and report.errors and report.execution is None
    assert report.verdict == "not_assessed"
    # ワーカーは次の正常な入力を処理できる
    job = c.wait(c.submit("F03", "json", Profile.static).job_id, 60)
    assert job.state is JobState.complete, store.get_report(job.job_id).errors
    c.close()


@pytest.mark.case("T10-05", "L1")
def test_malformed_cannot_run(allow, store):
    c = Controller(store, allow)
    assert c.wait(c.submit("F18", "truncated_pe", Profile.standard).job_id).state is JobState.rejected
    c.close()


@pytest.mark.case("T10-06", "L1")
def test_container_limits_and_provenance(allow):
    sample = allow.resolve("F09", "zip")
    r = process("static_data", "j", sample.read(), lambda: False)
    members = {m["name"]: m for m in r.static["containers"][0]["members"]}
    assert r.static["containers"][0]["comment"] == "SABLE_F09_METADATA"
    text = b"SABLE_F09_CONTAINER_TEXT\n" * 8
    assert members["readme.txt"]["sha256"] == hashlib.sha256(text).hexdigest()
    assert members["copy-of-readme.txt"]["duplicate"] is True
    assert members["zeros.bin"]["status"] == "limit"
    assert {a.name for a in r.artifacts} == {"readme.txt", "config.bin"}
    assert all(a.parent_sha256 == sample.sha256 for a in r.artifacts)
    assert [c.status for c in r.configs] == ["ok"]


def test_reproducible(allow):
    data = read(allow, "F09", "zip")
    a, b = (process("static_data", "j", data, lambda: False) for _ in range(2))
    assert a.static == b.static and a.configs == b.configs and a.iocs == b.iocs
