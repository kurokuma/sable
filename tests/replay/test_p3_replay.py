"""P3のうち動的実行を必要としない試験。合成データの結果はL2の代わりにならない。"""

import json

import pytest

from sable.compatibility.cape.report import convert
from sable.core.controller import Controller
from sable.core.models import IOCCandidate, JobState, Profile
from sable.processing import pipeline
from sable.reporting.html import render


@pytest.fixture
def analyzed(allow, store):
    c = Controller(store, allow)

    def go(fid, variant):
        job = c.wait(c.submit(fid, variant, Profile.static).job_id, 60)
        return job, store.get_report(job.job_id)

    yield go
    c.close()


@pytest.mark.case("T30-01", "L1")
@pytest.mark.parametrize("variant", ["json", "binary"])
def test_config_matches_ground_truth(analyzed, allow, variant):
    truth = json.loads(allow.resolve("F03", "json").read())
    job, r = analyzed("F03", variant)
    assert job.state is JobState.complete
    (c,) = r.configs
    got = c.model_dump()
    assert {k: got[k] for k in truth if k not in ("fixture", "fixture_id")} == {
        k: v for k, v in truth.items() if k not in ("fixture", "fixture_id")
    }
    assert c.synthetic and c.evidence_refs and r.evidence_index
    assert all(i.synthetic for i in r.ioc_candidates)
    assert ("domain", "config.example.invalid", "config") in {(i.type, i.value, i.basis) for i in r.ioc_candidates}


@pytest.mark.case("T30-02", "L1")
def test_unsupported_partial_duplicate(analyzed):
    assert [c.status for c in analyzed("F03", "duplicate")[1].configs] == ["ok", "duplicate"]
    (c,) = analyzed("F18", "partial_config")[1].configs
    assert c.status == "partial" and "CNCs" in c.reason and c.CNCs == []
    (c,) = analyzed("F18", "truncated_config")[1].configs
    assert c.status == "error" and c.family_candidate is None
    (c,) = analyzed("F02", "x64")[1].configs
    assert c.status == "unsupported"


@pytest.mark.case("T30-03", "L1")
def test_extracted_data_is_analyzed_again(analyzed, store):
    job, r = analyzed("F09", "zip")
    config = next(a for a in r.artifacts if a.name == "config.bin")
    assert r.configs[0].source_sha256 == config.sha256 and config.parent_sha256 == r.sample["sha256"]
    assert store.get_blob(config.sha256)[:4] == b"SFXC"


@pytest.mark.case("T30-07", "L3")
def test_signature_needs_expected_api_and_argument(analyzed):
    job, r = analyzed("F10", "full")
    assert job.state is JobState.complete
    got = {m.rule: m for m in r.matches}
    assert got["fixture_marker_mutex"].status == "match" and got["fixture_marker_mutex"].synthetic
    assert got["fixture_absent_marker"].status == "no_match"
    cape = convert(r)
    assert cape["sable"]["compatibility"] == "partial"
    assert [s["name"] for s in cape["signatures"]] == ["fixture_marker_mutex", "fixture_directory_listing"]
    calls = [c for p in cape["behavior"]["processes"] for c in p["calls"]]
    assert calls and all(c["sable_synthetic"] for c in calls)
    assert {c["api"]: c["sable_kind"] for c in calls}["NtSetValueKey"] == "direct_nt"
    (root,) = cape["behavior"]["processtree"]
    assert [c["pid"] for c in root["children"]] == [200]


@pytest.mark.case("T30-08", "L3")
def test_attack_mapping_has_evidence(analyzed):
    _, r = analyzed("F10", "full")
    ids = {f"event:{e.event_id}" for e in r.behavior}
    assert {a.technique for a in r.attack_mapping} == {"T1480.002", "T1083"}
    for a in r.attack_mapping:
        assert a.synthetic and a.condition and set(a.evidence_refs) <= ids


@pytest.mark.case("T30-09", "L3")
def test_absent_api_events_are_unknown(analyzed):
    _, r = analyzed("F10", "no_api")
    got = {m.rule: m.status for m in r.matches if m.rule.startswith("fixture_")}
    assert got == {"fixture_marker_mutex": "unknown", "fixture_directory_listing": "match",
                   "fixture_absent_marker": "unknown", "fixture_registry_marker": "no_match",
                   "fixture_marker_deleted": "no_match"}  # fmt: skip
    assert not any(e.parameters["represents"] == "direct_api" for e in r.behavior)


@pytest.mark.case("T20-09", "L3")
def test_incomplete_replay_is_partial(analyzed):
    job, r = analyzed("F10", "incomplete")
    assert job.state is JobState.partial and r.coverage["replay"]["complete"] is False
    assert r.coverage["replay"]["missing_seq"] == [1, 2] and r.coverage["replay"]["malformed"] == 1
    assert {m.status for m in r.matches} == {"partial", "unknown"}
    assert {m.status for m in r.matches if m.rule.startswith("fixture_")} == {"partial"}
    assert all(e.origin == "fixture_replay" and e.observed_or_inferred == "synthetic" for e in r.behavior)


@pytest.mark.case("T30-10", "L3")
def test_ioc_merge_keeps_sources_and_basis(allow):
    found = []
    for v in "abc":
        for i in json.loads(allow.resolve("F17", v).read())["ioc"]:
            found.append(IOCCandidate(type=i["type"], value=i["value"], basis=i["basis"], sources=[i["source"]],
                                      synthetic=True))  # fmt: skip
    merged = {i.basis: i.sources for i in pipeline.merge_iocs(found)}
    assert merged == {b: [f"{v}:{b}" for v in "abc"] for b in ("string", "config")}


@pytest.mark.case("T30-11", "L4")
def test_hanging_parser_does_not_affect_others(allow):
    data = allow.resolve("F03", "json").read()
    r = pipeline.Result()
    pipeline.extract_configs(data, "0" * 64, r, ["test_hang", "fixture_json"], timeout=2)
    assert [(c.parser_id, c.status) for c in r.configs] == [("test_hang", "timeout"), ("fixture_json", "ok")]


def test_html_shows_hostile_text_inert(analyzed):
    _, r = analyzed("F18", "markup")
    for lang in ("ja", "en"):
        page = render(r, lang)
        assert "<script" not in page and "&lt;script&gt;" in page
        assert "\u202e" not in page and "\\u202e" in page and "\x07" not in page
        assert "x" * 500 not in page
