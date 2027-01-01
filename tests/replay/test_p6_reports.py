"""P6のうち、保存済みの合成データだけで確かめる試験。"""

import html
import json
import re

import pytest

from sable.core.controller import Controller
from sable.core.models import JobState, Profile, Report
from sable.reporting.compare import compare
from sable.reporting.html import render


@pytest.fixture
def analyzed(allow, store):
    c = Controller(store, allow)

    def go(fid, variant):
        job = c.wait(c.submit(fid, variant, Profile.static).job_id, 60)
        return store.get_report(job.job_id)

    yield go
    c.close()


def rows(d, section):
    (found,) = [s for s in d["sections"] if s["name"] == section]
    return {r["key"]: r for r in found["rows"]}


@pytest.mark.case("T60-01", "L3")
def test_compare_finds_exactly_the_known_differences(analyzed, allow, store):
    a, b, c = (analyzed("F17", v) for v in "abc")
    truth = {v: json.loads(allow.resolve("F17", v).read())["config"] for v in "abc"}
    d = compare([a, b, c])
    config = rows(d, "config")
    wrong = {k for k, r in config.items() if r["status"] != "same"}
    assert wrong == {k for k in truth["a"] if truth["a"][k] != truth["c"][k]} == {"campaign", "version"}
    for name in wrong:
        assert [x["value"] for x in config[name]["cells"]] == [truth[v][name] for v in "abc"]
    # 根拠をたどると、その値が実際にある
    for r, x in zip((a, b, c), config["campaign"]["cells"], strict=True):
        digest, place = x["evidence_refs"][0].removeprefix("blob:").split("@")
        start, size = map(int, place.split("+"))
        assert digest == r.job.sample_sha256
        assert x["value"].encode() in store.get_blob(digest)[start : start + size]
    assert all(r["fixture_mode"] for r in d["reports"]) and d["verdict"] == "not_assessed"
    assert rows(d, "file")["sha256"]["status"] == "different"


@pytest.mark.case("T60-01", "L3")
def test_missing_observation_is_not_absence(analyzed):
    full, cut, static = analyzed("F10", "full"), analyzed("F10", "incomplete"), analyzed("F03", "json")
    d = compare([full, cut])
    behavior = rows(d, "behavior")
    lost = [r for r in behavior.values() if r["cells"][1]["state"] != "present"]
    assert lost and all(r["cells"][1]["state"] == "unobserved" and r["status"] == "unknown" for r in lost)
    assert any("途中まで" in w for w in d["warnings"])
    d = compare([full, static])
    assert all(r["cells"][1]["state"] == "unobserved" for r in rows(d, "behavior").values())


@pytest.mark.case("T60-01", "L3")
def test_same_input_compares_equal(analyzed):
    d = compare([analyzed("F14", "full"), analyzed("F14", "full")])
    assert not d["warnings"] and all(s["counts"]["different"] == s["counts"]["unknown"] == 0 for s in d["sections"])
    assert sum(s["counts"]["same"] for s in d["sections"]) > 5


@pytest.mark.case("T60-05", "L3")
@pytest.mark.parametrize("fixture", [("F17", "c"), ("F18", "markup"), ("F11", "full"), ("F14", "full")])
def test_exports_hold_the_canonical_report(analyzed, fixture):
    r = analyzed(*fixture)
    again = Report.model_validate_json(r.model_dump_json(indent=1))
    assert again == r and json.loads(again.model_dump_json()) == json.loads(r.model_dump_json())
    page = render(r)
    assert render(again) == page
    tags = {t.lower() for t in re.findall(r"<\s*/?\s*([a-zA-Z0-9]+)", page)}
    allowed = "html head meta title style body h1 h2 h3 p br ul li small table tr th td"
    assert tags <= set(allowed.split())
    assert not re.search(r"<[^>]+\s(on\w+|href|src)\s*=", page)
    text = html.unescape(page)
    for c in r.configs:
        for value in (c.version, c.mutex, *c.evidence_refs):
            assert value is None or value in text
    for e in r.behavior:
        assert e.action in text


@pytest.mark.case("T60-08", "L3")
def test_hostile_fields_are_bounded(analyzed):
    r = analyzed("F18", "markup")
    d = compare([r, analyzed("F03", "json")])
    assert rows(d, "config")["campaign"]["cells"][0]["value"] == "<script>alert('fixture')</script>"
    page = render(r)
    assert "<script" not in page and "\u202e" not in page and "\x07" not in page and "x" * 500 not in page
    broken = analyzed("F18", "bad_json")
    assert broken.job.state in (JobState.complete, JobState.partial) and not [c for c in broken.configs if c.CNCs]


@pytest.mark.case("T60-08", "L3")
def test_oversized_values_fail_as_normalization_errors():
    from sable.core.fixtures import sha256
    from sable.processing import pipeline

    config = {"marker": "SAFE_FIXTURE_CONFIG_V1", "fixture": True, "fixture_id": "F18", "campaign": "x" * 5000,
              "family_candidate": "MockResearchFixture", "CNCs": ["https://config.example.invalid/"],
              "extra": {"marker": "SAFE_FIXTURE_CONFIG_V1"}}  # fmt: skip
    data = json.dumps(config).encode()
    r = pipeline.Result()
    pipeline.extract_configs(data, sha256(data), r)
    assert not [c for c in r.configs if c.campaign and len(c.campaign) > 4096]
    assert [c for c in r.configs if c.status == "error"] and [e for e in r.errors if "正規化" in e.message]
