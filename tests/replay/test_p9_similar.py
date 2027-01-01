"""T90-01、02: 合成データの類似度と、設定の違い。"""

import json
from itertools import permutations

import pytest

from sable.core.controller import Controller
from sable.core.models import Profile
from sable.reporting.compare import compare
from sable.reporting.similar import similar

FAMILIES = ("abce", "df")


@pytest.fixture
def analyzed(allow, store):
    c = Controller(store, allow)

    def go(fid, variant):
        return store.get_report(c.wait(c.submit(fid, variant, Profile.static).job_id, 60).job_id)

    yield go
    c.close()


@pytest.mark.case("T90-01", "L3")
def test_groups_match_the_known_families(analyzed, store):
    reports = {v: analyzed("F17", v) for v in "abcdef"}
    name = {r.job.job_id: v for v, r in reports.items()}
    s = similar(list(reports.values()))
    assert {"".join(sorted(name[j] for j in g)) for g in s["groups"]} == set(FAMILIES)
    score = {"".join(sorted(name[j] for j in p["job_ids"])): p["score"] for p in s["pairs"]}
    assert len(score) == 15 and score["ab"] == 1.0 and all(0 <= x <= 1 for x in score.values())
    inside = [x for k, x in score.items() if any(set(k) <= set(f) for f in FAMILIES)]
    outside = [x for k, x in score.items() if not any(set(k) <= set(f) for f in FAMILIES)]
    assert min(inside) > 0.6 > max(outside) + 0.1
    assert s["verdict"] == "not_assessed"
    # 一致の根拠は、両方の検体の中で実際にその値を指す
    (pair,) = [p for p in s["pairs"] if sorted(name[j] for j in p["job_ids"]) == ["a", "c"]]
    config = next(x for x in pair["sections"] if x["name"] == "config")
    assert set(config["different"]) == {"campaign", "version"}
    mutex = next(x for x in config["shared"] if x["key"] == "mutex")
    for refs in mutex["evidence_refs"]:
        digest, place = refs[0].removeprefix("blob:").split("@")
        start, size = map(int, place.split("+"))
        assert mutex["value"].encode() in store.get_blob(digest)[start : start + size]


@pytest.mark.case("T90-01", "L3")
def test_order_does_not_matter_and_gaps_are_not_differences(analyzed):
    a, d, cut, full = analyzed("F17", "a"), analyzed("F17", "d"), analyzed("F10", "incomplete"), analyzed("F10", "full")
    first = similar([a, d, cut, full])
    assert all(similar(list(p)) == first for p in permutations([a, d, cut, full]))
    (pair,) = similar([cut, full])["pairs"]
    behavior = next(x for x in pair["sections"] if x["name"] == "behavior")
    assert behavior["counts"]["unknown"] > 0 and behavior["counts"]["different"] == 0
    (pair,) = similar([analyzed("F18", "bad_json"), analyzed("F18", "truncated_pe")])["pairs"]
    assert pair["score"] is None and pair["reason"]  # 材料が少なければ、似ているとも似ていないとも言わない
    for bad in ([a], [a, a], [a] * 51):
        with pytest.raises(ValueError):
            similar(bad)
    with pytest.raises(ValueError):
        similar([a, d], 0)


@pytest.mark.case("T90-02", "L3")
def test_changed_added_and_removed_fields(analyzed, allow):
    truth = [json.loads(allow.resolve("F17", v).read())["config"] for v in "ae"]
    flat = [{k: v for k, v in t.items() if k not in ("fixture", "fixture_id", "extra")}
            | {f"extra.{k}": v for k, v in t["extra"].items()} for t in truth]  # fmt: skip
    d = compare([analyzed("F17", "a"), analyzed("F17", "e")])
    rows = {r["key"]: r for s in d["sections"] if s["name"] == "config" for r in s["rows"]}
    assert rows.keys() == flat[0].keys() | flat[1].keys()
    found = {"changed": set(), "removed": set(), "added": set()}
    for key, r in rows.items():
        states = [c["state"] for c in r["cells"]]
        for cell, t in zip(r["cells"], flat, strict=True):
            assert cell["value"] == t.get(key) and (cell["state"] == "present") == (key in t)
        if states == ["present", "absent"]:
            found["removed"].add(key)
        elif states == ["absent", "present"]:
            found["added"].add(key)
        elif r["status"] == "different":
            found["changed"].add(key)
    assert found == {"changed": {"version"}, "removed": {"build"}, "added": {"extra.stage"}}
