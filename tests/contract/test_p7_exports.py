"""T70-01、02、04: 変換した形が、相手の決まりに合っていること。"""

import json

import pytest
import stix2

from sable.compatibility.cape.report import convert
from sable.core.controller import Controller
from sable.core.models import Profile
from sable.reporting.misp import SYNTHETIC_TAG, to_event
from sable.reporting.stix import SYNTHETIC_LABEL, to_bundle

# MISP 2.5 の describeTypes.json にある、使う型と分類の組
MISP_TYPES = {"sha256": "Payload delivery", "sha1": "Payload delivery", "md5": "Payload delivery",
              "domain": "Network activity", "ip-dst": "Network activity", "url": "Network activity",
              "user-agent": "Network activity", "mutex": "Artifacts dropped", "text": "Other"}  # fmt: skip


@pytest.fixture
def analyzed(allow, store):
    c = Controller(store, allow)

    def go(fid, variant):
        return store.get_report(c.wait(c.submit(fid, variant, Profile.static).job_id, 60).job_id)

    yield go
    c.close()


@pytest.mark.case("T70-01", "L4")
def test_cape_shape(analyzed):
    r = analyzed("F17", "c")
    out = json.loads(json.dumps(convert(r)))
    assert {"info", "target", "static", "behavior", "network", "dropped", "CAPE", "signatures", "ttps"} <= set(out)
    assert out["sable"]["compatibility"] == "partial" and out["sable"]["fixture_mode"] and out["sable"]["limitations"]
    assert "malscore" not in out and out["target"]["file"]["sha256"] == r.job.sample_sha256
    (config,) = out["CAPE"]["configs"]
    assert config["MockResearchFixture"]["campaign"] == "fixture-campaign-beta"
    assert config["MockResearchFixture"]["_sable"]["synthetic"] is True


@pytest.mark.case("T70-02", "L4")
@pytest.mark.parametrize(
    "fixture", [("F03", "json"), ("F17", "a"), ("F10", "full"), ("F11", "full"), ("F18", "markup")]
)
def test_stix_is_valid_and_labelled(analyzed, fixture):
    r = analyzed(*fixture)
    bundle = to_bundle(r)
    parsed = stix2.parse(json.dumps(bundle), allow_custom=False)  # 独立した実装で、型と必須項目を確かめる
    ids = [o["id"] for o in bundle["objects"]]
    assert len(ids) == len(set(ids)) == len(parsed.objects)
    (mark,) = [o for o in bundle["objects"] if o["type"] == "marking-definition"]
    for o in bundle["objects"]:
        if o is not mark:
            assert o["object_marking_refs"] == [mark["id"]]
        if "labels" in o:
            assert SYNTHETIC_LABEL in o["labels"]
        for key, value in o.items():  # 参照先はすべて、同じバンドルの中にある
            if key.endswith("_ref"):
                assert value in ids
            if key.endswith("_refs"):
                assert set(value) <= set(ids)
    assert not [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert [o["result"] for o in bundle["objects"] if o["type"] == "malware-analysis"] == ["unknown"]
    # 決定的なIDが、規格の計算方法と一致する
    makers = {"url": stix2.URL, "domain-name": stix2.DomainName, "ipv4-addr": stix2.IPv4Address, "mutex": stix2.Mutex}
    for o in bundle["objects"]:
        if o["type"] in makers:
            name = "name" if o["type"] == "mutex" else "value"
            assert makers[o["type"]](**{name: o[name]})["id"] == o["id"]
        if o["type"] == "file":
            assert stix2.File(hashes=o["hashes"])["id"] == o["id"]
    assert to_bundle(r) == bundle


@pytest.mark.case("T70-02", "L4")
def test_stix_merges_repeated_values(analyzed):
    r = analyzed("F17", "a")
    hosts = [i for i in r.ioc_candidates if i.value == "config.example.invalid"]
    assert {i.basis for i in hosts} == {"string", "config"}
    bundle = to_bundle(r)
    assert sum(o.get("value") == "config.example.invalid" for o in bundle["objects"]) == 1
    (family,) = [o for o in bundle["objects"] if o["type"] == "malware"]
    links = [(o["source_ref"], o["relationship_type"], o["target_ref"]) for o in bundle["objects"]
             if o["type"] == "relationship"]  # fmt: skip
    assert len(links) == len(set(links)) and {(s, v) for s, v, _ in links} >= {(family["id"], "communicates-with")}


@pytest.mark.case("T70-04", "L4")
def test_misp_mapping_filter_and_labels(analyzed):
    r = analyzed("F17", "a")
    event = to_event(r)["Event"]
    assert event["published"] is False and event["distribution"] == "0" and {"name": SYNTHETIC_TAG} in event["Tag"]
    for a in event["Attribute"]:
        assert MISP_TYPES[a["type"]] == a["category"] and a["to_ids"] is False and {"name": SYNTHETIC_TAG} in a["Tag"]
    pairs = [(a["type"], a["value"]) for a in event["Attribute"]]
    assert len(pairs) == len(set(pairs)) and len({a["uuid"] for a in event["Attribute"]}) == len(pairs)
    assert ("domain", "config.example.invalid") in pairs and ("text", "campaign: fixture-campaign-alpha") in pairs
    assert ("mutex", "FIXTURE_MARKER_MUTEX") in pairs
    only = to_event(r, {"string"})["Event"]["Attribute"]
    assert {a["comment"] for a in only} == {"検体", "根拠: string"}
    assert {a["type"] for a in to_event(r, ())["Event"]["Attribute"]} == {"sha256", "sha1", "md5"}
