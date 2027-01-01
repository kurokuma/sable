"""P5の再生試験。F14は架空の記録であり、実機で観測できることの証明にはならない。"""

import json

import pytest

from sable.core.controller import Controller
from sable.core.models import JobState, Profile


@pytest.fixture
def analyzed(allow, store):
    c = Controller(store, allow)

    def go(variant):
        job = c.wait(c.submit("F14", variant, Profile.static).job_id, 60)
        return job, store.get_report(job.job_id)

    yield go
    c.close()


@pytest.mark.case("T50-03", "L3")
def test_order_and_references(analyzed, allow, store):
    job, r = analyzed("full")
    assert job.state is JobState.complete, r.errors
    names = ["sable_point_begin", *["sable_point_value"] * 3, "sable_point_end"]
    assert [d["point"] for d in r.debug] == names and [d["order"] for d in r.debug] == [1, 2, 3, 4, 5]
    assert [d["arguments"][2] for d in r.debug[1:4]] == ["0x1", "0x2", "0x3"]
    sample = allow.resolve("F14", "full")
    lines = sample.read().decode().splitlines()[1:]
    for d in r.debug:
        digest, seq = d["evidence_ref"].removeprefix("blob:").split("#seq=")
        source = json.loads(lines[int(seq)])
        assert digest == sample.sha256 and source["parameters"]["point"] == d["point"]
        (event,) = [e for e in r.behavior if e.event_id == d["event_id"]]
        assert event.seq == int(seq) and event.origin == "fixture_replay"
    # 再生した記録で、実機の対応を主張しない
    assert all(d["synthetic"] for d in r.debug) and "debugger_observation" not in r.coverage
    assert r.coverage["debugger"] == {"method": "fixture_replay", "hits": 5, "complete": True}


@pytest.mark.case("T50-04", "L3")
def test_yara_events_are_deterministic(analyzed):
    seen = []
    for _ in range(2):
        _, r = analyzed("full")
        (match,) = [m for m in r.matches if m.engine == "yara"]
        assert match.rule == "SABLE_Fixture_Point" and match.synthetic
        assert match.evidence_refs == [d["evidence_ref"] for d in r.debug if d["rules"]]
        assert len(match.evidence_refs) == 3
        events = [e for e in r.behavior if e.action == "yara_match"]
        assert all(e.origin == "fixture_replay" and e.observed_or_inferred == "synthetic" for e in events)
        seen.append((match.model_dump(), [e.model_dump(exclude={"event_id", "job_id"}) for e in events]))
    assert seen[0] == seen[1] and len({e.seq for e in r.behavior}) == len(r.behavior)


@pytest.mark.case("T50-05", "L3")
def test_unknown_points_are_unsupported(analyzed):
    _, r = analyzed("unsupported")
    found = [(e.kind, e.message) for e in r.errors]
    assert [k for k, _ in found] == ["unsupported"] * 2
    assert "not_registered" in found[0][1] and "instruction_trace" in found[1][1]
    assert len(r.debug) == 5 and r.coverage["debugger"]["complete"] is False


@pytest.mark.case("T50-05", "L3")
def test_broken_points_are_errors(analyzed):
    job, r = analyzed("invalid")
    assert job.state is JobState.partial
    assert [e.kind for e in r.errors if e.component == "debugger"] == ["error"] * 3
    assert [d["point"] for d in r.debug] == ["sable_point_value"] * 2
