"""展開後の内容の回収と、模擬の通信相手。実機のVMで、無害な検体だけを動かす。"""

import os

import pytest

from sable.core.models import JobState

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")
WANTED = ["https://config.example.invalid:443/demo"]


@pytest.mark.case("UNP-01", "L2")
def test_ordinary_program_does_not_look_unpacked(lab):
    _, r, detail = lab("F08")
    (rule,) = [m for m in r.matches if m.rule == "makes_written_memory_executable"]
    assert rule.status == "no_match", (detail, r.memory)


@pytest.mark.case("UNP-02", "L2")
def test_child_is_watched_after_its_parent_and_its_memory_is_kept_at_the_end(lab):
    job, r, detail = lab("F26")
    assert job.state is JobState.timed_out and r.execution["stop_reason"] == "timeout", detail
    assert {"SABLE_F26_PARENT_END\r\n", "SABLE_F26_CHILD\r\n"} <= set(r.execution["stdout"].splitlines(True)), detail
    parent, child = [e.subject.process_id for e in r.behavior if e.action == "process_start"]
    assert {m["process_id"]: m["complete"] for m in r.memory} == {parent: True, child: True}, r.coverage["memory"]
    (config,) = [c for c in r.configs if c.status == "ok"]
    assert config.CNCs == WANTED
    (dump,) = [m for m in r.memory if m["process_id"] == child]
    assert config.source_sha256 == dump["sha256"] and {p["when"] for p in dump["pieces"]} == {"stopped"}


@pytest.mark.case("UNP-03", "L2")
def test_simulated_peer_answers_names_and_http(lab, store, allow):
    store.permit_execution("試験用の保存先")
    data = allow.resolve("F25", "x64").read()
    (job,) = lab.controller.submit_bytes("f25-copy.exe", data, execute=True)
    job = lab.controller.wait(job.job_id, 120)
    r = store.get_report(job.job_id)
    detail = (job.state, job.reason, r.execution, r.errors, r.network)
    assert job.state is JobState.complete and r.execution["stdout"] == "SABLE_F25_OK\r\n", detail
    assert r.coverage["network_peer"]["mode"] == "simulated"
    assert r.coverage["record_check"]["status"] == "consistent", r.coverage["record_check"]
    answers = {a["value"] for f in r.network for m in f["dns"] for a in m["answers"]}
    (web,) = [f for f in r.network if f["http"]]
    assert answers == {web["destination"]} and web["destination"].startswith("198.18."), detail
    (asked,) = web["http"]
    assert (asked["host"], asked["uri"], asked["status"]) == ("simulated.example.invalid", "/sable-f25", 200)
    values = {(i.type, i.value) for i in r.ioc_candidates if i.basis == "observed"}
    assert ("domain", "simulated.example.invalid") in values and not [v for k, v in values if k == "ipv4"], values


@pytest.mark.case("UNP-03", "L2")
def test_registered_samples_have_no_peer_unless_declared(lab):
    _, r, _ = lab("F00")
    assert r.coverage["network_peer"]["mode"] == "none" and not r.network


@pytest.mark.case("UNP-01", "L2")
def test_contents_are_kept_before_they_are_wiped(lab):
    job, r, detail = lab("F24")
    assert job.state is JobState.complete and r.execution["exit_code"] == 0, detail
    (dump,) = r.memory
    assert "made_executable" in {p["when"] for p in dump["pieces"]}, dump
    assert [c.CNCs for c in r.configs if c.status == "ok"] == [WANTED], r.configs
    (rule,) = [m for m in r.matches if m.rule == "makes_written_memory_executable"]
    assert rule.status == "match", rule
