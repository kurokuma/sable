"""投入した検体の実行経路と、攻撃を模した無害な検体。実機のVMで動かす。中身はすべてリポジトリで作ったもの。"""

import os

import pytest

from sable.core.models import JobState

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")


@pytest.mark.case("EXEC-05", "L2")
def test_submitted_program_runs_in_a_vm(lab, allow, store):
    store.permit_execution("試験用の保存先")
    for fid in ("F04", "F15"):  # 登録済みの検体と同じ内容を、利用者のファイルとして投入する
        data = allow.resolve(fid, "x64").read()
        booted = len(lab.booted)
        (job,) = lab.controller.submit_bytes(f"{fid}-copy.exe", data, execute=True)
        job = lab.controller.wait(job.job_id, 120)
        r = store.get_report(job.job_id)
        detail = (job.state, job.reason, r.execution, r.errors)
        assert job.state is JobState.complete and len(lab.booted) == booted + 1, detail
        assert r.fixture_mode is False and r.execution["cleanup"]["status"] == "vm_destroyed"
        assert r.execution["stdout"] == allow.resolve(fid, "x64").fixture.expected.stdout, detail
        assert r.coverage["record_check"]["status"] == "consistent", r.coverage["record_check"]
        start = next(e for e in r.behavior if e.action == "process_start")
        assert start.subject.process_name.lower() == "sample.exe" and start.observed_or_inferred == "observed"
        assert not any(i.synthetic for i in r.ioc_candidates)
        assert r.screenshots if fid == "F15" else [a for a in r.artifacts if a.kind == "dropped"], detail
    assert store.lockdown() is None


@pytest.mark.case("EXEC-06", "L2")
def test_output_flood_does_not_push_out_other_records(lab):
    job, r, detail = lab("F20")
    assert job.state is JobState.partial and r.execution["cut"] == ["stdout"], detail
    assert r.execution["stop_reason"] == "exited" and r.execution["exit_code"] == 0 and not r.execution["truncated"]
    after = [e for e in r.behavior if str(e.parameters.get("path", "")).endswith("sable_f20.txt")]
    assert {"create", "write", "delete"} <= {e.parameters["operation"] for e in after}
    assert r.coverage["observation"]["complete"] is True, r.coverage["observation"]
    assert r.coverage["record_check"]["status"] == "consistent", r.coverage["record_check"]


@pytest.mark.case("EXEC-06", "L2")
def test_many_processes(lab):
    job, r, detail = lab("F21")
    assert job.state is JobState.complete and r.execution["exit_code"] == 0, detail
    started = [e for e in r.behavior if e.action == "process_start"]
    assert len(started) == 25 and r.execution["stdout"].count("SABLE_F00_BASIC_PROBE_OK") == 24, detail
    assert r.coverage["record_check"]["status"] == "consistent", r.coverage["record_check"]


@pytest.mark.case("EXEC-06", "L2")
def test_many_files(lab):
    job, r, detail = lab("F22")
    assert job.state is JobState.partial and r.execution["exit_code"] == 0, detail
    assert r.coverage["files"]["complete"] is False and r.coverage["observation"]["complete"] is True
    created = {e.parameters["path"] for e in r.behavior if e.parameters.get("operation") == "create"
               and str(e.parameters.get("path", "")).endswith(".txt")}  # fmt: skip
    assert len(created) == 100  # 内容の保存は上限までだが、操作の記録は全件


@pytest.mark.case("EXEC-06", "L2")
def test_crash_is_reported_as_it_happened(lab):
    _, r, detail = lab("F23")
    assert r.execution["stop_reason"] == "exited" and r.execution["exit_code"] != 0, detail
    assert "SABLE_F23_BEFORE" in r.execution["stdout"], detail
    assert r.coverage["record_check"]["status"] != "inconsistent", r.coverage["record_check"]
