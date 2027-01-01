"""32bit版とDLLの実行、ほかのプロセスへの操作の記録。実機のVMで、無害な検体だけを動かす。"""

import os

import pytest

from sable.core.models import JobState

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")


@pytest.fixture
def upload(lab, allow, store):
    store.permit_execution("試験用の保存先")

    def go(fid, arch):
        (job,) = lab.controller.submit_bytes("copy.bin", allow.resolve(fid, arch).read(), execute=True)
        job = lab.controller.wait(job.job_id, 120)
        r = store.get_report(job.job_id)
        detail = (job.state, job.reason, r.execution, r.errors)
        assert job.state is JobState.complete and job.variant == arch, detail
        assert r.execution["exit_code"] == 0 and r.execution["cleanup"]["status"] == "vm_destroyed", detail
        assert r.coverage["record_check"]["status"] == "consistent", r.coverage["record_check"]
        assert r.coverage["memory"]["complete"] is True, r.coverage["memory"]
        return r

    return go


@pytest.mark.case("FMT-01", "L2")
@pytest.mark.parametrize("fid", ["F04", "F05", "F25"])
def test_32_bit_program(upload, allow, fid):
    r = upload(fid, "x86")
    assert r.execution["stdout"] == allow.resolve(fid, "x86").fixture.expected.stdout
    wanted = {"F04": ("file", "delete"), "F05": ("registry", "set_value"), "F25": ("network", "connect")}[fid]
    assert wanted in {(e.category, e.parameters.get("operation")) for e in r.behavior}


@pytest.mark.case("FMT-02", "L2")
@pytest.mark.parametrize("arch", ["x64", "x86"])
def test_library(upload, arch):
    r = upload("F27", arch)
    assert r.execution["library"]["export"].strip("_").startswith("sable_f27_entry")
    (start,) = [e for e in r.behavior if e.action == "process_start" and not e.parameters.get("background")]
    folder = "syswow64" if arch == "x86" else "system32"
    assert start.parameters["path"].lower().endswith(f"{folder}\\rundll32.exe")
    mine = {e.parameters["operation"] for e in r.behavior
            if str(e.parameters.get("path", "")).endswith("sable_f27.txt")}  # fmt: skip
    assert {"create", "write", "delete"} <= mine, mine


@pytest.mark.case("INJ-02", "L2")
def test_what_a_parent_does_to_its_child_is_recorded(lab):
    """無害な検体にはプロセスインジェクションを入れない。普通の起動に含まれる、子プロセスへの操作で確かめる。"""
    job, r, detail = lab("F06")
    assert job.state is JobState.complete, detail
    (child,) = [e.parameters["child"] for e in r.behavior if "child" in e.parameters]
    there = {e.parameters["operation"]: e for e in r.behavior if e.parameters.get("process") == child}
    assert "resume_process" in there and there["resume_process"].outcome == "success", there
    rules = {m.rule: m.status for m in r.matches if m.engine == "signature"}
    assert rules["injects_code"] == rules["replaces_child_program"] == "no_match", rules
