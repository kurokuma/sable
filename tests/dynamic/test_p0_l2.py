"""P0のL2/L5試験。実機のKVMで、実際のPocketNTとWindowsのDLLを使って無害なPEを動かす。

SABLE_L2=1 と SABLE_HOME（check_host.sh と prepare_windows.sh の出力）が必要。
条件を満たさなければ失敗させ、代わりの方法では動かさない。
"""

import hashlib
import os
from pathlib import Path

import pytest

from sable.core.models import JobState
from sable.runners import protocol
from sable.runners.images import load_base

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")


def expected(allow, fid):
    want = allow.resolve(fid, "x64").fixture.expected
    get = want.get if isinstance(want, dict) else lambda k: getattr(want, k)
    return get("stdout"), get("exit_code")


def check(allow, fid, outcome):
    job, report, detail = outcome
    stdout, code = expected(allow, fid)
    assert report.execution["stop_reason"] == "exited", detail
    assert (report.execution["stdout"], report.execution["exit_code"]) == (stdout, code), detail
    assert job.state is JobState.complete, detail


@pytest.mark.case("T00-03", "L2")
def test_basic_run(lab, allow):
    check(allow, "F00", lab("F00"))


@pytest.mark.case("T00-05", "L2")
def test_files_stay_in_vm(lab, allow, tmp_path, monkeypatch):
    watched = tmp_path / "watched"
    (watched / "fixture_scope").mkdir(parents=True)
    marker = watched / "fixture_scope" / "marker.txt"
    marker.write_text("HOST_CANARY")
    monkeypatch.setenv("TEMP", str(watched))
    monkeypatch.setenv("TMPDIR", str(watched))
    before = marker.stat()
    check(allow, "F04", lab("F04"))
    after = marker.stat()
    assert marker.read_text() == "HOST_CANARY" and os.listdir(watched) == ["fixture_scope"]
    assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    assert not Path("/tmp/fixture_scope").exists()
    argv = " ".join(lab.booted[-1])
    assert not any(word in argv for word in ("virtfs", "9p", "virtiofs", "fsdev", str(watched)))


@pytest.mark.case("T00-06", "L2")
def test_two_jobs_are_independent(lab, allow):
    base, info = load_base(lab.backend.base_dir)
    jobs = []
    for _ in range(2):
        outcome = lab("F00")
        check(allow, "F00", outcome)
        jobs.append(outcome[0].job_id)
    assert len(set(jobs)) == 2
    scratch = [next(a for a in argv if a.endswith("/scratch.img")) for argv in lab.booted]
    assert scratch[0] != scratch[1]
    with base.open("rb") as f:  # キャッシュを使わず、共有される唯一の入力が変わっていないことを確かめる
        assert hashlib.file_digest(f, "sha256").hexdigest() == info.sha256


@pytest.mark.case("T00-07", "L2")
def test_timeout_then_recovers(lab, allow):
    job, report, detail = lab("F16")
    assert job.state is JobState.timed_out and report.execution["stop_reason"] == "timeout", detail
    assert report.execution["stdout"] == "SABLE_F16_WAITING\r\n" and report.execution["exit_code"] is None, detail
    check(allow, "F00", lab("F00"))


@pytest.mark.case("T00-10", "L2")
def test_network_is_internal_only(lab, allow, monkeypatch):
    check(allow, "F07", lab("F07"))  # 固定応答を受け取ったときだけ成功する
    argv = lab.booted[-1]
    assert argv[argv.index("-nic") + 1] == "none" and "-netdev" not in argv and "virtio-net" not in " ".join(argv)
    # 対照: VM内のmockを外すと、同じ宛先へ届く経路が残っていない
    monkeypatch.setattr(protocol, "FLAG_MOCK_NETWORK", 0)
    _, report, detail = lab("F07")
    assert (report.execution["stdout"], report.execution["exit_code"]) == ("SABLE_F07_NO_SERVICE\r\n", 3), detail


@pytest.mark.case("T00-12", "L5")
def test_environment_is_recorded(lab, allow):
    caps = lab.controller.capabilities()
    assert caps.architectures == ["x64", "x86"] and caps.guest_image_id
    _, report, detail = lab("F00")
    env = report.environment
    assert env["guest_image_id"] == caps.guest_image_id and env["windows_build"], env
    assert env["backend_version"] and env["backend_commit"] and env["guest_kernel"] and env["host_kernel"], env
