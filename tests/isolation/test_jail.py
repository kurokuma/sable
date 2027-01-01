"""ISO-01〜04: QEMUの囲い。脱出を模すのは、決まった操作を試すだけの無害なプログラムで、欠陥は突かない。"""

import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from sable.backends.pocketnt import PocketNT
from sable.core.models import Limits
from sable.core.policy import DriveSpec, VMSpec
from sable.processing.sandbox import SandboxError
from sable.runners import jail, protocol, qemu, selftest

GUEST = Path(os.environ.get("SABLE_GUEST_DIR", "/nonexistent"))
KVM = os.environ.get("SABLE_TEST_ACCEL") == "kvm"
live = pytest.mark.skipif(not KVM, reason="KVMのある実機でのみ実行")
SMALL = Limits(wall_timeout_seconds=20, memory_mib=256, vcpus=1, scratch_mib=64)


def wait_for(work, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if value := work():
            return value
        time.sleep(0.02)
    pytest.fail("時間内に条件を満たさない")


@pytest.mark.case("ISO-01", "L2")
@live
def test_nothing_outside_is_reachable(tmp_path):
    ok, seen = selftest.escape(GUEST, tmp_path)
    assert ok and seen["reached"] == [] and seen["needed"] == {"/dev/kvm": 1, "/vm/scratch": 1}, seen
    assert not list(tmp_path.iterdir())


@pytest.mark.case("ISO-01", "L2")
@live
def test_probe_notices_when_there_is_no_jail():
    """対照。囲いがなければ、同じ調査が到達を報告する。"""
    paths = [str(Path.home()), "/etc/passwd", "/proc/1", "/sys"]
    r = subprocess.run([sys.executable, "-I", "-c", jail.PROBE], input=json.dumps({"paths": paths}).encode(),
                       capture_output=True, check=True)  # fmt: skip
    reached = set(json.loads(r.stdout)["reached"])
    assert reached >= {f"read {p}" for p in paths} | {"write /tmp", "inet socket", "unix socket", "fork", "see parent"}


@pytest.mark.case("ISO-02", "L2")
@live
def test_running_qemu_is_confined(tmp_path):
    cancel, out = threading.Event(), []
    t = threading.Thread(target=lambda: out.append(selftest.boot(GUEST, tmp_path, protocol.MODE_HANG, "kvm", SMALL,
                                                                 cancel)))  # fmt: skip
    t.start()
    try:
        job = wait_for(lambda: next(iter(tmp_path.glob("vm-*")), None))
        pid = wait_for(lambda: jail.qemu_pid(job))
        proc = Path(f"/proc/{pid}")
        wait_for(lambda: "Seccomp_filters:\t2" in (proc / "status").read_text())  # 囲いとQEMU自身の両方
        status = dict(x.split(":\t", 1) for x in (proc / "status").read_text().splitlines() if ":\t" in x)
        assert status["NoNewPrivs"] == "1" and status["Seccomp"] == "2"
        for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            assert int(status[name], 16) == 0, name
        for name in ("user", "mnt", "net", "pid", "ipc", "uts", "cgroup"):
            assert os.readlink(proc / "ns" / name) != os.readlink(f"/proc/self/ns/{name}"), name
        mounts = (proc / "mountinfo").read_text()
        writable = {x.split()[4] for x in mounts.splitlines() if "rw" in x.split()[5].split(",")}
        assert writable == {"/vm/scratch", "/dev/kvm"}
        limit = resource.prlimit(pid, resource.RLIMIT_AS)
        assert limit[0] == limit[1] == (256 << 20) + jail.OVERHEAD
        args = (proc / "cmdline").read_bytes().decode().split("\0")
        assert not any(str(Path.home()) in a or str(tmp_path) in a for a in args)  # 利用者名もジョブ名も渡さない
        assert "svm=off" in " ".join(args) and "mem-merge=off" in " ".join(args)
    finally:
        cancel.set()
        t.join(30)
    assert out[0].stop_reason == "cancelled" and out[0].cleanup.status == "vm_destroyed"
    assert not proc.exists() and not list(tmp_path.iterdir())


@pytest.mark.case("ISO-03", "L0")
def test_no_jail_means_no_run(tmp_path, monkeypatch):
    def spec(**k):
        return VMSpec(qemu="/usr/bin/q", kernel="/k", initrd="/i", job_dir=str(tmp_path), limits=SMALL, **k)

    # 囲いを省けるのは、検体を載せないソフトウェア実行の自己診断だけ
    assert [qemu.jailed(spec(**k)) for k in ({}, {"selftest": True}, {"accel": "tcg"})] == [True] * 3
    assert not qemu.jailed(spec(accel="tcg", selftest=True))
    monkeypatch.setattr(jail, "BWRAP", str(tmp_path / "missing"))
    assert "bubblewrap" in jail.check("/usr/bin/qemu-system-x86_64")[0]
    monkeypatch.setattr(jail, "BWRAP", shutil.which("false"))
    assert "囲いを作れない" in jail.check("/usr/bin/qemu-system-x86_64")[0]
    monkeypatch.setattr(jail, "BWRAP", shutil.which("true"))
    assert jail.check("/home/x/qemu-system-x86_64")

    def broken():
        raise SandboxError("フィルターなし")

    started = []
    monkeypatch.setattr(jail, "seccomp_fd", broken)
    monkeypatch.setattr(qemu, "check_host", lambda: [])
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(a))
    (tmp_path / "vm").mkdir()
    image = {}
    for role in ("base", "fixture", "scratch"):
        image[role] = tmp_path / "vm" / role
        image[role].write_bytes(b"x")
    drives = [DriveSpec(role=r, path=str(p), readonly=r != "scratch") for r, p in image.items()]
    r = qemu.run(spec(drives=drives).model_copy(update={"job_dir": str(tmp_path / "vm")}))
    assert (r.started, r.stop_reason, r.cleanup.status, started) == (False, "runner_error", "vm_destroyed", [])
    assert "フィルターなし" in r.cleanup.detail

    monkeypatch.setattr("sable.backends.pocketnt.check_host", lambda: [])
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/qemu-system-x86_64")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    monkeypatch.setattr(jail, "check", lambda _: ["囲いなし"])
    backend = PocketNT(tmp_path / "rt", tmp_path, tmp_path)
    assert "囲いなし" in backend.capabilities().limitations and backend.capabilities().architectures == []


@pytest.mark.case("ISO-04", "L2")
@live
def test_vm_dies_with_the_runner_and_leftovers_are_cleared(tmp_path):
    """ランナーが突然落ちてもVMは残らない。残った領域は次の起動時に片付く。"""
    code = (
        "import sys; from pathlib import Path; from sable.runners import selftest, protocol\n"
        "from sable.core.models import Limits\n"
        "l = Limits(wall_timeout_seconds=60, memory_mib=256, vcpus=1, scratch_mib=64)\n"
        "selftest.boot(Path(sys.argv[1]), Path(sys.argv[2]), protocol.MODE_HANG, 'kvm', l)\n"
    )
    runner = subprocess.Popen([sys.executable, "-c", code, str(GUEST), str(tmp_path)])
    job = wait_for(lambda: next(iter(tmp_path.glob("vm-*")), None))
    pid = wait_for(lambda: jail.qemu_pid(job))
    runner.send_signal(signal.SIGKILL)
    runner.wait(10)
    wait_for(lambda: not Path(f"/proc/{pid}").exists() and not jail.members(job))
    assert PocketNT(tmp_path, tmp_path, tmp_path).recover() == [] and not job.exists()
