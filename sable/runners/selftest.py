"""検体を使わないランナー自己診断。VMの隔離・状態の破棄・停止・出力上限を実際のVMで確かめる。"""

from __future__ import annotations

import json
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any

from ..core.models import ExecutionResult, Limits
from ..core.policy import DriveSpec, VMSpec
from . import jail, protocol, qemu
from .images import load_guest

CLEAN = {"interfaces": 0, "routes": 0, "host_mounts": 0, "scratch_marker_before": 0, "scratch_written": 1,
         "fixture_writable": 0}  # fmt: skip


def boot(
    guest_dir: Path, runtime: Path, mode: int, accel: str, limits: Limits | None = None,
    cancel: threading.Event | None = None,
) -> ExecutionResult:  # fmt: skip
    limits = limits or Limits(wall_timeout_seconds=20, memory_mib=256, vcpus=1, scratch_mib=64)
    return qemu.run(prepare(guest_dir, runtime, mode, accel, limits), cancel, 15 if accel == "tcg" else qemu.BOOT_GRACE)


def prepare(guest_dir: Path, runtime: Path, mode: int, accel: str, limits: Limits) -> VMSpec:
    guest = load_guest(guest_dir)
    job = Path(tempfile.mkdtemp(prefix="vm-", dir=runtime))
    disk, scratch = job / "fixture.img", job / "scratch.img"
    disk.write_bytes(protocol.fixture_disk([], limits.wall_timeout_seconds, mode))
    with scratch.open("wb") as f:
        f.truncate(limits.scratch_mib << 20)
    return VMSpec(
        qemu=shutil.which("qemu-system-x86_64") or "/usr/bin/qemu-system-x86_64", accel=accel, kernel=guest.kernel,
        initrd=guest.initrd, job_dir=str(job), limits=limits, selftest=True,
        drives=[DriveSpec(role="fixture", path=str(disk), readonly=True),
                DriveSpec(role="scratch", path=str(scratch), readonly=False)],
    )  # fmt: skip


def escape(guest_dir: Path, runtime: Path) -> tuple[bool, dict[str, Any]]:
    """QEMUが乗っ取られたとして、その場所からホストの何に届くか。"""
    spec = prepare(guest_dir, runtime, protocol.MODE_PROBE, "kvm", Limits(wall_timeout_seconds=20, memory_mib=256))
    job, home = Path(spec.job_dir), Path.home()
    outside = [home, home / ".ssh", guest_dir, job, runtime, "/etc/passwd", "/etc/shadow", "/run/docker.sock",
               "/var/run/docker.sock", "/run/user", "/var", "/tmp", "/home", "/root", "/proc/1", "/proc/self", "/sys",  # noqa: S108
               "/dev/null", "/dev/mem", "/dev/sda", "/dev/nvme0n1", "/dev/vhost-net", "/dev/net/tun"]  # fmt: skip
    try:
        return jail.probe(spec, [str(p) for p in outside])
    finally:
        qemu.destroy(job)


def probe(guest_dir: Path, runtime: Path, accel: str) -> tuple[bool, dict[str, Any], ExecutionResult]:
    result = boot(guest_dir, runtime, protocol.MODE_PROBE, accel)
    try:
        seen = json.loads(result.stdout)
    except ValueError:
        seen = {}
    ok = result.stop_reason == "exited" and result.cleanup.status == "vm_destroyed"
    if accel == "kvm":
        safe, seen["jail"] = escape(guest_dir, runtime)
        ok = ok and safe
    return ok and all(seen.get(k) == v for k, v in CLEAN.items()), seen, result
