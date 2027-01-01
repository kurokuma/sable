"""PocketNTの位置に無害な代役を置き、検体用の実行経路（差分領域、chroot、権限、閉鎖網、停止）を実VMで確かめる。

PEもWindowsも実行しないため、L2試験 (T00-03, 05, 06, 07, 10) の合格には数えない。
"""

import json
import os
from pathlib import Path

import pytest

from sable.backends.pocketnt import PocketNT
from sable.core.models import Limits
from sable.runners import images, jail, qemu

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_RUNNER_SELFTEST"), reason="自己診断イメージでのみ実行")
STUB = Path(os.environ.get("SABLE_STUB", "/opt/sable-stub/stub.squashfs"))
KVM = os.environ.get("SABLE_TEST_ACCEL") == "kvm"


@pytest.fixture
def run(tmp_path, allow, monkeypatch):
    backend = PocketNT(tmp_path / "rt", Path(os.environ.get("SABLE_GUEST_DIR", "")), tmp_path)
    info = images.BaseImage(
        file=STUB.name,
        sha256=images.file_sha256(STUB),
        arch="x64",
        windows_build="stub",
        windows_source_sha256="0" * 64,
        backend_version="stub",
        backend_sha256="0" * 64,
        observer_sha256="0" * 64,
    )
    monkeypatch.setattr("sable.backends.pocketnt.load_base", lambda _: (STUB, info))
    if not KVM:  # この試験だけ、ホスト条件とKVM必須を外す。製品コードに迂回路は作らない
        monkeypatch.setattr(qemu, "check_host", lambda: [])
        monkeypatch.setattr(qemu, "jailed", lambda _: False)
        monkeypatch.setattr(jail, "check", lambda _: [])  # Docker内では囲いを作れない。囲いは実機の試験で確かめる
        monkeypatch.setattr(jail, "OVERHEAD", 8 << 30)  # TCGは命令の変換に、KVMでは要らない大きな領域を確保する
        build = qemu.build_argv
        monkeypatch.setattr(qemu, "build_argv", lambda s: [
            "max" if a.startswith("host,") else a.replace("accel=kvm", "accel=tcg") for a in build(s)])  # fmt: skip
        monkeypatch.setattr(qemu.run, "__defaults__", (None, 15))

    def go(fid, seconds=10):
        sample = allow.resolve(fid, "x64")
        limits = Limits(wall_timeout_seconds=seconds, memory_mib=384, vcpus=1, scratch_mib=64)
        companions = [allow.resolve(c, "x64") for c in sample.fixture.companions]
        for _ in range(1 if KVM else 4):  # 起動ごく初期のTCGの停止だけを再試行 (test_vm_selftest.py参照)
            r = backend.execute(sample, companions, limits, __import__("threading").Event())
            assert r.cleanup.status == "vm_destroyed" and not list((tmp_path / "rt").iterdir()), r
            if r.started or "準備完了" not in r.cleanup.detail:
                return sample, r
        pytest.fail(f"起動しない: {r}")

    return go


def test_environment_is_restricted_and_reset(run):
    for _ in range(2):
        sample, r = run("F00")
        assert r.stop_reason == "exited" and r.exit_code == 7, r
        seen = json.loads(r.stdout)
        assert seen["size"] == sample.size
        assert (seen["uid"], seen["no_new_privs"]) == (1000, 1)
        assert (seen["marker_before"], seen["marker_written"]) == (0, 1)
        assert not (
            seen["block_devices"] or seen["root_write"] or seen["outside"] or seen["init_visible"] or seen["mock"]
        )
        assert r.stderr == b"stub stderr" and r.trace == b"stub trace C:\\sable\\F00.exe\n"
        assert r.events == b'{"stub":1}\n' and r.clock_start < r.clock_end and not r.packets_lost


def test_mock_network_exists_only_for_f07(run):
    _, r = run("F07")
    seen = json.loads(r.stdout)
    assert seen["mock"] == "SABLE_MOCK_REPLY" and not seen["outside"]
    for message in (b"SABLE_F07_HELLO\n", b"SABLE_MOCK_REPLY\n"):  # 送信側と受信側で二重に残さない
        assert r.pcap.count(message) == 1


def test_timeout_keeps_partial_output(run):
    _, r = run("F16", seconds=2)
    assert r.stop_reason == "timeout" and r.exit_code is None, r
    assert json.loads(r.stdout)["uid"] == 1000 and r.trace
