"""T00-02/06/07/11のうち、実VMで確かめられる部分。検体もWindowsも使わない。L2の代わりにはならない。"""

import json
import os
import threading
from pathlib import Path

import pytest

from sable.core.models import Limits
from sable.runners import protocol, selftest

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_RUNNER_SELFTEST"), reason="自己診断イメージでのみ実行")
GUEST = Path(os.environ.get("SABLE_GUEST_DIR", "/nonexistent"))
# 実機では SABLE_TEST_ACCEL=kvm で動かす。KVMでは再試行しない
ACCEL = os.environ.get("SABLE_TEST_ACCEL", "tcg")
ATTEMPTS = 4 if ACCEL == "tcg" else 1
SMALL = dict(memory_mib=256, vcpus=1, scratch_mib=64)


def boot(tmp_path, *args, **kwargs):
    """TCGでは約1割の確率でゲストカーネルのタイマー割込みが来ず、initの前で止まる（docs/status.md）。

    再試行するのは準備完了前に止まった場合だけで、その都度VMが破棄されたことも確かめる。
    """
    for _ in range(ATTEMPTS):
        r = selftest.boot(GUEST, tmp_path, *args, **kwargs)
        assert r.cleanup.status == "vm_destroyed" and not leftovers(tmp_path), r
        if r.started or r.stop_reason != "runner_error":
            return r
    pytest.fail(f"起動しない: {r}")


def leftovers(path):
    return list(path.iterdir())


def test_isolated_and_stateless(tmp_path):
    for _ in range(2):  # 二度目に前回のmarkerが見えたら失敗
        r = boot(tmp_path, protocol.MODE_PROBE, ACCEL)
        assert r.stop_reason == "exited" and json.loads(r.stdout).items() >= selftest.CLEAN.items(), r
    assert not leftovers(tmp_path)


def test_product_default_limits_boot(tmp_path):
    """小さいVMだけで試すと、製品の既定値でだけ起きる起動失敗を見逃す。"""
    r = boot(tmp_path, protocol.MODE_PROBE, ACCEL, Limits())
    assert r.stop_reason == "exited" and json.loads(r.stdout).items() >= selftest.CLEAN.items(), r


def test_timeout_destroys_vm(tmp_path):
    r = boot(tmp_path, protocol.MODE_HANG, ACCEL, Limits(wall_timeout_seconds=1, **SMALL))
    assert (r.stop_reason, r.cleanup.status) == ("timeout", "vm_destroyed"), r
    assert not leftovers(tmp_path)


def test_cancel_destroys_vm(tmp_path):
    cancel = threading.Event()
    threading.Timer(4, cancel.set).start()
    r = boot(tmp_path, protocol.MODE_HANG, ACCEL, cancel=cancel)
    assert (r.stop_reason, r.cleanup.status) == ("cancelled", "vm_destroyed"), r
    assert not leftovers(tmp_path)


def test_output_flood_is_bounded(tmp_path):
    r = boot(tmp_path, protocol.MODE_FLOOD, ACCEL, Limits(max_log_bytes=1 << 20, **SMALL))
    assert r.stop_reason == "limit" and r.truncated and len(r.stdout) == 1 << 20
    assert r.cleanup.status == "vm_destroyed" and not leftovers(tmp_path)
