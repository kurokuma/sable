"""隔離ワーカーの制限が実際に効いていること。各操作は自分で作った無害な対象にだけ試みる。"""

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from sable.processing import run

ROOT = Path(__file__).resolve().parents[2]


def inside(code, memory=512):
    program = f"""
import os, sys, pathlib, socket, threading
sys.path.insert(0, {str(ROOT)!r})
from sable.processing import sandbox
sandbox.enter([pathlib.Path(sys.prefix), pathlib.Path('/usr/lib'), pathlib.Path('/lib')], {memory}, 5)
def refused(f):
    try: f()
    except (OSError, MemoryError, RuntimeError): return True
    return False
{textwrap.dedent(code)}
"""
    return subprocess.run([sys.executable, "-I", "-c", program], capture_output=True, text=True, timeout=20)


@pytest.mark.parametrize(
    "action",
    [
        "socket.socket()",
        "socket.socketpair()",
        "os.fork()",
        "os.execv('/bin/true', ['true'])",
        "os.kill(os.getpid(), 0)",
        "open('/etc/passwd').read()",
        "os.listdir('/tmp')",
        "open('/tmp/sable-escape', 'w')",
        "os.memfd_create('x')",
        "bytearray(1 << 30)",
    ],
)
def test_refused(action):
    r = inside(f"print(refused(lambda: {action}))")
    assert r.stdout.strip() == "True", r


def test_threads_and_code_still_work():
    r = inside("t = threading.Thread(target=lambda: print('ok')); t.start(); t.join(); import decimal")
    assert r.stdout.strip() == "ok" and r.returncode == 0, r


def test_worker_refuses_without_isolation(monkeypatch, tmp_path):
    """制限を適用できなければ、入力を処理せずに失敗する。"""
    copy = tmp_path / "sable"
    import shutil

    shutil.copytree(ROOT / "sable", copy)
    p = copy / "processing/sandbox.py"
    p.write_text(p.read_text("utf-8").replace("if abi < 1:", "if True:"), "utf-8")
    monkeypatch.setattr(run, "WORKER", copy / "processing/worker.py")
    o = run.analyze("strings", b"hello world")
    assert o.status == "error" and o.result is None and "Landlock" in o.message


def test_missing_rules_are_not_reported_as_no_match(monkeypatch, tmp_path):
    import shutil

    shutil.copytree(ROOT / "sable", tmp_path / "sable")
    (tmp_path / "sable/rules/fixture.yar").unlink()
    monkeypatch.setattr(run, "WORKER", tmp_path / "sable/processing/worker.py")
    assert run.analyze("yara", b"x").status == "error"
