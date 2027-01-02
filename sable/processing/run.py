"""ワーカーの起動側。処理ごとに別プロセスとし、失敗と時間超過を他の処理へ波及させない。"""

from __future__ import annotations

import json
import os
import selectors
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from . import suricata_scan

MAX_OUTPUT = 16 << 20
OUTPUT_LIMITS = {"archive": 48 << 20}
WORKER = Path(__file__).with_name("worker.py")
LIMITS = {"capa": (4096, 110), "floss": (4096, 110), "cape": (2048, 30), "suricata": (2048, 30),
          "cape_signatures": (2048, 60)}  # fmt: skip
PASS_ENV = ("SABLE_CAPA_RULES", "SABLE_CAPE_RULES", "SABLE_CAPE_SIGNATURES")


@dataclass
class Outcome:
    status: Literal["ok", "error", "timeout", "limit", "unsupported"]
    result: Any = None
    message: str = ""


def analyze(task: str, data: bytes, *args: str, timeout: float | None = None) -> Outcome:
    if sys.platform != "linux":
        return Outcome("unsupported", message="隔離ワーカーはLinuxのみ対応")
    if task == "suricata" and suricata_scan.binary() is None:
        return Outcome("unsupported", message="suricataが入っていない")
    memory, cpu = LIMITS.get(task, (1024, 20))
    timeout = timeout or cpu
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent", "USER": "sable"}
    env |= {k: os.environ[k] for k in PASS_ENV if k in os.environ}
    process = subprocess.Popen(
        [sys.executable, "-I", str(WORKER), task, str(memory), str(cpu), *args],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd="/",
        start_new_session=True,
    )  # fmt: skip
    assert process.stdin and process.stdout and process.stderr
    out, err, sent = bytearray(), bytearray(), 0
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as s:
            for pipe, events in ((process.stdin, 2), (process.stdout, 1), (process.stderr, 1)):
                os.set_blocking(pipe.fileno(), False)
                s.register(pipe, events)
            if not data:
                s.unregister(process.stdin)
                process.stdin.close()
            while s.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    return Outcome("timeout", message=f"{task}: {timeout:g}秒の上限")
                for key, _ in s.select(left):
                    if key.fileobj is process.stdin:
                        try:
                            sent += os.write(process.stdin.fileno(), data[sent : sent + 65536])
                        except BrokenPipeError:
                            sent = len(data)
                        if sent >= len(data):
                            s.unregister(process.stdin)
                            process.stdin.close()
                        continue
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        s.unregister(key.fileobj)
                    elif key.fileobj is process.stdout:
                        out += chunk
                        if len(out) > OUTPUT_LIMITS.get(task, MAX_OUTPUT):
                            return Outcome("limit", message=f"{task}: 結果のサイズ上限")
                    elif len(err) < 4096:
                        err += chunk
        process.wait(max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        return Outcome("timeout", message=f"{task}: 終了しない")
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        for pipe in (process.stdin, process.stdout, process.stderr):
            pipe.close()
    if task == "suricata":
        try:
            found = suricata_scan.parse(bytes(out))
        except ValueError as e:
            return Outcome("error", message=f"{task}: {e}")
        if process.returncode or not found["finished"]:
            why = err.decode("utf-8", "replace").strip()[-500:]
            return Outcome("error", message=f"{task}: 異常終了 ({process.returncode}) {why}")
        return Outcome("ok", found)
    try:
        answer = json.loads(out)
    except ValueError:
        tail = err.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        return Outcome("error", message=f"{task}: ワーカーが異常終了 ({process.returncode}) {tail[0][:500]}")
    if not answer["ok"]:
        kind = "unsupported" if answer["error"].startswith("Unsupported") else "error"
        return Outcome(kind, message=f"{task}: {answer['error']}")  # type: ignore[arg-type]
    return Outcome("ok", answer["result"])


def worker_available() -> str | None:
    """隔離を適用できるかを実際に起動して確かめる。理由か None を返す。"""
    o = analyze("strings", b"selftest-string")
    return None if o.status == "ok" else o.message
