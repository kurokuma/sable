"""使い捨てmicroVMの作成・監視・破棄（Linux/KVM）。

ゲストにNIC、共有フォルダ、ホスト機器を一切与えない。入力は読み取り専用ディスク、
出力は一方向の仮想シリアル一本だけ。ゲスト由来のデータをコマンドやパスとして解釈しない。
"""

from __future__ import annotations

import ctypes
import os
import resource
import selectors
import shutil
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path

from ..core.models import Cleanup, ExecutionResult
from ..core.policy import PolicyViolation, VMSpec, check_host, check_spec
from .protocol import CLOCK, Decoder, Kind, ProtocolError

BOOT_GRACE = 20.0
PID_FILE = "qemu.pid"
_libc = ctypes.CDLL(None, use_errno=True)


def build_argv(spec: VMSpec) -> list[str]:
    bad = check_spec(spec)
    if bad:
        raise PolicyViolation(bad)
    argv = [
        spec.qemu, "-nodefaults", "-no-user-config", "-display", "none", "-monitor", "none", "-no-reboot",
        "-nic", "none",
        "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-M", f"microvm,accel={spec.accel}", "-cpu", "host" if spec.accel == "kvm" else "max",
        "-smp", str(spec.limits.vcpus), "-m", f"{spec.limits.memory_mib}M",
        "-kernel", spec.kernel, "-initrd", spec.initrd,
        "-append", "quiet loglevel=0 panic=-1 reboot=t",
        "-device", "virtio-serial-device,max_ports=2",
        "-chardev", f"socket,id=obs,path={spec.channel},server=off",
        "-device", "virtserialport,chardev=obs,name=sable.obs",
    ]  # fmt: skip
    for d in spec.drives:
        mode = "on" if d.readonly else "off"
        argv += [
            "-drive", f"id={d.role},if=none,format=raw,file={d.path},readonly={mode},file.locking=off",
            "-device", f"virtio-blk-device,drive={d.role},serial={d.role}",
        ]  # fmt: skip
    return argv


def _child_limits(file_bytes: int) -> None:
    # 親が落ちたらVMも落とす。ディスクに書ける量はscratchの大きさまで。
    _libc.prctl(1, signal.SIGKILL, 0, 0, 0)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (file_bytes, file_bytes))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))


def _alive(pid: int, job_dir: Path) -> bool:
    """PID再利用を避けるため、コマンドラインにジョブ領域が含まれるものだけを対象にする。"""
    try:
        if Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z":
            return False
        return os.fsencode(job_dir) in Path(f"/proc/{pid}/cmdline").read_bytes()
    except (OSError, IndexError):
        return False


def _usage(pid: int) -> dict[str, int]:
    """終了させる直前のQEMUの最大RSS、CPU時間、ディスクの読み書き。読めなければ何も返さない。"""
    try:
        status = Path(f"/proc/{pid}/status").read_text()
        peak = next(int(x.split()[1]) for x in status.splitlines() if x.startswith("VmHWM:"))
        user, system = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[11:13]
        disk = dict(x.split(": ") for x in Path(f"/proc/{pid}/io").read_text().splitlines())
        return {"peak_rss_kib": peak, "cpu_ms": (int(user) + int(system)) * 1000 // os.sysconf("SC_CLK_TCK"),
                "disk_read_bytes": int(disk["read_bytes"]), "disk_write_bytes": int(disk["write_bytes"])}  # fmt: skip
    except (OSError, StopIteration, ValueError, KeyError):
        return {}


def destroy(job_dir: Path, process: subprocess.Popen[bytes] | None = None) -> Cleanup:
    """VMを止め、差分を消し、両方がなくなったことを確かめる。"""
    try:
        pid = process.pid if process else int((job_dir / PID_FILE).read_text())
    except (OSError, ValueError):
        pid = 0
    try:
        if process:
            if process.poll() is None:
                process.kill()
            process.wait(10)
        elif pid and _alive(pid, job_dir):
            os.kill(pid, signal.SIGKILL)
            deadline = time.monotonic() + 10
            while _alive(pid, job_dir) and time.monotonic() < deadline:
                time.sleep(0.02)
        if pid and _alive(pid, job_dir):
            return Cleanup(status="failed", detail="VMプロセスが残っている")
        if job_dir.exists():
            shutil.rmtree(job_dir)
        if job_dir.exists():
            return Cleanup(status="failed", detail="ジョブ領域が残っている")
    except (OSError, subprocess.SubprocessError) as e:
        return Cleanup(status="failed", detail=f"破棄に失敗: {type(e).__name__}")
    return Cleanup(status="vm_destroyed")


def run(spec: VMSpec, cancel: threading.Event | None = None, boot_grace: float = BOOT_GRACE) -> ExecutionResult:
    """VMを一度だけ起動して必ず破棄する。job_dir は呼出し側が作った専用ディレクトリ。"""
    job_dir = Path(spec.job_dir)
    argv = build_argv(spec)
    if not spec.selftest and (bad := check_host()):
        raise PolicyViolation(bad)
    limits = spec.limits
    sinks = {
        k: bytearray()
        for k in (Kind.STDOUT, Kind.STDERR, Kind.TRACE, Kind.EVENTS, Kind.PCAP, Kind.SCREEN, Kind.FILES, Kind.MEMORY)
    }
    clocks: list[tuple[int, int, int]] = []
    total = dropped = 0
    exit_code: int | None = None
    started, ready = False, 0.0
    stop = "runner_error"
    detail = ""
    vm_start_ms: int | None = None
    process: subprocess.Popen[bytes] | None = None
    listener = socket.socket(socket.AF_UNIX)
    connection: socket.socket | None = None
    try:
        listener.bind(spec.channel)
        os.chmod(spec.channel, 0o600)
        listener.listen(1)
        begin = time.monotonic()
        file_bytes = max(limits.scratch_mib << 20, 1 << 20)
        process = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, cwd=job_dir,
            env={"PATH": "/usr/bin:/bin"}, start_new_session=True,
            preexec_fn=lambda: _child_limits(file_bytes),  # noqa: PLW1509
        )  # fmt: skip
        (job_dir / PID_FILE).write_text(str(process.pid))
        listener.settimeout(0.1)
        deadline = begin + boot_grace
        while connection is None and process.poll() is None and time.monotonic() < deadline:
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
        if connection is None:
            detail = "QEMUが起動しなかった"
        else:
            connection.setblocking(False)
            decoder = Decoder()
            with selectors.DefaultSelector() as selector:
                selector.register(connection, selectors.EVENT_READ)
                while True:
                    now = time.monotonic()
                    if cancel is not None and cancel.is_set():
                        stop = "cancelled"
                        break
                    if now >= deadline:
                        stop = "timeout" if started else "runner_error"
                        detail = "時間上限" if started else "ゲストが準備完了にならなかった"
                        break
                    if not selector.select(min(0.1, deadline - now)):
                        continue
                    data = connection.recv(64 << 10)
                    if not data:
                        detail = "終了通知の前に観測チャネルが閉じた"
                        break
                    done = False
                    for kind, payload in decoder.feed(data):
                        if kind is Kind.READY:
                            if started:
                                raise ProtocolError("準備完了が重複している")
                            started, ready = True, time.monotonic()
                            vm_start_ms = int((ready - begin) * 1000)
                            # ゲスト側の上限が先に働き、途中までの記録を送る猶予を残す
                            deadline = time.monotonic() + limits.wall_timeout_seconds + 5
                        elif kind is Kind.EXIT:
                            if len(payload) != 8:
                                raise ProtocolError("終了通知の長さが不正")
                            exit_code = int.from_bytes(payload[:4], "little")
                            timed_out = int.from_bytes(payload[4:], "little")
                            stop = "timeout" if timed_out else "exited"
                            if timed_out:
                                exit_code = None
                            done = True
                            break
                        elif kind is Kind.CLOCK:
                            if len(payload) != CLOCK.size or len(clocks) >= 2:
                                raise ProtocolError("時刻通知が不正")
                            clocks.append(CLOCK.unpack(payload))
                        elif kind is Kind.ERROR:
                            detail = "ゲスト初期化エラー: " + payload[:200].decode("ascii", "replace")
                            done = True
                            break
                        else:
                            room = limits.max_log_bytes - total
                            if len(payload) > room:
                                sinks[kind] += payload[: max(room, 0)]
                                total, dropped, stop, done = limits.max_log_bytes, dropped + 1, "limit", True
                                break
                            sinks[kind] += payload
                            total += len(payload)
                    if done:
                        break
    except ProtocolError as e:
        stop, detail = "runner_error", str(e)
    except OSError as e:
        stop, detail = "runner_error", f"ランナーの障害: {type(e).__name__}: {e.strerror}"
    finally:
        listener.close()
        if connection is not None:
            connection.close()
        ended = time.monotonic()
        metrics = _usage(process.pid) if process else {}
        cleanup = destroy(job_dir, process)
        metrics["destroy_ms"] = int((time.monotonic() - ended) * 1000)
        if ready:
            metrics["run_ms"] = int((ended - ready) * 1000)
        if process is not None and process.stderr is not None:
            if stop == "runner_error":
                detail += " | " + process.stderr.read(2000).decode("utf-8", "replace").strip()
            process.stderr.close()
    if detail and cleanup.status != "failed":
        cleanup = cleanup.model_copy(update={"detail": detail[:4000]})
    return ExecutionResult(
        started=started, stop_reason=stop, exit_code=exit_code, stdout=bytes(sinks[Kind.STDOUT]),  # type: ignore[arg-type]
        stderr=bytes(sinks[Kind.STDERR]), trace=bytes(sinks[Kind.TRACE]),
        events=bytes(sinks[Kind.EVENTS]), pcap=bytes(sinks[Kind.PCAP]), screen=bytes(sinks[Kind.SCREEN]),
        files=bytes(sinks[Kind.FILES]), memory=bytes(sinks[Kind.MEMORY]),
        clock_start=clocks[0][:2] if clocks else None, clock_end=clocks[1][:2] if len(clocks) > 1 else None,
        packets_lost=clocks[-1][2] if clocks else 0, truncated=dropped > 0,
        dropped_frames=dropped, vm_start_ms=vm_start_ms, metrics=metrics, cleanup=cleanup,
    )  # fmt: skip
