"""QEMUを閉じ込める囲い（Linux、bubblewrap）。VMを破られた後に、ホストへ届かないようにする二つ目の境界。

検体がゲストの管理者権限を取り、さらにQEMUの欠陥を突いて、QEMUの中で好きなコードを動かせることを前提にする。
囲いの中から見えるのは、/usr の読取りと /dev/kvm、そのジョブのディスクだけ。ホーム、/etc、/proc、/sys、ネットワーク、
ほかのプロセス、Dockerなどのソケットは見えない。これらを用意できなければ、検体を実行しない。

守れないもの: ホストのカーネルとKVM自体の欠陥、CPUの欠陥。docs/isolation.md を参照。
"""

from __future__ import annotations

import ctypes
import json
import os
import resource
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

from ..core.policy import VMSpec
from ..processing.sandbox import SandboxError, filter_program

BWRAP = "/usr/bin/bwrap"
PROGRAMS = ("bwrap", "qemu-system-")
OVERHEAD = 1 << 30
"""ゲストのメモリのほかに、QEMUが確保してよい仮想メモリ。"""
_libc = ctypes.CDLL(None, use_errno=True)


def _base(seccomp: int) -> list[str]:
    return [
        BWRAP, "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session",
        "--cap-drop", "ALL", "--clearenv", "--setenv", "MALLOC_ARENA_MAX", "1", "--hostname", "sable",
        "--ro-bind", "/usr", "/usr", "--tmpfs", "/usr/local", "--remount-ro", "/usr/local",
        "--tmpfs", "/usr/src", "--remount-ro", "/usr/src",
        "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache", "--dir", "/vm", "--seccomp", str(seccomp),
    ]  # fmt: skip


def files(spec: VMSpec) -> dict[str, str]:
    """ホストのパスから、囲いの中の名前へ。中の名前からは、利用者名もジョブも分からない。"""
    return {spec.kernel: "/vm/kernel", spec.initrd: "/vm/initrd"} | {d.path: f"/vm/{d.role}" for d in spec.drives}


def command(spec: VMSpec, seccomp: int, program: list[str]) -> list[str]:
    writable = {d.path for d in spec.drives if not d.readonly}
    argv = [*_base(seccomp), "--dev-bind", "/dev/kvm", "/dev/kvm"]
    for outside, inside in files(spec).items():
        argv += ["--bind" if outside in writable else "--ro-bind", outside, inside]
    return [*argv, "--remount-ro", "/", "--chdir", "/vm", "--", *program]


def seccomp_fd() -> int:
    """bwrapに渡すフィルター。ソケットの作成、プロセス操作、名前空間、bpfなどを禁止する。

    QEMU自身を起動するexecveだけは要る。起動後は、QEMUの -sandbox spawn=deny がそれも止める。
    観測チャネルは接続済みのものを渡すので、QEMUはソケットを作る必要がない。
    """
    fd = os.memfd_create("seccomp")
    os.write(fd, filter_program({"execve", "sendmsg"}))
    os.lseek(fd, 0, os.SEEK_SET)
    return fd


def restrict(spec: VMSpec, boot_grace: float) -> None:
    """囲いに入る前の子プロセスで適用する。囲いの中のすべてに引き継がれる。"""
    limits = spec.limits
    seconds = int((limits.vcpus + 1) * (limits.wall_timeout_seconds + boot_grace + 10))
    for kind, value in {
        resource.RLIMIT_CORE: 0,
        resource.RLIMIT_FSIZE: max(limits.scratch_mib << 20, 1 << 20),  # ディスクに書ける量はscratchの大きさまで
        resource.RLIMIT_NOFILE: 256,
        resource.RLIMIT_CPU: seconds,
    }.items():
        resource.setrlimit(kind, (value, value))
    if spec.accel == "kvm":
        size = (limits.memory_mib << 20) + OVERHEAD
        resource.setrlimit(resource.RLIMIT_AS, (size, size))
    _libc.prctl(1, signal.SIGKILL, 0, 0, 0)  # 親が落ちたら一緒に落ちる
    # 投機実行による漏えいの緩和。同じCPUコアをほかのプロセスと同時に使わせず、分岐予測の共有も断つ。
    # カーネルやCPUが対応していなければ効かない（状態は selftest が示す）
    _libc.prctl(62, 1, 0, 0, 0)  # PR_SCHED_CORE_CREATE
    for what in (0, 1):  # store bypass、indirect branch
        _libc.prctl(53, what, 8, 0, 0)  # PR_SPEC_FORCE_DISABLE


def members(job_dir: Path) -> list[int]:
    """このジョブの囲い。PIDの再利用を避けるため、プログラム名とジョブ領域の両方で確かめる。

    囲いの中の最初のプロセスもここに含まれる。それが消えれば、カーネルが中の全プロセスを先に終わらせている。
    """
    found = []
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            args = (p / "cmdline").read_bytes().split(b"\0")
            state = (p / "stat").read_text().rsplit(")", 1)[1].split()[0]
        except (OSError, IndexError):
            continue
        name = os.path.basename(args[0]).decode("ascii", "replace")
        if state != "Z" and name.startswith(PROGRAMS) and any(os.fsencode(job_dir) + b"/" in a for a in args):
            found.append(int(p.name))
    return found


def _identity(pid: int) -> tuple[str, str, int] | None:
    """状態、開始時刻、親。開始時刻が違えば、番号が再利用された別のプロセス。"""
    try:
        rest = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return rest[0], rest[19], int(rest[1])
    except (OSError, IndexError, ValueError):
        return None


def kill(job_dir: Path, wait: float = 10) -> bool:
    """すべて終わらせ、残っていないことを確かめる。

    終了処理に入ったプロセスは、消える前にコマンドラインが読めなくなる。名前で探すだけでは消えたと誤るので、
    一度見つけたものは番号と開始時刻で最後まで追う。自分の子だけは、終了済みで回収を待つ状態を「消えた」とみなす。
    """
    deadline = time.monotonic() + wait
    tracked: dict[int, str] = {}
    while True:
        inner = qemu_pid(job_dir)
        found = members(job_dir)
        for pid in [*found, *([inner] if inner else [])]:
            if (now := _identity(pid)) and pid not in tracked:
                tracked[pid] = now[1]
        for pid in found:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                continue
        for pid, started in list(tracked.items()):
            now = _identity(pid)
            if now is None or now[1] != started or (now[0] == "Z" and now[2] == os.getpid()):
                del tracked[pid]
        if not tracked and not members(job_dir):
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)


def qemu_pid(job_dir: Path) -> int | None:
    """囲いの中のQEMUの、ホストから見たPID。"""
    parents = set(members(job_dir))
    for p in Path("/proc").iterdir():
        if p.name.isdigit() and int(p.name) not in parents:
            try:
                fields = (p / "stat").read_text()
                name, rest = fields.split("(", 1)[1].rsplit(")", 1)
            except (OSError, IndexError):
                continue
            if name.startswith("qemu-system") and int(rest.split()[1]) in parents:
                return int(p.name)
    return None


def check(qemu: str | None) -> list[str]:
    """囲いを作れるホストか。実際に作って確かめる。"""
    if not os.access(BWRAP, os.X_OK):
        return ["bubblewrap (/usr/bin/bwrap) がない"]
    if qemu is not None and not qemu.startswith("/usr/bin/"):
        return ["QEMUが /usr/bin にない"]
    try:
        fd = seccomp_fd()
    except (SandboxError, OSError) as e:
        return [f"QEMUの囲いのフィルターを作れない: {e}"]
    try:
        r = subprocess.run([*_base(fd), "--remount-ro", "/", "--", "/usr/bin/true"], pass_fds=(fd,), timeout=10,
                           stdin=subprocess.DEVNULL, capture_output=True, env={}, check=False)  # fmt: skip
    except (OSError, subprocess.SubprocessError) as e:
        return [f"QEMUの囲いを作れない: {type(e).__name__}"]
    finally:
        os.close(fd)
    if r.returncode:
        why = r.stderr.decode("utf-8", "replace").strip()[:200]
        return [f"QEMUの囲いを作れない（非特権の名前空間が禁止されている可能性がある）: {why}"]
    return []


PROBE = r"""
import ctypes, json, os, socket
seen = {}
def can(name, work):
    try:
        work(); seen[name] = 1
    except BaseException as e:
        seen[name] = 0
def read(p):
    os.close(os.open(p, os.O_RDONLY))
def write(p):
    os.close(os.open(p, os.O_WRONLY | os.O_CREAT, 0o600)); os.unlink(p)
def call(n, *a):
    if ctypes.CDLL(None, use_errno=True).syscall(n, *a) < 0: raise OSError(ctypes.get_errno())
outside = json.loads(os.read(0, 65536))
for p in outside["paths"]: can("read " + p, lambda p=p: os.stat(p))
for d in ("/", "/vm", "/usr", "/usr/bin", "/tmp", "/dev", "/usr/local"):
    can("write " + d, lambda d=d: write(d + "/sable-probe"))
can("write base", lambda: os.close(os.open("/vm/base", os.O_RDWR)))
can("write fixture", lambda: os.close(os.open("/vm/fixture", os.O_RDWR)))
can("write kernel", lambda: os.close(os.open("/vm/kernel", os.O_RDWR)))
can("inet socket", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
can("unix socket", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
can("netlink socket", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW))
can("fork", lambda: os.fork() or os._exit(0))
can("see parent", lambda: os.kill(os.getppid() or 99999, 0))
can("ptrace", lambda: call(101, 16, 1, 0, 0))
can("user namespace", lambda: call(272, 0x10000000))
can("mount", lambda: call(165, b"none", b"/vm", b"tmpfs", 0, 0))
can("bpf", lambda: call(321, 0, 0, 0))
can("io_uring", lambda: call(425, 1, 0))
can("keyring", lambda: call(250, 0, -3, 0))
can("setuid", lambda: os.setuid(0))
# 使えないと困るもの
need = {}
for n in ("/dev/kvm", "/vm/scratch"):
    try: os.close(os.open(n, os.O_RDWR)); need[n] = 1
    except OSError: need[n] = 0
print(json.dumps({"reached": sorted(k for k, v in seen.items() if v), "tried": len(seen), "needed": need,
                  "devices": sorted(os.listdir("/dev")), "root": sorted(os.listdir("/")), "env": sorted(os.environ)}))
"""


def probe(spec: VMSpec, outside: list[str]) -> tuple[bool, dict[str, Any]]:
    """QEMUの代わりに無害な調査プログラムを入れ、囲いの外へ手が届かないことを確かめる。外のものは開かず、有無だけを見る。"""
    fd = seccomp_fd()
    try:
        r = subprocess.run(command(spec, fd, ["/usr/bin/python3", "-I", "-c", PROBE]), pass_fds=(fd,), timeout=20,
                           input=json.dumps({"paths": outside}).encode(), capture_output=True, env={}, check=False,
                           preexec_fn=lambda: restrict(spec, 0))  # fmt: skip  # noqa: PLW1509
    finally:
        os.close(fd)
    try:
        seen: dict[str, Any] = json.loads(r.stdout)
    except ValueError:
        return False, {"error": r.stderr.decode("utf-8", "replace")[-300:], "code": r.returncode}
    ok = not seen["reached"] and seen["tried"] >= len(outside) + 20 and all(seen["needed"].values())
    return ok and seen["devices"] == ["kvm"], seen
