"""解析ワーカーの自己制限（Linux）。入力を読む前に適用し、適用できなければ処理しない。

Landlock: 必要なコードとルールの読取り以外、ファイルへの到達を禁止。
seccomp:  ソケット、プロセス生成・実行、他プロセス操作などを禁止。
"""

from __future__ import annotations

import ctypes
import os
import platform
import resource
import struct
from pathlib import Path

_libc = ctypes.CDLL(None, use_errno=True)
_PR_SET_NO_NEW_PRIVS, _PR_SET_SECCOMP = 38, 22

# システムコール番号 (x86_64, aarch64)。x86_64にしかないものは None。
_DENY: dict[str, tuple[int, int | None]] = {
    "socket": (41, 198), "connect": (42, 203), "accept": (43, 202), "sendto": (44, 206), "sendmsg": (46, 211),
    "bind": (49, 200), "listen": (50, 201), "socketpair": (53, 199), "accept4": (288, 242), "fork": (57, None),
    "vfork": (58, None), "execve": (59, 221), "execveat": (322, 281), "ptrace": (101, 117), "kill": (62, 129),
    "tkill": (200, 130), "mount": (165, 40), "umount2": (166, 39), "pivot_root": (155, 41), "chroot": (161, 51),
    "unshare": (272, 97), "setns": (308, 268), "bpf": (321, 280), "perf_event_open": (298, 241),
    "process_vm_readv": (310, 270), "process_vm_writev": (311, 271), "io_uring_setup": (425, 425),
    "userfaultfd": (323, 282), "keyctl": (250, 219), "add_key": (248, 217), "pidfd_open": (434, 434),
    "pidfd_getfd": (438, 438), "memfd_create": (319, 279), "mknodat": (259, 33), "open_by_handle_at": (304, 265),
    "fsopen": (430, 430), "move_mount": (429, 429), "init_module": (175, 105), "finit_module": (313, 273),
    "kexec_load": (246, 104),
}  # fmt: skip
_ARCH = {"x86_64": (0xC000003E, 0), "aarch64": (0xC00000B7, 1)}
_CLONE, _CLONE3 = (56, 220), 435


class SandboxError(Exception):
    pass


def _check(result: int, what: str) -> int:
    if result < 0:
        raise SandboxError(f"{what}を適用できない: {os.strerror(ctypes.get_errno())}")
    return result


def _landlock(read_paths: list[Path], exec_paths: list[Path]) -> None:
    abi = _libc.syscall(444, None, 0, 1)
    if abi < 1:
        raise SandboxError("Landlockが使えないカーネル")
    rights = (1 << 13) - 1
    if abi >= 2:
        rights |= 1 << 13
    if abi >= 3:
        rights |= 1 << 14
    if abi >= 5:
        rights |= 1 << 15
    attr = ctypes.create_string_buffer(struct.pack("<Q", rights))
    ruleset = _check(_libc.syscall(444, attr, 8, 0), "Landlock")
    read_file, read_dir = 1 << 2, 1 << 3
    for path in [*read_paths, *exec_paths]:
        try:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except FileNotFoundError:
            continue
        allowed = read_file | read_dir if path.is_dir() else read_file
        allowed |= 1 if path in exec_paths else 0
        rule = ctypes.create_string_buffer(struct.pack("<Qi", allowed, fd), 12)
        _check(_libc.syscall(445, ruleset, 1, rule, 0), "Landlock規則")
        os.close(fd)
    _check(_libc.syscall(446, ruleset, 0), "Landlock")
    os.close(ruleset)


def filter_program(allowed: set[str]) -> bytes:
    """禁止する呼出しの一覧から作ったBPF。allowed は例外として許すもの。"""
    machine = platform.machine()
    if machine not in _ARCH:
        raise SandboxError(f"未対応のCPU: {machine}")
    audit, column = _ARCH[machine]
    load, jeq, jge, jset, ret = 0x20, 0x15, 0x35, 0x45, 0x06
    allow, kill = 0x7FFF0000, 0x80000000
    eperm, enosys = 0x00050000 | 1, 0x00050000 | 38
    prog = [(load, 0, 0, 4), (jeq, 1, 0, audit), (ret, 0, 0, kill), (load, 0, 0, 0)]
    if machine == "x86_64":  # x32 ABIで番号をずらす迂回を塞ぐ
        prog += [(jge, 0, 1, 0x40000000), (ret, 0, 0, kill)]
    prog += [(jeq, 0, 1, _CLONE3), (ret, 0, 0, enosys)]
    for name, numbers in _DENY.items():
        nr = numbers[column]
        if nr is not None and name not in allowed:
            prog += [(jeq, 0, 1, nr), (ret, 0, 0, eperm)]
    # cloneはスレッド生成だけ許可
    prog += [(jeq, 0, 3, _CLONE[column]), (load, 0, 0, 16), (jset, 1, 0, 0x00010000), (ret, 0, 0, eperm)]
    prog += [(ret, 0, 0, allow)]
    return b"".join(struct.pack("<HBBI", *i) for i in prog)


def _seccomp(may_exec: bool) -> None:
    program = filter_program({"execve"} if may_exec else set())
    code = ctypes.create_string_buffer(program, len(program))

    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fprog = Program(len(program) // 8, ctypes.addressof(code))
    _check(_libc.prctl(_PR_SET_SECCOMP, 2, ctypes.byref(fprog), 0, 0), "seccomp")


def enter(
    read_paths: list[Path], memory_mib: int, cpu_seconds: int, file_bytes: int = 0, exec_paths: list[Path] | None = None
) -> None:
    """exec_paths を渡すと、そのファイルへの置き換えだけを許す。制限は置き換え後も続く。"""
    for limit, value in {
        resource.RLIMIT_CORE: 0,
        resource.RLIMIT_FSIZE: file_bytes,  # 書けるのは事前に作ったmemfdだけ
        resource.RLIMIT_AS: memory_mib << 20,
        resource.RLIMIT_CPU: cpu_seconds,
        resource.RLIMIT_NOFILE: 256,
    }.items():
        resource.setrlimit(limit, (value, value))
    _check(_libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs")
    _landlock(read_paths, exec_paths or [])
    _seccomp(bool(exec_paths))
