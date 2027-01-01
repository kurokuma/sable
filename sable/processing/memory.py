"""プロセスが終了時に残したメモリの記録を読む。形式は runtime/patch/observe.cpp の keep_memory と一致させる。

b"SABLEMEM" | u32 版 | u32 PID のあとに {番地, 割当ての先頭, 時刻ns, 大きさ, 保護, 種類, 印} と内容が続く。
大きさ0が終わりで、印が1なら全体、0なら上限で途中まで。
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

MAGIC = b"SABLEMEM"
HEAD = struct.Struct("<8sII")
PIECE = struct.Struct("<QQQIIII")
MAX_PIECES = 4096
IMAGE = 0x1000000
PROTECT = {2: "r--", 4: "rw-", 8: "rw-c", 0x20: "r-x", 0x40: "rwx", 0x80: "rwxc"}


def read_paths() -> list[Path]:
    return []


def split(data: bytes) -> tuple[list[bytes], bool]:
    """ゲストが並べて送ったものを、プロセスごとに分ける。(記録, すべて届いたか)"""
    out: list[bytes] = []
    at = 0
    while at + 4 <= len(data):
        size = int.from_bytes(data[at : at + 4], "little")
        body = data[at + 4 : at + 4 + size]
        if not size or len(body) < size or len(out) == 64:
            return out, False
        out.append(body)
        at += 4 + size
    return out, at == len(data)


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    magic, version, pid = HEAD.unpack_from(data)
    if magic != MAGIC or version != 1:
        raise ValueError("対応していないメモリの記録")
    pieces: list[dict[str, Any]] = []
    at, complete = HEAD.size, False
    while at + PIECE.size <= len(data) and len(pieces) < MAX_PIECES:
        address, base, ns, size, protect, kind, whole = PIECE.unpack_from(data, at)
        at += PIECE.size
        if size == 0:
            complete = whole == 1 and at == len(data)
            break
        kept = min(size, len(data) - at)
        if kept:
            pieces.append({"address": address, "allocation": base, "ns": ns, "size": kept, "offset": at,
                           "protect": PROTECT.get(protect & 0xFF, hex(protect)), "image": kind == IMAGE})  # fmt: skip
        if kept < size:
            break
        at += size
    return {"pid": pid, "pieces": pieces, "complete": complete}
