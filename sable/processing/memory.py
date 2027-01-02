"""プロセスが残したメモリの記録を読む。形式は runtime/patch/observe.cpp の Memory と一致させる。

b"SABLEMEM" | u32 版 | u32 PID のあとに {番地, 割当ての先頭, 時刻ns, 大きさ, 保護, 種類, 印} と内容が続く。
大きさ0が終わりで、印が1なら全体、0なら上限で途中まで。ほかの印は、いつ写したかを表す。
印が4のものは、ほかのプロセスへ書いた内容で、番地はその中のもの、種類はそのPIDである。
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

MAGIC = b"SABLEMEM"
HEAD = struct.Struct("<8sII")
PIECE = struct.Struct("<QQQIIII")
MAX_PIECES = 4096
WHEN = {0: "exit", 1: "made_executable", 2: "freed", 3: "stopped", 4: "injected"}
"""終了時、書き込んだ領域を実行可能に変える直前、実行可能な領域を解放する直前、時間切れで止める直前、ほかのプロセスへ書く直前。"""
IMAGE = 0x1000000
GIVEN = 4
MAX_PROGRAM = 8 << 20
MAX_PROGRAMS = 8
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
        address, base, ns, size, protect, kind, flag = PIECE.unpack_from(data, at)
        at += PIECE.size
        if size == 0:
            complete = flag == 1 and at == len(data)
            break
        kept = min(size, len(data) - at)
        if kept:
            pieces.append({"address": address, "allocation": base, "ns": ns, "size": kept, "offset": at,
                           "protect": PROTECT.get(protect & 0xFF, hex(protect)), "when": WHEN.get(flag, "exit"),
                           "image": kind == IMAGE and flag != GIVEN}
                          | ({"target": kind} if flag == GIVEN else {}))  # fmt: skip
        if kept < size:
            break
        at += size
    return {"pid": pid, "pieces": pieces, "complete": complete}


def programs(data: bytes, pieces: list[dict[str, Any]]) -> list[tuple[int, str, bytes]]:
    """確保した領域に置かれたPEと、自分を書き換えたPEを、空のページを0で埋めて一つに戻す。

    (番地, 時点, メモリ上の並びのままの内容)を返す。
    """
    groups: dict[tuple[int, str], list[dict[str, Any]]] = {}
    start: dict[str, Any] = {}
    for p in sorted((p for p in pieces if "target" in p), key=lambda p: (p["target"], p["address"])):
        # ほかのプロセスでの割当ては分からない。PEの先頭から上限までの間に書かれたものを、一つとみなす
        far = not start or p["target"] != start["target"] or p["address"] + p["size"] - start["address"] > MAX_PROGRAM
        if far or data[p["offset"] : p["offset"] + 2] == b"MZ":
            start = p
        groups.setdefault((start["address"], f"injected:{p['target']}"), []).append(p)
    for p in pieces:
        # ファイルから読み込まれたもののうち、先頭から残っているのは、動いてからコードが書き換えられたものだけ
        if "target" not in p:
            groups.setdefault((p["allocation"], p["when"]), []).append(p)
    out: list[tuple[int, str, bytes]] = []
    for (_, when), parts in groups.items():
        parts.sort(key=lambda p: p["address"])
        first, last = parts[0], parts[-1]
        size = last["address"] + last["size"] - first["address"]
        if data[first["offset"] : first["offset"] + 2] != b"MZ" or size > MAX_PROGRAM or len(out) == MAX_PROGRAMS:
            continue
        body = bytearray(size)
        for p in parts:
            at = p["address"] - first["address"]
            body[at : at + p["size"]] = data[p["offset"] : p["offset"] + p["size"]]
        out.append((first["address"], when, bytes(body)))
    return out
