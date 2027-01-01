"""ゲストが送った画面の記録を検査し、PNGへ作り直す。ゲスト由来の画像ファイルはそのまま扱わない。"""

from __future__ import annotations

import base64
import struct
import zlib
from pathlib import Path
from typing import Any

MAX_FRAMES = 60
MAX_SIDE = 2048
# 単調時計 (ns)、幅、高さ、圧縮後の大きさ。本体は「0に続く1行分のRGB」を並べてzlibで縮めたもの（init.c と一致させる）
HEAD = struct.Struct("<QIII")
SIGNATURE = b"\x89PNG\r\n\x1a\n"


def read_paths() -> list[Path]:
    return []


def _chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def png(width: int, height: int, rows: bytes) -> bytes:
    head = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return SIGNATURE + _chunk(b"IHDR", head) + _chunk(b"IDAT", zlib.compress(rows, 6)) + _chunk(b"IEND", b"")


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    frames: list[dict[str, Any]] = []
    at, problem = 0, ""
    while at < len(data):
        if at + HEAD.size > len(data):
            problem = "画面の記録が途中で切れている"
            break
        ns, width, height, size = HEAD.unpack_from(data, at)
        at += HEAD.size
        if size == 0 or len(frames) == MAX_FRAMES:
            problem = "画面の枚数または量の上限"
            break
        body = data[at : at + size]
        at += size
        if len(body) < size:
            problem = "画面の記録が途中で切れている"
            break
        if not (0 < width <= MAX_SIDE and 0 < height <= MAX_SIDE):
            problem = "画面の大きさが不正"
            break
        line = width * 3 + 1
        unpacker = zlib.decompressobj()
        try:
            rows = unpacker.decompress(body, line * height + 1)
        except zlib.error:
            problem = "画面の記録が壊れている"
            break
        if len(rows) != line * height or any(rows[::line]):
            problem = "画面の記録が壊れている"
            break
        frames.append(
            {"ns": ns, "width": width, "height": height, "png": base64.b64encode(png(width, height, rows)).decode()}
        )
    return {"frames": frames, "problem": problem}
