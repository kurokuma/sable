"""ゲストからホストへの一方向フレーム。内容は不信頼で、長さと種類だけを解釈する。"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from enum import IntEnum

HEADER = struct.Struct("<BBHI")
MAGIC = 0x5A
MAX_PAYLOAD = 64 << 10


class Kind(IntEnum):
    READY = 1
    STDOUT = 2
    STDERR = 3
    TRACE = 4
    EXIT = 5
    ERROR = 6
    EVENTS = 7
    PCAP = 8
    CLOCK = 9
    SCREEN = 10
    FILES = 11
    MEMORY = 12
    CUT = 13  # 種類ごとの上限に達した。本文はその種類の番号1バイト
    SCRIPTS = 14
    APIS = 15


# 単調時計と実時刻（ともにns）、取りこぼしたパケット数。READYの直前と終了時に送る
CLOCK = struct.Struct("<QQQ")


class ProtocolError(Exception):
    pass


class Decoder:
    def __init__(self) -> None:
        self._buffer = bytearray()

    def feed(self, data: bytes) -> list[tuple[Kind, bytes]]:
        self._buffer += data
        out = []
        while len(self._buffer) >= HEADER.size:
            magic, kind, reserved, size = HEADER.unpack_from(self._buffer)
            if magic != MAGIC or reserved or size > MAX_PAYLOAD or kind not in Kind._value2member_map_:
                raise ProtocolError("観測チャネルのフレームが不正")
            if len(self._buffer) < HEADER.size + size:
                break
            out.append((Kind(kind), bytes(self._buffer[HEADER.size : HEADER.size + size])))
            del self._buffer[: HEADER.size + size]
        return out


# fixtureディスク: ゲストinitが読む唯一の入力。runners/linux/guest/init.c と一致させる。
DISK = struct.Struct("<8sIIII")
ENTRY = struct.Struct("<32sII")
DISK_MAGIC = b"SABLEFX1"
FLAG_MOCK_NETWORK = 1
FLAG_SIMULATED_NETWORK = 2
FLAG_LIBRARY, FLAG_WIN32, ORDINAL_SHIFT = 4, 8, 16
# スクリプトを渡すWindows付属のプログラム。番号はこの並びの位置に1を足したもの。init.c の HOSTS と一致させる。
HOSTS = ("cmd.exe", "cscript.exe", "powershell.exe")
HOST_SHIFT = 4
FLAG_ARGUMENTS = 128
MAX_ARGUMENTS, MAX_WORDS = 4096, 24
# 観測できる公開関数。ゲストへは名前や番地ではなく、この並びの番号だけを渡す。init.c の POINTS と一致させる。
POINTS = ("sable_point_begin", "sable_point_value", "sable_point_end")
POINT_SHIFT = 8
MODE_RUN, MODE_PROBE, MODE_HANG, MODE_FLOOD = 0, 1, 2, 3


def point_flags(points: Iterable[str]) -> int:
    """登録外の名前は ValueError。"""
    return sum(1 << POINT_SHIFT + POINTS.index(p) for p in set(points))


def library_flags(arch: str, ordinal: int) -> int:
    """DLLを読み込ませ、番号で指定した関数を呼ばせる。"""
    if not 1 <= ordinal <= 0xFFFF:
        raise ValueError("関数の番号が範囲外")
    return FLAG_LIBRARY | (FLAG_WIN32 if arch == "x86" else 0) | ordinal << ORDINAL_SHIFT


def script_flags(host: str) -> int:
    """登録外のプログラムは ValueError。"""
    return HOSTS.index(host) + 1 << HOST_SHIFT


def pack_arguments(words: list[str]) -> bytes:
    """引数の並び。語ごとに0で終える。"""
    data = b"".join(w.encode() + b"\0" for w in words)
    if len(words) > MAX_WORDS or len(data) > MAX_ARGUMENTS or data.count(b"\0") != len(words):
        raise ValueError("引数が長すぎるか、使えない文字を含む")
    return data


def fixture_disk(
    files: list[tuple[str, bytes]], seconds: int, mode: int = MODE_RUN, flags: int = 0, words: list[str] | None = None
) -> bytes:
    """先頭のファイルを実行対象とする。引数は、最後の項目としてゲストのinitにだけ渡る。"""
    if words:
        files, flags = [*files, ("arguments", pack_arguments(words))], flags | FLAG_ARGUMENTS
    if len(files) > 4:
        raise ValueError("ファイル数の上限")
    head = bytearray(DISK.pack(DISK_MAGIC, mode, flags, seconds, len(files)))
    offset = DISK.size + ENTRY.size * len(files)
    for name, data in files:
        raw = name.encode("ascii")
        if not 1 <= len(raw) < 32 or not all(c.isalnum() or c in "._" for c in name) or name.startswith("."):
            raise ValueError("使用できないファイル名")
        head += ENTRY.pack(raw, offset, len(data))
        offset += len(data)
    body = bytes(head) + b"".join(d for _, d in files)
    return body + b"\0" * (-len(body) % 4096)
