"""メモリから取り出したPEを、ファイルとして読める形に直し、インポート表を作り直す。

アンパック後のプログラムでは、インポート表が壊されているか、展開部分が自分で関数の番地を並べていることが多い。
実行部品が、終了時に読み込まれていたWindowsのDLLの公開関数と照合した番地（apis.py の held）から、
どの関数を指すかを戻す。推測で名前を補うことはしない。
"""

from __future__ import annotations

import base64
import json
import struct
from pathlib import Path
from typing import Any

from . import apis

HEAD = struct.Struct("<I")
WRITABLE = 0x80000000
DATA_SECTION = 0x40000040  # 読取りだけのデータ
NAME = b".sblidt\0"
MIN_TABLE = 4
GAP = 32
"""関数の番地の表とみなす条件。違う関数がこの数以上あり、隣との間がこの範囲にある。"""


def read_paths() -> list[Path]:
    return []


def pack(address: int, width: int, held: list[list[Any]], body: bytes) -> bytes:
    head = json.dumps({"address": address, "width": width, "held": held}).encode()
    return HEAD.pack(len(head)) + head + body


def _string(body: bytes, rva: int) -> str | None:
    end = body.find(b"\0", rva, rva + 256) if 0 < rva < len(body) else -1
    raw = body[rva:end] if end > rva else b""
    return raw.decode("ascii") if raw and all(0x20 < c < 0x7F for c in raw) else None


def _declared(body: bytes, rva: int, wide: bool) -> dict[int, tuple[str, str]]:
    """残っている元のインポート表。番地の置き場所から、DLLと関数の名前へ。"""
    found: dict[int, tuple[str, str]] = {}
    size, code, flag = (8, "<Q", 1 << 63) if wide else (4, "<I", 1 << 31)
    for n in range(256):
        at = rva + n * 20
        if rva <= 0 or at + 20 > len(body):
            break
        names, _, _, name, first = struct.unpack_from("<5I", body, at)
        library = _string(body, name)
        if not first or not names or not library:
            break
        for i in range(4096):
            if names + (i + 1) * size > len(body):
                break
            (value,) = struct.unpack_from(code, body, names + i * size)
            if not value:
                break
            function = f"#{value & 0xFFFF}" if value & flag else _string(body, (value & 0x7FFFFFFF) + 2)
            if function:
                found[first + i * size] = (library.lower(), function)
    return found


def rebuild(address: int, width: int, held: list[list[Any]], body: bytes) -> dict[str, Any]:
    image = bytearray(body)
    (lfanew,) = struct.unpack_from("<I", image, 0x3C)
    if image[:2] != b"MZ" or image[lfanew : lfanew + 4] != b"PE\0\0":
        raise ValueError("PEのヘッダーがない")
    _, sections, _, _, _, optional, _ = struct.unpack_from("<HHIIIHH", image, lfanew + 4)
    at = lfanew + 24
    (magic,) = struct.unpack_from("<H", image, at)
    wide = magic == 0x20B
    if magic not in (0x10B, 0x20B) or (8 if wide else 4) != width:
        raise ValueError("PEの種類が、動いていたプログラムと合わない")
    alignment, _ = struct.unpack_from("<II", image, at + 32)
    (size_of_image,) = struct.unpack_from("<I", image, at + 56)
    (entry,) = struct.unpack_from("<I", image, at + 16)
    if alignment < 0x1000 or alignment & (alignment - 1) or alignment > 0x10000:
        raise ValueError("セクションの境界が小さいPEには対応していない")
    if not 0 < sections <= 96 or size_of_image > 64 << 20:
        raise ValueError("PEのヘッダーの値が範囲外")

    def up(n: int) -> int:
        return int((n + alignment - 1) & ~(alignment - 1))

    table = at + optional
    directories = at + (112 if wide else 96)
    (count,) = struct.unpack_from("<I", image, directories - 4)
    if count < 2 or directories + 16 > table or table + sections * 40 > len(image):
        raise ValueError("PEのヘッダーの値が範囲外")
    image += bytes(max(up(size_of_image), up(len(image))) - len(image))
    (old,) = struct.unpack_from("<I", image, directories + 8)
    declared = _declared(body, old, wide)
    found = {a - address: (library, name) for a, library, name in held if 0 <= a - address <= len(image) - width}
    resolved = len(found)
    found |= declared
    rows = [(rva, *found[rva]) for rva in sorted(found)]

    first = len(image)
    for n in range(sections):
        s = table + n * 40
        virtual, rva, raw, _ = struct.unpack_from("<4I", image, s + 8)
        if rva % alignment or rva >= len(image):
            raise ValueError("セクションの番地が範囲外")
        first = min(first, rva)
        end = min(rva + up(max(virtual, raw if not virtual else virtual)), len(image))
        struct.pack_into("<2I", image, s + 16, end - rva, rva)
        (flags,) = struct.unpack_from("<I", image, s + 36)
        if any(rva <= r[0] < end for r in rows):
            struct.pack_into("<I", image, s + 36, flags | WRITABLE)
    struct.pack_into("<I", image, at + 36, alignment)  # FileAlignment
    struct.pack_into("<I", image, at + 64, 0)  # CheckSum
    struct.pack_into("<Q" if wide else "<I", image, at + (24 if wide else 28), address)
    for n in (4, 11, 12):  # 署名、束縛、番地の表の範囲。この形のファイルでは意味を持たない
        if n < count:
            struct.pack_into("<2I", image, directories + n * 8, 0, 0)

    groups: list[list[tuple[int, str, str]]] = []
    for row in rows:
        last = groups[-1][-1] if groups else None
        if last and last[1] == row[1] and last[0] + width == row[0]:
            groups[-1].append(row)
        else:
            groups.append([row])
    slot = table + sections * 40
    written = bool(rows) and slot + 40 <= first and not any(image[slot : slot + 40])
    if written:
        start = len(image)
        code, flag = ("<Q", 1 << 63) if wide else ("<I", 1 << 31)
        descriptors, lists = bytearray(), bytearray()
        lists_at = start + (len(groups) + 1) * 20
        lists_at += -lists_at % 8
        names_at = lists_at + sum((len(g) + 1) * width for g in groups)
        names, known = bytearray(), {}

        def text(raw: bytes) -> int:
            if raw not in known:
                known[raw] = names_at + len(names)
                names.extend(raw + bytes(1 + (len(raw) + 1) % 2))
            return known[raw]

        for g in groups:
            descriptors += struct.pack("<5I", lists_at + len(lists), 0, 0, text(g[0][1].encode()), g[0][0])
            for rva, _, name in g:
                value = flag | int(name[1:]) if name[0] == "#" else text(b"\0\0" + name.encode())
                lists += struct.pack(code, value)
                struct.pack_into(code, image, rva, value)
            lists += bytes(width)
        made = bytes(descriptors) + bytes(20)
        made += bytes(lists_at - start - len(made)) + bytes(lists) + bytes(names)
        image += made + bytes(up(len(made)) - len(made))
        struct.pack_into(
            "<8s6I2HI", image, slot, NAME, len(made), start, up(len(made)), start, 0, 0, 0, 0, DATA_SECTION
        )
        struct.pack_into("<H", image, lfanew + 6, sections + 1)
        struct.pack_into("<2I", image, directories + 8, start, len(descriptors) + 20)
    struct.pack_into("<I", image, at + 56, len(image))
    return {
        "program": base64.b64encode(bytes(image)).decode(), "table_written": written, "entry": entry,
        "declared": len(declared), "resolved": resolved,
        "functions": [[address + rva, library, name] for rva, library, name in rows],
    }  # fmt: skip


def tables(
    held: list[list[Any]], width: int, asked: set[str], programs: list[tuple[int, int]]
) -> list[list[list[Any]]]:
    """PEの外に、プログラムが自分で並べた関数の番地の表。

    Windows自身もヒープに番地を並べる。プログラムが名前から番地を求めた関数が半分以上か、調べる対象の関数が3つ以上のものだけとする。
    """
    groups: list[list[list[Any]]] = []
    for row in held:
        if any(start <= row[0] < end for start, end in programs):
            continue
        if groups and row[0] - groups[-1][-1][0] <= max(GAP, width):
            groups[-1].append(row)
        else:
            groups.append([row])
    out = []
    for g in groups:
        names = {name for _, _, name in g}
        if len(names) >= MIN_TABLE and (2 * len(names & asked) >= len(names) or len(names & apis.CALLS.keys()) >= 3):
            out.append(g)
    return out


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    (size,) = HEAD.unpack_from(data)
    head = json.loads(data[4 : 4 + size])
    return rebuild(head["address"], head["width"], head["held"], data[4 + size :])
