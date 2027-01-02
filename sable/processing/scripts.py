"""スクリプトや.NETが、実行の直前にWindowsの検査（amsi.dll）へ渡した内容を読む。

形式は runtime/patch/observe.cpp の Given と一致させる。
一件は {印 b"SCAN", 種類, 時刻ns, PID, TID, 渡した側の名前の長さ, 内容の名前の長さ, 元の大きさ, 残した大きさ} のあとに、
二つの名前（UTF-16）と内容が続く。
"""

from __future__ import annotations

import base64
import hashlib
import struct
from pathlib import Path
from typing import Any

MAGIC = b"SCAN"
HEAD = struct.Struct("<4sIQ6I")
KINDS = {0: "buffer", 1: "string", 2: "operation"}
NO_MORE, CHANGED = 3, 4
MAX_RECORDS = 4096
MAX_NAME, MAX_BODY = 1000, 1 << 20
MAX_RESULT = 10 << 20
CONTROLS = {c: None for c in range(32) if chr(c) not in "\t\r\n"}


def read_paths() -> list[Path]:
    return []


def plain(c: str) -> bool:
    """文章に普通に現れる文字か。そのほかの範囲に散らばるものは、バイト列の読み違いとみなす。"""
    return c <= "\u24ff" or "\u3000" <= c <= "\u9fff" or "\uac00" <= c <= "\ud7a3" or c >= "\uff00"


def text_of(body: bytes, kind: str) -> str | None:
    """文章として読めるなら、その文章。PowerShellは、UTF-16の文章をバイト列として渡す。"""
    if body[:2] == b"MZ":
        return None
    if kind != "string" and body.isascii() and b"\0" not in body:
        text = body.decode("ascii")
        return text if text == text.translate(CONTROLS) else None
    try:
        text = body[: len(body) & ~1].decode("utf-16-le")
    except UnicodeDecodeError:  # 上限で、文字の途中で切れることがある
        if kind != "string":
            return None
        text = body.decode("utf-16-le", "replace")
    text = text.rstrip("\0")
    odd = len(text) - len(text.translate(CONTROLS)) + sum(not plain(c) for c in text)
    return text if kind == "string" or (text and odd * 20 <= len(text)) else None


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    limited, changed, problem = [], [], ""
    at = total = 0
    while at < len(data):
        if at + HEAD.size > len(data):
            problem = "スクリプトの記録が途中で切れている"
            break
        magic, kind, ns, pid, tid, app, name, full, kept = HEAD.unpack_from(data, at)
        size = HEAD.size + app + name + kept
        if magic != MAGIC or kind not in (*KINDS, NO_MORE, CHANGED) or max(app, name) > MAX_NAME or kept > MAX_BODY:
            problem = "スクリプトの記録が壊れている"
            break
        if at + size > len(data):
            problem = "スクリプトの記録が途中で切れている"
            break
        start, at = at, at + size
        if kind == NO_MORE:
            limited.append(pid)
        elif kind == CHANGED:
            changed.append(pid)
        elif len(items) == MAX_RECORDS or total + kept > MAX_RESULT:
            problem = "スクリプトの記録の数または量の上限"
            break
        else:
            total += kept
            names = data[start + HEAD.size : start + HEAD.size + app + name]
            body = data[at - kept : at]
            text = text_of(body, KINDS[kind])
            saved = body if text is None else text.encode("utf-8", "replace")
            items.append({
                "ns": ns, "pid": pid, "tid": tid, "kind": KINDS[kind], "at": [start, size],
                "host": names[:app].decode("utf-16-le", "replace"), "name": names[app:].decode("utf-16-le", "replace"),
                "size": full, "complete": kept == full, "text": text is not None,
                "sha256": hashlib.sha256(saved).hexdigest(), "data": base64.b64encode(saved).decode(),
            })  # fmt: skip
    return {"items": items, "limited": sorted(set(limited)), "changed": sorted(set(changed)), "problem": problem}
