"""ゲストが送った「書込み後に閉じられたファイル」の記録を読む。形式は init.c の forward_files と一致させる。"""

from __future__ import annotations

import base64
import hashlib
import struct
from pathlib import Path
from typing import Any

MAX_FILE = 1 << 20
HEAD = struct.Struct("<QIII")  # 単調時計 (ns)、パスの長さ、元の大きさ、送られた大きさ
HIVES = "\\windows\\system32\\config\\"  # レジストリの保存先。実行部品が書く


def read_paths() -> list[Path]:
    return []


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    at, problem = 0, ""
    while at < len(data):
        if at + HEAD.size > len(data):
            problem = "ファイルの記録が途中で切れている"
            break
        ns, length, full, kept = HEAD.unpack_from(data, at)
        at += HEAD.size
        if length == 0:
            problem = "取得するファイルの数または量の上限"
            continue
        name, body = data[at : at + length], data[at + length : at + length + kept]
        at += length + kept
        if len(body) < kept or length > 1024 or kept > MAX_FILE:
            problem = "ファイルの記録が途中で切れているか壊れている"
            break
        path = "C:" + name.decode("utf-8", "replace").removesuffix(" (deleted)").replace("/", "\\")
        digest = hashlib.sha256(body).hexdigest()
        if path[2:].lower().startswith(HIVES) or (path, digest) in seen:
            continue
        seen.add((path, digest))
        files.append({"ns": ns, "path": path, "size": full, "complete": kept == full, "sha256": digest,
                      "data": base64.b64encode(body).decode()})  # fmt: skip
    return {"files": files, "problem": problem}
