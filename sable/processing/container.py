"""非実行コンテナ（ZIP）の検査と展開。展開物は静的解析にだけ回し、実行しない。"""

from __future__ import annotations

import base64
import hashlib
import io
import zipfile
from pathlib import Path
from typing import Any

MAX_FILES, MAX_FILE, MAX_TOTAL, MAX_RATIO = 32, 1 << 20, 4 << 20, 200


def read_paths() -> list[Path]:
    return []


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise ValueError(f"コンテナが壊れている: {e}") from None
    members: list[dict[str, Any]] = []
    limits: list[str] = []
    total = 0
    infos = z.infolist()
    if len(infos) > MAX_FILES:
        limits.append(f"ファイル数 {len(infos)} > {MAX_FILES}")
    for info in infos[:MAX_FILES]:
        entry: dict[str, Any] = {"name": info.filename[:512], "declared_size": info.file_size,
                                 "compressed": info.compress_size, "status": "ok"}  # fmt: skip
        members.append(entry)
        if info.flag_bits & 1:
            entry["status"] = "encrypted"
            continue
        try:
            with z.open(info) as f:  # 申告サイズを信用せず、読める量で止める
                body = f.read(min(MAX_FILE, MAX_TOTAL - total) + 1)
        except (zipfile.BadZipFile, NotImplementedError, EOFError, OSError, ValueError) as e:
            entry["status"] = f"error: {type(e).__name__}"
            continue
        ratio = len(body) / max(info.compress_size, 1)
        if len(body) > MAX_FILE or total + len(body) > MAX_TOTAL or ratio > MAX_RATIO:
            entry["status"] = "limit"
            limits.append(f"{entry['name']}: 展開上限")
            continue
        total += len(body)
        entry |= {"size": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                  "data": base64.b64encode(body).decode()}  # fmt: skip
    return {"comment": z.comment[:512].decode("utf-8", "replace"), "members": members, "limits": limits}
