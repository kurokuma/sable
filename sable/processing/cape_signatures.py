"""CAPEの挙動シグネチャの評価。上流のPythonファイルは、この隔離ワーカーの中だけで読み込む。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

ROOT = Path(os.environ.get("SABLE_CAPE_SIGNATURES", "/nonexistent"))
ALLOWED = Path(__file__).resolve().parents[1] / "compatibility/cape/allowlist.json"


def read_paths() -> list[Path]:
    return [ROOT]


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    from ..compatibility.cape import host

    allowed = json.loads(ALLOWED.read_text("utf-8"))
    signatures, failed = host.load(ROOT, allowed["files"])
    if not signatures:
        raise RuntimeError("CAPEのシグネチャを読み込めない")
    given = json.loads(data)
    found = host.evaluate(given["results"], signatures, given["complete"])

    for m in found["matches"]:
        del m["data"], m["new_data"]
    return found | {"loaded": len(signatures), "failed": failed[:50], "revision": allowed["commit"]}
