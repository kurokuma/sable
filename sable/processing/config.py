"""登録済みConfigパーサーを一つだけ動かす。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..plugins import configs


def read_paths() -> list[Path]:
    return []


def run(data: bytes, args: list[str]) -> list[dict[str, Any]]:
    parser = (configs.PARSERS | configs.TEST_PARSERS)[args[0]]
    out = []
    for start, end in parser.locate(data):
        found: dict[str, Any] = {"input_range": [start, end]}
        try:
            fields = parser.parse(data[start:end])
            missing = [f for f in configs.REQUIRED if not fields.get(f)]
            found |= {"status": "partial" if missing else "ok", "fields": fields,
                      "reason": "欠損: " + ", ".join(missing) if missing else ""}  # fmt: skip
        except (ValueError, TypeError, RecursionError) as e:
            found |= {"status": "error", "fields": {}, "reason": str(e)[:500]}
        out.append(found)
    return out
