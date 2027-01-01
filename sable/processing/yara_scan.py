"""同梱YARAルールの評価。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yara

RULES = Path(__file__).resolve().parents[1] / "rules"


def read_paths() -> list[Path]:
    return [RULES]


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    files = {p.stem: p.read_text("utf-8") for p in sorted(RULES.glob("*.yar"))}
    rules = yara.compile(sources=files, includes=False)
    names = [r.identifier for r in rules]
    if not names:  # 読めなかったルールを「該当なし」と報告しない
        raise RuntimeError("YARAルールを読み込めない")
    matches = [
        {"rule": m.rule, "description": str(m.meta.get("description", "")), "fixture": bool(m.meta.get("fixture")),
         "strings": [{"id": s.identifier, "offset": i.offset, "length": i.matched_length}
                     for s in m.strings for i in s.instances[:32]]}
        for m in rules.match(data=data, timeout=10)
    ]  # fmt: skip
    return {"engine": yara.__version__, "rules": names, "matches": matches}
