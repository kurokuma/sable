"""YARAルールの評価。同梱のルールと、導入時に取得したCAPEのルール（SABLE_CAPE_RULES）を使う。"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yara

RULES = Path(__file__).resolve().parents[1] / "rules"
CAPE = Path(os.environ.get("SABLE_CAPE_RULES", "/nonexistent"))


def read_paths() -> list[Path]:
    return [RULES, CAPE]


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    files = {p.stem: p.read_text("utf-8") for p in sorted(RULES.glob("*.yar"))}
    own = len(files)
    if not own:  # 読めなかったルールを「該当なし」と報告しない
        raise RuntimeError("YARAルールを読み込めない")
    files |= {f"cape/{p.stem}": p.read_text("utf-8") for p in sorted(CAPE.glob("*.yar"))}
    if CAPE.is_dir() and len(files) == own:
        raise RuntimeError("CAPEのYARAルールを読み込めない")
    rules = yara.compile(sources=files, includes=False)
    names = [r.identifier for r in rules]
    matches = [
        {"rule": m.rule, "fixture": bool(m.meta.get("fixture")), "cape": m.namespace.startswith("cape/"),
         "cape_type": str(m.meta.get("cape_type", ""))[:200],
         "description": str(m.meta.get("description") or m.meta.get("cape_type", ""))[:1000],
         "strings": [{"id": s.identifier, "offset": i.offset, "length": i.matched_length}
                     for s in m.strings for i in s.instances[:32]]}
        for m in rules.match(data=data, timeout=10)
    ]  # fmt: skip
    return {"engine": yara.__version__, "rules": names, "cape_rules": len(files) - own, "matches": matches}
