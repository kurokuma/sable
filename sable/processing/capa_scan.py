"""capaによる機能候補。ルールは固定コミットを SABLE_CAPA_RULES で渡す。"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

logging.disable(logging.CRITICAL)
RULES = Path(os.environ.get("SABLE_CAPA_RULES", "/nonexistent"))
NEEDS_PATH = True


class UnsupportedError(Exception):
    pass


try:
    import capa
    import capa.capabilities.common
    import capa.loader
    import capa.rules
    import capa.rules.cache
    import capa.version

    # enable_cache=False でも書込みを試みる。ワーカーはどこにも書けないので無効にする。
    capa.rules.cache.cache_ruleset = lambda *_, **__: None

    _missing = "" if RULES.is_dir() else "capaルールがない"
except ImportError:
    _missing = "capaが導入されていない"


def read_paths() -> list[Path]:
    return [RULES]


def run(data: bytes, args: list[str]) -> dict[str, Any]:
    if _missing:
        raise UnsupportedError(_missing)
    paths = sorted(RULES.rglob("*.yml"))
    paths = [p for p in paths if not any(part.startswith(".") for part in p.relative_to(RULES).parts)]
    if not paths:
        raise RuntimeError("capaルールを読み込めない")
    rules = capa.rules.get_rules([RULES], cache_dir=RULES, enable_cache=False)
    extractor = capa.loader.get_extractor(Path(args[0]), "pe", "windows", "vivisect", [], disable_progress=True)
    found = capa.capabilities.common.find_capabilities(rules, extractor, disable_progress=True)
    out = []
    for name, hits in sorted(found.matches.items()):
        meta = rules[name].meta
        if meta.get("capa/subscope-rule") or meta.get("lib"):
            continue
        out.append({"rule": name, "namespace": meta.get("namespace", ""), "count": len(hits),
                    "attack": [str(a) for a in meta.get("att&ck", [])],
                    "addresses": [str(a) for a, _ in hits[:16]]})  # fmt: skip
    return {"engine": capa.version.__version__, "rule_count": len(rules), "matches": out}
