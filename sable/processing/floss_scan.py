"""FLOSSによる難読化文字列の復元（エミュレーションのみ。ネイティブ実行はしない）。"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

logging.disable(logging.CRITICAL)
NEEDS_PATH = True


class UnsupportedError(Exception):
    pass


try:
    import floss.identify
    import floss.main
    import floss.version

    _missing = ""
except ImportError:
    _missing = "FLOSSが導入されていない"


def read_paths() -> list[Path]:
    return []


def run(data: bytes, args: list[str]) -> dict[str, Any]:
    if _missing:
        raise UnsupportedError(_missing)
    vw = floss.main.load_vw(Path(args[0]), "pe", [])
    functions = floss.main.select_functions(vw, None)
    features, _ = floss.identify.find_decoding_function_features(vw, functions, disable_progress=True)
    top = floss.identify.get_function_fvas(floss.identify.get_top_functions(features, 20))
    decoded = floss.main.decode_strings(vw, top, 5, disable_progress=True)
    return {"engine": floss.version.__version__, "decoded": [
        {"value": s.string[:1024], "encoding": str(s.encoding.value), "decoded_at": s.decoded_at,
         "routine": s.decoding_routine} for s in decoded[:1000]]}  # fmt: skip
