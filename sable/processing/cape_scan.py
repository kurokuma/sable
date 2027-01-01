"""CAPE-parsersのパーサーを一つだけ動かす。抽出した値は記録するだけで、通信や実行には使わない。"""

from __future__ import annotations

import importlib
import logging
import os
from pathlib import Path
from typing import Any

from ..plugins import cape


class Last(logging.Handler):
    """パーサーは失敗を例外にせずログへ書くことが多いので、最後の一行を理由として残す。"""

    message = ""

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno >= logging.WARNING:
            self.message = record.getMessage()[:500]


def read_paths() -> list[Path]:
    return []


def run(data: bytes, args: list[str]) -> dict[str, Any]:
    kind, name = cape.parsers()[args[0]]
    last = Last()
    logging.getLogger().addHandler(last)
    os.environ["CAPE_PARSERS_YARA_BACKEND"] = "yara"  # yara-xは大きな仮想メモリが要り、ワーカーの上限に収まらない
    module = importlib.import_module(f"cape_parsers.CAPE.{kind}.{name}")
    try:
        fields, cut = cape.normalize(name, module.extract_config(data))
    except Exception as e:  # noqa: BLE001 上流のパーサーは、想定外の入力で様々な例外を出す
        return {"status": "error", "fields": {}, "reason": f"{type(e).__name__}: {e}"[:500]}
    if not fields:
        why = "設定が見つからない。パックされているか、対応していない版の可能性がある"
        return {"status": "not_found", "fields": {}, "reason": why + (f"（{last.message}）" if last.message else "")}
    return {"status": "partial" if cut else "ok", "fields": fields, "reason": "、".join(cut[:20])}
