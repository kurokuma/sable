"""CAPE-parsers（MIT）の呼出しと、結果の正規化。

CAPEと同じく、YARAルールの cape_type が示したファミリーのパーサーだけを使う。パーサーは上流のコードであり、
隔離ワーカーの外では読み込まない。ここで分かるのは名前だけ。
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import re
from functools import cache
from pathlib import Path
from typing import Any

SUFFIX = re.compile(r"\s+(payload|config|loader)$", re.I)
PLAIN = ("campaign", "botnet", "version", "mutex", "user_agent", "build")
MAX_TEXT, MAX_CNCS, MAX_EXTRA = 4096, 256, 64


def key(name: str) -> str:
    return re.sub(r"[ _]", "", name).lower()


def family(cape_type: str) -> str:
    return SUFFIX.sub("", cape_type.strip())


@cache
def parsers() -> dict[str, tuple[str, str]]:
    """ファミリー名から、置き場所とモジュール名へ。読み込みはしない。"""
    spec = importlib.util.find_spec("cape_parsers")
    if spec is None or not spec.origin:
        return {}
    root = Path(spec.origin).parent / "CAPE"
    return {key(p.stem): (kind, p.stem) for kind in ("core", "community") for p in sorted((root / kind).glob("*.py"))
            if p.stem != "test_cape" and not p.stem.startswith("_")}  # fmt: skip


def version() -> str:
    return importlib.metadata.version("CAPE-parsers")


def text(value: Any) -> str:
    if isinstance(value, bytes | bytearray):
        try:
            value = bytes(value).decode()
        except UnicodeDecodeError:
            value = bytes(value).hex()
    elif isinstance(value, dict | list | tuple | set):
        value = json.dumps(value, ensure_ascii=False, default=text)
    return str(value)


def normalize(name: str, found: Any) -> tuple[dict[str, Any], list[str]]:
    """上流の自由な形を、決まった項目へ移す。入りきらず落としたものは理由として返す。"""
    if not isinstance(found, dict):
        return {}, []
    cut: list[str] = []

    def short(where: str, value: Any) -> str:
        whole = text(value)
        if len(whole) > MAX_TEXT:
            cut.append(f"{where}を{MAX_TEXT}文字で切った")
        return whole[:MAX_TEXT]

    fields: dict[str, Any] = {}
    extra: dict[str, Any] = {}

    def add(where: str, value: Any, depth: int = 0) -> None:
        if value is None or value == "" or value == [] or value == {}:
            return
        if isinstance(value, dict) and depth < 2:
            for k, v in value.items():
                add(f"{where}.{text(k)}", v, depth + 1)
        elif len(extra) >= MAX_EXTRA:
            cut.append(f"{where[:100]}を省いた")
        else:
            extra[where[:200]] = value if isinstance(value, bool) else short(where[:100], value)

    for k, v in found.items():
        if k == "CNCs":
            items = v if isinstance(v, list | tuple | set) else [v]
            values = list(dict.fromkeys(short("CNCs", x) for x in items if x))
            if len(values) > MAX_CNCS:
                cut.append(f"CNCsは{len(values)}件のうち{MAX_CNCS}件だけ")
            if values:
                fields["CNCs"] = values[:MAX_CNCS]
        elif k in PLAIN and v not in (None, "", [], {}):
            fields[k] = short(k, v)
        else:
            add(text(k), v)
    if extra:
        fields["extra"] = extra
    return fields and {"family_candidate": name} | fields, cut
