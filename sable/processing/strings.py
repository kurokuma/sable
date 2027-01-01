"""ASCIIとUTF-16LEの文字列をオフセット付きで抽出する。"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

MIN, MAX_LENGTH, MAX_COUNT = 5, 1024, 20000
ASCII = re.compile(rb"[\x20-\x7e]{%d,}" % MIN)
WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN)


def read_paths() -> list[Path]:
    return []


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    found = []
    truncated = False
    for encoding, pattern, width in (("ascii", ASCII, 1), ("utf-16le", WIDE, 2)):
        for n, m in enumerate(pattern.finditer(data)):
            if n >= MAX_COUNT:
                truncated = True
                break
            raw = m.group()[: MAX_LENGTH * width]
            truncated |= len(raw) < len(m.group())
            found.append({"offset": m.start(), "encoding": encoding, "value": raw.decode(encoding)})
    return {"strings": sorted(found, key=lambda s: int(str(s["offset"]))), "truncated": truncated}
