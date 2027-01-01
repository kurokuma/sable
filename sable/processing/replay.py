"""合成イベント (JSONL) の読込み。先頭行に合成であることの宣言を必須とする。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_EVENTS = 10000
OPTIONAL = ("outcome", "subject", "parameters", "represents", "monotonic_ns")


def read_paths() -> list[Path]:
    return []


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    lines = data.decode("utf-8").splitlines()
    head = json.loads(lines[0])
    if head.get("fixture") is not True or head.get("source") != "fixture_replay":
        raise ValueError("合成データの宣言がない")
    if len(lines) - 1 > MAX_EVENTS:
        raise ValueError("イベント数の上限")
    events, bad = [], 0
    for line in lines[1:]:
        try:
            value = json.loads(line)
            events.append({k: value[k] for k in ("seq", "category", "action")} | {k: value.get(k) for k in OPTIONAL})
        except (ValueError, KeyError, TypeError, AttributeError):
            bad += 1
    seen = {e["seq"] for e in events}
    expected = int(head.get("event_count", len(events)))
    missing = [n for n in range(min(expected, MAX_EVENTS)) if n not in seen]
    return {"head": head, "events": events, "malformed": bad, "missing_seq": missing}
