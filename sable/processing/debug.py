"""観測点の記録を整理する。記録を読むだけで、プログラムの制御にはつながらない。"""

from __future__ import annotations

from typing import Any

from ..core.models import Basis, Event, Origin, Problem, RuleMatch, Subject
from ..runners.protocol import POINTS
from . import behavior
from .run import analyze

SET, HIT, MATCH = "debug_point_set", "debug_point", "yara_match"
GAP = b"\0" * 64  # 別々のデータにまたがる一致を作らない


def check(events: list[Event]) -> tuple[list[Event], list[Problem]]:
    """順に読み、解釈できる観測だけを返す。できないものは理由を付けて外す。"""
    hits, problems = [], []
    places: dict[tuple[int | None, str], Any] = {}
    last = 0
    for e in sorted((e for e in events if e.category == "debug"), key=lambda e: e.seq):
        kind: Any = "error"
        point, address = str(e.parameters.get("point")), e.parameters.get("address")
        key = (e.subject.process_id, point)
        if e.action not in (SET, HIT):
            kind, why = "unsupported", f"未対応の観測: {e.action}"
        elif point not in POINTS:
            kind, why = "unsupported", f"未対応の観測点: {point[:64]}"
        elif e.monotonic_ns is None or e.monotonic_ns < last:
            why = f"観測点の時刻がない、または前後している: {point}"
        elif e.action == HIT and places.get(key) != address:
            why = f"設置の記録がない、または番地が違う: {point}"
        elif not _hex(e.parameters.get("data_hex")):
            why = f"観測点のデータが不正: {point}"
        else:
            last = e.monotonic_ns
            if e.action == SET:
                places[key] = address
            else:
                hits.append(e)
            continue
        problems.append(Problem(component="debugger", kind=kind, message=f"seq={e.seq} {why}"))
    return hits, problems


def _hex(value: Any) -> bool:
    try:
        return value is None or len(bytes.fromhex(value)) <= behavior.PREVIEW
    except (ValueError, TypeError):
        return False


def link(job_id: str, hits: list[Event]) -> tuple[list[dict[str, Any]], list[RuleMatch], list[Event], list[Problem]]:
    """観測点ごとの記録に、そこで読んだデータへのYARAの一致を結びつける。"""
    rows: list[dict[str, Any]] = []
    body, spans = b"", []
    for n, e in enumerate(hits, 1):
        p = e.parameters
        data = bytes.fromhex(str(p.get("data_hex") or ""))
        spans.append((len(body), len(body) + len(data)))
        body += data + GAP
        rows.append({
            "order": n, "point": p["point"], "address": p["address"], "caller": p.get("caller"),
            "arguments": [p[f"arg{i}"] for i in range(1, 5) if f"arg{i}" in p], "data_hex": data.hex(),
            "data_text": behavior.readable(data), "process_id": e.subject.process_id, "monotonic_ns": e.monotonic_ns,
            "event_id": e.event_id, "evidence_ref": e.evidence_refs[0], "rules": [],
            "synthetic": e.observed_or_inferred is Basis.synthetic,
        })  # fmt: skip
    if not any(r["data_hex"] for r in rows):
        return rows, [], [], []
    o = analyze("yara", body)
    if o.status != "ok":
        return rows, [], [], [Problem(component="yara:debugger", kind="error", message=o.message[:4096])]
    matches, events = [], []
    for m in o.result["matches"]:
        refs = []
        for (start, end), row, e in zip(spans, rows, hits, strict=True):
            if not any(start <= s["offset"] and s["offset"] + s["length"] <= end for s in m["strings"]):
                continue
            row["rules"].append(m["rule"])
            refs.append(row["evidence_ref"])
            events.append(Event(
                job_id=job_id, seq=0, monotonic_ns=e.monotonic_ns, timestamp_utc=e.timestamp_utc,
                origin=Origin.fixture_replay if row["synthetic"] else Origin.parser, category="debug", action=MATCH,
                subject=Subject(process_id=e.subject.process_id), outcome="success",
                parameters={"rule": m["rule"], "point": row["point"], "order": row["order"]},
                evidence_refs=[row["evidence_ref"]],
                observed_or_inferred=Basis.synthetic if row["synthetic"] else Basis.derived,
                backend=e.backend, coverage=e.coverage,
            ))  # fmt: skip
        if refs:
            matches.append(RuleMatch(engine="yara", rule=m["rule"], description="観測点: " + m["description"],
                                     synthetic=m["fixture"], evidence_refs=refs))  # fmt: skip
    return rows, matches, events, []
