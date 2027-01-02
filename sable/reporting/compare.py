"""保存済みレポートの比較。実行も再解析もしない。

観測できなかったものは「ない」とせず、比べられない (unknown) と示す。
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..core.models import Basis, Origin, Report

MIN_REPORTS, MAX_REPORTS, MAX_ROWS, MAX_REFS = 2, 5, 1000, 8
CONFIG_FIELDS = ("family_candidate", "CNCs", "campaign", "botnet", "version", "mutex", "user_agent", "build")
CAPABILITIES = ("execution", "nt_events", "network", "file", "registry", "memory_read", "screenshot",
                "debugger_observation")  # fmt: skip
Found = dict[str, tuple[Any, list[str]]]
"""項目名から、値と根拠の参照へ。"""


def _add(found: Found, key: str, value: Any, refs: list[str]) -> None:
    old = found.get(key)
    found[key] = (value, list(dict.fromkeys([*(old[1] if old else []), *refs]))[:MAX_REFS])


def _static(r: Report, name: str) -> bool:
    return bool(r.coverage.get(f"static.{name}") == "supported")


def _observed(r: Report) -> bool:
    """実行中の記録、または再生した記録が、欠けずに揃っているか。"""
    for name in ("observation", "replay"):
        seen = r.coverage.get(name)
        if isinstance(seen, dict) and seen.get("complete") is True:
            return True
    return False


def _file(r: Report) -> tuple[Found, bool]:
    found: Found = {}
    for k, v in (r.static.get("hashes") or {"sha256": r.job.sample_sha256, "size": r.sample.get("size")}).items():
        _add(found, k, v, [f"blob:{r.job.sample_sha256}"])
    return found, True


def _config(r: Report) -> tuple[Found, bool]:
    found: Found = {}
    records = [c for c in r.configs if c.status in ("ok", "partial")]
    for n, c in enumerate(records, 1):
        prefix = f"{n}:" if n > 1 else ""
        for name in CONFIG_FIELDS:
            if value := getattr(c, name):
                _add(found, prefix + name, sorted(value) if isinstance(value, list) else value, c.evidence_refs)
        for name, value in c.extra.items():
            _add(found, f"{prefix}extra.{name}", value, c.evidence_refs)
    failed = any(c.status in ("error", "timeout", "partial") for c in r.configs)
    return found, bool(r.configs) and not failed


def _imports(r: Report) -> tuple[Found, bool]:
    found: Found = {}
    for dll, names in r.static.get("pe", {}).get("imports", {}).items():
        for name in names:
            _add(found, f"{dll}!{name}", True, [f"blob:{r.job.sample_sha256}"])
    return found, _static(r, "pe")


def _rules(r: Report) -> tuple[Found, bool]:
    found: Found = {}
    for m in r.matches:
        if m.status == "match":
            _add(found, f"{m.engine}: {m.rule}", "試験用ルール" if m.synthetic else True, m.evidence_refs)
    unsure = any(m.status in ("unknown", "partial", "unsupported") for m in r.matches)
    replayed = r.coverage.get("replay")
    return found, not unsure and (_static(r, "yara") or bool(replayed))


def _iocs(r: Report) -> tuple[Found, bool]:
    bases: dict[str, set[str]] = {}
    refs: dict[str, list[str]] = {}
    for i in r.ioc_candidates:
        key = f"{i.type}: {i.value}"
        bases.setdefault(key, set()).add(i.basis)
        refs.setdefault(key, []).extend(i.sources)
    found: Found = {}
    for key, seen in bases.items():
        _add(found, key, sorted(seen), refs[key])
    return found, _static(r, "strings") and (r.execution is None or _observed(r))


def behavior_counts(r: Report) -> Found:
    """同じ操作の回数。PIDや時刻のように、実行のたびに変わるものは含めない。"""
    counts: dict[str, int] = {}
    refs: dict[str, list[str]] = {}
    for e in r.behavior:
        if e.category == "runner" or e.origin is Origin.direct_api:
            continue
        p = e.parameters
        where = next((str(p[k]) for k in ("path", "address", "point", "name", "key", "destination") if p.get(k)), "")
        key = " ".join(x for x in (e.category, str(p.get("operation") or e.action), where,
                                   f"[{p['value']}]" if p.get("value") else "") if x)  # fmt: skip
        if e.category == "memory":
            key = "memory keep"
        counts[key] = counts.get(key, 0) + 1
        refs.setdefault(key, []).extend([f"event:{e.event_id}", *e.evidence_refs[:1]])
    found: Found = {}
    for key, n in counts.items():
        _add(found, key, n, refs[key])
    return found


def _behavior(r: Report) -> tuple[Found, bool]:
    return behavior_counts(r), _observed(r)


def _apis(r: Report) -> tuple[Found, bool]:
    """Win32 APIごとの呼出しの回数。引数は実行ごとに変わるので比べない。"""
    found: Found = {}
    for name, rows in _by_name(r).items():
        _add(found, name, len(rows), rows[:20])
    return found, bool(r.coverage.get("api", {}).get("complete"))


def _by_name(r: Report) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for e in r.behavior:
        if e.origin is Origin.direct_api:
            out.setdefault(e.action, []).append(f"event:{e.event_id}")
    return out


def _files(r: Report) -> tuple[Found, bool]:
    found: Found = {}
    for a in r.artifacts:
        if a.kind in ("dropped", "extracted"):
            _add(found, a.name or a.kind, a.sha256, [f"blob:{a.sha256}", *a.evidence_refs])
    kept = r.coverage.get("files")
    return found, _static(r, "strings") and (r.execution is None or isinstance(kept, dict) and bool(kept["complete"]))


SECTIONS: dict[str, Callable[[Report], tuple[Found, bool]]] = {
    "config": _config, "behavior": _behavior, "apis": _apis, "rules": _rules, "iocs": _iocs, "files": _files,
    "imports": _imports, "file": _file,
}  # fmt: skip


def _warnings(reports: list[Report]) -> list[str]:
    out = []
    for name in CAPABILITIES:
        levels = {str(r.coverage.get(name, "not_executed")) for r in reports}
        if len(levels) > 1:
            out.append(f"観測能力が異なる: {name} ({', '.join(sorted(levels))})")
    if len({r.job.profile for r in reports}) > 1:
        out.append("解析方法が異なる")
    if len({r.fixture_mode for r in reports}) > 1:
        out.append("合成データと、投入された検体を比べている")
    kinds = {any(e.observed_or_inferred is Basis.synthetic for e in r.behavior) for r in reports if r.behavior}
    if len(kinds) > 1:
        out.append("再生した架空の記録と、実行中の観測を比べている")
    for name in ("backend_version", "windows_build", "guest_image_id", "observer_sha256"):
        values = {r.environment.get(name) for r in reports if r.execution}
        if len(values) > 1:
            out.append(f"実行環境が異なる: {name}")
    if any(r.job.state != "complete" for r in reports):
        out.append("途中までの結果を含む")
    return out


def _records(r: Report) -> dict[str, Any]:
    """挙動の記録がどこから来たか。実行中の観測、保存済みの記録の再生、推定を混ぜない。"""
    counts: dict[str, int] = {}
    for e in r.behavior:
        counts[str(e.observed_or_inferred)] = counts.get(str(e.observed_or_inferred), 0) + 1
    levels = {n: str(r.coverage.get(n, "not_executed")) for n in CAPABILITIES if n != "execution"}
    return {"executed": bool(r.execution), "basis": counts,
            "backends": sorted({e.backend for e in r.behavior if e.backend}),
            "unavailable": {n: v for n, v in levels.items() if v != "supported"}}  # fmt: skip


def compare(reports: list[Report]) -> dict[str, Any]:
    if not MIN_REPORTS <= len(reports) <= MAX_REPORTS:
        raise ValueError(f"比較は{MIN_REPORTS}件から{MAX_REPORTS}件まで")
    sections = []
    for name, read in SECTIONS.items():
        sides = [read(r) for r in reports]
        keys = list(dict.fromkeys(k for found, _ in sides for k in found))
        rows = []
        for key in keys:
            cells = [{"state": "present", "value": found[key][0], "evidence_refs": found[key][1]} if key in found
                     else {"state": "absent" if complete else "unobserved", "value": None, "evidence_refs": []}
                     for found, complete in sides]  # fmt: skip
            present = [c["value"] for c in cells if c["state"] == "present"]
            differs = any(v != present[0] for v in present) or any(c["state"] == "absent" for c in cells)
            unsure = any(c["state"] == "unobserved" for c in cells)
            rows.append({"key": key, "cells": cells,
                         "status": "different" if differs else "unknown" if unsure else "same"})  # fmt: skip
        rows.sort(key=lambda row: ("different", "unknown", "same").index(str(row["status"])))
        sections.append({
            "name": name, "complete": [complete for _, complete in sides], "rows": rows[:MAX_ROWS],
            "omitted": max(len(rows) - MAX_ROWS, 0),
            "counts": {s: sum(r["status"] == s for r in rows) for s in ("same", "different", "unknown")},
        })  # fmt: skip
    return {
        "schema_version": "1.0",
        "reports": [{"job_id": r.job.job_id, "name": r.job.name or r.job.fixture_id, "variant": r.job.variant,
                     "sha256": r.job.sample_sha256, "state": r.job.state, "profile": r.job.profile,
                     "created": r.job.created.isoformat(), "fixture_mode": r.fixture_mode,
                     "records": _records(r)} for r in reports],
        "warnings": _warnings(reports), "sections": sections, "verdict": "not_assessed",
    }  # fmt: skip
