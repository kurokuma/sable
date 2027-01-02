"""canonicalレポートからCAPEに近い形を作る。部分互換であり、ない情報は補わない。"""

from __future__ import annotations

from typing import Any

from ... import __version__
from ...core.models import Basis, Report
from .signatures import represents

# 形を合わせる際に参照したCAPEv2のリビジョン
CAPE_REVISION = "5ded5e0dad3efa0f562be9c1de498da1e1540894"
META_FIELDS = {"return": "return", "caller": "caller",
               "sable_library": "library", "sable_from_memory": "from_memory",
               "sable_elapsed_ns": "elapsed_ns"}  # fmt: skip
META = {"represents", *META_FIELDS.values()}
CONFIG_FIELDS = ("CNCs", "campaign", "botnet", "version", "mutex", "user_agent", "build")


def convert(r: Report) -> dict[str, Any]:
    processes: dict[int, dict[str, Any]] = {}
    for e in r.behavior:
        pid = e.subject.process_id
        if pid is None:
            continue
        p = processes.setdefault(pid, {"process_id": pid, "process_name": e.subject.process_name or "",
                                       "parent_id": None, "calls": []})  # fmt: skip
        if e.subject.parent_ref is not None:
            p["parent_id"] = e.subject.parent_ref
        kind = represents(e)
        if kind not in ("direct_api", "direct_nt"):
            continue
        p["calls"].append({
            "timestamp": e.timestamp_utc.isoformat() if e.timestamp_utc else None, "thread_id": e.subject.thread_id,
            "category": e.category, "api": e.action, "status": e.outcome == "success",
            "arguments": [{"name": k, "value": v} for k, v in e.parameters.items() if k not in META],
            **{k: e.parameters[v] for k, v in META_FIELDS.items() if v in e.parameters},
            "sable_kind": kind, "sable_synthetic": e.observed_or_inferred is Basis.synthetic,
            "sable_event_id": e.event_id,
        })  # fmt: skip

    def tree(parent: int | None, seen: frozenset[int]) -> list[dict[str, Any]]:
        return [
            {"name": p["process_name"], "pid": p["process_id"], "parent_id": p["parent_id"],
             "children": tree(p["process_id"], seen | {p["process_id"]})}
            for p in processes.values()
            if p["process_id"] not in seen
            and (p["parent_id"] == parent or (parent is None and p["parent_id"] not in processes))
        ]  # fmt: skip

    configs = [
        {c.family_candidate or "unknown": {k: getattr(c, k) for k in CONFIG_FIELDS if getattr(c, k)}
         | {"_sable": {"parser": c.parser_id, "synthetic": c.synthetic, "status": c.status}}}
        for c in r.configs if c.status in ("ok", "partial")
    ]  # fmt: skip
    return {
        "sable": {"compatibility": "partial", "cape_revision": CAPE_REVISION, "fixture_mode": r.fixture_mode,
                  "coverage": r.coverage, "debugger": r.debug,
                  "limitations": ["CAPEの全フィールドは含まない", "malscoreは算出しない",
                                  "呼出しの名前は、記録した関数の名前のまま"],
                  "imports": r.imports},
        "info": {"id": r.job.job_id, "version": f"sable {__version__}", "started": r.job.created.isoformat(),
                 "ended": r.job.updated.isoformat(), "category": "file", "package": r.job.profile},
        "target": {"category": "file", "file": {"name": r.job.name or r.job.fixture_id, **r.static.get("hashes", {}),
                                                "sha256": r.job.sample_sha256}},
        "static": {"pe": r.static.get("pe", {})},
        "behavior": {"processes": list(processes.values()), "processtree": tree(None, frozenset())},
        "network": {"events": r.network, "dns": [m for f in r.network for m in f["dns"]],
                    "http": [h for f in r.network for h in f["http"]],
                    "tls": [f["tls"] for f in r.network if f["tls"]]},
        "dropped": [{"sha256": a.sha256, "size": a.size, "name": [a.name]} for a in r.artifacts if a.kind == "dropped"],
        "CAPE": {"configs": configs,
                 "payloads": [{"sha256": a.sha256, "size": a.size} for a in r.artifacts if a.kind == "extracted"]},
        "signatures": [{"name": m.rule, "description": m.description, "sable_synthetic": m.synthetic,
                        "sable_engine": m.engine,
                        "data": [{"evidence": x} for x in m.evidence_refs]}
                       for m in r.matches if m.engine in ("signature", "cape") and m.status == "match"],
        "ttps": [{"signature": a.source_rule, "ttps": [a.technique], "sable_synthetic": a.synthetic}
                 for a in r.attack_mapping],
    }  # fmt: skip
