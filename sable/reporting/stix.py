"""canonicalレポートからSTIX 2.1のバンドルを作る。

IOCは候補として出す。indicator（悪性の指標）にはしない。合成データには、全オブジェクトに印を付ける。
同じレポートからは同じIDになるので、二度取り込んでも重複しない。
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Any

from .. import __version__
from ..core.models import IOCCandidate, Report

SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
"""STIX 2.1が、SCOの決定的なIDのために定めた名前空間。"""
OWN_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://sable.invalid/stix")
SYNTHETIC_LABEL = "sable-synthetic"
STATEMENT = "SABLEの無害な合成データ。運用中の環境へ登録しない"
FIXED = "2027-01-01T00:00:00.000Z"
SCO_TYPES = {"url": ("url", "value"), "domain": ("domain-name", "value"), "ipv4": ("ipv4-addr", "value"),
             "mutex": ("mutex", "name")}  # fmt: skip


def is_synthetic(r: Report) -> bool:
    marks = [x.synthetic for x in r.ioc_candidates] + [x.synthetic for x in r.configs]
    marks += [x.synthetic for x in r.matches] + [x.synthetic for x in r.attack_mapping]
    return r.fixture_mode or any(marks)


def _time(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _sco(kind: str, name: str, value: Any) -> dict[str, Any]:
    key = json.dumps({name: value}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {"type": kind, "spec_version": "2.1", "id": f"{kind}--{uuid.uuid5(SCO_NAMESPACE, key)}", name: value}


def _file(r: Report) -> dict[str, Any]:
    known = r.static.get("hashes") or {}
    names = (("MD5", "md5"), ("SHA-1", "sha1"), ("SHA-256", "sha256"))
    hashes = {n: known[k] for n, k in names if known.get(k)} | {"SHA-256": r.job.sample_sha256}
    first = next(n for n, _ in names if n in hashes)  # IDには、あるもののうち最初の一つだけを使う決まり
    return _sco("file", "hashes", {first: hashes[first]}) | {"hashes": hashes, "size": r.sample["size"]}


def to_bundle(r: Report) -> dict[str, Any]:
    synthetic = is_synthetic(r)
    at = _time(r.job.updated)
    labels = ["sable-candidate", *([SYNTHETIC_LABEL] if synthetic else [])]
    objects: dict[str, dict[str, Any]] = {}

    def add(o: dict[str, Any]) -> str:
        objects.setdefault(o["id"], o)
        return str(o["id"])

    def sdo(kind: str, key: str, **values: Any) -> str:
        return add({"type": kind, "spec_version": "2.1", "id": f"{kind}--{uuid.uuid5(OWN_NAMESPACE, kind + key)}",
                    "created": at, "modified": at, "created_by_ref": author, "labels": labels, **values})  # fmt: skip

    def link(source: str, verb: str, target: str, why: str) -> None:
        sdo("relationship", f"{r.job.job_id}{source}{verb}{target}", relationship_type=verb, source_ref=source,
            target_ref=target, description=why)  # fmt: skip

    author = f"identity--{uuid.uuid5(OWN_NAMESPACE, 'identity')}"
    add({"type": "identity", "spec_version": "2.1", "id": author, "created": FIXED, "modified": FIXED, "name": "SABLE",
         "identity_class": "system"})  # fmt: skip
    sample = add(_file(r))
    values: list[tuple[str, IOCCandidate]] = []
    notes = []
    for i in r.ioc_candidates:
        if i.type in SCO_TYPES:
            kind, name = SCO_TYPES[i.type]
            values.append((add(_sco(kind, name, i.value)), i))
        else:
            notes.append(f"{i.type} ({i.basis}): {i.value}")
    found = list(dict.fromkeys(ref for ref, _ in values))
    analysis = sdo("malware-analysis", r.job.job_id, product="sable", version=__version__, result="unknown",
                   sample_ref=sample, analysis_started=_time(r.job.created), analysis_ended=at,
                   **({"analysis_sco_refs": found} if found else {}))  # fmt: skip
    families = []
    for c in r.configs:
        if c.status in ("ok", "partial") and c.family_candidate:
            families.append(sdo("malware", f"{r.job.job_id}{c.family_candidate}", name=c.family_candidate,
                                is_family=True, sample_refs=[sample],
                                description="抽出した設定の形式から付けた候補名。悪性の判定ではない"))  # fmt: skip
    for family in dict.fromkeys(families):
        link(analysis, "characterizes", family, "設定を抽出したパーサーによる候補")
        for ref, i in values:
            if i.basis != "string" and i.type in ("url", "domain", "ipv4"):
                link(family, "communicates-with", ref, f"根拠: {i.basis}")
    for a in r.attack_mapping:
        technique = sdo("attack-pattern", a.technique, name=a.technique, external_references=[
            {"source_name": "mitre-attack", "external_id": a.technique}])  # fmt: skip
        for source, verb in [(f, "uses") for f in dict.fromkeys(families)] or [(analysis, "related-to")]:
            link(source, verb, technique, f"ルール {a.source_rule}: {a.condition}"[:4000])
    limits = [f"{k}: {v}" for k, v in sorted(r.coverage.items()) if isinstance(v, str)]
    sdo("note", r.job.job_id, abstract="SABLEの観測範囲", object_refs=[analysis],
        content="\n".join(["判定はしていない。", *limits, *notes])[:20000])  # fmt: skip
    title = f"SABLE {'[合成データ] ' if synthetic else ''}{r.job.name or r.job.fixture_id} {r.job.sample_sha256[:16]}"
    sdo("report", r.job.job_id, name=title, published=at, object_refs=list(objects))
    if synthetic:
        mark = f"marking-definition--{uuid.uuid5(OWN_NAMESPACE, 'synthetic')}"
        for o in objects.values():
            o["object_marking_refs"] = [mark]
        add({"type": "marking-definition", "spec_version": "2.1", "id": mark, "created": FIXED,
             "created_by_ref": author, "definition_type": "statement",
             "definition": {"statement": STATEMENT}})  # fmt: skip
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(OWN_NAMESPACE, 'bundle' + r.job.job_id)}",
            "objects": list(objects.values())}  # fmt: skip
