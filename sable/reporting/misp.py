"""canonicalレポートからMISPのイベントを作る。未公開、自組織限り、to_idsなしの候補として出す。"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from typing import Any

from ..core.models import Report
from .stix import OWN_NAMESPACE, is_synthetic

TYPES = {"url": ("url", "Network activity"), "domain": ("domain", "Network activity"),
         "ipv4": ("ip-dst", "Network activity"), "user_agent": ("user-agent", "Network activity"),
         "mutex": ("mutex", "Artifacts dropped")}  # fmt: skip
CONFIG_TEXT = ("family_candidate", "campaign", "botnet", "version", "build")
BASES = ("config", "observed", "replay")
"""既定で出す根拠。ファイル内の文字列だけが根拠のもの (string) は、明示したときだけ出す。"""
SYNTHETIC_TAG = 'sable:synthetic="true"'


def to_event(r: Report, bases: Collection[str] = BASES) -> dict[str, Any]:
    synthetic = is_synthetic(r)
    tags = [{"name": 'sable:status="candidate"'}, *([{"name": SYNTHETIC_TAG}] if synthetic else [])]
    found: dict[tuple[str, str], dict[str, Any]] = {}

    def add(kind: str, category: str, value: str, comment: str) -> None:
        if old := found.get((kind, value)):
            if comment not in old["comment"].split(" / "):
                old["comment"] += f" / {comment}"
            return
        found[kind, value] = {
            "uuid": str(uuid.uuid5(OWN_NAMESPACE, f"misp{r.job.job_id}{kind}{value}")), "type": kind,
            "category": category, "value": value, "to_ids": False, "distribution": "5", "sharing_group_id": "0",
            "comment": comment, "Tag": tags,
        }  # fmt: skip

    hashes = {k: v for k, v in (r.static.get("hashes") or {}).items() if k in ("md5", "sha1")}
    for k, v in (hashes | {"sha256": r.job.sample_sha256}).items():
        add(k, "Payload delivery", v, "検体")
    for i in r.ioc_candidates:
        if i.basis in bases:
            add(*TYPES[i.type], i.value, f"根拠: {i.basis}")
    if "config" in bases:
        for c in r.configs:
            if c.status in ("ok", "partial"):
                for name in CONFIG_TEXT:
                    if value := getattr(c, name):
                        add("text", "Other", f"{name}: {value}", f"設定 {c.parser_id}")
                if c.mutex:
                    add("mutex", "Artifacts dropped", c.mutex, f"設定 {c.parser_id}")
                if c.user_agent:
                    add("user-agent", "Network activity", c.user_agent, f"設定 {c.parser_id}")
    title = f"SABLE {'[合成データ] ' if synthetic else ''}{r.job.name or r.job.fixture_id} {r.job.sample_sha256[:16]}"
    return {"Event": {
        "uuid": str(uuid.uuid5(OWN_NAMESPACE, f"misp{r.job.job_id}")), "info": title,
        "date": r.job.updated.date().isoformat(), "threat_level_id": "4", "analysis": "0", "distribution": "0",
        "sharing_group_id": "0", "published": False, "Attribute": list(found.values()), "Tag": tags,
    }}  # fmt: skip
