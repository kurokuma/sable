"""根拠つきの要約。LLMを使わず、同じレポートからは必ず同じ文になる。

facts() が事実に番号を振り、brief() が日本語か英語の定型文にする。番号と値は言語によらない。
"""

from __future__ import annotations

from typing import Any

from ..core.models import Report
from .compare import CONFIG_FIELDS, behavior_counts

MAX_VALUE = 200
LIMITS = {"config": 40, "rule": 30, "attack": 20, "gap": 30, "behavior": 60, "ioc": 40}


def _clip(value: Any) -> Any:
    if isinstance(value, list):
        return [_clip(v) for v in value[:10]]
    if isinstance(value, str) and len(value) > MAX_VALUE:
        return value[:MAX_VALUE] + "…"
    return value


def facts(r: Report) -> list[dict[str, Any]]:
    """事実の一覧。basis は observed（実行中の記録）、replay（保存済みの記録）、static（実行せずに読んだもの）。"""
    groups: dict[str, list[tuple[str, dict[str, Any], list[str]]]] = {k: [] for k in LIMITS}
    source = [f"blob:{r.job.sample_sha256}"]
    for c in r.configs:
        if c.status in ("ok", "partial"):
            values = {n: getattr(c, n) for n in CONFIG_FIELDS}
            for name, value in (values | {f"extra.{k}": v for k, v in c.extra.items()}).items():
                if value is not None and value != []:
                    groups["config"].append(("static", {"field": name, "value": value}, c.evidence_refs))
            if unknown := [n for n, v in values.items() if v is None or v == []]:
                groups["gap"].append(("static", {"subject": "config", "unknown_fields": unknown}, c.evidence_refs))
    lived = "observed" if r.execution else "replay"
    for m in r.matches:
        if m.status == "match":
            basis = lived if m.engine == "signature" else "static"
            groups["rule"].append((basis, {"engine": m.engine, "rule": m.rule, "description": m.description,
                                           "test_rule": m.synthetic}, m.evidence_refs))  # fmt: skip
    for a in r.attack_mapping:
        groups["attack"].append(("static", {"technique": a.technique, "rule": a.source_rule, "condition": a.condition},
                                 a.evidence_refs))  # fmt: skip
    for name, level in sorted(r.coverage.items()):
        if isinstance(level, str) and level not in ("supported", "exited", "not_executed"):
            groups["gap"].append(("static", {"subject": name, "coverage": level}, []))
    for e in r.errors:
        groups["gap"].append(("static", {"subject": e.component, "problem": e.kind, "message": e.message}, []))
    for key, (count, refs) in behavior_counts(r).items():
        groups["behavior"].append((lived, {"operation": key, "count": count}, refs))
    for i in r.ioc_candidates:
        basis = i.basis if i.basis in ("observed", "replay") else "static"
        groups["ioc"].append((basis, {"type": i.type, "value": i.value, "found_in": i.basis}, i.sources))

    x = r.execution
    ran = {"executed": bool(x)} | ({"stop_reason": x["stop_reason"], "exit_code": x["exit_code"]} if x else {})
    sample = {"sha256": r.job.sample_sha256, "size": r.sample.get("size"), "synthetic": r.fixture_mode}
    rows = [("sample", "static", sample, source), ("execution", "observed" if x else "static", ran, [])]
    for kind, limit in LIMITS.items():
        found = groups[kind]
        rows += [(kind, basis, data, refs) for basis, data, refs in found[:limit]]
        if len(found) > limit:
            rows.append(("gap", "static", {"subject": kind, "omitted": len(found) - limit}, []))
    return [{"id": f"E{n}", "kind": kind, "basis": basis, "data": {k: _clip(v) for k, v in data.items()},
             "evidence_refs": refs[:8]} for n, (kind, basis, data, refs) in enumerate(rows, 1)]  # fmt: skip


TEXT: dict[str, dict[str, str]] = {
    "ja": {
        "overview": "概要",
        "config": "抽出した設定",
        "rule": "一致したルール",
        "attack": "ATT&CKの候補",
        "behavior": "主な観測",
        "ioc": "IOCの候補",
        "gap": "分からないこと",
        "next": "追加の解析の候補",
        "synthetic": "登録済みの合成データで、現実の脅威ではない。",
        "uploaded": "利用者が投入した検体。",
        "sample": "SHA-256は{sha256}、大きさは{size}バイト。",
        "ran": "VMで実行した。終了理由は{stop_reason}、終了コードは{exit_code}。",
        "not_ran": "実行していない。",
        "config_line": "{field}: {value}",
        "rule_line": "{engine}のルール「{rule}」に一致した。",
        "test": "試験用のルール。",
        "attack_line": "{technique}。ルール「{rule}」による候補。{condition}",
        "behavior_line": "{operation}: {count}回",
        "ioc_line": "{type}: {value}（根拠: {found_in}）",
        "unknown": "設定の次の項目は抽出できなかった: {unknown_fields}",
        "coverage": "{subject}: {coverage}",
        "problem": "{subject}: {message}",
        "omitted": "{subject}のうち{omitted}件は省いた。",
        "replay": "保存済みの記録",
        "observed": "実行中の記録",
        "next_run": "実行していないため、挙動は分からない。投入した検体の実行には、機器の承認と投入時の指定が必要。",
        "next_partial": "記録が一部だけなので、ないように見える操作も起きた可能性がある。",
        "next_ioc": "IOCの候補は、良性の通信先や文字列を含みうる。ほかの記録と突き合わせて確かめる。",
        "next_config": "抽出できなかった設定の項目を、対応するパーサーの有無から確かめる。",
        "verdict": "良性・悪性の判定はしていない。",
    },
    "en": {
        "overview": "Overview",
        "config": "Extracted configuration",
        "rule": "Matched rules",
        "attack": "ATT&CK candidates",
        "behavior": "Main observations",
        "ioc": "IOC candidates",
        "gap": "What is not known",
        "next": "Possible next steps",
        "synthetic": "Registered synthetic data, not a real-world threat.",
        "uploaded": "A sample submitted by the user.",
        "sample": "SHA-256 {sha256}, {size} bytes.",
        "ran": "It was run in a VM. Stop reason: {stop_reason}; exit code: {exit_code}.",
        "not_ran": "It was not run.",
        "config_line": "{field}: {value}",
        "rule_line": 'It matched the {engine} rule "{rule}".',
        "test": "A test rule.",
        "attack_line": '{technique}. Candidate from the rule "{rule}". {condition}',
        "behavior_line": "{operation}: {count} time(s)",
        "ioc_line": "{type}: {value} (found in: {found_in})",
        "unknown": "These fields were not extracted: {unknown_fields}",
        "coverage": "{subject}: {coverage}",
        "problem": "{subject}: {message}",
        "omitted": "{omitted} of {subject} left out.",
        "replay": "stored record",
        "observed": "recorded during the run",
        "next_run": "It was not run, so its behavior is unknown. A submitted sample needs a host permit and a request.",
        "next_partial": "The record is incomplete: operations that seem absent may have happened.",
        "next_ioc": "IOC candidates may include harmless hosts and strings. Check them against other records.",
        "next_config": "Check whether a parser exists for the fields that were not extracted.",
        "verdict": "No benign/malicious verdict was made.",
    },
}


FOUND_IN = {
    "ja": {"string": "文字列", "config": "抽出した設定", "observed": "実行中の記録", "replay": "保存済みの記録"},
    "en": {
        "string": "strings",
        "config": "extracted configuration",
        "observed": "the run",
        "replay": "a stored record",
    },
}


def _shown(data: dict[str, Any]) -> dict[str, str]:
    return {k: ", ".join(map(str, v)) if isinstance(v, list) else str(v) for k, v in data.items()}


def brief(r: Report, lang: str = "ja") -> dict[str, Any]:
    w, found = TEXT[lang], facts(r)
    sections: dict[str, list[dict[str, Any]]] = {}

    def add(section: str, text: str, *ids: str) -> None:
        sections.setdefault(section, []).append({"text": text, "evidence": list(ids)})

    add("overview", w["synthetic" if r.fixture_mode else "uploaded"] + w["verdict"] if lang == "ja" else
        f"{w['synthetic' if r.fixture_mode else 'uploaded']} {w['verdict']}", "E1")  # fmt: skip
    for f in found:
        d, kind = _shown(f["data"]), f["kind"]
        if kind in ("sample", "execution"):
            name = "sample" if kind == "sample" else "ran" if f["data"]["executed"] else "not_ran"
            add("overview", w[name].format_map(d), f["id"])
        elif kind == "gap":
            name = {"unknown_fields": "unknown", "coverage": "coverage", "omitted": "omitted"}.get(
                list(d)[1], "problem"
            )
            add(kind, w[name].format_map(d), f["id"])
        else:
            if kind == "ioc":
                d["found_in"] = FOUND_IN[lang].get(d["found_in"], d["found_in"])
            text = w[f"{kind}_line"].format_map(d)
            if kind == "rule" and f["data"]["test_rule"]:
                text += ("" if lang == "ja" else " ") + w["test"]
            if kind == "behavior":
                text += f" ({w[f['basis']]})"
            add(kind, text, f["id"])
    if not r.execution:
        add("next", w["next_run"], "E2")
    lost = [f["id"] for f in found if f["kind"] == "gap" and f["data"].get("coverage") in ("partial", "error")]
    if lost:
        add("next", w["next_partial"], *lost[:8])
    if ids := [f["id"] for f in found if f["kind"] == "ioc"]:
        add("next", w["next_ioc"], *ids[:8])
    if ids := [f["id"] for f in found if "unknown_fields" in f["data"]]:
        add("next", w["next_config"], *ids[:8])
    order = ("overview", "config", "rule", "behavior", "ioc", "attack", "gap", "next")
    return {"lang": lang, "facts": found,
            "sections": [{"name": s, "title": w[s], "lines": sections[s]} for s in order if s in sections]}  # fmt: skip
