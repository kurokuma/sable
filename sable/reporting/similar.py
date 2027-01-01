"""保存済みレポートの類似度と、グループ分け。人が調べる順を決めるための目安で、同じ作者や系統だとは示さない。

点数は、比べられる項目のうち一致したものの割合。観測できなかった項目は数えない。
"""

from __future__ import annotations

from itertools import combinations
from typing import Any

from ..core.models import Report
from .compare import SECTIONS, Found

MIN_REPORTS, MAX_REPORTS, MAX_SHOWN = 2, 50, 20
MIN_ITEMS = 5
"""比べられる項目がこれより少なければ、点数を付けない。"""
WEIGHTS = {"config": 3, "behavior": 2, "iocs": 2, "files": 2, "rules": 1, "imports": 1}
VALUED = {"config", "files"}
"""値も比べる区分。ほかは、項目があるかどうかだけを比べる（回数や根拠の種類は実行条件で変わる）。"""
DEFAULT_THRESHOLD = 0.6

Side = dict[str, tuple[Found, bool]]


def _pair(a: Side, b: Side) -> dict[str, Any]:
    sections, total, weight, items = [], 0.0, 0, 0
    for name, w in WEIGHTS.items():
        (left, left_whole), (right, right_whole) = a[name], b[name]
        shared, different, unknown = [], [], 0
        for key in sorted(left.keys() | right.keys()):
            if key in left and key in right:
                if name in VALUED and left[key][0] != right[key][0]:
                    different.append(key)
                else:
                    shared.append({"key": key, "value": left[key][0] if name in VALUED else None,
                                   "evidence_refs": [left[key][1], right[key][1]]})  # fmt: skip
            elif right_whole if key in left else left_whole:
                different.append(key)
            else:
                unknown += 1
        if not (shared or different or unknown):
            continue
        known = len(shared) + len(different)
        score = len(shared) / known if known else None
        if score is not None:
            total, weight, items = total + w * score, weight + w, items + known
        sections.append({"name": name, "weight": w, "score": None if score is None else round(score, 3),
                         "counts": {"shared": len(shared), "different": len(different), "unknown": unknown},
                         "shared": shared[:MAX_SHOWN], "different": different[:MAX_SHOWN]})  # fmt: skip
    enough = items >= MIN_ITEMS
    return {"score": round(total / weight, 3) if enough else None, "compared": items,
            "reason": "" if enough else "比べられる項目が少ない", "sections": sections}  # fmt: skip


def _groups(count: int, scores: dict[tuple[int, int], float | None], threshold: float) -> list[list[int]]:
    """似た組から順にまとめる。グループの中では、どの2件もしきい値以上になる。"""
    groups = [[n] for n in range(count)]
    ranked = sorted((-s, pair) for pair, s in scores.items() if s is not None and s >= threshold)
    for _, (a, b) in ranked:
        one, two = (next(g for g in groups if x in g) for x in (a, b))
        if one is two:
            continue
        joined = [scores[min(x, y), max(x, y)] for x in one for y in two]
        if all(s is not None and s >= threshold for s in joined):
            groups.remove(two)
            one.extend(two)
    return sorted(sorted(g) for g in groups)


def similar(reports: list[Report], threshold: float = DEFAULT_THRESHOLD) -> dict[str, Any]:
    if not MIN_REPORTS <= len(reports) <= MAX_REPORTS:
        raise ValueError(f"類似度は{MIN_REPORTS}件から{MAX_REPORTS}件まで")
    if not 0 < threshold <= 1:
        raise ValueError("しきい値は0より大きく1以下")
    reports = sorted(reports, key=lambda r: r.job.job_id)  # 渡した順で結果が変わらないようにする
    if len({r.job.job_id for r in reports}) != len(reports):
        raise ValueError("同じ解析が重なっている")
    sides: list[Side] = [{name: SECTIONS[name](r) for name in WEIGHTS} for r in reports]
    pairs: list[dict[str, Any]] = []
    scores: dict[tuple[int, int], float | None] = {}
    for a, b in combinations(range(len(reports)), 2):
        found = _pair(sides[a], sides[b])
        scores[a, b] = found["score"]
        pairs.append({"job_ids": [reports[a].job.job_id, reports[b].job.job_id],
                      "same_file": reports[a].job.sample_sha256 == reports[b].job.sample_sha256} | found)  # fmt: skip
    pairs.sort(key=lambda p: (-(p["score"] if p["score"] is not None else -1), p["job_ids"]))
    return {
        "schema_version": "1.0", "method": "weighted_jaccard/complete_linkage", "weights": WEIGHTS,
        "threshold": threshold,
        "reports": [{"job_id": r.job.job_id, "name": r.job.name or r.job.fixture_id, "variant": r.job.variant,
                     "fixture_mode": r.fixture_mode} for r in reports],
        "groups": [[reports[n].job.job_id for n in g] for g in _groups(len(reports), scores, threshold)],
        "pairs": pairs, "verdict": "not_assessed",
    }  # fmt: skip
