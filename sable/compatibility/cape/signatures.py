"""CAPE風の挙動シグネチャ評価。

直接観測（または合成であると明示された再生）だけを根拠にし、NTイベントからWin32 APIを作り出さない。
依存するイベント種別が取れていなければ「該当なし」ではなく unknown とする。
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from ...core.models import AttackMapping, Basis, Event, RuleMatch

Kind = Literal["direct_api", "direct_nt", "runner"]


@dataclass
class Context:
    events: list[Event]
    available: set[str]
    """取得できたと分かっているイベント種別。"""
    incomplete: bool
    hits: list[Event] = field(default_factory=list)

    def check(self, kind: Kind, action: str, **arguments: str) -> bool:
        """CAPEの check_api / check_argument_call に相当。引数が観測されていなければ一致しない。"""
        found = False
        for e in self.events:
            if represents(e) != kind or e.action != action:
                continue
            values = {k: e.parameters.get(k) for k in arguments}
            if all(isinstance(values[k], str) and re.fullmatch(p, str(values[k])) for k, p in arguments.items()):
                self.hits.append(e)
                found = True
        return found


def represents(e: Event) -> str:
    """再生イベントは、宣言された種別を見る。結果には必ず合成の印が付く。"""
    return str(e.parameters.get("represents")) if e.observed_or_inferred is Basis.synthetic else e.origin.value


@dataclass(frozen=True)
class Signature:
    name: str
    description: str
    needs: frozenset[Kind]
    ttps: tuple[str, ...]
    run: Callable[[Context], bool]
    calls: frozenset[str] = frozenset()
    """根拠にする呼出しの名前。実測で記録の対象外なら unknown とする。"""


# 移植可能と確認したルールだけを登録する。今はfixture専用の契約確認用のみ。
ALLOWLIST: tuple[Signature, ...] = (
    Signature(
        "fixture_marker_mutex", "架空のmutexを作成", frozenset({"direct_api"}), ("T1480.002",),
        lambda c: c.check("direct_api", "CreateMutexW", name=r"FIXTURE_MARKER_MUTEX"),
    ),
    Signature(
        "fixture_directory_listing", "fixture領域のディレクトリを列挙", frozenset({"direct_nt"}), ("T1083",),
        lambda c: c.check("direct_nt", "NtQueryDirectoryFile", path=r"C:\\fixture_scope"),
        frozenset({"NtQueryDirectoryFile"}),
    ),
    Signature(
        "fixture_absent_marker", "陰性対照。fixtureは作らないmutex", frozenset({"direct_api"}), (),
        lambda c: c.check("direct_api", "CreateMutexW", name=r"FIXTURE_ABSENT_MUTEX"),
    ),
    Signature(
        "fixture_registry_marker", "fixture専用のキーに値を設定", frozenset({"direct_nt"}), ("T1112",),
        lambda c: c.check("direct_nt", "NtSetValueKey", path=r".*\\Software\\SableFixture", value=r"Marker"),
        frozenset({"NtSetValueKey"}),
    ),
    Signature(
        "fixture_marker_deleted", "fixtureが自分で作ったファイルを削除", frozenset({"direct_nt"}), ("T1070.004",),
        lambda c: c.check("direct_nt", "NtSetInformationFile", path=r".*\\fixture_scope\\marker\.txt",
                          operation=r"delete"),
        frozenset({"NtSetInformationFile"}),
    ),
)  # fmt: skip


def evaluate(
    events: list[Event], available: set[str], incomplete: bool, recorded: frozenset[str] | None = None
) -> tuple[list[RuleMatch], list[AttackMapping]]:
    matches, attack = [], []
    for s in ALLOWLIST:
        context = Context(events, available, incomplete)
        lacking = sorted(s.needs - available) + sorted(s.calls - recorded if recorded is not None else ())
        if lacking:
            matches.append(RuleMatch(engine="signature", rule=s.name, status="unknown", description=s.description,
                                     reason="取得できていないイベント: " + ", ".join(lacking)))  # fmt: skip
            continue
        if not s.run(context):
            status: Literal["partial", "no_match"] = "partial" if incomplete else "no_match"
            reason = "記録に欠落があり、該当なしと断定できない" if incomplete else ""
            matches.append(RuleMatch(engine="signature", rule=s.name, status=status, description=s.description,
                                     reason=reason))  # fmt: skip
            continue
        refs = [f"event:{e.event_id}" for e in context.hits[:32]]
        synthetic = any(e.observed_or_inferred is Basis.synthetic for e in context.hits)
        matches.append(RuleMatch(engine="signature", rule=s.name, description=s.description, evidence_refs=refs,
                                 attack=list(s.ttps), synthetic=synthetic))  # fmt: skip
        for t in s.ttps:
            attack.append(AttackMapping(technique=t, source_rule=s.name, evidence_refs=refs, synthetic=synthetic,
                                        condition="ルールの一致による候補。攻撃行動の確認ではない"))  # fmt: skip
    return matches, attack
