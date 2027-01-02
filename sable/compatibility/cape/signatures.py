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
from ...processing import behavior

Kind = Literal["direct_api", "direct_nt", "runner", "memory"]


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


MANY_FILES = 20


def _text(e: Event, key: str) -> str:
    return str(e.parameters.get(key, "")).removeprefix("\\??\\").lower()


def _done(c: Context, *operations: str, category: str = "file") -> list[Event]:
    """成功した操作だけ。"""
    return [e for e in c.events if e.category == category and represents(e) == "direct_nt" and e.outcome == "success"
            and e.parameters.get("operation") in operations]  # fmt: skip


def _hit(c: Context, found: list[Event]) -> bool:
    c.hits += found
    return bool(found)


def _sets(path: str, value: str) -> Callable[[Context], bool]:
    """レジストリの値の設定。pathはキーの末尾、valueは値の名前。"""

    def run(c: Context) -> bool:
        found = _done(c, "set_value", category="registry")
        return _hit(
            c, [e for e in found if re.search(path, _text(e, "path")) and re.fullmatch(value, _text(e, "value"))]
        )

    return run


def _writes(path: str) -> Callable[[Context], bool]:
    def run(c: Context) -> bool:
        found = _done(c, "write", "rename")
        return _hit(
            c, [e for e in found if re.search(path, _text(e, "target" if "target" in e.parameters else "path"))]
        )

    return run


def _starts(names: str) -> Callable[[Context], bool]:
    return lambda c: _hit(c, [e for e in _done(c, "create", category="process")
                              if re.fullmatch(names, _text(e, "path").rsplit("\\", 1)[-1])])  # fmt: skip


def _deletes_itself(c: Context) -> bool:
    images = {_text(e, "path") for e in c.events if e.action == "process_start"} | {"\\??\\c:\\sable\\sample.dll"}
    return _hit(c, [e for e in _done(c, "delete") if _text(e, "path") in images])


def _runs_what_it_wrote(c: Context) -> bool:
    written: dict[str, Event] = {}
    found: list[Event] = []
    for e in sorted(c.events, key=lambda e: e.monotonic_ns or 0):
        if e in _done(Context([e], c.available, c.incomplete), "write"):
            written.setdefault(_text(e, "path"), e)
        elif e.category == "process" and e.parameters.get("operation") == "create" and e.outcome == "success":
            if source := written.get(_text(e, "path")):
                found += [source, e]
    return _hit(c, found)


def _changes_many_files(c: Context) -> bool:
    """自分で作ったものを除き、多数のファイルの名前を変えるか消す。"""
    own = {_text(e, "path") for e in _done(c, "create")}
    found = {_text(e, "path"): e for e in _done(c, "rename", "delete") if _text(e, "path") not in own}
    return len(found) >= MANY_FILES and _hit(c, list(found.values()))


def _makes_code(c: Context) -> bool:
    found = [e for e in c.events if e.category == "memory" and not e.parameters.get("image")]
    return _hit(c, [e for e in found if e.parameters.get("when") in ("made_executable", "freed")])


def _injects(c: Context, hollow: bool) -> bool:
    """内容を置いた先で動かそうとしたもの。動かす操作は、実行部品が対応せず失敗しても、試みとして数える。"""
    children = {e.parameters.get("child") for e in c.events if e.parameters.get("operation") == "create"}
    put = {
        e.parameters.get("process"): e
        for e in c.events
        if e.parameters.get("operation") in behavior.PUTS and e.outcome == "success"
        and int(str(e.parameters.get("size", 64))) >= 64
    }  # fmt: skip
    found = []
    for e in c.events:
        where = e.parameters.get("process")
        operation = e.parameters.get("operation")
        if (
            operation in behavior.RUNS
            and where in put
            and hollow == (operation == "set_context_in_process" and where in children)
        ):
            found += [put[where], e]
    return _hit(c, found)


INJECTION = tuple(c for c, (_, o) in behavior.CALLS.items() if o in behavior.PUTS | behavior.RUNS)


def _nt(name: str, description: str, ttps: tuple[str, ...], run: Callable[[Context], bool], *calls: str) -> Signature:
    return Signature(name, description, frozenset({"direct_nt"}), ttps, run, frozenset(calls))


# 投入された検体向け。CAPEの分類を参考に、記録している呼出しだけを根拠にして新しく書いたもの。悪性の判定ではない。
BEHAVIOR: tuple[Signature, ...] = (
    _nt("persistence_autorun", "ログオン時に自動で起動する設定を書き込んだ", ("T1547.001",),
        _sets(r"\\currentversion\\(run|runonce|runservices|policies\\explorer\\run)$", r".*"), "NtSetValueKey"),
    _nt("persistence_winlogon", "ログオン処理が起動するプログラムを変えた", ("T1547.004",),
        _sets(r"\\windows nt\\currentversion\\winlogon$", r"shell|userinit|taskman"), "NtSetValueKey"),
    _nt("persistence_service", "サービスが起動するプログラムを設定した", ("T1543.003",),
        _sets(r"\\services\\[^\\]+(\\parameters)?$", r"imagepath|servicedll"), "NtSetValueKey"),
    _nt("persistence_startup_folder", "スタートアップフォルダーに書き込んだ", ("T1547.001",),
        _writes(r"\\start menu\\programs\\startup\\[^\\]+$"), "NtWriteFile"),
    _nt("persistence_logon_script", "ログオン時に動くスクリプトを設定した", ("T1037.001",),
        _sets(r"\\environment$", r"userinitmprlogonscript"), "NtSetValueKey"),
    _nt("persistence_active_setup", "ユーザーごとの初期設定として起動する命令を書き込んだ", ("T1547.014",),
        _sets(r"\\active setup\\installed components\\[^\\]+$", r"stubpath"), "NtSetValueKey"),
    _nt("persistence_ifeo", "別のプログラムが起動・終了する時に動くものを設定した", ("T1546.012",),
        _sets(r"\\currentversion\\(image file execution options|silentprocessexit)\\[^\\]+$",
              r"debugger|monitorprocess"), "NtSetValueKey"),
    _nt("persistence_appinit", "画面を使うプログラムが読み込むDLLを設定した", ("T1546.010",),
        _sets(r"\\windows nt\\currentversion\\windows$", r"appinit_dlls"), "NtSetValueKey"),
    _nt("persistence_com", "COMの部品として呼ばれるプログラムを設定した", ("T1546.015",),
        _sets(r"\\clsid\\[^\\]+\\(inprocserver32|localserver32)$", r""), "NtSetValueKey"),
    _nt("persistence_lsa", "認証の処理が読み込むDLLを設定した", ("T1547.002", "T1547.005"),
        _sets(r"\\control\\lsa$", r"(authentication|security|notification) packages"), "NtSetValueKey"),
    _nt("persistence_scheduled_task", "タスクスケジューラの登録ファイルを書き込んだ", ("T1053.005",),
        _writes(r"\\windows\\(system32|syswow64)\\tasks\\.+$"), "NtWriteFile"),
    _nt("disables_defender", "Windows Defenderを無効にする設定を書き込んだ", ("T1562.001",),
        _sets(r"\\windows defender(\\.*)?$", r"disable.*"), "NtSetValueKey"),
    _nt("modifies_hosts_file", "名前解決に使うhostsファイルを書き換えた", ("T1565.001",),
        _writes(r"\\system32\\drivers\\etc\\hosts$"), "NtWriteFile"),
    _nt("deletes_itself", "自分の実行ファイルを消した", ("T1070.004",), _deletes_itself, "NtSetInformationFile"),
    _nt("runs_what_it_wrote", "書き込んだファイルをプログラムとして起動した", (), _runs_what_it_wrote,
        "NtWriteFile", "NtCreateUserProcess"),
    _nt("runs_command_interpreter", "コマンドやスクリプトの実行環境を起動した", ("T1059",),
        _starts(r"(cmd|powershell|pwsh|wscript|cscript)\.exe"), "NtCreateUserProcess"),
    _nt("runs_proxy_binary", "ほかのコードを代わりに実行できるWindows付属の道具を起動した", ("T1218",),
        _starts(r"(mshta|rundll32|regsvr32|msiexec|installutil|regasm|regsvcs|msbuild)\.exe"), "NtCreateUserProcess"),
    _nt("changes_many_files", f"元からあった{MANY_FILES}件以上のファイルの名前を変えるか消した", ("T1486",),
        _changes_many_files, "NtSetInformationFile"),
    _nt("injects_code", "ほかのプロセスに内容を置き、そこで動かそうとした", ("T1055",),
        lambda c: _injects(c, False), *INJECTION),
    _nt("replaces_child_program", "起動した子プロセスに内容を置き、動き始める場所を変えた", ("T1055.012",),
        lambda c: _injects(c, True), *INJECTION),
    Signature("makes_written_memory_executable", "書き込んだ内容を実行可能に変えた。展開したコードの可能性がある",
              frozenset({"memory"}), ("T1027.002",), _makes_code),
)  # fmt: skip

# 契約の確認に使う、fixture専用のルール。
FIXTURE: tuple[Signature, ...] = (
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

ALLOWLIST = BEHAVIOR + FIXTURE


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
