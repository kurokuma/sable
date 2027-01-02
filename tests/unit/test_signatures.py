"""挙動シグネチャ。記録を模したイベントで、当たる場合と、似ているが当たらない場合の両方を見る。"""

import pytest

from sable.compatibility.cape.signatures import BEHAVIOR, evaluate
from sable.core.models import Basis, Event, Origin
from sable.processing import behavior

HKU = "\\REGISTRY\\USER\\S-1-5-21\\Software\\Microsoft\\"
HKLM = "\\REGISTRY\\MACHINE\\"
C = "\\??\\C:\\"
ME = C + "sable\\sample.exe"


def event(category, operation, outcome="success", ns=5, **parameters):
    action = {"start": "process_start", "kept": "memory_kept"}.get(operation, "Nt")
    runner = operation in ("start", "kept")
    return Event(job_id="j", seq=0, monotonic_ns=ns, origin=Origin.runner if runner else Origin.direct_nt,
                 category=category, action=action, outcome=outcome, parameters={"operation": operation, **parameters},
                 observed_or_inferred=Basis.observed)  # fmt: skip


def hit(events, incomplete=False, available=("direct_nt", "runner", "memory")):
    start = event("process", "start", ns=1, path=ME)
    found, attack = evaluate([start, *events], set(available), incomplete, frozenset(behavior.CALLS))
    names = {s.name for s in BEHAVIOR}
    assert all(m.evidence_refs for m in found if m.status == "match")
    assert {a.source_rule for a in attack if a.source_rule in names} <= {m.rule for m in found if m.status == "match"}
    return {m.rule for m in found if m.status == "match" and m.rule in names}


def value(path, name, **more):
    return event("registry", "set_value", path=path, value=name, **more)


CASES = {
    "persistence_autorun": [value(HKU + "Windows\\CurrentVersion\\Run", "Updater")],
    "persistence_winlogon": [value(HKLM + "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell")],
    "persistence_service": [value(HKLM + "SYSTEM\\ControlSet001\\Services\\evil", "ImagePath")],
    "persistence_startup_folder": [
        event(
            "file",
            "write",
            path=C + "Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\a.lnk",
        )
    ],
    "persistence_logon_script": [value("\\REGISTRY\\USER\\S-1-5-21\\Environment", "UserInitMprLogonScript")],
    "persistence_active_setup": [
        value(HKLM + "SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\{1}", "StubPath")
    ],
    "persistence_ifeo": [
        value(HKLM + "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\a.exe", "Debugger")
    ],
    "persistence_appinit": [value(HKLM + "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", "AppInit_DLLs")],
    "persistence_com": [value("\\REGISTRY\\USER\\S-1-5-21_Classes\\CLSID\\{1}\\InprocServer32", "")],
    "persistence_lsa": [value(HKLM + "SYSTEM\\ControlSet001\\Control\\Lsa", "Security Packages")],
    "persistence_scheduled_task": [event("file", "write", path=C + "Windows\\System32\\Tasks\\Updater")],
    "disables_defender": [value(HKLM + "SOFTWARE\\Policies\\Microsoft\\Windows Defender", "DisableAntiSpyware")],
    "modifies_hosts_file": [event("file", "write", path=C + "Windows\\System32\\drivers\\etc\\hosts")],
    "deletes_itself": [event("file", "delete", path=ME.upper())],
    "runs_what_it_wrote": [
        event("file", "write", path=C + "Temp\\b.exe", ns=2),
        event("process", "create", path=C + "Temp\\b.exe", ns=3),
    ],
    "runs_command_interpreter": [event("process", "create", path=C + "Windows\\System32\\cmd.exe")],
    "runs_proxy_binary": [event("process", "create", path=C + "Windows\\System32\\rundll32.exe")],
    "changes_many_files": [event("file", "rename", path=f"{C}d\\{i}.doc", target="x") for i in range(20)],
    "injects_code": [
        event("process", "write_process", process=12, size=4096),
        event("process", "start_thread_in_process", "failed", process=12),
    ],
    "replaces_child_program": [
        event("process", "create", path=C + "Windows\\System32\\svchost.exe", child=12),
        event("process", "map_into_process", process=12),
        event("process", "set_context_in_process", process=12),
    ],
    "makes_written_memory_executable": [event("memory", "kept", when="made_executable", image=False)],
}


@pytest.mark.case("UNP-04", "L1")
@pytest.mark.parametrize("name", CASES)
def test_each_rule_matches_only_its_own_behavior(name):
    assert hit(CASES[name]) == {name}


@pytest.mark.case("UNP-04", "L1")
def test_every_rule_has_a_case():
    assert {s.name for s in BEHAVIOR} == set(CASES)


@pytest.mark.case("UNP-04", "L1")
def test_similar_but_ordinary_behavior_does_not_match():
    assert not hit([
        value(HKU + "Windows\\CurrentVersion\\Run", "Updater", outcome="denied"),
        value(HKU + "Windows\\CurrentVersion\\RunMRU", "a"),
        value(HKLM + "SYSTEM\\ControlSet001\\Services\\x", "Start"),
        value(HKLM + "SOFTWARE\\Classes\\CLSID\\{1}\\InprocServer32", "ThreadingModel"),
        value(HKLM + "SOFTWARE\\Windows NT\\CurrentVersion\\Image File Execution Options\\a.exe", "MaxLoaderThreads"),
        value("\\REGISTRY\\USER\\S-1-5-21\\Environment", "TEMP"),
        event("file", "read", path=C + "Windows\\System32\\drivers\\etc\\hosts"),
        event("file", "delete", path=C + "Temp\\sample.exe"),
        event("process", "create", path=C + "Temp\\b.exe", ns=2),
        event("file", "write", path=C + "Temp\\b.exe", ns=3),  # 起動より後の書込み
        event("process", "create", path=C + "Temp\\notcmd.exe"),
        *[event("file", "create", path=f"{C}t\\{i}") for i in range(30)],
        *[event("file", "delete", path=f"{C}t\\{i}") for i in range(30)],  # 自分で作ったものの後始末
        event("memory", "kept", when="exit", image=False),
    ])  # fmt: skip


@pytest.mark.case("UNP-04", "L1")
def test_what_was_not_recorded_is_unknown():
    found, _ = evaluate([], {"direct_nt", "runner"}, False, frozenset(behavior.CALLS))
    got = {m.rule: m.status for m in found}
    assert got["makes_written_memory_executable"] == "unknown" and got["persistence_autorun"] == "no_match"
    found, _ = evaluate([], {"direct_nt", "runner", "memory"}, True, frozenset(behavior.CALLS))
    assert {m.status for m in found if m.rule in CASES} == {"partial"}


@pytest.mark.case("INJ-01", "L1")
def test_starting_a_program_is_not_injection():
    """普通の起動でも、親は子に短い情報を書き、止めてあったスレッドを動かす。"""
    ordinary = [event("process", "create", path="x", child=12),
                event("process", "write_process", process=12, size=8),
                event("process", "set_context_in_process", process=12),
                event("process", "resume_process", process=12)]  # fmt: skip
    assert hit(ordinary) == set()
    put = event("process", "write_process", process=12, size=4096)
    assert hit([put]) == set()
    assert hit([put, event("process", "queue_apc_in_process", process=16)]) == set()  # 別のプロセス
    failed = event("process", "write_process", "failed", process=12, size=4096)
    assert hit([failed, event("process", "start_thread_in_process", process=12)]) == set()
