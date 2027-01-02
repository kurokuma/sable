"""CAPEの挙動シグネチャの互換。呼出しの記録は、ここで組み立てた合成のもので、実測ではない。"""

import ast
import json
import os
from pathlib import Path

import pytest

from sable.compatibility.cape import host, results
from sable.core.models import Basis, Event, Origin, Subject
from sable.processing import pipeline
from sable.processing.cape_signatures import ALLOWED

ROOT = Path(os.environ.get("SABLE_CAPE_SIGNATURES", "/nonexistent"))
pytestmark = pytest.mark.skipif(not ROOT.is_dir(), reason="CAPEのシグネチャが入っていない")
SEEN = {"observation": {"observed_calls": [], "complete": True}, "api": {"processes": 1, "complete": True}}


def api(action, n=0, outcome="success", origin=Origin.direct_api, category="process", pid=8, **parameters):
    return Event(job_id="j", seq=0, monotonic_ns=n, origin=origin, category=category, action=action, outcome=outcome,
                 subject=Subject(process_id=pid, thread_id=12), parameters=parameters,
                 observed_or_inferred=Basis.observed, backend="sable-runtime")  # fmt: skip


START = api("process_start", origin=Origin.runner, path="\\??\\C:\\Users\\u\\a.exe")


def judged(*events, complete=True, kind="a.exe", data=b"MZ"):
    r = pipeline.Result()
    r.events, r.coverage = [START, *events], json.loads(json.dumps(SEEN))
    r.coverage["api"]["complete"] = complete
    pipeline.cape_signatures("j", kind, data, r)
    assert not r.errors, r.errors
    return r


@pytest.mark.case("SIG-01", "L0")
def test_only_listed_files_are_loaded(tmp_path):
    allowed = json.loads(ALLOWED.read_text("utf-8"))
    there = {p.relative_to(ROOT).as_posix() for p in (ROOT / "modules").rglob("*.py")}
    assert there == set(allowed["files"])
    loaded, failed = host.load(ROOT, allowed["files"])
    assert not failed and len(loaded) == allowed["signatures"]
    name = "modules/signatures/windows/x.py"
    (tmp_path / name).parent.mkdir(parents=True)
    (tmp_path / name).write_text("raise SystemExit")
    assert host.load(tmp_path, {name: "0" * 64}) == ([], [f"{name}: 許可した内容と違うか、ない"])


@pytest.mark.case("SIG-01", "L0")
def test_our_base_class_covers_what_they_use():
    """使われている基底クラスの名前が、互換の基底クラスか、シグネチャ自身にある。"""
    lacking = {}
    for name in json.loads(ALLOWED.read_text("utf-8"))["files"]:
        tree = ast.parse((ROOT / name).read_text("utf-8"))
        usable = {k for k, v in host.needs((ROOT / name).read_text("utf-8")).items() if not host.missing(*v)[0]}
        for c in [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name in usable]:
            own = {n.name for n in ast.walk(c) if isinstance(n, ast.FunctionDef)}
            called = {n.func.attr for n in ast.walk(c) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                      and isinstance(n.func.value, ast.Name) and n.func.value.id == "self"}  # fmt: skip
            if left := {a for a in called - own if not hasattr(host.Signature, a) and a not in host.OFFLINE}:
                lacking[c.name] = left
    assert not lacking


@pytest.mark.case("SIG-02", "L1")
def test_matches_point_at_the_calls():
    made = api(
        "CreateProcessW",
        5,
        CommandLine="bcdedit /set {default} recoveryenabled no",
        ApplicationName="",
        CreationFlags="0x0",
    )
    run = api("RegSetValueExW", 6, category="registry", Registry="HKEY_CURRENT_USER", Data="C:\\a.exe", Type="1",
              SubKey="", ValueName="u")  # fmt: skip
    key = "\\REGISTRY\\USER\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    nt = api("NtSetValueKey", 7, origin=Origin.direct_nt, category="registry", path=key, value="u", operation="set",
             type=1, size=4, data_hex="6100", data_text="a")  # fmt: skip
    r = judged(made, run, nt)
    by = {m.rule: m for m in r.matches}
    assert f"event:{made.event_id}" in {ref for m in by.values() for ref in m.evidence_refs}, by.keys()
    assert {"persistence_autorun", "bcdedit_command"} <= by.keys(), by.keys()
    assert all(m.engine == "cape" and m.status == "match" for m in by.values())
    cover = r.coverage["cape_signatures"]
    assert cover["match"] == len(by) and cover["match"] + cover["no_match"] + len(cover["unknown"]) > 590


@pytest.mark.case("SIG-02", "L1")
def test_nothing_is_claimed_without_a_record():
    quiet = judged()
    assert not quiet.matches
    lost = judged(complete=False).coverage["cape_signatures"]
    assert (
        lost["no_match"] == 0
        and len(lost["unknown"])
        == len(quiet.coverage["cape_signatures"]["unknown"]) + (quiet.coverage["cape_signatures"]["no_match"])
    )
    reasons = set(v.split(":")[0] for v in quiet.coverage["cape_signatures"]["unknown"].values())
    assert reasons == {"取れない項目を使う", "記録しない関数を使う", "記録しない引数を使う"}


@pytest.mark.case("SIG-02", "L1")
def test_background_processes_are_not_evidence():
    command = "bcdedit /set {default} recoveryenabled no"
    child = api("NtCreateUserProcess", 5, origin=Origin.direct_nt, background=True, command=command)
    r = judged(child)
    assert not r.matches


@pytest.mark.case("SIG-02", "L0")
def test_names_follow_cape():
    assert results.key_name("\\REGISTRY\\MACHINE\\Software\\X") == "HKEY_LOCAL_MACHINE\\Software\\X"
    assert results.key_name("\\Registry\\User\\S-1-5-21-1-2-3-1001\\Software") == "HKEY_CURRENT_USER\\Software"
    assert results.key_name("\\REGISTRY\\USER\\S-1-5-21-1-2-3-1001_Classes\\.a").endswith("Software\\Classes\\.a")
    rows = results.calls([
        api("OpenServiceW", 1, ServiceName="wuauserv", ServiceControlManager="0x1", **{"return": "0x77"}),
        api("ControlService", 2, ServiceHandle="0x77", ControlCode="1", **{"return": "0x1"}),
        api("VirtualAlloc", 3, lpAddress="0x0", dwSize="4096", Protection="0x40", library="kernel32.dll"),
    ])[8]  # fmt: skip
    args = [{a["name"]: a["value"] for a in c["arguments"]} for c in rows]
    assert args[1]["ServiceName"] == "wuauserv"
    assert rows[2]["api"] == "NtAllocateVirtualMemory" and args[2]["Protection"] == "0x00000040"
    assert "library" not in args[2]


@pytest.mark.case("SIG-02", "L0")
def test_what_windows_does_by_itself_is_left_out():
    early = api("NtQueryValueKey", 1, origin=Origin.direct_nt, category="registry", operation="query_value",
                path="\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\Nls\\CustomLocale",
                value="en-US")  # fmt: skip
    made = api("CreateProcessW", 5, CommandLine="b.exe", ApplicationName="", elapsed_ns=10)
    inner = api("NtWriteVirtualMemory", 7, origin=Origin.direct_nt, process=9, size=8, data_hex="00", address="0x1")
    later = inner.model_copy(update={"monotonic_ns": 20, "event_id": "e" * 32})
    end = api("NtTerminateProcess", 30, origin=Origin.direct_nt, operation="terminate", code=0, self=True)
    rows = results.calls([early, made, inner, later, end])[8]
    assert [c["api"] for c in rows] == ["CreateProcessInternalW", "NtWriteVirtualMemory", "NtTerminateProcess"]
    assert rows[1]["sable_event"] == "e" * 32
    assert {a["name"]: a["value"] for a in rows[2]["arguments"]}["ProcessHandle"] == "0xffffffff"
    assert [c["api"] for c in results.calls([early, end])[8]] == ["NtQueryValueKey", "NtTerminateProcess"]


@pytest.mark.case("SIG-02", "L0")
def test_starting_a_child_is_not_writing_to_it():
    def steps(size, protect=4):
        return [
            api("NtCreateUserProcess", 1, origin=Origin.direct_nt, child=9, command="b.exe", path="\\??\\C:\\b.exe"),
            api("NtAllocateVirtualMemory", 2, origin=Origin.direct_nt, operation="allocate_in_process", process=9,
                address="0x1f0000", size=4544, protect=protect),
            api("NtWriteVirtualMemory", 3, origin=Origin.direct_nt, operation="write_process", process=9,
                address="0x1f0000", size=4544, data_hex="00"),
            api("NtWriteVirtualMemory", 4, origin=Origin.direct_nt, operation="write_process", process=9,
                address="0x102d8", size=size, data_hex="00"),
            api("NtResumeThread", 5, origin=Origin.direct_nt, operation="resume_process", process=9),
            api("NtWriteVirtualMemory", 6, origin=Origin.direct_nt, operation="write_process", process=9,
                address="0x102d8", size=8, data_hex="00"),
        ]  # fmt: skip

    assert [c["api"] for c in results.calls(steps(8))[8]] == ["NtCreateUserProcess", "NtWriteVirtualMemory"]
    assert len(results.calls(steps(9))[8]) == len(results.calls(steps(8, protect=0x40))[8]) == 6


@pytest.mark.case("SIG-02", "L1")
def test_evidence_of_a_match_in_the_lists_is_the_call_itself():
    key = "\\REGISTRY\\USER\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
    first = api("SetUnhandledExceptionFilter", 5, category="system", ExceptionFilter="0x1")
    nt = api("NtSetValueKey", 7, origin=Origin.direct_nt, category="registry", path=key, value="ProxyEnable",
             operation="set_value", type=4, size=4, data_hex="00000000")  # fmt: skip
    (match,) = [m for m in judged(first, nt).matches if m.rule == "modify_proxy"]
    assert match.evidence_refs == [f"event:{nt.event_id}"]
