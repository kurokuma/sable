"""観測したイベントを、CAPEのシグネチャが読む結果の形に直す。

同じ呼出しの呼び名と引数の名前だけを、CAPEの監視プログラムが使うものへ合わせる。NTの記録からWin32の呼出しを作ることも、
取れていない引数を補うこともしない。取れない項目は AVAILABLE に入れず、それを使うシグネチャは評価しない。
"""

from __future__ import annotations

import re
from typing import Any

from ...core.models import Event, Origin
from ...processing import apis, behavior

RENAMED = {
    "CreateProcessA": "CreateProcessInternalW",
    "CreateProcessW": "CreateProcessInternalW",
    "CreateProcessAsUserA": "CreateProcessInternalW",
    "CreateProcessAsUserW": "CreateProcessInternalW",
    "WinExec": "CreateProcessInternalW",
    "ShellExecuteA": "ShellExecuteExW",
    "ShellExecuteW": "ShellExecuteExW",
    "ShellExecuteExA": "ShellExecuteExW",
    "GetProcAddress": "LdrGetProcedureAddress",
    "GetModuleHandleA": "LdrGetDllHandle",
    "GetModuleHandleW": "LdrGetDllHandle",
    "LoadLibraryA": "LdrLoadDll",
    "LoadLibraryW": "LdrLoadDll",
    "LoadLibraryExA": "LdrLoadDll",
    "LoadLibraryExW": "LdrLoadDll",
    "Sleep": "NtDelayExecution",
    "SleepEx": "NtDelayExecution",
    "VirtualAlloc": "NtAllocateVirtualMemory",
    "VirtualAllocEx": "NtAllocateVirtualMemory",
    "VirtualProtect": "VirtualProtectEx",
    "VirtualFree": "NtFreeVirtualMemory",
    "CreateMutexA": "NtCreateMutant",
    "CreateMutexW": "NtCreateMutant",
    "CreateMutexExA": "NtCreateMutant",
    "CreateMutexExW": "NtCreateMutant",
    "OpenMutexA": "NtOpenMutant",
    "OpenMutexW": "NtOpenMutant",
    "CreateEventA": "NtCreateEvent",
    "CreateEventW": "NtCreateEvent",
    "OpenEventA": "NtOpenEvent",
    "OpenEventW": "NtOpenEvent",
    "MoveFileA": "MoveFileWithProgressW",
    "MoveFileW": "MoveFileWithProgressW",
    "MoveFileExA": "MoveFileWithProgressW",
    "MoveFileExW": "MoveFileWithProgressW",
    "MoveFileWithProgressA": "MoveFileWithProgressW",
    "RegOpenKeyA": "RegOpenKeyExA",
    "RegOpenKeyW": "RegOpenKeyExW",
    "RegCreateKeyA": "RegCreateKeyExA",
    "RegCreateKeyW": "RegCreateKeyExW",
    "FindFirstFileA": "FindFirstFileExW",
    "FindFirstFileW": "FindFirstFileExW",
    "RtlAddVectoredExceptionHandler": "AddVectoredExceptionHandler",
} | {
    n + "A": n + "W"
    for n in (
        "DeleteFile",
        "CreateDirectory",
        "RemoveDirectory",
        "FindFirstFileEx",
        "CopyFileEx",
        "SetFileAttributes",
        "GetFileAttributes",
        "GetVolumeInformation",
    )
}
ARGUMENTS = {
    "WinExec": {"CmdLine": "CommandLine"},
    "VirtualAlloc": {"lpAddress": "BaseAddress", "dwSize": "RegionSize"},
    "VirtualAllocEx": {"lpAddress": "BaseAddress", "dwSize": "RegionSize", "hProcess": "ProcessHandle"},
    "VirtualFree": {"lpAddress": "BaseAddress", "dwSize": "RegionSize"},
}
SELF = "0xffffffff"
EXECUTABLE = 0xF0
READS = frozenset({"open", "read", "query_value"})
OWN = {"VirtualAlloc", "VirtualProtect", "VirtualFree"}
"""自分のプロセスに対する操作。CAPEは自分を指すハンドルを添える。"""
OBSERVABLE = frozenset(RENAMED.get(n, n) for n in apis.CALLS) | (frozenset(behavior.CALLS) - behavior.NOT_SYSCALLS)
ALSO = frozenset(RENAMED) | {
    "MoveFileWithProgressTransactedW",
    "CreateProcessInternalA",
    "NtCreateProcess",
    "NtCreateProcessEx",
    "NtOpenKeyEx",
    "NtWow64WriteVirtualMemory64",
    "LdrGetDllHandleEx",
    "HttpSendRequestExA",
    "LdrGetProcedureAddressForCaller",
    "HttpSendRequestExW",
    "RtlCreateUserThread",
}
"""シグネチャが別名として並べるもの。別の名前で記録しているか、中で別の記録対象を通る。"""
ARGUMENT_NAMES = (
    apis.ARGUMENTS
    | {v for m in ARGUMENTS.values() for v in m.values()}
    | set(
        "ProcessHandle FullName ServiceName FileName HandleName FileInformationClass DesiredAccess Buffer "
        "Length ValueName Type Information ObjectAttributes Disposition ip port ImagePathName CommandLine "
        "ProcessId ProcessIdentifier BaseAddress BufferLength".split()
    )
)
AVAILABLE = frozenset(
    {
        "info/id",
        "info/package",
        "info/category",
        "target/category",
        "target/file/name",
        "target/file/size",
        "target/file/type",
        "target/file/sha256",
        "target/file/sha1",
        "target/file/md5",
        "target/file/strings",
        "target/file/yara",
        "target/file/cape_yara",
        "behavior/processes",
        "behavior/processtree",
        "behavior/summary",
        "behavior",
        "network/hosts",
        "network/domains",
        "network/dns",
        "network/http",
        "network/tcp",
        "network/udp",
        "dropped",
        "CAPE/payloads",
        "signatures",
    }
)

HEX = re.compile(r"0x[0-9a-f]{1,16}")
USER = re.compile(r"\\registry\\user\\s-1-5-21-[0-9-]+(_classes)?", re.I)
PACKAGES = {
    "EXE": "exe",
    "DLL": "dll",
    "PS1": "ps1",
    "JS": "js",
    "VBS": "vbs",
    "BAT": "batch",
    "CMD": "batch",
    "HTA": "hta",
    "WSF": "wsf",
    "JSE": "jse",
    "VBE": "vbe",
}


def key_name(path: str) -> str:
    """\\REGISTRY\\… の名前を、CAPEと同じHKEY_…の名前にする。"""
    low = path.lower()
    if m := USER.match(path):
        return ("HKEY_CURRENT_USER\\Software\\Classes" if m.group(1) else "HKEY_CURRENT_USER") + path[m.end() :]
    for old, new in (("\\registry\\machine", "HKEY_LOCAL_MACHINE"), ("\\registry\\user", "HKEY_USERS")):
        if low.startswith(old):
            return new + path[len(old) :]
    return path


def _plain(path: Any) -> str:
    return str(path).removeprefix("\\??\\")


def _from_api(e: Event, services: dict[tuple[int, str], str]) -> tuple[str, str, dict[str, str]]:
    name, pid = e.action, e.subject.process_id or 0
    args = {k: str(v) for k, v in e.parameters.items() if k not in EXTRA}
    args = {ARGUMENTS.get(name, {}).get(k, k): v for k, v in args.items()}
    if name in OWN:
        args["ProcessHandle"] = SELF
    if "Registry" in args:
        parts = [key_name(args["Registry"]), args.get("SubKey", "")]
        value = args.get("ValueName") if "ValueName" in args else args.get("Name")
        if "ValueName" in args or name.startswith("RegEnum"):
            parts.append(value or "(Default)")
        args["Registry"] = parts[0]
        args["FullName"] = "\\".join(p for p in parts if p)
    if name.startswith(("OpenService", "CreateService")) and e.outcome == "success":
        services[pid, str(e.parameters.get("return"))] = args.get("ServiceName", "")
    elif "ServiceHandle" in args and (service := services.get((pid, args["ServiceHandle"]))):
        args["ServiceName"] = service
    return RENAMED.get(name, name), apis.CALLS.get(name, ("", "misc"))[1], args


def _from_nt(e: Event) -> tuple[str, str, dict[str, str]]:
    p, name, path = e.parameters, e.action, _plain(e.parameters.get("path", ""))
    args: dict[str, str] = {}
    data = apis.printable(bytes.fromhex(str(p["data_hex"]))) if "data_hex" in p else None
    if "access" in p:
        args["DesiredAccess"] = hex(int(p["access"] or 0))
    if e.category == "file":
        if name in ("NtReadFile", "NtWriteFile", "NtSetInformationFile"):
            args["HandleName"] = path
        else:
            args["FileName"] = path
        if "target" in p:
            args |= {"FileName": _plain(p["target"]), "FileInformationClass": "10"}
        elif p.get("operation") == "delete" and name == "NtSetInformationFile":
            args["FileInformationClass"] = "13"
        if data is not None:
            args["Buffer"] = data
        if "size" in p:
            args["Length"] = str(p["size"])
        return name, "filesystem", args
    if e.category == "registry":
        full = key_name(path)
        if "value" in p:
            args |= {"ValueName": str(p["value"]), "FullName": f"{full}\\{p['value'] or '(Default)'}"}
            if "type" in p:
                args["Type"] = str(p["type"])
            if data is not None:
                args["Buffer" if name == "NtSetValueKey" else "Information"] = str(p.get("data_text") or data)
        else:
            args |= {"ObjectAttributes": full, "FullName": full}
            if p.get("operation") == "create":
                args["Disposition"] = "1"
        return name, "registry", args
    if e.category == "network":
        host, _, port = str(p.get("address", "")).rpartition(":")
        if host:
            args |= {"ip": host.strip("[]"), "port": port}
        return name, "network", args
    if name == "NtCreateUserProcess":
        args |= {"ImagePathName": path, "CommandLine": str(p.get("command", ""))}
        if "child" in p:
            args["ProcessId"] = str(p["child"])
    elif name == "NtTerminateProcess" and p.get("self"):
        args["ProcessHandle"] = SELF
    elif "process" in p:
        args["ProcessIdentifier" if name == "NtOpenProcess" else "ProcessId"] = str(p["process"])
        if "address" in p:
            args["BaseAddress"] = str(p["address"])
        if data is not None:
            args |= {"Buffer": data, "BufferLength": str(p.get("size", ""))}
    thread = (
        name in ("NtCreateThreadEx", "NtSetContextThread", "NtSetInformationThread", "NtResumeThread") or "Apc" in name
    )
    return name, "threading" if thread else "process", args


EXTRA = frozenset({"library", "caller", "from_memory", "return", "elapsed_ns", "represents", "background"})


def _launch(made: Event, events: list[Event]) -> set[str]:
    """引数の領域を確保して書き、その番地を8バイトまでで知らせ、再開する、という決まった手順。違う操作が混じれば空。"""
    child, thread, start = made.parameters["child"], made.subject.thread_id, made.monotonic_ns or 0
    steps = [
        e
        for e in events
        if e.parameters.get("process") == child and e.subject.thread_id == thread and (e.monotonic_ns or 0) >= start
        and e.origin is Origin.direct_nt and e.action != "NtOpenProcess"
    ]  # fmt: skip
    steps.sort(key=lambda e: e.monotonic_ns or 0)
    places, out = set(), set()
    for e in steps:
        p = e.parameters
        out.add(e.event_id)
        if e.action == "NtResumeThread":
            return out
        if p.get("operation") == "allocate_in_process" and not int(p.get("protect") or 0) & EXECUTABLE:
            places.add(p.get("address"))
        elif p.get("operation") != "write_process" or (p.get("address") not in places and int(p.get("size") or 0) > 8):
            break
    return set()


def _by_windows(events: list[Event]) -> set[str]:
    """プログラムではなくWindowsの都合で起きたもの。CAPEの監視プログラムが記録しない範囲に合わせて除く。

    プログラムの最初の呼出しより前の、ファイルとレジストリの読取り（読み込みの準備）と、
    プロセスの作成に伴って子へ行う、引数の書込みと再開。
    """
    first: dict[int | None, int] = {}
    spans: dict[tuple[int | None, int | None], list[tuple[int, int]]] = {}
    for e in events:
        if e.origin is not Origin.direct_api:
            continue
        who, at = e.subject.process_id, e.monotonic_ns or 0
        first[who] = min(first.get(who, at), at)
        if RENAMED.get(e.action) == "CreateProcessInternalW" and "elapsed_ns" in e.parameters:
            spans.setdefault((who, e.subject.thread_id), []).append((at, at + int(e.parameters["elapsed_ns"] or 0)))
    out = set()
    for e in events:
        if e.origin is not Origin.direct_nt:
            continue
        who, at = e.subject.process_id, e.monotonic_ns or 0
        reads = e.category in ("file", "registry") and e.parameters.get("operation") in READS
        if e.action == "NtCreateUserProcess" and "child" in e.parameters:
            out |= _launch(e, events)
        inside = any(a <= at <= b for a, b in spans.get((who, e.subject.thread_id), []))
        if (reads and at < first.get(who, 0)) or (inside and "process" in e.parameters):
            out.add(e.event_id)
    return out


def _value(name: str, value: str) -> str:
    return f"0x{int(value, 16):08x}" if name not in ("Buffer", "Data") and HEX.fullmatch(value) else value


def calls(events: list[Event]) -> dict[int, list[dict[str, Any]]]:
    out: dict[int, list[dict[str, Any]]] = {}
    services: dict[tuple[int, str], str] = {}
    by_windows = _by_windows(events)
    for e in sorted(events, key=lambda e: e.monotonic_ns or 0):
        if e.origin not in (Origin.direct_api, Origin.direct_nt) or e.parameters.get("background"):
            continue
        if e.event_id in by_windows:
            continue
        name, category, args = _from_api(e, services) if e.origin is Origin.direct_api else _from_nt(e)
        rows = out.setdefault(e.subject.process_id or 0, [])
        back = e.parameters.get("return") if e.origin is Origin.direct_api else e.parameters.get("status")
        rows.append(
            {
                "id": len(rows),
                "timestamp": e.timestamp_utc.strftime("%Y-%m-%d %H:%M:%S,%f")[:-3] if e.timestamp_utc else "",
                "thread_id": str(e.subject.thread_id or 0),
                "caller": str(e.parameters.get("caller", "0x00000000")),
                "parentcaller": "0x00000000",
                "category": category,
                "api": name,
                "status": e.outcome == "success" or (e.outcome == "unobserved" and back is None),
                "return": _value("", str(back)) if back is not None else "0x00000000",
                "repeated": 0,
                "arguments": [
                    {
                        "name": k,
                        "value": (v := _value(k, text)),
                        "raw_value": str(e.parameters["data_hex"])
                        if k == "Buffer" and "data_hex" in e.parameters
                        else int(v)
                        if v.isdecimal()
                        else v,
                    }
                    for k, text in args.items()
                ],
                "sable_event": e.event_id,
            }
        )
    return out


def summary(processes: list[dict[str, Any]]) -> dict[str, list[str]]:
    names = (
        "files",
        "read_files",
        "write_files",
        "delete_files",
        "keys",
        "read_keys",
        "write_keys",
        "delete_keys",
        "executed_commands",
        "resolved_apis",
        "mutexes",
        "created_services",
        "started_services",
    )
    found: dict[str, dict[str, None]] = {n: {} for n in names}

    def add(value: str | None, *where: str) -> None:
        for w in where if value else ():
            found[w].setdefault(str(value), None)

    for c in (c for p in processes for c in p["calls"]):
        a = {x["name"]: x["value"] for x in c["arguments"]}
        api, path = c["api"], a.get("FileName") or a.get("HandleName")
        if not c["status"]:
            if api in ("CreateProcessInternalW", "ShellExecuteExW", "NtCreateUserProcess"):
                add(
                    a.get("CommandLine") or " ".join(x for x in (a.get("FilePath"), a.get("Parameters")) if x),
                    "executed_commands",
                )
            if c["category"] == "filesystem" and api.startswith(
                ("NtCreateFile", "NtOpenFile", "FindFirst", "GetFileAttr")
            ):
                add(path, "files")
            if c["category"] == "registry":
                add(a.get("FullName"), "keys")
            continue
        if api.startswith(("NtCreateFile", "NtOpenFile", "FindFirst", "GetFileAttr", "CreateFile")):
            add(path, "files")
        elif api in ("NtReadFile", "ReadFile"):
            add(a.get("HandleName"), "files", "read_files")
        elif api in ("NtWriteFile", "WriteFile"):
            add(a.get("HandleName"), "files", "write_files")
        elif api.startswith(("DeleteFile", "NtDeleteFile")) or (
            api == "NtSetInformationFile" and a.get("FileInformationClass") == "13"
        ):
            add(path, "files", "delete_files")
        elif api.startswith("RemoveDirectory"):
            add(a.get("DirectoryName"), "files", "delete_files")
        elif api.startswith(("CopyFile", "MoveFile")) or (
            api == "NtSetInformationFile" and a.get("FileInformationClass") == "10"
        ):
            add(
                a.get("ExistingFileName") or a.get("HandleName"),
                "files",
                "read_files" if api.startswith("Copy") else "delete_files",
            )
            add(a.get("NewFileName") or a.get("FileName"), "files", "write_files")
        elif api.startswith(("RegQueryValue", "RegGetValue", "NtQueryValueKey")):
            add(a.get("FullName"), "keys", "read_keys")
        elif api.startswith(("RegSetValue", "RegSetKeyValue", "NtSetValueKey")):
            add(a.get("FullName"), "keys", "write_keys")
        elif api.startswith(("RegDelete", "NtDeleteValueKey", "NtDeleteKey")):
            add(a.get("FullName"), "keys", "delete_keys")
        elif c["category"] == "registry":
            add(a.get("FullName"), "keys", *(["write_keys"] if a.get("Disposition") == "1" else []))
        elif api in ("CreateProcessInternalW", "ShellExecuteExW", "NtCreateUserProcess") or api.startswith(
            "CreateProcessWith"
        ):
            command = a.get("CommandLine") or a.get("ApplicationName")
            add(command or " ".join(x for x in (a.get("FilePath"), a.get("Parameters")) if x), "executed_commands")
        elif api in ("system", "_wsystem"):
            add(a.get("Command"), "executed_commands")
        elif api in ("NtCreateMutant", "NtOpenMutant"):
            add(a.get("MutexName"), "mutexes")
        elif api.startswith("CreateService"):
            add(a.get("ServiceName"), "created_services")
        elif api.startswith("StartService"):
            add(a.get("ServiceName"), "started_services")
        elif api == "LdrGetProcedureAddress" and a.get("ModuleName") and a.get("FunctionName"):
            add(f"{a['ModuleName'].lower()}.{a['FunctionName']}", "resolved_apis")
    return {k: list(v) for k, v in found.items()}


def network(flows: list[dict[str, Any]]) -> dict[str, Any]:
    flows = [f for f in flows if not f.get("background")]
    dns: dict[tuple[str, str], dict[str, Any]] = {}
    for m in (m for f in flows for m in f["dns"]):
        for q in m["questions"]:
            row = dns.setdefault((q["name"], q["type"]), {"request": q["name"], "type": q["type"], "answers": []})
            row["answers"] += [
                {"type": a["type"], "data": a["value"]}
                for a in m["answers"]
                if a["value"] and {"type": a["type"], "data": a["value"]} not in row["answers"]
            ]
    names = {a["data"]: r["request"] for r in dns.values() for a in r["answers"]}
    hosts = dict.fromkeys(f["destination"] for f in flows if f["protocol"] in ("tcp", "udp") and not f["dns"])
    rows = [
        {
            "src": f["source"],
            "sport": f["source_port"],
            "dst": f["destination"],
            "dport": f["destination_port"],
            "protocol": f["protocol"],
        }
        for f in flows
    ]
    http = []
    for f in flows:
        for h in f["http"]:
            host, scheme = h["host"] or f["destination"], "https" if f["tls"] else "http"
            http.append(
                {
                    "count": 1,
                    "host": host,
                    "dst": f["destination"],
                    "port": f["destination_port"],
                    "dport": f["destination_port"],
                    "uri": f"{scheme}://{host}{h['uri']}",
                    "path": h["uri"],
                    "method": h["method"],
                    "user-agent": h["user_agent"] or "",
                    "body": "",
                    "data": "",
                    "version": "1.1",
                }
            )
    return {
        "hosts": [{"ip": h, "hostname": names.get(h, ""), "country_name": "unknown", "inaddrarpa": ""} for h in hosts],
        "domains": [{"domain": r["request"], "ip": next((a["data"] for a in r["answers"]), "")} for r in dns.values()],
        "dns": list(dns.values()),
        "http": http,
        "tcp": [r for r in rows if r["protocol"] == "tcp"],
        "udp": [r for r in rows if r["protocol"] == "udp"],
    }


def build(
    events: list[Event],
    flows: list[dict[str, Any]],
    target: dict[str, Any],
    file_type: str,
    job_id: str,
    payloads: list[dict[str, Any]],
    dropped: list[dict[str, Any]],
) -> dict[str, Any]:
    by_process = calls(events)
    starts = {
        e.subject.process_id: e
        for e in reversed(events)
        if e.action == "process_start" and not e.parameters.get("background")
    }
    commands = {
        e.parameters.get("child"): e.parameters.get("command") for e in events if e.action == "NtCreateUserProcess"
    }
    processes: list[dict[str, Any]] = []
    for pid in sorted(
        {*by_process, *(p for p in starts if p is not None)},
        key=lambda p: starts[p].monotonic_ns or 0 if p in starts else 0,
    ):
        e = starts.get(pid)
        path = _plain(e.parameters.get("path", "")) if e else ""
        processes.append(
            {
                "process_id": pid,
                "process_name": path.rsplit("\\", 1)[-1],
                "parent_id": (e and e.subject.parent_ref) or 0,
                "module_path": path,
                "first_seen": e.timestamp_utc.strftime("%Y-%m-%d %H:%M:%S,%f")[:-3] if e and e.timestamp_utc else "",
                "calls": by_process.get(pid, []),
                "threads": sorted({c["thread_id"] for c in by_process.get(pid, [])}),
                "environ": {"CommandLine": str(commands.get(pid) or path), "MainExeBase": ""},
            }
        )

    def tree(parent: int) -> list[dict[str, Any]]:
        return [
            {
                "name": p["process_name"],
                "pid": p["process_id"],
                "parent_id": p["parent_id"],
                "module_path": p["module_path"],
                "threads": p["threads"],
                "environ": p["environ"],
                "children": tree(p["process_id"]),
            }
            for p in processes
            if p["parent_id"] == parent and p["process_id"] != parent
        ]

    return {
        "info": {
            "id": job_id,
            "package": PACKAGES.get(file_type.upper().split(" ")[0], ""),
            "category": "file",
            "started": "",
        },
        "target": {"category": "file", "file": target},
        "behavior": {"processes": processes, "processtree": tree(0), "summary": summary(processes)},
        "network": network(flows),
        "CAPE": {"payloads": payloads, "configs": []},
        "dropped": dropped,
        "signatures": [],
        "statistics": {"signatures": {}},
    }
