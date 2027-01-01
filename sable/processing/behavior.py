"""ゲストが記録したNTシステムコールとパケットを読み、正規イベントの部品にする。記録されていないことは補わない。"""

from __future__ import annotations

import json
import struct
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from . import netproto

MAX_EVENTS = 20000
MAX_FLOWS = 1000
PREVIEW = 64
PCAP_UNITS = {0xA1B23C4D: 1, 0xA1B2C3D4: 1000}  # 時刻の端数の単位 (ns)
MAX_STREAM = 256 << 10
SYN = 2
HEAD = struct.Struct("<I")

CALLS = {
    "ProcessStart": ("process", "start"), "NtCreateUserProcess": ("process", "create"),
    "NtTerminateProcess": ("process", "terminate"),
    "NtCreateFile": ("file", "open"), "NtOpenFile": ("file", "open"), "NtReadFile": ("file", "read"),
    "NtWriteFile": ("file", "write"), "NtSetInformationFile": ("file", "set"), "NtDeleteFile": ("file", "delete"),
    "NtCreateKey": ("registry", "open"), "NtOpenKey": ("registry", "open"), "NtOpenKeyEx": ("registry", "open"),
    "NtSetValueKey": ("registry", "set_value"), "NtQueryValueKey": ("registry", "query_value"),
    "NtDeleteValueKey": ("registry", "delete_value"), "NtDeleteKey": ("registry", "delete_key"),
    "NtDeviceIoControlFile": ("network", "ioctl"),
    "NtOpenProcess": ("process", "open_process"), "NtWriteVirtualMemory": ("process", "write_process"),
    "NtAllocateVirtualMemory": ("process", "allocate_in_process"),
    "NtAllocateVirtualMemoryEx": ("process", "allocate_in_process"),
    "NtProtectVirtualMemory": ("process", "protect_in_process"),
    "NtMapViewOfSection": ("process", "map_into_process"), "NtMapViewOfSectionEx": ("process", "map_into_process"),
    "NtUnmapViewOfSection": ("process", "unmap_in_process"), "NtUnmapViewOfSectionEx": ("process", "unmap_in_process"),
    "NtCreateThreadEx": ("process", "start_thread_in_process"),
    "NtQueueApcThread": ("process", "queue_apc_in_process"), "NtQueueApcThreadEx": ("process", "queue_apc_in_process"),
    "NtQueueApcThreadEx2": ("process", "queue_apc_in_process"),
    "NtSetContextThread": ("process", "set_context_in_process"),
    "NtSetInformationThread": ("process", "set_context_in_process"),
    "NtResumeThread": ("process", "resume_process"),
    "DebugPointSet": ("debug", "set_point"), "DebugPoint": ("debug", "point"),
}  # fmt: skip
NOT_SYSCALLS = frozenset({"ProcessStart", "DebugPointSet", "DebugPoint"})
"""システムコールではなく、ランタイムが自分で残す記録。"""
PUTS = frozenset({"write_process", "map_into_process"})
RUNS = frozenset({"start_thread_in_process", "queue_apc_in_process", "set_context_in_process"})
"""ほかのプロセスの中に内容を置く操作と、そこで動かす操作。"""
AFD = {0: "bind", 1: "connect", 5: "receive", 6: "receive_from", 7: "send", 8: "send_to", 49: "connect",
       51: "receive_from", 52: "send_to"}  # fmt: skip
OPENED = {0: "supersede", 1: "open", 2: "create", 3: "overwrite"}  # IO_STATUS_BLOCK.Information
STRINGS = ("path", "value", "command", "target", "address", "point", "caller", "arg1", "arg2", "arg3", "arg4",
           "start", "entry")  # fmt: skip
NUMBERS = ("size", "moved", "socket", "type", "child", "code", "access", "end", "limited", "process", "protect",
           "suspended")  # fmt: skip


def read_paths() -> list[Path]:
    return []


def pack(events: bytes, pcap: bytes) -> bytes:
    return HEAD.pack(len(events)) + events + pcap


def readable(raw: bytes) -> str | None:
    """印字可能な文字列だけを読める形で添える。元のバイト列も別に残す。"""
    wide = len(raw) >= 4 and len(raw) % 2 == 0 and not any(raw[1::2])
    text = (raw[::2] if wide else raw).rstrip(b"\0")
    return text.decode("ascii") if text and all(32 <= b < 127 or b in (9, 10, 13) for b in text) else None


def _outcome(status: str | None) -> str:
    if status is None:
        return "unobserved"
    code = int(status, 16)
    if code == 0x103:  # STATUS_PENDING: 結果はこの呼出しでは決まっていない
        return "unknown"
    return "denied" if code == 0xC0000022 else "success" if code < 0x80000000 else "failed"


def _event(row: dict[str, Any], start: int, size: int) -> dict[str, Any]:
    category, operation = CALLS[row["c"]]
    status = row.get("s")
    p: dict[str, Any] = {k: str(row[k]) for k in STRINGS if k in row} | {k: int(row[k]) for k in NUMBERS if k in row}
    if "socket" in row and category == "file":
        category = "network"
        operation = {"read": "receive", "write": "send"}[operation]
    if operation == "open" and "result" in row:
        created = {1: "create", 2: "open"} if category == "registry" else OPENED
        operation = created.get(int(row["result"]), "open")
    if operation == "ioctl":
        operation = AFD[int(row["op"])]
    if operation == "set":
        operation = ("delete" if row["delete"] else "undelete") if "delete" in row else (
            "rename" if "target" in row else "resize")  # fmt: skip
    if int(row.get("options", 0)) & 1:
        p["directory"] = True
    if int(row.get("options", 0)) & 0x1000:
        p["delete_on_close"] = True
        # 削除の権限だけで開くのは、消すため（cmdのdelなど）
        if operation == "open" and int(row.get("access", 0)) & ~0x110080 == 0:
            operation = "delete"
    if row.get("data"):
        raw = bytes.fromhex(row["data"])
        p["data_hex"] = raw.hex()
        if (text := readable(raw)) is not None:
            p["data_text"] = text
    if "self" in row:
        p["self"] = bool(row["self"])
    if "unreadable" in row or "cut" in row:
        p["incomplete"] = True
    out = {"ns": int(row["t"]), "pid": int(row["p"]), "tid": int(row["h"]), "call": row["c"], "category": category,
           "outcome": _outcome(status), "parameters": {"operation": operation, **p}, "at": [start, size]}  # fmt: skip
    if status is not None:
        out["parameters"]["status"] = f"0x{int(status, 16):08x}"
    return out


def _image(e: dict[str, Any]) -> str:
    return str(e["parameters"].get("path", "")).removeprefix("\\??\\").lower()


def background(events: list[dict[str, Any]]) -> set[int]:
    """検体が起動したのではない、Windows付属のプロセス。名前解決などをきっかけに、実行部品がサービスとして起動する。

    検体から起動をたどれるもの、Windowsのフォルダーの外にあるもの、検体が書き換えたファイルから始まったもの、
    検体に内容を置かれたものは含めない。
    """
    starts = {e["pid"]: _image(e) for e in reversed(events) if e["call"] == "ProcessStart"}
    first = next((e["pid"] for e in events if e["call"] == "ProcessStart"), None)
    children: dict[int, set[int]] = {}
    for e in events:
        if e["call"] == "NtCreateUserProcess" and "child" in e["parameters"]:
            children.setdefault(e["pid"], set()).add(e["parameters"]["child"])
        elif e["parameters"]["operation"] in PUTS | RUNS and "process" in e["parameters"]:
            children.setdefault(e["pid"], set()).add(e["parameters"]["process"])
    written = {(e["pid"], _image(e)) for e in events
               if e["category"] == "file" and e["parameters"]["operation"] == "write"}  # fmt: skip
    mine: set[int] = set()
    queue = [p for p, image in starts.items() if p == first or not image.startswith("c:\\windows\\")]
    while queue:
        pid = queue.pop()
        if pid in mine:
            continue
        mine.add(pid)
        queue += children.get(pid, ())
        queue += [p for p, image in starts.items() if (pid, image) in written]
    return set(starts) - mine


def _calls(data: bytes) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    numbers: dict[int, set[int]] = {}
    malformed = omitted = repeated = at = 0
    for line in data.split(b"\n"):
        start, at = at, at + len(line) + 1
        if not line:
            continue
        try:
            row = json.loads(line.decode("utf-8", "replace"))
            event, number = _event(row, start, len(line)), int(row["n"])
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            malformed += 1
            continue
        seen = numbers.setdefault(event["pid"], set())
        repeated += number in seen
        seen.add(number)
        events.append(event)
    events.sort(key=lambda e: e["ns"])
    others = background(events)
    shown: list[dict[str, Any]] = []
    hidden = 0
    for e in events:
        e["background"] = e["pid"] in others
        if e["background"] and e["category"] not in ("process", "network"):
            hidden += 1
        elif len(shown) < MAX_EVENTS:
            shown.append(e)
        else:
            omitted += 1
    missing = sum(max(n) + 1 - len(n) for n in numbers.values())
    return {"events": shown, "malformed": malformed, "missing": missing, "omitted": omitted, "repeated": repeated,
            "background": {"processes": sorted(others), "events_not_shown": hidden}}  # fmt: skip


def _packet(frame: bytes) -> tuple[str, str, int, str, int, bytes, int] | None:
    """(種別, 送信元, 番号, 宛先, 番号, 本文, TCPでの本文の位置)。対象外ならNone。"""
    kind = int.from_bytes(frame[12:14])
    ip = frame[14:]
    if kind == 0x0800 and len(ip) >= 20:
        head, protocol = (ip[0] & 15) * 4, ip[9]
        source, target, body = ip[12:16], ip[16:20], ip[head : int.from_bytes(ip[2:4])]
    elif kind == 0x86DD and len(ip) >= 40:
        protocol, source, target = ip[6], ip[8:24], ip[24:40]
        body = ip[40 : 40 + int.from_bytes(ip[4:6])]
    else:
        return None
    a, b = str(ip_address(source)), str(ip_address(target))
    ports = int.from_bytes(body[:2]), int.from_bytes(body[2:4])
    if protocol == 6 and len(body) >= 20:
        return "tcp", a, ports[0], b, ports[1], body[(body[12] >> 4) * 4 :], (
            int.from_bytes(body[4:8]) + (1 if body[13] & SYN else 0))  # fmt: skip
    if protocol == 17 and len(body) >= 8:
        return "udp", a, ports[0], b, ports[1], body[8:], 0
    return f"ip-{protocol}", a, 0, b, 0, b"", 0


def _stream(parts: list[tuple[int, bytes]]) -> bytes:
    """TCPの片方向を並べ直す。抜けがあればそこまでとし、後ろを詰めない。"""
    if not parts:
        return b""
    base, out = parts[0][0], b""
    for at, body in sorted((((seq - base + (1 << 31)) % (1 << 32) - (1 << 31), body) for seq, body in parts)):
        if at > len(out):
            break
        out += body[max(len(out) - at, 0) :]
    return out


def _flows(data: bytes) -> dict[str, Any]:
    flows: dict[tuple[Any, ...], dict[str, Any]] = {}
    packets = other = omitted = 0
    unit = PCAP_UNITS.get(struct.unpack_from("<I", data)[0]) if len(data) >= 24 else None
    complete = unit is not None and struct.unpack_from("<I", data, 20)[0] == 1  # Ethernetだけ
    at = 24 if complete else len(data)
    while at < len(data):
        if at + 16 > len(data):
            complete = False
            break
        seconds, nanos, kept, _ = struct.unpack_from("<4I", data, at)
        frame = data[at + 16 : at + 16 + kept]
        if len(frame) < kept:
            complete = False
            break
        ns, offset = seconds * 1_000_000_000 + nanos * (unit or 1), at
        at += 16 + kept
        packets += 1
        found = _packet(frame)
        if found is None:
            other += 1
            continue
        protocol, a, a_port, b, b_port, body, position = found
        key, back = (protocol, a, a_port, b, b_port), (protocol, b, b_port, a, a_port)
        sent = back not in flows
        flow = flows.get(key if sent else back)
        if flow is None:
            if len(flows) >= MAX_FLOWS:
                omitted += 1
                continue
            flow = flows[key] = {
                "protocol": protocol, "source": a, "source_port": a_port, "destination": b, "destination_port": b_port,
                "first_ns": ns, "last_ns": ns, "packets": 0, "sent_bytes": 0, "received_bytes": 0,
                "sent": b"", "received": b"", "parts": {"sent": [], "received": []}, "kept": 0, "dns": [],
                "at": [offset, 16 + kept]}  # fmt: skip
        side = "sent" if sent else "received"
        flow["last_ns"] = ns
        flow["packets"] += 1
        flow[f"{side}_bytes"] += len(body)
        flow[side] += body[: PREVIEW - len(flow[side])]
        if protocol == "udp" and 53 in (a_port, b_port):
            if (message := netproto.dns(body)) and len(flow["dns"]) < netproto.MAX_ITEMS:
                flow["dns"].append(message | {"at": [offset, 16 + kept]})
        elif protocol == "tcp" and flow["kept"] + len(body) <= MAX_STREAM:
            flow["kept"] += len(body)
            if body or not flow["parts"][side]:
                flow["parts"][side].append((position, body))
    for flow in flows.values():
        parts = flow.pop("parts")
        cut = flow["protocol"] == "tcp" and flow["kept"] < flow["sent_bytes"] + flow["received_bytes"]
        out, back_ = _stream(parts["sent"]), _stream(parts["received"])
        flow |= {"http": netproto.http(out, back_), "tls": netproto.tls(out), "payload_cut": cut}
        del flow["kept"]
        for side in ("sent", "received"):
            raw = flow.pop(side)
            flow[f"{side}_hex"], flow[f"{side}_text"] = raw.hex(), readable(raw)
    return {"flows": list(flows.values()), "packets": packets, "other_packets": other, "complete": complete,
            "omitted": omitted}  # fmt: skip


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    (size,) = HEAD.unpack_from(data)
    return {"calls": _calls(data[HEAD.size : HEAD.size + size]), "network": _flows(data[HEAD.size + size :])}
