"""Win32 APIの記録の読取りと、メモリから取り出したPEのインポート表の復元。VMは使わず、記録を組み立てて渡す。"""

import base64
import json
import re
import struct
import sys
from pathlib import Path
from typing import get_args

import pefile
import pytest

from sable.core.models import Cleanup, Event, ExecutionResult, Origin
from sable.processing import apis, imports, pipeline

linux = pytest.mark.skipif(sys.platform != "linux", reason="隔離ワーカーはLinuxだけ")
SOURCE = (Path(__file__).parents[2] / "runtime/patch/apis.hpp").read_text("utf-8")


def rows(*items, pid=8):
    lines = [{"n": n, "t": 10 * n, "p": pid, "h": 12} | i for n, i in enumerate(items)]
    return b"".join(json.dumps(i).encode() + b"\n" for i in lines)


def call(name, v, **more):
    return {"api": name, "dll": "kernel32.dll", "from": "0x140001000", "v": v} | more


END = {"end": 1, "gone": 0, "places": 1, "left": ""}


def table():
    return re.findall(r'\{"([\w*]+)", (?:true|false),\s+((?:"[^"]*"\s*)*)', SOURCE)


@pytest.mark.case("API-01", "L0")
def test_table_agrees_with_the_runtime():
    names = {n for name, _ in table() for n in apis._names(name)}
    assert names == set(apis.CALLS) and len(names) > 300
    used = {a for _, text in table() for a in re.findall(r'[ ">](\w+)=\w', text)}
    assert used <= apis.ARGUMENTS
    assert apis.ARGUMENTS - used <= {"ip", "port", "Operation", "FilePath", "Parameters", "Directory", "Show"} | {
        "ProcessId", "ThreadId", "ProcessName"}  # fmt: skip
    assert {kind for kind, _ in apis.CALLS.values()} <= set(get_args(Event.model_fields["category"].annotation))


@pytest.mark.case("API-01", "L0")
def test_calls_and_what_they_returned():
    data = rows(
        call("CreateFileW", {"FileName": "C:\\a", "DesiredAccess": "0x80000000"}),
        {"back": 0, "r": "0xffffffff", "v": {}},
        call(
            "RegSetValueExW", {"Registry": "HKEY_CURRENT_USER", "Type": "1", "~Data": "61006200 0000".replace(" ", "")}
        ),
        {"back": 2, "r": "0x0", "v": {}},
        call("WriteFile", {"~Buffer": "4d5a00"}, memory=1),
        call("Sleep", {"Milliseconds": "5"}),
        {"held": [["0x20000", "kernel32.dll", "Sleep"]], "base": "0x1", "width": 8},
        END,
    )
    out = apis.run(data, [])
    by = {c["api"]: c for c in out["calls"]}
    assert [by[n]["outcome"] for n in ("CreateFileW", "RegSetValueExW", "Sleep")] == ["failed", "success", "unobserved"]
    assert by["RegSetValueExW"]["arguments"]["Data"] == "ab"
    assert by["WriteFile"]["arguments"]["Buffer"] == "MZ\\x00" and by["WriteFile"]["memory"]
    assert out["processes"]["8"]["held"] == [[0x20000, "kernel32.dll", "Sleep"]] and out["processes"]["8"]["ended"]
    assert (out["malformed"], out["missing"]) == (0, 0)
    start, size = by["Sleep"]["at"]
    assert json.loads(data[start : start + size])["api"] == "Sleep"


@pytest.mark.case("API-01", "L0")
def test_broken_and_lost_lines_are_counted():
    good = call("Sleep", {"Milliseconds": "5"})
    data = rows(good, call("NoSuchFunction", {}), {"back": 77, "r": "0x0", "v": {}}, good)
    lines = data.split(b"\n")
    out = apis.run(b"\n".join([*lines[:1], *lines[2:3], b"{broken", *lines[3:]]), [])
    assert out["malformed"] == 2 and out["missing"] == 2 and len(out["calls"]) == 2


@linux
@pytest.mark.case("API-02", "L0")
def test_calls_reach_the_report():
    data = rows(call("Sleep", {"Milliseconds": "5"}), call("CreateMutexW", {"MutexName": "m"}, last=1),
                {"back": 1, "r": "0x44", "v": {}}, END)  # fmt: skip
    x = ExecutionResult(started=True, stop_reason="exited", apis=data, clock_start=(0, 0), clock_end=(9, 9),
                        cleanup=Cleanup(status="vm_destroyed"))  # fmt: skip
    r = pipeline.Result()
    pipeline.calls("j", x, r)
    assert [(e.action, e.outcome, e.origin) for e in r.events] == [
        ("Sleep", "unobserved", Origin.direct_api), ("CreateMutexW", "success", Origin.direct_api)]  # fmt: skip
    assert r.events[1].parameters["return"] == "0x44" and r.events[1].category == "ipc"
    cover = r.coverage["api"]
    assert cover["received_all"] and not cover["complete"] and cover["reached_limit"] == ["CreateMutexW"]
    r = pipeline.Result()
    pipeline.calls("j", x.model_copy(update={"apis": data[20:]}), r)
    assert not r.coverage["api"]["received_all"] and r.errors


BASE = 0x140000000


def image(wide=True, sections=((b".text", 0x1000, 0x1000, 0x60000020), (b".data", 0x2000, 0x1000, 0xC0000040))):
    """メモリ上の並びのPE。コードは置かない。"""
    size, optional = 0x3000, 240 if wide else 224
    body = bytearray(size)
    body[:2] = b"MZ"
    struct.pack_into("<I", body, 0x3C, 0x80)
    struct.pack_into(
        "<4sHHIIIHH", body, 0x80, b"PE\0\0", 0x8664 if wide else 0x14C, len(sections), 0, 0, 0, optional, 0x22
    )
    at = 0x98
    struct.pack_into("<HBBIIIII", body, at, 0x20B if wide else 0x10B, 14, 0, 0x1000, 0x1000, 0, 0x1000, 0x1000)
    struct.pack_into("<Q" if wide else "<I", body, at + (24 if wide else 28), 0x10000)
    struct.pack_into("<IIHHHH", body, at + 32, 0x1000, 0x200, 6, 0, 0, 0)
    struct.pack_into("<H", body, at + 48, 6)
    struct.pack_into("<II", body, at + 56, size, 0x400)
    struct.pack_into("<H", body, at + 68, 3)
    struct.pack_into("<I", body, at + (108 if wide else 92), 16)
    for n, (name, rva, length, flags) in enumerate(sections):
        struct.pack_into(
            "<8sIIIIIIHHI", body, at + optional + 40 * n, name, length, rva, 0x200, 0x400, 0, 0, 0, 0, flags
        )
    return bytes(body)


def read(out):
    pe = pefile.PE(data=base64.b64decode(out["program"]))
    return {(d.dll.decode(), i.name and i.name.decode() or f"#{i.ordinal}"): i.address - pe.OPTIONAL_HEADER.ImageBase
            for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}, pe  # fmt: skip


@pytest.mark.case("IMP-01", "L0")
@pytest.mark.parametrize("wide", [True, False])
def test_import_table_is_made_from_the_addresses(wide):
    width, base = (8, BASE) if wide else (4, 0x400000)
    wanted = [
        ("kernel32.dll", "CreateFileW"),
        ("kernel32.dll", "ReadFile"),
        ("made.dll", "#23"),
        ("user32.dll", "MessageBoxW"),
    ]
    held = [[base + 0x2100 + n * width, *w] for n, w in enumerate(wanted)]
    out = imports.run(imports.pack(base, width, [*held, [base + 0x9000000, "x.dll", "Far"]], image(wide)), [])
    found, pe = read(out)
    assert found == {w: 0x2100 + n * width for n, w in enumerate(wanted)}
    assert out["table_written"] and out["resolved"] == 4 and out["declared"] == 0
    assert pe.OPTIONAL_HEADER.ImageBase == base and pe.sections[-1].Name.rstrip(b"\0") == b".sblidt"
    assert pe.OPTIONAL_HEADER.SizeOfImage == len(pe.__data__)


@pytest.mark.case("IMP-01", "L0")
def test_names_left_in_the_image_are_kept():
    first = imports.rebuild(BASE, 8, [[BASE + 0x2100, "kernel32.dll", "Sleep"]], image())
    again = imports.rebuild(BASE, 8, [[BASE + 0x2200, "user32.dll", "GetDC"]], base64.b64decode(first["program"]))
    assert again["declared"] == 1 and set(read(again)[0]) == {("kernel32.dll", "Sleep"), ("user32.dll", "GetDC")}


@pytest.mark.case("IMP-01", "L0")
def test_damaged_images_are_refused_or_survive():
    good = image()
    for n in range(0x80, 0x1C0):
        for value in (0, 0x7F, 0xFF):
            body = bytearray(good)
            body[n] = value
            try:
                out = imports.rebuild(BASE, 8, [[BASE + 0x2100, "kernel32.dll", "Sleep"]], bytes(body))
            except (ValueError, struct.error):
                continue
            assert len(base64.b64decode(out["program"])) <= 65 << 20


@pytest.mark.case("IMP-02", "L0")
def test_tables_outside_of_the_program():
    def group(at, names):
        return [[at + 8 * n, "kernel32.dll", name] for n, name in enumerate(names)]

    own = group(0x1000, ["CreateFileW", "ReadFile", "WriteFile", "HeapAlloc"])
    of_windows = group(0x5000, ["EncodePointer", "FlsAlloc", "FlsFree", "FlsGetValue"])
    (found,) = imports.tables(own + of_windows, 8, set(), [])
    assert found == own
    assert len(imports.tables(own + of_windows, 8, {"FlsAlloc", "FlsFree"}, [])) == 2
    assert imports.tables(own, 8, set(), [(0x1000, 0x2000)]) == []
