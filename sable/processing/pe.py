"""PEの構造情報。検体を変更せず、件数と長さに上限を設ける。"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from pathlib import Path
from typing import Any

import pefile

MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64"}
MAX_ITEMS = 4096


def read_paths() -> list[Path]:
    return []


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    return round(-sum(n / len(data) * math.log2(n / len(data)) for n in Counter(data).values()), 4)


def text(raw: bytes | None) -> str:
    return (raw or b"")[:512].decode("ascii", "backslashreplace")


def hashes(data: bytes) -> dict[str, Any]:
    weak = {n: hashlib.new(n, data, usedforsecurity=False).hexdigest() for n in ("md5", "sha1")}
    return weak | {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "entropy": entropy(data)}


# COMの決まりで置かれるもの。ほかに関数があれば、そちらが本体とみなす
COM = frozenset({"dllmain", "dllcanunloadnow", "dllgetclassobject", "dllunregisterserver", "dllinstall"})


def library_entries(pe: Any) -> list[dict[str, Any]]:
    """DLLを動かす時に呼べる関数。先頭が既定で、登録用の関数、そのほかの関数、COMの関数の順。"""
    code = [(s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData))
            for s in pe.sections if s.Characteristics & 0x20000000]  # fmt: skip
    found = []
    for s in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])[:MAX_ITEMS]:
        if s.forwarder or not 1 <= s.ordinal <= 0xFFFF or not any(a <= s.address < b for a, b in code):
            continue
        name = text(s.name) if s.name else ""
        plain = name.lstrip("_").split("@")[0].lower()
        found.append((0 if plain == "dllregisterserver" else 2 if plain in COM else 1, s.ordinal, name))
    return [{"ordinal": ordinal, "name": name or f"#{ordinal}"} for _, ordinal, name in sorted(found)]


def _resources(pe: Any, data: bytes) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for kind in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", [])[:64]:
        for name in getattr(getattr(kind, "directory", None), "entries", [])[:256]:
            for lang in getattr(getattr(name, "directory", None), "entries", [])[:16]:
                info = lang.data.struct
                offset = pe.get_offset_from_rva(info.OffsetToData)
                body = data[offset : offset + info.Size]
                out.append({"type": kind.id or str(kind.name), "id": name.id or str(name.name), "offset": offset,
                            "size": len(body), "sha256": hashlib.sha256(body).hexdigest()})  # fmt: skip
    return out


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"hashes": hashes(data), "type": "data"}
    if data[:2] != b"MZ":
        out["type"] = "zip" if data[:4] == b"PK\x03\x04" else "data"
        return out
    out["type"] = "pe"
    try:
        pe = pefile.PE(data=data)
    except pefile.PEFormatError as e:
        raise ValueError(f"PEとして解釈できない: {e}") from None
    entries = library_entries(pe) if pe.FILE_HEADER.Characteristics & 0x2000 else []
    sections = []
    for s in pe.sections[:96]:
        body = s.get_data()
        sections.append({
            "name": text(s.Name.rstrip(b"\0")), "rva": s.VirtualAddress, "virtual_size": s.Misc_VirtualSize,
            "offset": s.PointerToRawData, "raw_size": s.SizeOfRawData, "characteristics": s.Characteristics,
            "sha256": hashlib.sha256(body).hexdigest(), "entropy": entropy(body),
        })  # fmt: skip
    imports = {
        text(d.dll): [text(i.name) if i.name else f"#{i.ordinal}" for i in d.imports[:MAX_ITEMS]]
        for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])[:256]
    }
    exported = getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    out["pe"] = {
        "format": "PE32+" if pe.OPTIONAL_HEADER.Magic == 0x20B else "PE32",
        "machine": MACHINES.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
        "timestamp": pe.FILE_HEADER.TimeDateStamp,
        "subsystem": pe.OPTIONAL_HEADER.Subsystem,
        "entry_point": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        "image_base": pe.OPTIONAL_HEADER.ImageBase,
        "sections": sections,
        "imports": imports,
        "imphash": pe.get_imphash(),
        "exports": [text(s.name) if s.name else f"#{s.ordinal}" for s in exported[:MAX_ITEMS]],
        "library_entry": entries[0] if entries else None,
        "library_entries": entries,
        "resources": _resources(pe, data),
        # 署名は有無だけを示す。検証はしていない。
        "signature": {"present": bool(security.VirtualAddress and security.Size), "verified": None},
        "overlay_offset": pe.get_overlay_data_start_offset(),
        "warnings": [str(w)[:300] for w in pe.get_warnings()[:50]],
    }
    return out
