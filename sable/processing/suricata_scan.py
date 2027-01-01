"""Suricataを、記録済みのパケットにだけ使う。ワーカーの制限を保ったまま自分を置き換えて起動し、通信はできない。

結果はSuricataのEVE（1行1件のJSON）をそのまま標準出力へ出し、起動側が読む。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path
from typing import Any

NEEDS_PATH = True
RAW_OUTPUT = True
RULES = Path(__file__).resolve().parents[1] / "rules"
RULE = re.compile(r'^alert .*msg:"([^"]+)";.*\bsid:(\d+);', re.M)
ARGUMENTS = ("-k", "none", "--runmode", "single", "-l", "/proc/self/fd")


def binary() -> str | None:
    return shutil.which("suricata", path="/usr/bin:/usr/sbin:/usr/local/bin")


@lru_cache
def version() -> str:
    found = binary()
    if not found:
        return "なし"
    text = subprocess.run([found, "-V"], capture_output=True, timeout=10, check=False).stdout.decode("utf-8", "replace")
    return text.split("version", 1)[-1].split()[0] if "version" in text else "不明"


def read_paths() -> list[Path]:
    return [RULES, Path("/usr/share/misc"), Path("/usr/share/file"), Path("/proc/meminfo")]


def exec_paths() -> list[Path]:
    loaders = [p for d in ("/lib64", "/lib") for p in Path(d).glob("ld-linux-*.so.*")]
    return [Path(found).resolve() for found in [binary()] if found] + [p.resolve() for p in loaders]


def _whole(data: bytes) -> int:
    """最後の完全なパケットまでの長さ。Suricataは途中で切れた記録や空の記録を読むと、終わらないことがある。"""
    if data[:4] not in (b"\x4d\x3c\xb2\xa1", b"\xd4\xc3\xb2\xa1"):
        raise SystemExit("PCAPではない")
    at = 24
    while at + 16 <= len(data):
        end = at + 16 + int.from_bytes(data[at + 8 : at + 12], "little")
        if end > len(data):
            break
        at = end
    if at == 24:
        raise SystemExit("完全なパケットがない")
    return at


def run(data: bytes, args: list[str]) -> Any:
    found = binary()
    assert found
    memory_file = int(args[0].rsplit("/", 1)[1])
    os.ftruncate(memory_file, _whole(data))
    os.set_inheritable(memory_file, True)
    command = [found, "-c", str(RULES / "suricata.yaml"), "-S", str(RULES / "fixture.rules"), "-r", args[0], *ARGUMENTS]
    os.execve(found, command, {"PATH": "/usr/bin", "LANG": "C.UTF-8"})  # noqa: S606


def parse(output: bytes) -> dict[str, Any]:
    """起動側で使う。ルールごとに、警告の有無と根拠を返す。"""
    alerts: dict[int, list[dict[str, Any]]] = {}
    finished = False
    for line in output.splitlines():
        if not line.startswith(b"{"):  # 起動時の注意書き
            continue
        try:
            row = json.loads(line)
            if row.get("event_type") == "stats":
                finished = True
            if row.get("event_type") != "alert":
                continue
            alerts.setdefault(int(row["alert"]["signature_id"]), []).append(
                {"flow": f"{row['src_ip']}:{row.get('src_port', 0)}>{row['dest_ip']}:{row.get('dest_port', 0)}",
                 "packet": int(row.get("pcap_cnt", 0))})  # fmt: skip
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ValueError("Suricataの結果を読めない") from None
    rules = [(name, int(sid)) for name, sid in RULE.findall((RULES / "fixture.rules").read_text("utf-8"))]
    return {"finished": finished, "rules": [{"name": name, "sid": sid, "alerts": alerts.get(sid, [])[:32]}
                                            for name, sid in rules]}  # fmt: skip
