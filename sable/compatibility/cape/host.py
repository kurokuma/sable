"""CAPEの挙動シグネチャ（上流のPythonファイル）を動かすための、互換の基底クラスと実行部。

シグネチャの本文は上流のもので、この中には含まない。導入時に取得したファイルのうち、allowlist.json と
ハッシュが一致するものだけを、隔離ワーカーの中で読み込む。基底クラスは公開されている使い方に合わせて新しく書いたもので、通信もファイルの保存もしない。
"""

from __future__ import annotations

import ast
import hashlib
import re
import socket
import sys
import types
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .results import ALSO, ARGUMENT_NAMES, AVAILABLE, OBSERVABLE

MAX_DATA = 64
OFFLINE = frozenset({"check_threatfox", "check_dnsbbl", "_get_ip_by_host_dns", "download", "get_pids"})
"""外へ問い合わせるか、CAPEの保存場所を読むもの。"""
HELPERS = {
    "check_suricata_alerts": "suricata/alerts",
    "yara_detected": "target/file/yara",
    "check_ip": "network/hosts",
    "check_domain": "network/domains",
    "check_url": "network/http",
}


class Signature:
    name = ""
    description = ""
    severity, confidence, weight, order = 1, 100, 1, 0
    alert, enabled, evented = False, True, False
    minimum = maximum = None
    categories: Any = ()
    families: Any = ()
    authors: Any = ()
    references: Any = ()
    ttps: Any = ()
    mbcs: Any = ()
    filter_processnames: Any = frozenset()
    filter_apinames: Any = frozenset()
    filter_categories: Any = frozenset()
    filter_analysistypes: Any = frozenset()
    banned_suricata_sids: Any = ()

    def __init__(self, results: dict[str, Any] | None = None) -> None:
        for key in ("categories", "families", "authors", "references", "ttps", "mbcs"):
            setattr(self, key, list(getattr(type(self), key) or ()))
        for key in ("filter_processnames", "filter_apinames", "filter_categories", "filter_analysistypes"):
            setattr(self, key, set(getattr(type(self), key) or ()))
        self.results: dict[str, Any] = results if results is not None else {}
        self.data: list[dict[str, Any]] = []
        self.new_data: list[dict[str, Any]] = []
        self.hostname2ips: dict[str, Any] = {}
        self.matched = False
        self.found: dict[str, None] = {}
        self.pid: int | None = None
        self.cid: int | None = None
        self.call: dict[str, Any] | None = None

    # --- シグネチャが自分で定義するもの ---
    def on_call(self, call: dict[str, Any], process: dict[str, Any]) -> Any:
        raise NotImplementedError

    def on_complete(self) -> Any:
        return None

    def run(self) -> Any:
        raise NotImplementedError

    # --- 比べる ---
    def _check_value(
        self, pattern: str, subject: Any, regex: bool = False, all: bool = False, ignorecase: bool = True
    ) -> Any:
        items = subject if isinstance(subject, list) else [subject]
        if regex:
            matches = re.compile(pattern, re.I).match
            found = [i for i in items if matches(str(i))]
            return (set(found) or None) if all else next(iter(found), None)
        wanted = pattern.lower() if ignorecase else pattern
        return next((i for i in items if (str(i).lower() if ignorecase else i) == wanted), None)

    def _summary(self, name: str, pattern: str, regex: bool, all: bool, ignorecase: bool = True) -> Any:
        hit = self._check_value(pattern, self.results["behavior"]["summary"][name], regex, all, ignorecase)
        for value in hit if isinstance(hit, set) else [hit] if hit else []:
            self.found.setdefault(value, None)
        return hit

    def check_file(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("files", pattern, regex, all)

    def check_read_file(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("read_files", pattern, regex, all)

    def check_write_file(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("write_files", pattern, regex, all)

    def check_delete_file(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("delete_files", pattern, regex, all)

    def check_key(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("keys", pattern, regex, all)

    def check_read_key(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("read_keys", pattern, regex, all)

    def check_write_key(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("write_keys", pattern, regex, all)

    def check_delete_key(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("delete_keys", pattern, regex, all)

    def check_mutex(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("mutexes", pattern, regex, all, False)

    def check_started_service(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("started_services", pattern, regex, all)

    def check_created_service(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._summary("created_services", pattern, regex, all)

    def check_executed_command(
        self, pattern: str, regex: bool = False, all: bool = False, ignorecase: bool = True
    ) -> Any:
        return self._summary("executed_commands", pattern, regex, all, ignorecase)

    def _calls(self, process: str | None) -> Any:
        for p in self.results["behavior"]["processes"]:
            if not process or p["process_name"] == process:
                yield from p["calls"]

    def check_api(self, pattern: str, process: str | None = None, regex: bool = False, all: bool = False) -> Any:
        return self._check_value(pattern, [c["api"] for c in self._calls(process)], regex, all, False)

    def check_argument_call(
        self,
        call: dict[str, Any],
        pattern: str,
        name: str | None = None,
        api: str | None = None,
        category: str | None = None,
        regex: bool = False,
        all: bool = False,
        ignorecase: bool = False,
    ) -> Any:
        if (api and call["api"] != api) or (category and call["category"] != category):
            return False
        values = [a["value"] for a in call["arguments"] if not name or a["name"] == name]
        return self._check_value(pattern, values, regex, all, ignorecase) or False

    def check_argument(
        self,
        pattern: str,
        name: str | None = None,
        api: str | None = None,
        category: str | None = None,
        process: str | None = None,
        regex: bool = False,
        all: bool = False,
        ignorecase: bool = False,
    ) -> Any:
        found: set[str] = set()
        for call in self._calls(process):
            if hit := self.check_argument_call(call, pattern, name, api, category, regex, all, ignorecase):
                if not all:
                    return hit
                found |= hit if isinstance(hit, set) else {hit}
        return found or None

    def check_process_name(self, pattern: str, all: bool = False) -> Any:
        for p in self.results["behavior"]["processes"]:
            if re.search(pattern, p["process_name"], re.I):
                return p if all else True
        return False

    def check_ip(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._check_value(pattern, [h["ip"] for h in self.results["network"]["hosts"]], regex, all, False)

    def check_domain(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._check_value(pattern, [d["domain"] for d in self.results["network"]["domains"]], regex, all)

    def check_url(self, pattern: str, regex: bool = False, all: bool = False) -> Any:
        return self._check_value(pattern, [h["uri"] for h in self.results["network"]["http"]], regex, all, False)

    # --- 読む ---
    def get_argument(self, call: dict[str, Any], name: str) -> Any:
        return next((a["value"] for a in call["arguments"] if a["name"] == name), None)

    def get_raw_argument(self, call: dict[str, Any], name: str) -> Any:
        return next((a["raw_value"] for a in call["arguments"] if a["name"] == name and "raw_value" in a), None)

    def get_initial_process(self) -> Any:
        return next(iter(self.results["behavior"]["processes"]), None)

    def get_name_from_pid(self, pid: Any) -> str | None:
        wanted = int(pid) if str(pid).isdigit() else None
        return next(
            (p["process_name"] for p in self.results["behavior"]["processes"] if p["process_id"] == wanted), None
        )

    def get_environ_entry(self, proc: dict[str, Any] | None, env_name: str) -> Any:
        return (proc or {}).get("environ", {}).get(env_name)

    def signature_matched(self, signame: str) -> bool:
        return any(s["name"] == signame for s in self.results["signatures"])

    def get_signature_data(self, signame: str) -> list[dict[str, Any]]:
        return next((s["data"] + s["new_data"] for s in self.results["signatures"] if s["name"] == signame), [])

    def yara_detected(self, name: str) -> Any:
        blocks = [("sample", self.results["target"]["file"])]
        blocks += [("payloads", b) for b in self.results["CAPE"]["payloads"]] + [
            ("dropped", b) for b in self.results["dropped"]
        ]
        for label, block in blocks:
            for kind in ("cape_yara", "yara"):
                for hit in block.get(kind, []):
                    if re.search(name, hit["name"], re.I):
                        yield label if label != "payloads" else kind, block.get("path", ""), hit, block

    def _get_ip_by_host(self, hostname: str) -> list[str]:
        return next(([h["ip"]] for h in self.results["network"]["hosts"] if h["hostname"] == hostname), [])

    def _is_ip(self, ip: str) -> bool:
        try:
            socket.inet_aton(ip)
        except (OSError, TypeError):
            return False
        return True

    def _check_valid_url(self, url: str, all_checks: bool = False) -> str | None:
        for candidate in (url, f"http://{url}"):
            parts = urlsplit(candidate)
            if parts.scheme in ("http", "https", "ftp") and parts.hostname and "." in parts.hostname:
                return candidate
        return None

    def add_statistic(self, name: str, field: str, value: Any) -> None:
        self.results["statistics"]["signatures"].setdefault(name, {})[field] = value

    # --- 根拠を残す ---
    def mark_call(self, *_: Any, **__: Any) -> None:
        self.data.append({"type": "call", "pid": self.pid, "cid": self.cid})

    def add_match(self, process: dict[str, Any] | None, type: str, match: Any) -> None:
        signs = [{"type": type, "value": m} for m in (match if isinstance(match, list) else [match])]
        self.new_data.append(
            {"process": process and {k: process[k] for k in ("process_name", "process_id")}, "signs": signs}
        )

    def has_matches(self) -> bool:
        return bool(self.data or self.new_data)


def _text(data: Any) -> str:
    raw = data if isinstance(data, str) else bytes(data).decode("latin-1")
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in raw)


def install(root: Path) -> None:
    """上流のファイルがimportする名前を、ここで書いたものだけに向ける。"""
    made: dict[str, dict[str, Any]] = {
        "lib.cuckoo.common.abstracts": {"Signature": Signature},
        "lib.cuckoo.common.constants": {"CUCKOO_ROOT": str(root)},
        "lib.cuckoo.common.utils": {"convert_to_printable": _text, "add_family_detection": lambda *_: None},
        "modules.signatures.utils": {"re": re},
    }
    for name, contents in made.items():
        parts = name.split(".")
        for n in range(1, len(parts) + 1):
            module = sys.modules.setdefault(".".join(parts[:n]), types.ModuleType(".".join(parts[:n])))
            module.__path__ = []
            if n > 1:
                setattr(sys.modules[".".join(parts[: n - 1])], parts[n - 1], module)
        vars(sys.modules[name]).update(contents)


def _constants(node: ast.AST) -> set[str]:
    return {n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def _path(node: ast.AST) -> str | None:
    """self.results から辿る項目。例: network/http"""
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            parts.append(str(node.slice.value))
            node = node.value
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
            and isinstance(node.args[0], ast.Constant)
        ):
            parts.append(str(node.args[0].value))
            node = node.func.value
        elif isinstance(node, ast.BoolOp):
            node = node.values[0]
        else:
            break
    found = isinstance(node, ast.Attribute) and node.attr == "results" and isinstance(node.value, ast.Name)
    return "/".join(reversed(parts)) if found and parts else None


def _is_api(node: ast.AST) -> bool:
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        return node.slice.value == "api"
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and bool(node.args)
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "api"
    )


def _asked(node: ast.AST) -> str | None:
    """get_argument(call, "名前") の名前。"""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("get_argument", "get_raw_argument")
        and len(node.args) == 2
        and isinstance(node.args[1], ast.Constant)
    ):
        return str(node.args[1].value)
    return None


def needs(source: str) -> dict[str, tuple[set[str], set[str], set[str]]]:
    """クラスごとに、読む項目、比べる関数の名前、読む引数。動かす前に、足りないものがあるかを知るため。"""
    out: dict[str, tuple[set[str], set[str], set[str]]] = {}
    for c in ast.parse(source).body:
        if not isinstance(c, ast.ClassDef):
            continue
        keys: set[str] = set()
        names: set[str] = set()
        arguments: set[str] = set()
        instead: set[int] = set()  # 「A or B」の片方。どちらかがあれば読める
        for n in ast.walk(c):
            if (
                isinstance(n, ast.BoolOp)
                and isinstance(n.op, ast.Or)
                and (found := [a for v in n.values if (a := _asked(v))])
            ):
                instead |= {id(v) for v in n.values}
                arguments |= set() if ARGUMENT_NAMES & set(found) else {found[0]}
            elif (asked := _asked(n)) and id(n) not in instead and asked not in ARGUMENT_NAMES:
                arguments.add(asked)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr.startswith("check_arg"):
                given = {k.arg: str(k.value.value) for k in n.keywords if isinstance(k.value, ast.Constant)}
                names |= {given["api"]} if "api" in given else set()
                arguments |= {given["name"]} - ARGUMENT_NAMES if "name" in given else set()
            if isinstance(n, ast.Subscript | ast.Call) and (path := _path(n)):
                keys.add(path)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self":
                if n.attr in OFFLINE:
                    keys.add(f"offline/{n.attr}")
                elif n.attr in HELPERS:
                    keys.add(HELPERS[n.attr])
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get_environ_entry":
                keys |= {"environ/" + str(a.value) for a in n.args[1:] if isinstance(a, ast.Constant)} - {
                    "environ/CommandLine"
                }
            if isinstance(n, ast.Assign) and any("filter_apinames" in ast.unparse(t) for t in n.targets):
                names |= _constants(n.value)
            if isinstance(n, ast.Compare) and any(_is_api(x) for x in (n.left, *n.comparators)):
                names |= {s for x in (n.left, *n.comparators) if not _is_api(x) for s in _constants(x)}
        # 途中の項目は、より深い項目で判断する
        out[c.name] = ({k for k in keys if not any(o.startswith(k + "/") for o in keys)}, names, arguments)
    return out


def missing(keys: set[str], names: set[str], _: set[str]) -> tuple[list[str], list[str]]:
    lacking = sorted(
        k
        for k in keys
        if k not in AVAILABLE
        and not any(k.startswith(a + "/") for a in AVAILABLE if a not in ("behavior", "behavior/summary"))
    )
    lacking = [k for k in lacking if not k.startswith("behavior/summary/") or k.rsplit("/", 1)[-1] not in SUMMARY]
    return lacking, sorted(names - OBSERVABLE - ALSO)


SUMMARY = frozenset(
    {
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
    }
)


def load(root: Path, allowed: dict[str, str]) -> tuple[list[dict[str, Any]], list[str]]:
    """許可したファイルだけを読み込む。(シグネチャ, 読み込めなかったもの)"""
    install(root)
    out: list[dict[str, Any]] = []
    failed: list[str] = []
    for n, (name, digest) in enumerate(sorted(allowed.items())):
        path = root / name
        raw = path.read_bytes() if path.is_file() else b""
        if hashlib.sha256(raw).hexdigest() != digest:
            failed.append(f"{name}: 許可した内容と違うか、ない")
            continue
        module = types.ModuleType(f"sable_signature_{n}")
        module.__file__ = str(path)
        try:
            source = raw.decode("utf-8")
            wants = needs(source)
            exec(compile(source, name, "exec"), vars(module))  # noqa: S102 隔離ワーカーの中でだけ動く
        except Exception as e:  # noqa: BLE001 上流の一つのファイルの失敗を、ほかへ広げない
            failed.append(f"{name}: {type(e).__name__}: {e}"[:200])
            continue
        for kind in vars(module).values():
            if (
                isinstance(kind, type)
                and issubclass(kind, Signature)
                and kind.__module__ == module.__name__
                and kind.name
            ):
                out.append({"class": kind, "file": name, "needs": wants.get(kind.__name__, (set(), set(), set()))})
    return out, failed


def evaluate(results: dict[str, Any], signatures: list[dict[str, Any]], complete: bool) -> dict[str, Any]:
    matches: list[dict[str, Any]] = []
    unknown: dict[str, str] = {}
    clear: list[str] = []
    events: list[Any] = []
    others: list[Any] = []
    wants: dict[str, str] = {}

    def failed(s: Any, e: Exception) -> None:
        unknown[s.name] = f"途中で失敗した: {type(e).__name__}: {e}"[:200]

    for entry in signatures:
        try:
            s = entry["class"](results)
        except Exception as e:  # noqa: BLE001
            unknown[entry["class"].name] = f"用意できない: {type(e).__name__}: {e}"[:200]
            continue
        if not s.enabled or (s.filter_analysistypes and "file" not in s.filter_analysistypes):
            continue
        keys, names = missing(*entry["needs"])
        if keys:
            unknown[s.name] = "取れない項目を使う: " + ", ".join(keys[:6])
            continue
        if names:
            wants[s.name] = "記録しない関数を使う: " + ", ".join(names[:6])
        elif entry["needs"][2]:
            wants[s.name] = "記録しない引数を使う: " + ", ".join(sorted(entry["needs"][2])[:6])
        elif not complete:
            wants[s.name] = "記録に欠けがある"
        # 一覧を調べるrunがないものは、呼出しを順に見る形として扱う
        evented = (s.evented and type(s).on_call is not Signature.on_call) or type(s).run is Signature.run
        (events if evented else others).append(s)

    rows = {p["process_id"]: p["calls"] for p in results["behavior"]["processes"]}

    by_value: dict[str, list[tuple[int, int]]] = {}

    def places() -> dict[str, list[tuple[int, int]]]:
        """引数の値から、それを使った呼出しへ。一覧から見つけたシグネチャの根拠を示すために使う。"""
        if not by_value:
            for pid, calls in rows.items():
                for c in calls:
                    for value in dict.fromkeys(str(a["value"]) for a in c["arguments"]):
                        by_value.setdefault(value, []).append((pid, c["id"]))
        return by_value

    def hit(s: Any) -> None:
        s.matched = True
        marks = [(d["pid"], d["cid"]) for d in s.data if d.get("type") == "call" and "cid" in d]
        # 一覧を調べた結果なら、その時に見ていた呼出しではなく、一覧の値を使った呼出しが根拠
        if listed := [m for value in s.found for m in places().get(value, [])[:4]]:
            marks = listed
        elif not marks and s.call is not None and type(s).on_complete is Signature.on_complete:
            marks = [(s.pid, s.cid)]
        where = [rows[p][c]["sable_event"] for p, c in marks[:MAX_DATA] if p in rows and c is not None]
        told = [d for d in s.data if d.get("type") != "call"]
        told += [{x["type"]: x["value"]} for d in s.new_data for x in d["signs"]]
        matches.append(
            {
                "name": str(s.name)[:200],
                "description": _text(str(s.description))[:1000],
                "severity": int(s.severity),
                "families": [str(f)[:100] for f in s.families][:8],
                "categories": [str(c)[:100] for c in s.categories][:8],
                "ttps": [str(t)[:20] for t in s.ttps][:32],
                "events": where,
                "details": [f"{k}: {_text(str(v))}"[:200] for d in told[:12] for k, v in d.items()][:12],
                "data": s.data[:MAX_DATA],
                "new_data": s.new_data[:MAX_DATA],
            }
        )

    for p in results["behavior"]["processes"]:
        mine = [
            s
            for s in events
            if type(s).on_call is not Signature.on_call
            and (not s.filter_processnames or p["process_name"] in s.filter_processnames)
        ]
        chosen: dict[tuple[str, str], list[Any]] = {}
        for cid, call in enumerate(p["calls"]):
            key = (call["api"], call["category"])
            if key not in chosen:
                chosen[key] = [
                    s
                    for s in mine
                    if (not s.filter_apinames or key[0] in s.filter_apinames)
                    and (not s.filter_categories or key[1] in s.filter_categories)
                ]
            for s in chosen[key]:
                if s.matched or s.name in unknown:
                    continue
                s.pid, s.cid, s.call = p["process_id"], cid, call
                try:
                    if s.on_call(call, p):
                        hit(s)
                except Exception as e:  # noqa: BLE001
                    failed(s, e)
    for s in events:
        if not s.matched and s.name not in unknown:
            try:
                if s.on_complete():
                    hit(s)
            except Exception as e:  # noqa: BLE001
                failed(s, e)
    results["signatures"] = [dict(m) for m in matches]
    for s in sorted(others, key=lambda s: s.order):
        try:
            if s.run():
                hit(s)
                results["signatures"].append(dict(matches[-1]))
        except Exception as e:  # noqa: BLE001
            failed(s, e)
    for s in [*events, *others]:
        if not s.matched and s.name not in unknown:
            if s.name in wants:
                unknown[s.name] = wants[s.name]
            else:
                clear.append(s.name)
    return {"matches": matches, "no_match": sorted(clear), "unknown": dict(sorted(unknown.items()))}
