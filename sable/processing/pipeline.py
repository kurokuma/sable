"""静的解析・Config・再生イベントをまとめてレポートの部品にする。検体を読むのは隔離ワーカーだけ。"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from bisect import bisect_right
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network
from typing import Any

from ..compatibility.cape import results
from ..compatibility.cape.signatures import evaluate
from ..core.fixtures import Network, file_type, sha256
from ..core.models import (
    Artifact,
    AttackMapping,
    Basis,
    ConfigRecord,
    Event,
    ExecutionResult,
    IOCCandidate,
    Origin,
    Problem,
    RuleMatch,
    Screenshot,
    Subject,
)  # fmt: skip
from ..plugins import cape
from ..plugins.configs import PARSERS
from . import apis, behavior, debug, imports, integrity, memory, suricata_scan
from .run import Outcome, analyze

MAX_DEPTH = 2
MAX_TABLES = 32
MAX_ARGUMENTS = 24
MAX_FAMILIES = 8
HOST = re.compile(r"(?:[a-z][a-z0-9+.-]*://)?((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?::\d{1,5})?(?:/.*)?",
                  re.I | re.S)  # fmt: skip
ATTACK_ID = re.compile(r"\[(T\d{4}(?:\.\d{3})?)\]")
URL = re.compile(r"\bhttps?://([A-Za-z0-9.-]{1,253})(?::\d{1,5})?[^\s\"'<>]{0,1024}")
IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")


class Result:
    def __init__(self) -> None:
        self.static: dict[str, Any] = {}
        self.events: list[Event] = []
        self.artifacts: list[Artifact] = []
        self.blobs: list[bytes] = []
        self.configs: list[ConfigRecord] = []
        self.matches: list[RuleMatch] = []
        self.attack: list[AttackMapping] = []
        self.iocs: list[IOCCandidate] = []
        self.errors: list[Problem] = []
        self.coverage: dict[str, Any] = {}
        self.engines: dict[str, str] = {}
        self.screenshots: list[Screenshot] = []
        self.network: list[dict[str, Any]] = []
        self.memory: list[dict[str, Any]] = []
        self.debug: list[dict[str, Any]] = []
        self.scripts: list[dict[str, Any]] = []
        self.imports: list[dict[str, Any]] = []
        self.held: dict[int, dict[str, Any]] = {}

    def problem(self, component: str, o: Outcome) -> None:
        kind: Any = o.status if o.status in ("unsupported", "timeout", "limit") else "error"
        self.errors.append(Problem(component=component, kind=kind, message=o.message[:4096]))


def not_synthetic(r: Result, stored: bool = True) -> None:
    """利用者が投入した検体から読んだもの。合成データの印を外し、現実の値として扱う。"""
    for i in r.iocs:
        i.synthetic = False
    for c in r.configs:
        c.synthetic = False
    for y in [*r.network, *r.memory]:
        y["synthetic"] = False
    for m in r.matches:
        m.synthetic = m.synthetic and m.engine == "yara"  # fixture用のルールに当たったことは残す
    for e in r.events if stored else []:  # 投入されたPCAPから起こしたもの。VMで観測した記録には触れない
        e.origin, e.observed_or_inferred = Origin.pcap, Basis.derived


def merge_iocs(found: list[IOCCandidate]) -> list[IOCCandidate]:
    """値が同じでも根拠の種類（文字列・設定・観測）が違えば別の行に残し、出典は失わない。"""
    merged: dict[tuple[str, str, str, bool], IOCCandidate] = {}
    for i in found:
        key = (i.type, i.value.lower() if i.type == "domain" else i.value, i.basis, i.synthetic)
        if key in merged:
            merged[key].sources = list(dict.fromkeys([*merged[key].sources, *i.sources]))
        else:
            merged[key] = i.model_copy(deep=True)
    return list(merged.values())


def iocs_from_text(text: str, basis: Any, source: str) -> list[IOCCandidate]:
    out = []
    for m in URL.finditer(text):
        out.append(IOCCandidate(type="url", value=m.group(), basis=basis, sources=[source], synthetic=True))
        if not IPV4.fullmatch(m.group(1)):
            out.append(IOCCandidate(type="domain", value=m.group(1), basis=basis, sources=[source], synthetic=True))
    for m in IPV4.finditer(text):
        out.append(IOCCandidate(type="ipv4", value=m.group(), basis=basis, sources=[source], synthetic=True))
    return out


def extract_configs(data: bytes, digest: str, r: Result, parsers: list[str] | None = None, timeout: float = 10) -> None:
    """パーサーごとに別プロセス。一つの失敗や時間超過は他へ影響しない。"""
    names = parsers or list(PARSERS)
    with ThreadPoolExecutor(4) as pool:
        outcomes = list(pool.map(lambda n: analyze("config", data, n, timeout=timeout), names))
    seen = {json.dumps(_fields(c), sort_keys=True) for c in r.configs if c.status == "ok"}
    for name, o in zip(names, outcomes, strict=True):
        version = PARSERS[name].parser_version if name in PARSERS else "test"
        common: dict[str, Any] = {"parser_id": name, "parser_version": version, "source_sha256": digest}
        if o.status != "ok":
            status: Any = "timeout" if o.status == "timeout" else "error"
            r.configs.append(ConfigRecord(**common, status=status, reason=o.message))
            r.problem(f"config:{name}", o)
            continue
        for found in o.result:
            start, end = found["input_range"]
            ref = f"blob:{digest}@{start}+{end - start}"
            try:
                c = ConfigRecord(**common, status=found["status"], reason=found["reason"], synthetic=True,
                                 input_range=(start, end), evidence_refs=[ref], **found["fields"])  # fmt: skip
            except ValueError as e:
                c = ConfigRecord(**common, status="error", reason=f"正規化できない: {e}"[:1000], synthetic=True,
                                 input_range=(start, end), evidence_refs=[ref])  # fmt: skip
            key = json.dumps(_fields(c), sort_keys=True)
            if c.status == "ok" and key in seen:
                c.status, c.reason = "duplicate", "同じ内容を抽出済み"
            seen.add(key)
            if c.status == "error":
                r.errors.append(Problem(component=f"config:{name}", kind="error", message=c.reason))
            r.configs.append(c)
            if c.status in ("ok", "partial"):
                for cnc in c.CNCs:
                    r.iocs += iocs_from_text(cnc, "config", ref)


def cnc_iocs(value: str, ref: str) -> list[IOCCandidate]:
    """設定の接続先は、URLのほか「tcp://名前:番号」や「名前:番号」の形もある。"""
    found = iocs_from_text(value, "config", ref)
    if not found and (m := HOST.fullmatch(value.strip())):
        found = [IOCCandidate(type="domain", value=m.group(1), basis="config", sources=[ref], synthetic=True)]
    return found


def yara_matches(result: dict[str, Any], digest: str, r: Result, prefix: str = "") -> None:
    for m in result["matches"]:
        source = "CAPE: " if m["cape"] else ""
        r.matches.append(RuleMatch(engine="yara", rule=m["rule"], description=prefix + source + m["description"],
                                   synthetic=m["fixture"],
                                   evidence_refs=[f"blob:{digest}@{s['offset']}+{s['length']}"
                                                  for s in m["strings"]]))  # fmt: skip


def cape_configs(data: bytes, digest: str, matches: list[dict[str, Any]], r: Result, base: int = 0) -> None:
    """YARAが示したファミリーのパーサーを、データ全体に使う。パーサーは位置を返さないので、根拠はルールが当たった場所。"""
    families: dict[str, tuple[str, list[str]]] = {}
    for m in matches:
        if m["cape_type"]:
            name = cape.family(m["cape_type"])
            refs = families.setdefault(cape.key(name), (name, []))[1]
            refs += [f"blob:{digest}@{s['offset']}+{s['length']}" for s in m["strings"][:8]]
    if len(families) > MAX_FAMILIES:
        r.errors.append(Problem(component="config:cape", kind="limit", message=f"ファミリーは{MAX_FAMILIES}種まで"))
    known = cape.parsers()
    for k, (name, refs) in list(families.items())[:MAX_FAMILIES]:
        refs = refs[:32] or [f"blob:{digest}@{base}+{len(data)}"]
        common: dict[str, Any] = {"source_sha256": digest, "evidence_refs": refs, "synthetic": True}
        if k not in known:
            why = f"{name}のパーサーがない" if known else "CAPE-parsersが導入されていない"
            r.configs.append(ConfigRecord(parser_id="cape", parser_version="-", status="unsupported",
                                          reason=why, **common))  # fmt: skip
            continue
        common |= {"parser_id": f"cape:{known[k][1]}", "parser_version": cape.version()}
        r.engines["cape_parsers"] = cape.version()
        o = analyze("cape", data, k)
        if o.status != "ok":
            status: Any = "timeout" if o.status == "timeout" else "error"
            r.configs.append(ConfigRecord(**common, status=status, reason=o.message[:4096]))
            r.problem(f"config:cape:{name}", o)
            continue
        try:
            c = ConfigRecord(**common, status=o.result["status"], reason=o.result["reason"], **o.result["fields"])
        except ValueError as e:
            c = ConfigRecord(**common, status="error", reason=f"正規化できない: {e}"[:1000])
        if c.status == "error":
            r.errors.append(Problem(component=f"config:cape:{name}", kind="error", message=c.reason))
        if c.status == "ok" and any(_fields(c) == _fields(x) for x in r.configs if x.status == "ok"):
            c.status, c.reason = "duplicate", "同じ内容を抽出済み"
        r.configs.append(c)
        if c.status in ("ok", "partial"):
            for cnc in c.CNCs:
                r.iocs += cnc_iocs(cnc, refs[0])


def _fields(c: ConfigRecord) -> dict[str, Any]:
    return c.model_dump(include={"family_candidate", "CNCs", "campaign", "botnet", "version", "mutex", "user_agent",
                                 "build", "extra"})  # fmt: skip


SIMULATED = [ip_network(n) for n in ("198.18.0.0/15", "192.0.2.0/24", "127.0.0.0/8", "224.0.0.0/4")]
PCAP_MAGICS = (b"\x4d\x3c\xb2\xa1", b"\xd4\xc3\xb2\xa1")


def simulated_address(value: str) -> bool:
    """模擬の名前解決が答えた番地、模擬ネットワーク自身の番地、同じ網の中だけの同報。現実の相手を指さない。"""
    return any(ip_address(value) in n for n in SIMULATED)


def system_only(flows: list[dict[str, Any]]) -> set[str]:
    """検体と関係なく動き出したWindowsのサービスだけが接続した番地。模擬の名前解決は、名前ごとに別の番地を返す。"""
    used = {f["destination"] for f in flows if f["protocol"] == "tcp" and not f.get("background")}
    return {f["destination"] for f in flows if f.get("background")} - used


def network_iocs(flows: list[dict[str, Any]], basis: Any, simulated: bool = False) -> list[IOCCandidate]:
    out = []

    def add(kind: Any, value: Any, ref: str) -> None:
        if value and not (simulated and kind == "ipv4" and simulated_address(str(value))):
            out.append(IOCCandidate(type=kind, value=str(value)[:4096], basis=basis, sources=[ref], synthetic=True))

    addresses = system_only(flows)
    answers = [(q["name"].lower(), a["value"]) for f in flows for m in f["dns"] for a in m["answers"]
               for q in m["questions"]]  # fmt: skip
    others = {n for n, a in answers if a in addresses} - {n for n, a in answers if a not in addresses}
    for f in flows:
        if f.get("background"):
            continue
        ref = f["evidence_ref"]
        if ":" not in f["destination"]:
            add("ipv4", f["destination"], ref)
        for m in f["dns"]:
            if m["questions"] and {q["name"].lower() for q in m["questions"]} <= others:
                continue
            for q in m["questions"]:
                add("domain", q["name"], m["evidence_ref"])
            for answer in m["answers"]:
                add("ipv4", answer["value"] if answer["type"] == "A" else None, m["evidence_ref"])
        for h in f["http"]:
            add("user_agent", h["user_agent"], ref)
            if h["host"]:
                add("url", f"http{'s' if f['tls'] else ''}://{h['host']}{h['uri']}", ref)
                host = h["host"].rsplit(":", 1)[0]
                add("domain", None if IPV4.fullmatch(host) else host, ref)
        add("domain", f["tls"] and f["tls"]["server_name"], ref)
    return out


def suricata(pcap: bytes, synthetic: bool, r: Result) -> None:
    o = analyze("suricata", pcap)
    r.coverage["suricata"] = "supported" if o.status == "ok" else o.status
    if o.status != "ok":
        r.problem("suricata", o)
        return
    r.engines["suricata"] = suricata_scan.version()
    digest = sha256(pcap)
    for rule in o.result["rules"]:
        refs = [f"blob:{digest}#packet={a['packet']} {a['flow']}" for a in rule["alerts"]]
        r.matches.append(RuleMatch(engine="suricata", rule=rule["name"], status="match" if refs else "no_match",
                                   description=f"sid {rule['sid']}", evidence_refs=refs,
                                   synthetic=synthetic))  # fmt: skip


def stored_pcap(job_id: str, data: bytes, r: Result) -> None:
    """保存済みの合成PCAP。再生も送信もせず、実行中の観測とは別の根拠として記録する。"""
    o = analyze("behavior", behavior.pack(b"", data))
    if o.status != "ok":
        r.problem("pcap", o)
        return
    net, digest = o.result["network"], sha256(data)
    for seq, f in enumerate(net["flows"]):
        first, last = f.pop("first_ns"), f.pop("last_ns")
        refer(f, digest)
        f["duration_ns"] = last - first
        event = Event(job_id=job_id, seq=seq, timestamp_utc=datetime.fromtimestamp(first / 1e9, UTC),
                      origin=Origin.fixture_replay, category="network", action=f"{f['protocol']}_flow",
                      outcome="success", parameters=plain(f) | {"represents": "pcap"},
                      evidence_refs=[f["evidence_ref"]],
                      observed_or_inferred=Basis.synthetic, backend="stored_pcap",
                      coverage="full" if net["complete"] else "partial")  # fmt: skip
        r.events.append(event)
        r.network.append(f | {"event_id": event.event_id, "related_event_id": None, "related_process_id": None,
                              "relation_basis": None, "synthetic": True})  # fmt: skip
    r.coverage["pcap"] = {"method": "stored_pcap", "packets": net["packets"], "other_packets": net["other_packets"],
                          "omitted": net["omitted"], "complete": net["complete"] and not net["omitted"]}  # fmt: skip
    if not r.coverage["pcap"]["complete"]:
        r.errors.append(Problem(component="pcap", kind="error", message="パケットの記録が途中で切れているか読めない"))
    r.iocs += network_iocs(r.network, "replay")
    suricata(data, True, r)


def plain(flow: dict[str, Any]) -> dict[str, Any]:
    """イベントには入れ子にならない項目だけを載せる。DNSなどの内訳は通信の一覧にある。"""
    return {k: v for k, v in flow.items() if v is not None and not isinstance(v, (list, dict))}


def refer(flow: dict[str, Any], digest: str) -> None:
    """記録内の位置を根拠の参照へ置き換える。"""
    for x in [flow, *flow["dns"]]:
        start, size = x.pop("at")
        x["evidence_ref"] = f"blob:{digest}@{start}+{size}"


def static_analysis(job_id: str, data: bytes, r: Result, depth: int = 0, parent: str | None = None) -> None:
    digest = sha256(data)
    is_pe = data[:2] == b"MZ"
    tasks = ["pe", "strings", "yara"]
    if data[:4] == b"PK\x03\x04":
        tasks.append("container")
    first = analyze("pe", data) if is_pe and depth == 0 else None
    if first and first.status == "ok":  # 構造が壊れたPEを重い解析器に渡さない
        tasks += ["capa", "floss"]
    with ThreadPoolExecutor(5) as pool:
        outcomes = dict(zip(tasks, pool.map(lambda t: analyze(t, data), tasks), strict=True))
    for name, o in outcomes.items():
        if o.status != "ok":
            r.problem(f"{name}{'' if depth == 0 else ':' + digest[:12]}", o)
    good = {n: o.result for n, o in outcomes.items() if o.status == "ok"}
    if depth == 0:
        r.static |= good.get("pe", {})
        r.static["strings"] = good.get("strings", {})
        for name in tasks:
            r.coverage[f"static.{name}"] = "supported" if name in good else outcomes[name].status
    for s in good.get("strings", {}).get("strings", []):
        r.iocs += iocs_from_text(s["value"], "string", f"blob:{digest}@{s['offset']}")
    if "yara" in good:
        r.engines["yara"] = good["yara"]["engine"]
        yara_matches(good["yara"], digest, r)
        if depth == 0:
            r.coverage["cape"] = {"yara_files": good["yara"]["cape_rules"], "parsers": len(cape.parsers())}
    if "capa" in good:
        r.engines["capa"] = good["capa"]["engine"]
        for m in good["capa"]["matches"]:
            techniques = [t for a in m["attack"] for t in ATTACK_ID.findall(a)]
            refs = [f"capa:{digest}:{a}" for a in m["addresses"]] or [f"capa:{digest}"]
            r.matches.append(RuleMatch(engine="capa", rule=m["rule"], description=m["namespace"], attack=techniques,
                                       evidence_refs=refs))  # fmt: skip
            r.attack += [AttackMapping(technique=t, source_rule=m["rule"], evidence_refs=refs, synthetic=False,
                                       condition="静的な機能候補であり実行は示さない") for t in techniques]  # fmt: skip
    if "floss" in good:
        r.engines["floss"] = good["floss"]["engine"]
        r.static["decoded_strings"] = good["floss"]["decoded"]
    if not data.startswith(memory.MAGIC):
        extract_configs(data, digest, r)
        cape_configs(data, digest, good.get("yara", {}).get("matches", []), r)
    if depth == 0 and data[:4] in PCAP_MAGICS:
        stored_pcap(job_id, data, r)
    if depth == 0 and data.startswith(memory.MAGIC):
        memory_dump(job_id, data, r, None, good.get("yara", {}).get("matches", []))
    if "container" in good:
        _container(job_id, good["container"], digest, r, depth)


def _container(job_id: str, found: dict[str, Any], digest: str, r: Result, depth: int) -> None:
    seen = {a.sha256 for a in r.artifacts} | {digest}
    for limit in found["limits"]:
        r.errors.append(Problem(component="container", kind="limit", message=limit))
    listing = []
    for m in found["members"]:
        body = base64.b64decode(m.pop("data")) if "data" in m else None
        listing.append(m)
        if body is None or m["sha256"] in seen:
            m["duplicate"] = body is not None
            continue
        seen.add(m["sha256"])
        r.blobs.append(body)
        r.artifacts.append(Artifact(job_id=job_id, sha256=m["sha256"], size=len(body), kind="extracted", name=m["name"],
                                    parent_sha256=digest, method="zip"))  # fmt: skip
        if depth + 1 < MAX_DEPTH:  # 静的解析にだけ再投入する。実行はしない
            static_analysis(job_id, body, r, depth + 1, digest)
        else:
            r.errors.append(Problem(component="container", kind="limit", message="再解析の深さ上限"))
    r.static.setdefault("containers", []).append({"sha256": digest, "comment": found["comment"], "members": listing})


def replay(job_id: str, data: bytes, r: Result) -> None:
    o = analyze("replay", data)
    if o.status != "ok":
        r.problem("replay", o)
        return
    digest = sha256(data)
    incomplete = bool(o.result["malformed"] or o.result["missing_seq"])
    for raw in o.result["events"]:
        try:
            r.events.append(Event(
                job_id=job_id, seq=raw["seq"], category=raw["category"], action=raw["action"],
                monotonic_ns=raw.get("monotonic_ns"), outcome=raw.get("outcome") or "unknown",
                subject=Subject(**(raw.get("subject") or {})), origin=Origin.fixture_replay,
                parameters={**(raw.get("parameters") or {}), "represents": raw.get("represents")},
                evidence_refs=[f"blob:{digest}#seq={raw['seq']}"], observed_or_inferred=Basis.synthetic,
                backend="fixture_replay", coverage="partial" if incomplete else "full",
            ))  # fmt: skip
        except (ValueError, TypeError) as e:
            incomplete = True
            r.errors.append(Problem(component="replay", kind="error", message=f"不正なイベント: {e}"[:1000]))
    if any(e.category == "debug" for e in r.events):
        before = len(r.errors)
        points(job_id, r)
        r.coverage["debugger"] = {"method": "fixture_replay", "hits": len(r.debug),
                                  "complete": not incomplete and len(r.errors) == before}  # fmt: skip
    declared = o.result["head"].get("declared_coverage", {})
    available = {k for k in ("direct_api", "direct_nt") if declared.get(k) is True} | {"runner"}
    r.coverage["replay"] = {
        "method": "fixture_replay", "complete": not incomplete, "missing_seq": o.result["missing_seq"],
        "malformed": o.result["malformed"], "declared": sorted(available),
    }  # fmt: skip
    if incomplete:
        r.errors.append(Problem(component="replay", kind="error", message="イベント列に欠落または不正な行がある"))
    matches, attack = evaluate(r.events, available, incomplete)
    r.matches += matches
    r.attack += attack


def points(job_id: str, r: Result) -> None:
    hits, problems = debug.check(r.events)
    r.debug, matches, events, failed = debug.link(job_id, hits)
    r.matches += matches
    r.errors += problems + failed
    for n, e in enumerate(events, max((e.seq for e in r.events), default=-1) + 1):
        e.seq = n
    r.events += events


def debugger(requested: list[str], r: Result) -> None:
    """diagnosticで選んだ観測点。設置できた記録がなければ、着かなかったとは言わない。"""
    if not requested:
        r.coverage["debugger"] = {"status": "not_requested"}
        return
    for n, e in enumerate(r.events):
        e.seq = n
    before = len(r.errors)
    points(r.events[0].job_id if r.events else "", r)
    r.events.sort(key=lambda e: e.monotonic_ns or 0)
    placed = {e.parameters.get("point") for e in r.events if e.action == debug.SET}
    missing = [p for p in requested if p not in placed]
    limited = any(e.parameters.get("limited") for e in r.events if e.action == debug.HIT)
    if missing:
        message = "設置を確認できない観測点: " + ", ".join(missing)
        r.errors.append(Problem(component="debugger", kind="unsupported", message=message))
    if limited:
        r.errors.append(Problem(component="debugger", kind="limit", message="観測点の記録数の上限"))
    good = r.coverage["observation"]["complete"] and len(r.errors) == before
    r.coverage["debugger"] = {
        "status": "supported" if good else "partial" if placed else "unsupported", "method": "breakpoint_read",
        "requested": requested, "not_placed": missing, "hits": len(r.debug), "limited": limited,
        "scope": "登録済みの公開関数に着いた時点の引数と、先頭64バイトのデータだけ。1プロセス64回まで",
    }  # fmt: skip


def guest_time(x: ExecutionResult, mono: int) -> datetime | None:
    """ゲストの単調時計を実時刻へ。どちらもゲストの申告値。"""
    try:
        return x.clock_start and datetime.fromtimestamp((mono + x.clock_start[1] - x.clock_start[0]) / 1e9, UTC)
    except (OverflowError, ValueError, OSError):
        return None


def screens(job_id: str, x: ExecutionResult, r: Result) -> None:
    if not x.screen:
        r.coverage["screenshots"] = {"count": 0, "complete": x.clock_end is not None}
        return
    o = analyze("screen", x.screen)
    if o.status != "ok":
        r.problem("screen", o)
        r.coverage["screenshots"] = {"count": 0, "complete": False}
        return
    for n, f in enumerate(o.result["frames"], 1):
        data = base64.b64decode(f["png"])
        digest = sha256(data)
        r.blobs.append(data)
        r.artifacts.append(Artifact(job_id=job_id, sha256=digest, size=len(data), kind="screenshot",
                                    name=f"screen-{n:03}.png", method="guest_screen",
                                    basis=Basis.observed))  # fmt: skip
        r.screenshots.append(Screenshot(sha256=digest, width=f["width"], height=f["height"], monotonic_ns=f["ns"],
                                        timestamp_utc=guest_time(x, f["ns"])))  # fmt: skip
    r.coverage["screenshots"] = {
        "count": len(r.screenshots),
        "complete": not o.result["problem"] and x.clock_end is not None,
    }
    if o.result["problem"]:
        r.errors.append(Problem(component="screen", kind="limit", message=o.result["problem"]))


def memory_dump(
    job_id: str, data: bytes, r: Result, x: ExecutionResult | None, hits: list[dict[str, Any]] | None = None
) -> bool:
    """一つのプロセスのメモリ。原本は変えず、見つけた設定を、番地付きの派生物として別に残す。"""
    digest = sha256(data)
    o = analyze("memory", data)
    if o.status != "ok":
        r.problem("memory", o)
        return False
    found = o.result
    level: Any = "full" if found["complete"] else "partial"
    for p in found["pieces"]:
        ref = f"blob:{digest}@{p['offset']}+{p['size']}"
        p["evidence_ref"] = ref
        if x is not None:
            r.events.append(Event(
                job_id=job_id, seq=0, monotonic_ns=p["ns"], timestamp_utc=guest_time(x, p["ns"]), origin=Origin.runner,
                category="memory", action="memory_kept", outcome="success", subject=Subject(process_id=found["pid"]),
                parameters={"operation": "keep", "address": f"0x{p['address']:x}", "size": p["size"],
                            "protect": p["protect"], "image": p["image"], "when": p["when"]}
                | ({"process": p["target"]} if "target" in p else {}),
                evidence_refs=[ref], observed_or_inferred=Basis.observed, backend="sable-runtime", coverage=level,
            ))  # fmt: skip
    before = len(r.configs)
    extract_configs(data, digest, r)
    for c in r.configs[before:]:
        if not c.input_range or c.status not in ("ok", "partial", "duplicate"):
            continue
        start, end = c.input_range
        at = next((p["address"] + start - p["offset"] for p in found["pieces"]
                   if p["offset"] <= start and end <= p["offset"] + p["size"]), None)  # fmt: skip
        body = data[start:end]
        r.blobs.append(body)
        r.artifacts.append(Artifact(job_id=job_id, sha256=sha256(body), size=len(body), kind="extracted",
                                    name=f"memory-0x{at:x}" if at is not None else "memory", parent_sha256=digest,
                                    method=f"memory:{c.parser_id}", source_offset=start,
                                    evidence_refs=c.evidence_refs))  # fmt: skip
    if x is not None:
        scan = analyze("yara", data)
        if scan.status != "ok":
            r.problem("yara:memory", scan)
        else:
            yara_matches(scan.result, digest, r, "メモリ: ")
            hits = scan.result["matches"]
    for p in found["pieces"]:  # パーサーには、ルールが当たった領域だけを渡す
        start, end = p["offset"], p["offset"] + p["size"]
        inside = [m | {"strings": [s for s in m["strings"] if start <= s["offset"] < end]} for m in hits or []]
        cape_configs(data[start:end], digest, [m for m in inside if m["strings"]], r, start)
    for address, when, body in memory.programs(data, found["pieces"]):
        program = sha256(body)
        r.blobs.append(body)
        r.artifacts.append(Artifact(job_id=job_id, sha256=program, size=len(body), kind="extracted",
                                    name=f"program-0x{address:x}", parent_sha256=digest,
                                    method=f"memory:program:{when}",
                                    evidence_refs=[p["evidence_ref"] for p in found["pieces"]
                                                   if address <= p["address"] < address + len(body)][:32]))  # fmt: skip
        scan = analyze("yara", body)
        if scan.status == "ok":
            yara_matches(scan.result, program, r, "メモリ内のPE: ")
            cape_configs(body, program, scan.result["matches"], r)
        else:
            r.problem("yara:program", scan)
        if when in ("exit", "stopped") or when.startswith("injected:"):
            rebuilt(job_id, address, when, body, found["pid"], r)
    if x is not None:
        tables(found["pid"], digest, memory.programs(data, found["pieces"]), r)
    method = "stored_dump" if x is None else "process_exit_snapshot"
    r.memory.append({"process_id": found["pid"], "sha256": digest, "complete": found["complete"],
                     "pieces": found["pieces"], "method": method, "synthetic": x is None})  # fmt: skip
    if x is None:
        r.coverage["memory"] = {"method": method, "complete": found["complete"]}
    if not found["complete"]:
        message = "メモリの記録が上限に達したか、途中で切れている"
        r.errors.append(Problem(component="memory", kind="limit", message=message))
    return bool(found["complete"])


def rebuilt(job_id: str, address: int, when: str, body: bytes, pid: int, r: Result) -> None:
    """メモリ上の並びのPEを、ファイルとして読める形に直す。関数の名前は、実行部品が番地を照合できたものだけを入れる。"""
    owner = int(when.split(":")[1]) if ":" in when else pid
    held = r.held.get(owner)
    if not held:
        return
    inside = [h for h in held["held"] if address <= h[0] < address + len(body)]
    o = analyze("imports", imports.pack(address, held["width"], inside, body))
    if o.status != "ok":
        r.problem(f"imports:0x{address:x}", o)
        return
    program = base64.b64decode(o.result.pop("program"))
    if not o.result["functions"]:
        return
    parent, digest = sha256(body), sha256(program)
    r.blobs.append(program)
    r.artifacts.append(Artifact(job_id=job_id, sha256=digest, size=len(program), kind="extracted",
                                name=f"program-0x{address:x}-rebuilt", parent_sha256=parent,
                                method=f"memory:rebuilt:{when}",
                                evidence_refs=[f"blob:{parent}@0+{len(body)}"]))  # fmt: skip
    r.imports.append({"kind": "program", "process_id": owner, "address": f"0x{address:x}", "when": when,
                      "sha256": digest, "source_sha256": parent, **_functions(o.result)})  # fmt: skip


def _functions(found: dict[str, Any]) -> dict[str, Any]:
    rows = [{"address": f"0x{a:x}", "library": library, "function": name} for a, library, name in found["functions"]]
    return found | {"functions": rows}


def tables(pid: int, digest: str, programs: list[tuple[int, str, bytes]], r: Result) -> None:
    held = r.held.get(pid)
    if not held:
        return
    mine = [e for e in r.events if e.origin is Origin.direct_api and e.subject.process_id == pid]
    asked = {str(e.parameters["FunctionName"]) for e in mine if "FunctionName" in e.parameters}
    inside = [(a, a + len(b)) for a, _, b in programs]
    for group in imports.tables(held["held"], held["width"], asked, inside)[:MAX_TABLES]:
        r.imports.append({"kind": "table", "process_id": pid, "address": f"0x{group[0][0]:x}", "when": "exit",
                          "source_sha256": digest, "resolved": len(group),
                          **_functions({"functions": group})})  # fmt: skip


def memories(job_id: str, x: ExecutionResult, r: Result) -> None:
    """残されたメモリを、プロセスごとに分けて調べる。ほかのプロセスに強制終了されたものは、途中までか、残らない。"""
    started = {e.subject.process_id for e in r.events
               if e.action == "process_start" and not e.parameters.get("background")}  # fmt: skip
    others = set(r.coverage.get("observation", {}).get("background", {}).get("processes", []))
    dumps, complete = memory.split(x.memory)
    dumps = [d for d in dumps if int.from_bytes(d[12:16], "little") not in others]
    for data in dumps:
        r.blobs.append(data)
        r.artifacts.append(Artifact(job_id=job_id, sha256=sha256(data), size=len(data), kind="memory",
                                    method="process_exit_snapshot", basis=Basis.observed))  # fmt: skip
        complete = memory_dump(job_id, data, r, x) and complete
    missing = sorted(p for p in started - {m["process_id"] for m in r.memory} if p is not None)
    r.coverage["memory"] = {
        "method": "process_exit_snapshot", "count": len(r.memory), "missing_processes": len(missing),
        "complete": bool(started) and complete and not missing and x.clock_end is not None,
        "scope": "空でない自分の領域。終了時と時間切れの時、書いた内容を実行可能に変える時、"
                 "実行可能な領域を解放する時、"
                 "ほかのプロセスへ書く時",
    }  # fmt: skip
    r.events.sort(key=lambda e: e.monotonic_ns or 0)
    r.iocs = merge_iocs(r.iocs)


def same_path(observed: Any, path: str) -> bool:
    return isinstance(observed, str) and observed.removeprefix("\\??\\").lower() == path.lower()


def dropped(job_id: str, parent: str, x: ExecutionResult, limit: int, r: Result) -> None:
    """書き込まれたファイルを取得し、静的に解析する。検体の書込みと対応しないものは、実行部品が書いた可能性がある。"""
    o = analyze("files", x.files)
    complete = o.status == "ok" and not o.result["problem"] and x.clock_end is not None
    r.coverage["files"] = {"count": 0, "omitted": 0, "complete": complete, "method": "guest_close_write"}
    if o.status != "ok":
        r.problem("files", o)
        return
    if o.result["problem"]:
        r.errors.append(Problem(component="files", kind="limit", message=o.result["problem"]))
    known = {a.sha256 for a in r.artifacts}
    kept = 0
    for f in o.result["files"]:
        writes = [e for e in r.events if e.category == "file" and e.outcome == "success"
                  and e.parameters.get("operation") in ("create", "overwrite", "supersede", "write", "rename")
                  and any(same_path(e.parameters.get(k), f["path"]) for k in ("path", "target"))
                  and (e.monotonic_ns or 0) <= f["ns"]]  # fmt: skip
        if kept >= limit:
            r.coverage["files"] |= {"omitted": r.coverage["files"]["omitted"] + 1, "complete": False}
            continue
        kept += 1
        body = base64.b64decode(f["data"])
        r.blobs.append(body)
        r.artifacts.append(Artifact(
            job_id=job_id, sha256=f["sha256"], size=len(body), kind="dropped" if writes else "guest_file",
            name=f["path"],
            parent_sha256=parent if writes else None, basis=Basis.observed,
            method="guest_close_write" + ("" if f["complete"] else f" (先頭だけ。元は{f['size']}バイト)"),
            evidence_refs=[f"event:{e.event_id}" for e in writes[-1:]]))  # fmt: skip
        if writes and f["sha256"] not in known:
            known.add(f["sha256"])
            static_analysis(job_id, body, r, 1, parent)
    r.coverage["files"]["count"] = kept
    if r.coverage["files"]["omitted"]:
        r.errors.append(Problem(component="files", kind="limit", message="保存するファイル数の上限"))
    r.iocs = merge_iocs(r.iocs)


WINDOWS_OWN = re.compile(r"c:\\windows\\(system32|syswow64|microsoft\.net|assembly)\\", re.I)
MAX_SHOWN, MAX_SHOWN_ALL, MAX_SCRIPTS, MAX_PROGRAMS = 64 << 10, 2 << 20, 200, 8


def scripts(job_id: str, parent: str, x: ExecutionResult, r: Result) -> None:
    """実行の直前に検査へ渡された内容。難読化を解いた後のスクリプトや、メモリから読み込む.NETのプログラムが含まれる。"""
    scope = "PowerShell、JScript、VBScript、.NETなどが、実行の直前にWindowsの検査へ渡した内容。同じ内容は一度だけ"
    r.coverage["scripts"] = {"count": 0, "complete": x.clock_end is not None and "scripts" not in x.cut, "scope": scope}
    if not x.scripts:
        return
    o = analyze("scripts", x.scripts)
    if o.status != "ok":
        r.coverage["scripts"]["complete"] = False
        r.problem("scripts", o)
        return
    record = sha256(x.scripts)
    r.blobs.append(x.scripts)
    r.artifacts.append(Artifact(job_id=job_id, sha256=record, size=len(x.scripts), kind="scripts", name="scripts",
                                method="amsi", basis=Basis.observed))  # fmt: skip
    written = {str(e.parameters.get(k, "")).removeprefix("\\??\\").lower()
               for e in r.events for k in ("path", "target")
               if e.category == "file" and e.outcome == "success"
               and e.parameters.get("operation") in
               ("create", "overwrite", "supersede", "write", "rename")}  # fmt: skip
    names = {e.subject.process_id: e.subject.process_name for e in r.events if e.action == "process_start"}
    others = set(r.coverage.get("observation", {}).get("background", {}).get("processes", []))
    room, programs, bundled = MAX_SHOWN_ALL, 0, 0
    joined, spans = bytearray(), []
    for f in o.result["items"]:
        if f["pid"] in others:
            continue
        body = base64.b64decode(f["data"])
        # Windows付属のモジュールと、PowerShellが命令のたびに自分で調べる変数。検体のものではない
        if (WINDOWS_OWN.match(f["name"]) and f["name"].lower() not in written) or body == b"$global:?":
            bundled += 1
            continue
        if len(r.scripts) == MAX_SCRIPTS:
            r.coverage["scripts"]["omitted"] = r.coverage["scripts"].get("omitted", 0) + 1
            continue
        ref = f"blob:{record}@{f['at'][0]}+{f['at'][1]}"
        text = body.decode("utf-8") if f["text"] else None
        shown = None if text is None else text[: min(MAX_SHOWN, room)]
        room -= len(shown or "")
        event = Event(job_id=job_id, seq=0, monotonic_ns=f["ns"], timestamp_utc=guest_time(x, f["ns"]),
                      origin=Origin.runner, category="process", action="script_content", outcome="success",
                      subject=Subject(process_id=f["pid"], thread_id=f["tid"], process_name=names.get(f["pid"])),
                      parameters={"operation": "evaluate", "host": f["host"][:500], "name": f["name"][:500],
                                  "size": f["size"], "text": (text or "")[:500]},
                      evidence_refs=[ref], observed_or_inferred=Basis.observed, backend="sable-runtime",
                      coverage="full" if f["complete"] else "partial")  # fmt: skip
        r.events.append(event)
        r.scripts.append({
            "order": len(r.scripts) + 1, "monotonic_ns": f["ns"], "process_id": f["pid"], "host": f["host"],
            "name": f["name"], "kind": f["kind"], "size": f["size"], "complete": f["complete"], "sha256": f["sha256"],
            "text": shown, "text_cut": text is not None and shown != text, "program": body[:2] == b"MZ", "rules": [],
            "evidence_ref": ref, "event_id": event.event_id,
        })  # fmt: skip
        r.blobs.append(body)
        new = f["sha256"] not in {a.sha256 for a in r.artifacts}
        r.artifacts.append(Artifact(job_id=job_id, sha256=f["sha256"], size=len(body), kind="script",
                                    name=f["name"] or f"script-{len(r.scripts):03}", method="amsi",
                                    parent_sha256=parent,
                                    basis=Basis.observed, evidence_refs=[f"event:{event.event_id}"]))  # fmt: skip
        if text is not None:
            spans.append((len(joined), r.scripts[-1]))
            joined += body + debug.GAP
            r.iocs += iocs_from_text(text, "string", ref)
        elif body[:2] == b"MZ" and new and programs < MAX_PROGRAMS:
            programs += 1
            static_analysis(job_id, body, r, 1, parent)
    if joined:
        script_rules(bytes(joined), spans, r)
    cover = r.coverage["scripts"]
    cover |= {"count": len(r.scripts), "windows_own": bundled, "changed_processes": o.result["changed"]}
    problems = [o.result["problem"]] if o.result["problem"] else []
    if o.result["limited"] or cover.get("omitted") or any(not s["complete"] for s in r.scripts):
        problems.append("スクリプトの内容の、保存の上限に達した")
    if o.result["changed"]:
        problems.append("検体が検査の入口を書き換えたため、それより後の内容は残っていない可能性がある")
    for message in problems:
        cover["complete"] = False
        r.errors.append(Problem(component="scripts", kind="limit", message=message))
    r.events.sort(key=lambda e: e.monotonic_ns or 0)
    r.iocs = merge_iocs(r.iocs)


def script_rules(joined: bytes, spans: list[tuple[int, dict[str, Any]]], r: Result) -> None:
    """まとめて一度だけ調べ、当たった位置から元の内容へ戻す。"""
    scan = analyze("yara", joined)
    if scan.status != "ok":
        r.problem("yara:scripts", scan)
        return
    starts = [s for s, _ in spans]
    for m in scan.result["matches"]:
        rows = []
        for s in m["strings"]:
            row = spans[bisect_right(starts, s["offset"]) - 1][1]
            if row not in rows:
                rows.append(row)
        for row in rows:
            row["rules"].append(m["rule"])
        if rows:
            r.matches.append(RuleMatch(engine="yara", rule=m["rule"], synthetic=m["fixture"],
                                       description="スクリプト: " + ("CAPE: " if m["cape"] else "") + m["description"],
                                       evidence_refs=[row["evidence_ref"] for row in rows]))  # fmt: skip


PEERS = {
    "none": "通信相手はいない",
    "mock": "固定の応答を返す、VM内の試験用の相手",
    "simulated": "VM内の模擬の相手。名前解決には必ず成功し、番地も応答も本物ではない",
}


def signatures(r: Result) -> None:
    """記録がすべて揃ってから評価する。"""
    seen = r.coverage.get("observation", {})
    if "observed_calls" not in seen:
        return
    available: set[str] = {"direct_nt", "runner"} | ({"memory"} if r.coverage["memory"]["count"] else set())
    mine = [e for e in r.events if not e.parameters.get("background")]
    recorded = frozenset(behavior.CALLS)
    if r.coverage["api"]["processes"]:
        available.add("direct_api")
        recorded |= apis.CALLS.keys()
    matches, attack = evaluate(mine, available, not seen["complete"] or not r.coverage["api"]["received_all"], recorded)
    r.matches += matches
    r.attack += attack


def calls(job_id: str, x: ExecutionResult, r: Result) -> None:
    """プログラムがWindowsのDLLの関数を呼んだ記録。Windows自身が中で呼んだものは、初めから含まない。"""
    others = set(r.coverage.get("observation", {}).get("background", {}).get("processes", []))
    cover = r.coverage["api"] = {
        "count": 0, "processes": 0, "complete": False, "received_all": False, "functions": len(apis.CALLS),
        "scope": "プログラム自身のコードから、記録の対象の関数を呼んだもの。"
                 "一つの関数につき、1プロセス256回（一部は1024回）まで",
    }  # fmt: skip
    if not x.apis:
        return
    o = analyze("apis", x.apis)
    if o.status != "ok":
        r.problem("apis", o)
        return
    found = o.result
    processes = {int(p): v for p, v in found["processes"].items() if int(p) not in others}
    r.held = processes
    record = sha256(x.apis)
    r.blobs.append(x.apis)
    r.artifacts.append(Artifact(job_id=job_id, sha256=record, size=len(x.apis), kind="apis", name="apis",
                                method="guest_channel", basis=Basis.observed))  # fmt: skip
    started = {e.subject.process_id: e for e in r.events if e.action == "process_start"}
    received = not (found["malformed"] or found["missing"] or found["omitted"] or "apis" in x.cut)
    for c in found["calls"]:
        if c["pid"] in others:
            continue
        given = dict(list(c["arguments"].items())[:MAX_ARGUMENTS])
        start = started.get(c["pid"])
        try:
            r.events.append(Event(
                job_id=job_id, seq=0, monotonic_ns=c["ns"], timestamp_utc=guest_time(x, c["ns"]),
                origin=Origin.direct_api, category=apis.CALLS[c["api"]][0], action=c["api"], outcome=c["outcome"],  # type: ignore[arg-type]
                subject=Subject(process_id=c["pid"], thread_id=c["tid"],
                                process_name=start.subject.process_name if start else None,
                                parent_ref=start.subject.parent_ref if start else None),
                parameters=given | {"library": c["dll"], "caller": c["from"]}
                | ({"from_memory": True} if c["memory"] else {}) 
                | ({"return": c["return"], "elapsed_ns": c["elapsed"]} if "return" in c else {}),
                evidence_refs=[f"blob:{record}@{c['at'][0]}+{c['at'][1]}"],
                observed_or_inferred=Basis.observed, backend="sable-runtime",
                coverage="full" if received else "partial",
            ))  # fmt: skip
        except ValueError as e:
            received = False
            r.errors.append(Problem(component="apis", kind="error", message=f"不正なイベント: {e}"[:1000]))
            continue
        cover["count"] += 1
    r.events.sort(key=lambda e: e.monotonic_ns or 0)
    cut = sorted({name for p in processes.values() for name in p["limited"]})
    ended = all(p["ended"] for p in processes.values())
    cover |= {
        "processes": len(processes), "received_all": received, "complete": received and ended and not cut,
        "reached_limit": cut, "not_ended": sum(not p["ended"] for p in processes.values()),
        "overwritten": sum(p["gone"] for p in processes.values()), "missing": found["missing"],
        "malformed": found["malformed"], "omitted": found["omitted"],
    }  # fmt: skip
    if not received:
        r.errors.append(Problem(component="apis", kind="limit", message="Win32 APIの記録に欠落がある"))


def _rule_names(digest: str, r: Result) -> dict[str, list[dict[str, Any]]]:
    mine = [
        m for m in r.matches if m.engine == "yara" and any(ref.startswith(f"blob:{digest}@") for ref in m.evidence_refs)
    ]
    return {kind: [{"name": m.rule, "meta": {"description": m.description}, "strings": []} for m in mine
                   if m.description.startswith("CAPE: ") == (kind == "cape_yara")]
            for kind in ("yara", "cape_yara")}  # fmt: skip


def _pe_kind(pe: dict[str, Any]) -> str:
    wide, view = (
        pe.get("machine") == "x64",
        {2: "GUI", 3: "console", 1: "native"}.get(pe.get("subsystem", 0), "unknown"),
    )
    kind = ("DLL) (" if pe.get("library_entry") or pe.get("exports") else "") + view
    return f"PE32{'+' if wide else ''} executable ({kind}) {'x86-64' if wide else 'Intel 80386'}, for MS Windows"


def cape_signatures(job_id: str, name: str, data: bytes, r: Result) -> None:
    """導入時に取得したCAPEの挙動シグネチャ。足りない記録があるものは、該当なしとせず、判断できないとする。"""
    seen = r.coverage.get("observation", {})
    if "observed_calls" not in seen or not r.coverage["api"]["processes"]:
        return
    if "SABLE_CAPE_SIGNATURES" not in os.environ:
        r.coverage["cape_signatures"] = {"status": "not_installed"}
        return
    digest = sha256(data)
    target: dict[str, Any] = {
        "name": name, "path": name, "size": len(data), "sha256": digest,
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "type": _pe_kind(r.static["pe"]) if r.static.get("pe") else "data",
        "strings": [s["value"] for s in (r.static.get("strings") or {}).get("strings", [])], **_rule_names(digest, r),
    }  # fmt: skip

    bodies = {sha256(b): b for b in r.blobs}

    def sums(digest: str) -> dict[str, str]:
        body = bodies.get(digest)
        return {} if body is None else {n: hashlib.new(n, body, usedforsecurity=False).hexdigest()
                                        for n in ("md5", "sha1")}  # fmt: skip

    def files(*kinds: str) -> list[dict[str, Any]]:
        return [{"name": [a.name.rsplit("\\", 1)[-1]], "path": a.name, "guest_paths": [a.name],
                 "size": a.size, "type": "", "sha256": a.sha256, **sums(a.sha256), **_rule_names(a.sha256, r)}
                for a in r.artifacts if a.kind in kinds]  # fmt: skip

    complete = bool(seen["complete"] and r.coverage["api"]["complete"])
    given = results.build(
        r.events, r.network, target, file_type(data, name), job_id, files("extracted"), files("dropped")
    )
    o = analyze("cape_signatures", json.dumps({"results": given, "complete": complete}).encode())
    if o.status != "ok":
        r.coverage["cape_signatures"] = {"status": o.status}
        r.problem("cape_signatures", o)
        return
    found = o.result
    known = {e.event_id for e in r.events}
    for m in found["matches"]:
        refs = [f"event:{i}" for i in dict.fromkeys(m["events"]) if i in known][:32]
        detail = "、".join(m["details"])[:800]
        text = m["description"] + (f"（{detail}）" if detail else "")
        attack = [t for t in m["ttps"] if re.fullmatch(r"T\d{4}(\.\d{3})?", t)]
        r.matches.append(RuleMatch(engine="cape", rule=m["name"], evidence_refs=refs, attack=attack,
                                   description=text))  # fmt: skip
        condition = "CAPEのシグネチャの一致による候補。攻撃行動の確認ではない"
        r.attack += [AttackMapping(technique=t, source_rule=m["name"], evidence_refs=refs, synthetic=False,
                                   condition=condition) for t in attack if refs]  # fmt: skip
    r.coverage["cape_signatures"] = {
        "status": "ok", "revision": found["revision"], "loaded": found["loaded"], "match": len(found["matches"]),
        "no_match": len(found["no_match"]), "unknown": found["unknown"], "not_loaded": found["failed"],
    }  # fmt: skip
    r.engines["cape_signatures"] = found["revision"][:12]
    if found["failed"]:
        r.errors.append(Problem(component="cape_signatures", kind="error", message="読み込めないシグネチャがある: "
                                + "、".join(found["failed"])[:900]))  # fmt: skip


def observe(job_id: str, x: ExecutionResult, r: Result, network: Network = "none") -> None:
    """実行中に記録したシステムコールと通信を r.events と r.network へ加える。"""
    r.coverage["network_peer"] = {"mode": network, "note": PEERS[network]}
    if not x.events and not x.pcap:
        r.coverage["observation"] = {"complete": False, "reason": "観測データを受け取っていない"}
        return
    o = analyze("behavior", behavior.pack(x.events, x.pcap))
    if o.status != "ok":
        r.problem("behavior", o)
        r.coverage["observation"] = {"complete": False, "reason": o.message}
        return
    calls, net = o.result["calls"], o.result["network"]
    offset = x.clock_start[1] - x.clock_start[0] if x.clock_start else None

    def utc(mono: int) -> datetime | None:
        return guest_time(x, mono)

    clock = (x.clock_start[0], x.clock_end[0]) if x.clock_start and x.clock_end else None
    names: dict[int, str] = {}
    parents: dict[int, int] = {}
    for c in calls["events"]:
        if c["call"] == "ProcessStart":
            names.setdefault(c["pid"], c["parameters"].get("path", "").rsplit("\\", 1)[-1])
        elif c["call"] == "NtCreateUserProcess" and c["outcome"] == "success" and "child" in c["parameters"]:
            parents.setdefault(c["parameters"]["child"], c["pid"])
    complete = not (calls["malformed"] or calls["missing"] or calls["omitted"] or net["omitted"] or x.truncated
                    or {"events", "pcap"} & set(x.cut)
                    or x.packets_lost) and net["complete"] and x.clock_end is not None  # fmt: skip
    level: Any = "full" if complete else "partial"
    kept = integrity.check(calls, net["flows"], clock, x.exit_code, not complete)
    r.coverage["record_check"] = kept
    if kept["findings"]:
        r.errors.append(Problem(component="record_check", kind="error",
                                message=("記録に食い違いがある: " + "、".join(kept["findings"]))[:900]))  # fmt: skip
        level = "partial"
    log, pcap = sha256(x.events), sha256(x.pcap)
    found: list[Event] = []
    for c in calls["events"]:
        try:
            # システムコールではなく、ランタイムが残す記録
            own = {"ProcessStart": "process_start", "DebugPointSet": debug.SET, "DebugPoint": debug.HIT}.get(c["call"])
            origin = Origin.debugger if c["category"] == "debug" else Origin.runner if own else Origin.direct_nt
            found.append(Event(
                job_id=job_id, seq=0, monotonic_ns=c["ns"], timestamp_utc=utc(c["ns"]),
                origin=origin, category=c["category"],
                action=own or c["call"], outcome="success" if own else c["outcome"],
                subject=Subject(process_id=c["pid"], thread_id=c["tid"], parent_ref=parents.get(c["pid"]),
                                process_name=names.get(c["pid"])),
                parameters=c["parameters"] | ({"background": True} if c["background"] else {}),
                evidence_refs=[f"blob:{log}@{c['at'][0]}+{c['at'][1]}"],
                observed_or_inferred=Basis.observed, backend="sable-runtime", coverage=level,
            ))  # fmt: skip
        except ValueError as e:
            complete = False
            r.errors.append(Problem(component="behavior", kind="error", message=f"不正なイベント: {e}"[:1000]))
    inner = [id(f) for f in integrity.relayed(net["flows"])]
    opened = integrity.decrypted(net["flows"], calls["events"])
    for n, plain_flow in opened.items():
        start, length = plain_flow["at"]
        net["flows"][n] |= {"http": plain_flow["http"], "decrypted": {
            "evidence_ref": f"blob:{pcap}@{start}+{length}",
            **{k: plain_flow[k] for k in ("sent_bytes", "sent_hex", "sent_text", "received_bytes", "received_hex",
                                          "received_text")}}}  # fmt: skip
    hidden = {id(f) for f in opened.values()}
    net["flows"] = [f for f in net["flows"] if id(f) not in hidden]
    connects = [e for e in found if e.category == "network" and e.parameters.get("operation") == "connect"]
    flows = []
    for f in net["flows"]:
        first, last = f.pop("first_ns"), f.pop("last_ns")
        start_ns = None if offset is None else max(first - offset, 0)
        f["duration_ns"] = last - first
        f["relay"] = id(f) in inner
        host = f"[{f['destination']}]" if ":" in f["destination"] else f["destination"]
        target = f"{host}:{f['destination_port']}"
        refer(f, pcap)
        ref = f["evidence_ref"]
        when = None if start_ns is None else utc(start_ns)
        event = Event(job_id=job_id, seq=0, monotonic_ns=start_ns, timestamp_utc=when,
                      origin=Origin.pcap, category="network", action=f"{f['protocol']}_flow", outcome="success",
                      parameters=plain(f), evidence_refs=[ref],
                      observed_or_inferred=Basis.observed, backend="sable-runtime", coverage=level)  # fmt: skip
        found.append(event)
        # 同じ宛先への接続要求のうち、最初のパケットの直前1秒以内で最も近いものを対応づける（推定）
        near = [c for c in connects if start_ns is not None and c.parameters.get("address") == target
                and 0 <= start_ns - (c.monotonic_ns or 0) < 1_000_000_000]  # fmt: skip
        by = max(near, key=lambda c: c.monotonic_ns or 0, default=None)
        flows.append(f | {"event_id": event.event_id, "related_event_id": by and by.event_id,
                          "related_process_id": by and by.subject.process_id,
                          "background": bool(by and by.parameters.get("background")),
                          "relation_basis": by and Basis.inferred.value})  # fmt: skip
    found.sort(key=lambda e: e.monotonic_ns or 0)
    r.events += found
    r.coverage["observation"] = {
        "complete": complete, "method": "nt_syscall + pcap", "events": len(calls["events"]),
        "observed_calls": sorted(set(behavior.CALLS) - behavior.NOT_SYSCALLS), "missing": calls["missing"],
        "malformed": calls["malformed"], "omitted": calls["omitted"], "packets": net["packets"],
        "packets_lost": x.packets_lost, "pcap_complete": net["complete"], "background": calls["background"],
    }  # fmt: skip
    if not complete:
        r.errors.append(Problem(component="behavior", kind="limit", message="観測した記録に欠落または不正な行がある"))
    r.network += flows
    r.iocs = merge_iocs([*r.iocs, *network_iocs(flows, "observed", network == "simulated")])
    if net["packets"]:
        suricata(x.pcap, False, r)


def process(kind: str, job_id: str, data: bytes, stop: Callable[[], bool]) -> Result:
    r = Result()
    if kind == "replay":
        replay(job_id, data, r)
    elif not stop():
        static_analysis(job_id, data, r)
        if not r.configs:
            r.configs.append(ConfigRecord(parser_id="none", parser_version="-", status="unsupported",
                                          source_sha256=sha256(data), reason="対応するパーサーがない"))  # fmt: skip
    if kind == "upload":
        not_synthetic(r)
    r.iocs = merge_iocs(r.iocs)
    return r
