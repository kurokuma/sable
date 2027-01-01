"""ゲスト内の記録に食い違いがないか。

検体がゲストの管理者になれば、記録は消すことも作ることもできる。ここで分かるのは、辻褄の合わない記録だけである。
食い違いがないことは、記録が本物である証拠にはならない。
"""

from __future__ import annotations

from collections import Counter
from ipaddress import ip_address
from typing import Any

MAX_FINDINGS = 20
NOTE = "検体はゲスト内の記録を偽造できる。食い違いがないことは、記録が本物である証拠にはならない。"
PEER = "127.0.0.2"
CONNECTS = frozenset({"connect", "send_to"})


def _place(text: Any) -> tuple[str, int] | None:
    """IPv4射影アドレスをIPv4に揃えた (アドレス, ポート)。"""
    try:
        host, port = str(text).rsplit(":", 1)
        ip = ip_address(host.strip("[]"))
        return str(getattr(ip, "ipv4_mapped", None) or ip), int(port)
    except ValueError:
        return None


def relayed(flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """実行部品の中の名前解決の中継。検体の問い合わせと同じ内容（番号だけ違う）が、本来の宛先にも出ているものだけ。

    一つの通信で続けて尋ねることがあるので、最初の問い合わせで比べる。
    """
    asked = tuple({f["sent_hex"][4:] for f in flows if f["protocol"] == "udp" and f["destination_port"] == 53
                   and len(f["sent_hex"]) > 4})  # fmt: skip
    return [
        f
        for f in flows
        if f["protocol"] == "udp" and f["destination"] == "127.0.0.1" and f["sent_hex"][4:].startswith(asked)
    ]


def decrypted(flows: list[dict[str, Any]], calls: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """復号した内容の通信を、元のTLSの通信（flowsの位置）に対応づける。

    模擬の相手は、復号した内容を127.0.0.2へ、元と同じ送信元ポートで流す。検体自身がそこへ接続した記録があれば、区別できないので使わない。
    """
    if any(_place(e["parameters"].get("address")) == (PEER, 80) for e in calls):
        return {}
    outer = {f["source_port"]: n for n, f in enumerate(flows) if f.get("tls") and f["destination"] != PEER}
    return {outer[f["source_port"]]: f for f in flows
            if (f.get("source"), f["destination"], f["destination_port"]) == (PEER, PEER, 80)
            and f["source_port"] in outer}  # fmt: skip


def check(
    calls: dict[str, Any],
    flows: list[dict[str, Any]],
    clock: tuple[int, int] | None,
    exit_code: int | None,
    incomplete: bool,
) -> dict[str, Any]:
    """calls と flows は behavior ワーカーの出力。clock と exit_code は、検体とは別の権限で動くゲストのinitの申告値。"""
    events = calls["events"]
    others = set(calls["background"]["processes"])
    found: list[str] = []
    if calls["repeated"]:
        found.append(f"同じ通し番号の記録が{calls['repeated']}件ある")
    if clock and (outside := sum(not clock[0] <= e["ns"] <= clock[1] for e in events)):
        found.append(f"実行時間の外の時刻を持つ記録が{outside}件ある")
    starts = Counter(e["pid"] for e in events if e["call"] == "ProcessStart")
    children = {e["parameters"].get("child") for e in events if e["call"] == "NtCreateUserProcess"}
    if many := sorted(p for p, n in starts.items() if n > 1):
        found.append(f"開始の記録が重複したプロセスがある: PID {', '.join(map(str, many[:8]))}")
    if not incomplete:  # 途中までの記録では、ないことを食い違いとは言えない
        if unborn := sorted({e["pid"] for e in events} - set(starts)):
            found.append(f"開始の記録がないプロセスがある: PID {', '.join(map(str, unborn[:8]))}")
        first = next((e["pid"] for e in events if e["call"] == "ProcessStart"), None)
        if orphans := sorted(p for p in starts if p != first and p not in children and p not in others):
            found.append(f"起動した記録がないプロセスがある: PID {', '.join(map(str, orphans[:8]))}")
        asked = {_place(e["parameters"].get("address")) for e in events
                 if e["parameters"].get("operation") in CONNECTS}  # fmt: skip
        inner = [*relayed(flows), *decrypted(flows, events).values()]
        silent = [f for f in flows if f["protocol"] in ("tcp", "udp") and f not in inner
                  and _place(f"{f['destination']}:{f['destination_port']}") not in asked]  # fmt: skip
        if silent:
            shown = ", ".join(f"{f['protocol']} {f['destination']}:{f['destination_port']}" for f in silent[:8])
            found.append(f"通信はあるが、接続の記録がない: {shown}")
        last = [e["parameters"] for e in events if e["pid"] == first and e["call"] == "NtTerminateProcess"]
        ended = [p.get("code") for p in last if p.get("self")]
        # Linuxの終了状態に残るのは下位8ビットだけ
        if exit_code is not None and ended and exit_code & 0xFF not in {(c or 0) & 0xFF for c in ended}:
            found.append(f"終了コードが一致しない: 記録は{ended[-1]}、ゲストのinitは{exit_code}")
    status = "inconsistent" if found else "incomplete" if incomplete else "consistent"
    return {"status": status, "findings": found[:MAX_FINDINGS], "note": NOTE}
