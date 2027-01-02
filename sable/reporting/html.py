"""自己完結したHTMLレポート。検体由来の値はすべてエスケープし、スクリプトも外部参照も使わない。"""

from __future__ import annotations

import base64
import html
import unicodedata
from typing import Any

from ..core.models import Origin, Report
from .brief import brief

WORDS = {
    "ja": {"title": "解析レポート",
           "notice": "これは無害なfixtureによる合成データであり、現実の脅威ではない。",
           "uploaded": "利用者が投入した検体の静的解析。実行はしていない。",
           "uploaded_ran": "利用者が投入した検体を、使い捨てのVMで実行した記録。検体はVM内の記録を偽造できる。",
           "verdict": "良性・悪性の判定はしていない。",
           "summary": "要約", "facts": "要約の根拠",
           "overview": "解析の条件", "execution": "実行", "errors": "エラーと制約",
           "coverage": "観測範囲", "configs": "抽出設定", "matches": "ルール", "iocs": "IOC候補", "behavior": "挙動",
           "network": "通信", "scripts": "実行の直前のスクリプト", "debug": "観測点", "requests": "DNS・HTTP・TLS",
           "screens": "画面", "screens_note": "横に送ると実行順に見られる。時刻はゲストの申告値。",
           "calls": "Win32 APIの呼出し", "restored": "復元したインポート情報",
           "sections": "PEセクション", "imports": "インポート", "artifacts": "派生物", "attack": "ATT&CK候補",
           "none": "なし", "more": "件を省略"},
    "en": {"title": "Analysis report", "notice": "Synthetic data from harmless fixtures; not a real-world threat.",
           "uploaded": "Static analysis of a submitted sample. It was not run.",
           "uploaded_ran": "A submitted sample, run in a disposable VM. The sample can forge records made inside it.",
           "verdict": "No benign/malicious verdict was made.",
           "summary": "Summary", "facts": "Evidence for the summary",
           "overview": "Conditions", "execution": "Execution",
           "errors": "Errors and limits", "coverage": "Coverage", "configs": "Extracted configuration",
           "matches": "Rules", "iocs": "IOC candidates", "behavior": "Behavior",
           "network": "Network", "scripts": "Scripts as they were about to run",
           "debug": "Debug points", "requests": "DNS, HTTP, TLS", "screens": "Screens",
           "screens_note": "Scroll sideways to step through the run. Times are reported by the guest.",
           "calls": "Win32 API calls", "restored": "Imports restored from memory", "sections": "PE sections",
           "imports": "Imports", "artifacts": "Artifacts", "attack": "ATT&CK candidates", "none": "None",
           "more": "more omitted"},
}  # fmt: skip
STYLE = (
    "body{font:15px/1.6 system-ui,sans-serif;max-width:70rem;margin:2rem auto;padding:0 1rem;color:#1b1f24}"
    "h3{font-size:1rem;margin:1rem 0 .3rem}li{overflow-wrap:anywhere}small{color:#5b6570}"
    "table{border-collapse:collapse;width:100%;font-size:13px}td,th{border-bottom:1px solid #d5dae0;text-align:left;"
    "padding:.3rem .5rem;vertical-align:top;overflow-wrap:anywhere}h2{margin-top:2rem;font-size:1.1rem}"
    ".film{display:flex;gap:1rem;overflow-x:auto;scroll-snap-type:x mandatory;border:1px solid #d5dae0;padding:.5rem}"
    ".film figure{flex:0 0 100%;margin:0;scroll-snap-align:start}.film img{max-width:100%;height:auto;display:block}"
    "pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;border:1px solid #d5dae0;padding:.5rem;"
    "margin:.3rem 0}"
    ".notice{border:1px solid #c08a00;padding:.5rem 1rem}"
)
MAX_ROWS, MAX_CELL = 500, 400


def clean(value: Any) -> str:
    """制御文字や表示方向の上書きを可視化してからエスケープする。"""
    text = value if isinstance(value, str) else "" if value is None else str(value)
    if len(text) > MAX_CELL:
        text = text[:MAX_CELL] + f"… (+{len(text) - MAX_CELL})"
    return visible(text, "")


def visible(text: str, keep: str = "\t\n") -> str:
    """keep に挙げた制御文字だけは、そのまま残す。"""
    shown = "".join(f"\\u{ord(c):04x}" if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co") and c not in keep else c
                    for c in text.replace("\r\n", "\n" if keep else "\r\n"))  # fmt: skip
    return html.escape(shown, quote=True)


def contents(flow: dict[str, Any]) -> tuple[str, str]:
    """送った内容と受け取った内容。復号できたTLSでは、復号した内容。"""
    f = flow.get("decrypted") or flow
    return f["sent_text"] or f["sent_hex"], f["received_text"] or f["received_hex"]


def render(r: Report, lang: str = "ja", images: dict[str, bytes] | None = None) -> str:
    """images は画面のPNG（sha256ごと）。SABLEが作り直した画像だけを渡す。"""
    w = WORDS[lang]

    def film() -> str:
        first = next((e.monotonic_ns for e in r.behavior if e.monotonic_ns is not None), 0) or 0
        frames = [
            f'<figure><img alt="{clean(w["screens"])} {n}" width="{s.width}" height="{s.height}" '
            f'src="data:image/png;base64,{base64.b64encode(images[s.sha256]).decode()}">'
            f"<figcaption>{n} / {len(r.screenshots)} ({(s.monotonic_ns - first) / 1e9:.2f} s)</figcaption></figure>"
            for n, s in enumerate(r.screenshots, 1) if images and s.sha256 in images
        ]  # fmt: skip
        inner = (
            f'<p>{w["screens_note"]}</p><div class="film">{"".join(frames)}</div>' if frames else f"<p>{w['none']}</p>"
        )
        return f"<h2>{w['screens']}</h2>{inner}"

    def table(title: str, head: list[str], rows: list[list[Any]]) -> str:
        body = "".join("<tr>" + "".join(f"<td>{clean(c)}</td>" for c in row) + "</tr>" for row in rows[:MAX_ROWS])
        more = f"<p>{len(rows) - MAX_ROWS} {w['more']}</p>" if len(rows) > MAX_ROWS else ""
        heads = "".join(f"<th>{clean(h)}</th>" for h in head)
        inner = f"<table><tr>{heads}</tr>{body}</table>{more}" if rows else f"<p>{w['none']}</p>"
        return f"<h2>{w[title]}</h2>{inner}"

    def pairs(d: dict[str, Any]) -> list[list[Any]]:
        """入れ子は一項目一行に分け、長さの上限で一部の値が隠れないようにする。"""
        rows: list[list[Any]] = []
        for k, v in d.items():
            rows += [[f"{k}.{n}", x] for n, x in v.items()] if isinstance(v, dict) else [[k, v]]
        return rows

    def script_texts() -> str:
        out = ""
        for s in r.scripts:
            head = f"{s['order']}. {s['host']} PID {s['process_id']} {s['name']} {', '.join(s['rules'])}"
            body = f"<pre>{visible(s['text'])}</pre>" if s["text"] is not None else f"<p>{s['size']} bytes</p>"
            more = " …" if s["text_cut"] or not s["complete"] else ""
            out += f"<h3>{clean(head)}</h3>{body}{more}<small>{clean(s['evidence_ref'])}</small>"
        return f"<h2>{w['scripts']}</h2>{out}"

    told = brief(r, lang)

    def summary() -> str:
        out = f"<h2>{w['summary']}</h2>"
        for s in told["sections"]:
            lines = "".join(f"<li>{clean(x['text'])} <small>[{clean(', '.join(x['evidence']))}]</small></li>"
                            for x in s["lines"])  # fmt: skip
            out += f"<h3>{clean(s['title'])}</h3><ul>{lines}</ul>"
        return out

    pe = r.static.get("pe", {})
    calls = [e for e in r.behavior if e.origin is Origin.direct_api]
    parts = [
        summary(),
        table("overview", ["", ""], [*pairs(r.sample), ["type", r.job.file_type], ["job", r.job.job_id],
                                     ["state", r.job.state],
                                     ["reason", r.job.reason], *pairs(r.engine_versions)]),
        table("execution", ["", ""], pairs(r.execution or {})),
        film(),
        table("errors", ["component", "kind", "message"], [[e.component, e.kind, e.message] for e in r.errors]),
        table("coverage", ["", ""], pairs(r.coverage)),
        table("configs", ["parser", "status", "field", "value", "evidence"],
              [[c.parser_id, c.status, k, v, ", ".join(c.evidence_refs)] for c in r.configs
               for k, v in (c.model_dump(include={"family_candidate", "CNCs", "campaign", "botnet", "version", "mutex",
                                                  "user_agent", "build", "extra"}, exclude_none=True).items()
                            if c.status in ("ok", "partial") else [("reason", c.reason)])]),
        table("matches", ["engine", "rule", "status", "synthetic", "reason", "evidence"],
              [[m.engine, m.rule, m.status, m.synthetic, m.reason, ", ".join(m.evidence_refs[:4])] for m in r.matches]),
        table("attack", ["technique", "rule", "condition", "synthetic"],
              [[a.technique, a.source_rule, a.condition, a.synthetic] for a in r.attack_mapping]),
        table("iocs", ["type", "value", "basis", "synthetic", "sources"],
              [[i.type, i.value, i.basis, i.synthetic, ", ".join(i.sources)] for i in r.ioc_candidates]),
        table("network", ["protocol", "source", "destination", "packets", "sent", "received", "process", "basis"],
              [[f["protocol"], f"{f['source']}:{f['source_port']}", f"{f['destination']}:{f['destination_port']}",
                f["packets"], *contents(f),
                f["related_process_id"], f["relation_basis"]] for f in r.network]),
        table("requests", ["protocol", "host", "request", "result", "evidence"],
              [["dns", q["name"], q["type"], ", ".join(a["value"] for a in m["answers"]), m["evidence_ref"]]
               for f in r.network for m in f["dns"] if m["response"] or not any(x["response"] for x in f["dns"])
               for q in m["questions"]]
              + [["https (decrypted)" if f["tls"] else "http", h["host"],
                   f"{h['method']} {h['uri']}", h.get("status"), f["evidence_ref"]]
                 for f in r.network for h in f["http"]]
              + [["tls", f["tls"]["server_name"], "", "", f["evidence_ref"]] for f in r.network if f["tls"]]),
        *([script_texts()] if r.scripts else []),
        *([table("debug", ["order", "point", "address", "arguments", "data", "rules", "synthetic", "evidence"],
                 [[d["order"], d["point"], d["address"], ", ".join(d["arguments"]), d["data_text"] or d["data_hex"],
                   ", ".join(d["rules"]), d["synthetic"], d["evidence_ref"]] for d in r.debug])] if r.debug else []),
        table("behavior", ["seq", "origin", "basis", "pid", "category", "action", "outcome", "parameters"],
              [[e.seq, e.origin, e.observed_or_inferred, e.subject.process_id, e.category, e.action, e.outcome,
                e.parameters] for e in r.behavior if e.origin is not Origin.direct_api]),
        *([table("calls", ["seq", "pid", "library", "function", "outcome", "parameters"],
                 [[e.seq, e.subject.process_id, e.parameters.get("library"), e.action, e.outcome,
                   {k: v for k, v in e.parameters.items() if k != "library"}] for e in calls])] if calls else []),
        *([table("restored", ["kind", "process", "address", "dll", "names"],
                 [[i["kind"], i["process_id"], i["address"], dll,
                   ", ".join(f["function"] for f in i["functions"] if f["library"] == dll)]
                  for i in r.imports for dll in dict.fromkeys(f["library"] for f in i["functions"])])]
          if r.imports else []),
        table("sections", ["name", "rva", "size", "entropy", "sha256"],
              [[s["name"], hex(s["rva"]), s["raw_size"], s["entropy"], s["sha256"]] for s in pe.get("sections", [])]),
        table("imports", ["dll", "names"], [[k, ", ".join(v)] for k, v in pe.get("imports", {}).items()]),
        table("facts", ["id", "kind", "basis", "data", "evidence"],
              [[f["id"], f["kind"], f["basis"], f["data"], ", ".join(f["evidence_refs"])] for f in told["facts"]]),
        table("artifacts", ["kind", "name", "size", "sha256", "parent"],
              [[a.kind, a.name, a.size, a.sha256, a.parent_sha256] for a in r.artifacts]),
    ]  # fmt: skip
    notice = w["notice" if r.fixture_mode else "uploaded_ran" if r.execution else "uploaded"]
    return (
        f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" '
        f"content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">"
        f"<title>{w['title']}</title><style>{STYLE}</style>"
        f'</head><body><h1>{w["title"]}</h1><p class="notice">{notice}<br>{w["verdict"]}</p>'
        + "".join(parts) + "</body></html>"
    )  # fmt: skip
