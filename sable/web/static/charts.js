"use strict";
// 解析結果の図。app.js より先に読み込み、描くときに app.js の h() を使う。検体由来の値は文字列としてだけ入れる。
// 件数の多さは1色の濃淡、種類は位置と文字で示す。検出だけに注意の色と記号を使う。
const ICONS = {
  process: "M3 5h18v14H3zM3 9h18M7 13l2 1.5L7 16M12 16h4", file: "M6 3h8l4 4v14H6zM14 3v4h4", registry: "M4 4h7v7H4zM13 13h7v7h-7zM13 4h7v7h-7zM4 13h7v7H4z",
  network: "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18", memory: "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  code: "M9 7l-5 5l5 5M15 7l5 5l-5 5", system: "M4 5h16v10H4zM9 19h6M12 15v4", ipc: "M4 8h13l-3-3M20 16H7l3 3",
  debug: "M12 4v16M4 12h16M12 7a5 5 0 1 0 0 10a5 5 0 0 0 0-10", screen: "M3 5h18v12H3zM8 21h8", config: "M5 7h14M5 12h14M5 17h9", alert: "M12 4l9 16H3zM12 10v4M12 17v.5",
};
const LANES = ["process", "file", "registry", "network", "memory", "system", "ipc", "debug"];
const BINS = 60;

function svg(tag, attrs, ...children) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  e.append(...children);
  return e;
}
const icon = (name) => svg("svg", { viewBox: "0 0 24 24", "aria-hidden": "true", class: "icon" }, svg("path", { d: ICONS[name] }));
const place = (e, styles) => { for (const [k, v] of Object.entries(styles)) e.style.setProperty(k, v); return e; };
const percent = (x) => `${(x * 100).toFixed(3)}%`;
const seconds = (ms) => ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(ms < 10000 ? 2 : 1)}秒`;

// ---- 吹き出し。図の一つ一つの印に付ける。同じ値は表でも読める
const tip = Object.assign(document.createElement("div"), { id: "tip", hidden: true });
document.body.append(tip);
function hint(target, lines) {
  const show = (x, y) => {
    tip.replaceChildren(...lines().map((t, n) => h(n ? "span" : "b", {}, t)));
    tip.hidden = false;
    const box = tip.getBoundingClientRect();
    place(tip, { left: `${Math.max(4, Math.min(x + 12, innerWidth - box.width - 8))}px`, top: `${y + 16 + box.height > innerHeight ? y - box.height - 10 : y + 16}px` });
  };
  const hide = () => { tip.hidden = true; };
  target.addEventListener("pointermove", (e) => show(e.clientX, e.clientY));
  target.addEventListener("pointerleave", hide);
  target.addEventListener("focus", () => { const b = target.getBoundingClientRect(); show(b.left, b.bottom - 12); });
  target.addEventListener("blur", hide);
  return target;
}

// ---- レポート一件分の索引
function indexOf(r) {
  const timed = r.behavior.filter((e) => e.monotonic_ns !== null);
  const began = timed[0]?.monotonic_ns ?? 0;
  const at = (ns) => (ns - began) / 1e6;
  const end = Math.max(1, ...timed.slice(-1).map((e) => at(e.monotonic_ns)), ...timed.filter((e) => e.action === "guest_stop").map((e) => at(e.monotonic_ns)));
  const byId = new Map(r.behavior.map((e) => [e.event_id, e])), rules = new Map(), flagged = new Map();
  for (const m of r.matches.filter((x) => x.status === "match")) {
    const events = m.evidence_refs.filter((x) => x.startsWith("event:")).map((x) => byId.get(x.slice(6))).filter(Boolean);
    if (!events.length) continue;
    rules.set(m.rule, new Set([...(rules.get(m.rule) ?? []), ...events.map((e) => e.event_id)]));
    for (const e of events) flagged.set(e.event_id, [...(flagged.get(e.event_id) ?? []), m.rule]);
  }
  const processes = new Map();
  const entry = (pid) => {
    const p = processes.get(pid) ?? { pid, name: "", command: "", path: "", code: null, failed: [], parent: null, service: false, start: null, stop: null, last: 0, counts: {}, rules: new Set(), touches: new Set() };
    processes.set(pid, p);
    return p;
  };
  for (const e of r.behavior) {
    const pid = e.subject?.process_id;
    if (pid === null || pid === undefined) continue;
    const p = entry(pid);
    if (e.parameters.operation === "create" && e.category === "process") {
      if (e.outcome !== "success") p.failed.push(e.parameters.command ?? e.parameters.path ?? "");
      else if (e.parameters.child !== undefined && !e.parameters.background) { // 始まる前に止められた子も、起動した側の記録から載せる
        const child = entry(e.parameters.child), path = e.parameters.path ?? "";
        child.parent ??= pid;
        child.name ||= path.split("\\").pop();
        child.command ||= e.parameters.command ?? "";
        child.path ||= path;
      }
    }
    if (e.subject.process_name) p.name = e.subject.process_name;
    if (e.subject.parent_ref !== null) p.parent = e.subject.parent_ref;
    if (e.action === "process_start") Object.assign(p, { start: at(e.monotonic_ns), command: e.parameters.command || p.command, path: e.parameters.path || p.path, service: !!e.parameters.background });
    if (e.monotonic_ns !== null) p.last = Math.max(p.last, at(e.monotonic_ns));
    if (e.parameters.operation === "terminate" && e.parameters.self) Object.assign(p, { stop: at(e.monotonic_ns), code: e.parameters.code ?? null });
    if (e.origin === "direct_api") p.calls = (p.calls ?? 0) + 1; // 同じ操作のシステムコールが別にあるので、件数には足さない
    else if (!QUIET.has(e.parameters.operation)) p.counts[e.category] = (p.counts[e.category] ?? 0) + 1;
    for (const rule of flagged.get(e.event_id) ?? []) p.rules.add(rule);
    const q = e.parameters, child = processes.get(q.process);
    // 子を起動するときは、動き出す前の子へ必ず引数などを書く。実行できる領域の確保や、スレッドの操作などは含めない
    const launch = child?.parent === pid && child.start === null && (q.operation === "write_process" || q.operation === "allocate_in_process" && !(q.protect & 0xf0));
    if (/_in_process$|_into_process$|^write_process$/.test(q.operation ?? "") && q.process !== undefined && !launch) p.touches.add(q.process);
  }
  for (const f of r.network) {
    const p = processes.get(f.related_process_id);
    if (p) p.flows = (p.flows ?? 0) + 1;
  }
  return { at, end, rules, flagged, processes, closed: new Set(), services: false };
}

// ---- 時系列。横が時刻、縦が種類。濃さが件数。onpick(種類, 開始, 終了) は、押したマスか、なぞった範囲
function timeline(ix, events, { range, onpick }) {
  const lanes = LANES.filter((c) => events.some((e) => e.category === c)), width = ix.end / BINS;
  if (!lanes.length) return empty("条件に合う記録はありません");
  const bin = (e) => Math.min(BINS - 1, Math.max(0, Math.floor(ix.at(e.monotonic_ns) / width)));
  const cells = new Map(), marks = new Map();
  for (const e of events) {
    if (e.monotonic_ns === null) continue;
    const key = `${e.category} ${bin(e)}`, c = cells.get(key) ?? { total: 0, kinds: {} };
    cells.set(key, c);
    c.total += 1;
    c.kinds[verb(e)] = (c.kinds[verb(e)] ?? 0) + 1;
    for (const rule of ix.flagged.get(e.event_id) ?? []) marks.set(bin(e), (marks.get(bin(e)) ?? new Set()).add(rule));
  }
  const most = Math.max(...[...cells.values()].map((c) => c.total));
  const level = (n) => n ? 1 + Math.min(4, Math.floor(Math.log(n) / Math.log(Math.max(most, 2)) * 4.999)) : 0;
  const span = (n) => `${seconds(n * width)} 〜 ${seconds((n + 1) * width)}`;
  const plot = h("div", { className: "plot" });
  if (marks.size) {
    plot.append(h("div", { className: "lane alerts" }, [...marks].map(([n, rules]) => hint(place(h("button", { type: "button", className: "alert",
      ariaLabel: `${span(n)}の検出: ${[...rules].join("、")}`, onclick: () => onpick(null, n * width, (n + 1) * width) }, icon("alert")), { left: percent((n + .5) / BINS) }),
    () => ["検出", ...rules, span(n)]))));
  }
  for (const c of lanes) {
    plot.append(h("div", { className: "lane" }, Array.from({ length: BINS }, (_, n) => {
      const found = cells.get(`${c} ${n}`), cell = h("i", { className: `heat${level(found?.total)}` });
      cell.dataset.lane = c;
      cell.dataset.bin = n;
      return found ? hint(cell, () => [`${found.total}件`, CATEGORIES[c], ...Object.entries(found.kinds).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => `${k} ${v}`), span(n)]) : cell;
    })));
  }
  const chosen = h("div", { className: "chosen", hidden: true });
  const mark = (from, to) => { chosen.hidden = false; place(chosen, { left: percent(from / ix.end), width: percent((to - from) / ix.end) }); };
  if (range) mark(...range);
  plot.append(chosen);
  let from = null;
  const where = (e) => { const b = plot.getBoundingClientRect(); return Math.min(Math.max((e.clientX - b.left) / b.width, 0), 1) * ix.end; };
  plot.addEventListener("pointerdown", (e) => {
    if (e.button || e.target.closest(".alert")) return;
    from = { ms: where(e), x: e.clientX, cell: e.target.closest("i") };
    plot.setPointerCapture(e.pointerId);
  });
  plot.addEventListener("pointermove", (e) => {
    if (from && Math.abs(e.clientX - from.x) > 4) { const to = where(e); mark(Math.min(from.ms, to), Math.max(from.ms, to)); }
  });
  plot.addEventListener("pointercancel", () => { from = null; chosen.hidden = !range; if (range) mark(...range); });
  plot.addEventListener("pointerup", (e) => {
    if (!from) return;
    const begin = from, to = where(e);
    from = null;
    if (Math.abs(e.clientX - begin.x) > 4) onpick(null, Math.min(begin.ms, to), Math.max(begin.ms, to));
    else if (begin.cell && cells.has(`${begin.cell.dataset.lane} ${begin.cell.dataset.bin}`)) {
      const n = Number(begin.cell.dataset.bin);
      onpick(begin.cell.dataset.lane, n * width, (n + 1) * width);
    }
  });
  const ticks = [0, .25, .5, .75, 1].map((t) => place(h("span", {}, seconds(t * ix.end)), { left: percent(t) }));
  return h("div", { className: "timeline" },
    h("div", { className: "names" }, marks.size > 0 && h("span", {}, "検出"), lanes.map((c) => h("span", {}, icon(c), CATEGORIES[c]))),
    plot, h("div", { className: "axis" }, ticks),
    h("p", { className: "key" }, "マスを押すか、横になぞると、その時間の記録に絞ります。", h("span", {}, "少ない", [1, 2, 3, 4, 5].map((n) => h("i", { className: `heat${n}` })), `多い（最大${most}件）`)));
}

// ---- プロセスツリー。線が起動の親子を表し、一つずつにコマンドラインと動きを付ける
function processTree(ix, { onpick, onrule, selected }) {
  const all = [...ix.processes.values()].filter((p) => p.start !== null || p.parent !== null);
  if (!all.length) return empty("プロセスの記録はありません");
  const closed = ix.closed, box = h("div", { className: "lineage" }), known = new Set(all.map((p) => p.pid));
  const shown = (list) => list.filter((p) => ix.services || !p.service).sort((a, b) => (a.start ?? 0) - (b.start ?? 0));
  const childrenOf = (pid) => shown(all.filter((p) => p.parent === pid && p.pid !== pid));
  const countOf = (p, c) => CHANGES[c] ? changed(c, p.pid).length : p.counts[c]; // ファイルとレジストリは、変えた対象の数
  const card = (p, kids) => {
    const from = p.start ?? 0, to = Math.max(from, p.stop ?? (p.service ? p.last : ix.end));
    const bar = place(h("i", {}), { left: percent(Math.min(from / ix.end, .99)), width: percent(Math.max((to - from) / ix.end, .01)) });
    const line = h("div", { className: "proc" + (p.service ? " service" : "") + (p.rules.size ? " hit" : "") + (selected === p.pid ? " selected" : "") },
      kids.length > 0 && h("button", { type: "button", className: "fold", ariaLabel: `${p.name || p.pid}の子を${closed.has(p.pid) ? "開く" : "たたむ"}`, ariaExpanded: String(!closed.has(p.pid)),
        onclick: () => { if (!closed.delete(p.pid)) closed.add(p.pid); fill(); } }, closed.has(p.pid) ? "＋" : "−"),
      h("button", { type: "button", className: "open", ariaPressed: String(selected === p.pid), onclick: () => onpick(p.pid) },
        h("span", { className: "title" }, icon("process"), h("b", {}, p.name || "名前は不明"), h("small", {}, `PID ${p.pid}`), h("small", {}, p.start === null ? "開始の記録なし" : `${seconds(from)}に開始`),
          p.code !== null && h("small", {}, `終了コード ${p.code}`)),
        p.command && h("code", {}, p.command),
        hint(h("span", { className: "life" }, bar), () => [seconds(to - from), `開始 ${p.start === null ? "不明" : seconds(from)}`, p.stop === null ? "終了の記録なし" : `終了 ${seconds(p.stop)}`])),
      (p.rules.size > 0 || p.touches.size > 0 || LANES.some((c) => c !== "process" && countOf(p, c))) && h("div", { className: "does" },
        [...p.rules].map((rule) => h("button", { type: "button", className: "flag", title: "根拠の記録を見る", onclick: () => onrule(rule, p.pid) }, icon("alert"), rule)),
        [...p.touches].map((pid) => h("span", { className: "flag" }, icon("alert"), `PID ${pid}の中を操作`)),
        LANES.filter((c) => c !== "process" && countOf(p, c)).map((c) => h(...(CHANGES[c] ? ["button", { type: "button", title: "変更したものを見る", onclick: () => trace(c, p.pid) }] : ["span", {}]), icon(c), `${CATEGORIES[c]} ${countOf(p, c)}`))));
    return line;
  };
  const branch = (list, seen) => h("ul", {}, list.filter((p) => !seen.has(p.pid)).map((p) => {
    const kids = childrenOf(p.pid);
    return h("li", {}, card(p, kids), kids.length > 0 && !closed.has(p.pid) && branch(kids, new Set(seen).add(p.pid)));
  }));
  const fill = () => {
    tip.hidden = true;
    const hidden = all.filter((p) => p.service).length;
    box.replaceChildren(branch(shown(all.filter((p) => !known.has(p.parent) || p.parent === p.pid)), new Set()),
      ...(hidden ? [h("button", { type: "button", className: "quiet", onclick: () => { ix.services = !ix.services; fill(); } }, ix.services ? "Windowsのサービスを隠す" : `Windowsのサービスも表示（${hidden}件）`)] : []));
  };
  fill();
  return box;
}

// ---- どのプロセスが、どこと通信したか
function networkMap(r, ix, onpick) {
  const names = new Map(r.network.flatMap((f) => f.dns.flatMap((m) => m.answers.map((a) => [a.value, m.questions[0]?.name ?? ""]))));
  const flows = r.network.filter((f) => !f.relay);
  if (!flows.length) return null;
  const group = (key) => { const m = new Map(); for (const f of flows) { const k = key(f); m.set(k, [...(m.get(k) ?? []), f]); } return m; };
  const bytes = (list) => list.reduce((n, f) => n + f.sent_bytes + f.received_bytes, 0);
  const to = (f) => `${f.destination}:${f.destination_port}`, by = (f) => f.related_process_id ?? null;
  const left = [...group(by).keys()], all = [...group(to)].sort((a, b) => bytes(b[1]) - bytes(a[1])), right = all.slice(0, 20);
  const lines = svg("svg", { viewBox: "0 0 100 100", preserveAspectRatio: "none", class: "links" });
  const most = Math.max(1, ...flows.map((f) => f.sent_bytes + f.received_bytes));
  for (const [n, [, list]] of right.entries()) {
    for (const pid of new Set(list.map(by))) {
      const mine = list.filter((f) => by(f) === pid), a = (left.indexOf(pid) + .5) / left.length * 100, b = (n + .5) / right.length * 100;
      const path = svg("path", { d: `M0 ${a}C50 ${a} 50 ${b} 100 ${b}`, "vector-effect": "non-scaling-stroke", "stroke-width": (1.5 + 5 * Math.log1p(bytes(mine)) / Math.log1p(most)).toFixed(1) });
      lines.append(hint(path, () => [size(bytes(mine)), `${pid === null ? "不明なプロセス" : ix.processes.get(pid)?.name ?? `PID ${pid}`} から ${right[n][0]}`, `送信 ${size(mine.reduce((s, f) => s + f.sent_bytes, 0))}、受信 ${size(mine.reduce((s, f) => s + f.received_bytes, 0))}`]));
    }
  }
  return h("div", {}, place(h("div", { className: "netmap" },
    h("div", { className: "side" }, left.map((pid) => h("div", { className: "node" }, icon("process"), h("b", {}, pid === null ? "対応するプロセスは不明" : ix.processes.get(pid)?.name || "プロセス"), pid !== null && h("small", {}, `PID ${pid}`)))),
    lines,
    h("div", { className: "side" }, right.map(([where, list]) => h("button", { type: "button", className: "node", onclick: () => onpick(where) }, icon("network"), h("b", {}, names.get(list[0].destination) || where),
      h("small", {}, `${list[0].protocol.toUpperCase()} ${where} · ${size(bytes(list))}`))))), { "--rows": Math.max(left.length, right.length) }),
  h("p", { className: "note" }, `線の太さは通信量の目安です。プロセスとの対応は、時刻と宛先からの推定です。${all.length > right.length ? `通信量の多い${right.length}件の宛先だけを描いています。` : ""}`));
}

// ---- セクションのエントロピー。8に近いほど、圧縮や暗号化されたデータに似る
const entropyChart = (sections) => h("div", { className: "bars" },
  sections.map((s) => h("div", { className: "bar-row" }, h("span", { className: "mono" }, s.name || "（名前なし）"),
    hint(h("div", { className: "track" }, place(h("i", {}), { width: percent(Math.min(s.entropy / 8, 1)) })), () => [s.entropy.toFixed(2), s.name || "（名前なし）", `大きさ ${size(s.raw_size)}`]), h("b", {}, s.entropy.toFixed(2)))),
  h("div", { className: "bar-row", ariaHidden: "true" }, h("span", {}), h("div", { className: "axis" }, [0, 2, 4, 6, 8].map((n) => place(h("span", {}, n), { left: percent(n / 8) }))), h("b", {})),
  h("p", { className: "note" }, "0から8で、点線は7です。7を超えるものは、圧縮や暗号化されたデータの可能性があります。それだけで悪性とは言えません。"));

// ---- ATT&CK。戦術ごとに並べる
const TACTICS = { "実行": ["T1059", "T1106", "T1129", "T1053", "T1204", "T1047"], "永続化": ["T1547", "T1543", "T1574", "T1136", "T1546", "T1037"], "権限昇格": ["T1134", "T1068", "T1548"],
  "防御回避": ["T1055", "T1027", "T1070", "T1112", "T1140", "T1218", "T1480", "T1497", "T1562", "T1564", "T1620", "T1622", "T1036"], "認証情報": ["T1003", "T1056", "T1555", "T1552"],
  "探索": ["T1010", "T1012", "T1016", "T1033", "T1057", "T1082", "T1083", "T1087", "T1518", "T1614"], "収集": ["T1113", "T1115", "T1005", "T1560"],
  "指令と通信": ["T1071", "T1095", "T1105", "T1571", "T1573"], "影響": ["T1486", "T1489", "T1490", "T1529", "T1565", "T1496"] };
function attackMap(mapping, onrule, rules) {
  const columns = new Map();
  for (const a of mapping) {
    const tactic = Object.keys(TACTICS).find((t) => TACTICS[t].includes(a.technique.split(".")[0])) ?? "そのほか";
    const techniques = columns.get(tactic) ?? new Map();
    columns.set(tactic, techniques.set(a.technique, (techniques.get(a.technique) ?? new Set()).add(a.source_rule)));
  }
  const order = [...Object.keys(TACTICS), "そのほか"].filter((t) => columns.has(t));
  return h("div", { className: "tactics" }, order.map((t) => h("div", {}, h("h3", {}, t), [...columns.get(t)].map(([id, by]) =>
    h("div", { className: "technique" }, h("b", {}, id), [...by].map((rule) => rules.has(rule) ? h("button", { type: "button", className: "link", onclick: () => onrule(rule) }, rule) : h("small", {}, rule)))))));
}
