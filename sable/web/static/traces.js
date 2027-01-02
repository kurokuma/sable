"use strict";
// ファイルとレジストリの変更を、行ったプロセスと結び付ける。根拠は記録したシステムコールだけで、記録にない主体は補わない。
const CHANGES = { file: new Set(["create", "write", "delete", "rename", "resize", "overwrite", "supersede"]), registry: new Set(["create", "set_value", "delete_value", "delete_key"]) };
const TYPES = { 0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 7: "REG_MULTI_SZ", 11: "REG_QWORD" };
const AUTORUN = "persistence_"; // 自動起動の判定はサーバー側のシグネチャが行い、画面はその名前だけを見る
const KINDS = [[/\.(exe|dll|sys|scr|com|cpl|ocx|msi)$/i, "プログラム"], [/\.(bat|cmd|js|jse|vbs|vbe|wsf|ps1|psm1|hta|sct)$/i, "スクリプト"], [/\.(lnk|url|pif)$/i, "ショートカット"]];

// 表示と突合せに使う、見慣れた形のパス
const tidy = (path) => String(path ?? "").replace(/^\\\?\?\\/, "").replace(/^\\REGISTRY\\USER\\S-1-5-21-[\d-]+_Classes/i, "HKCU\\Software\\Classes")
  .replace(/^\\REGISTRY\\USER\\S-1-5-21-[\d-]+/i, "HKCU").replace(/^\\REGISTRY\\MACHINE/i, "HKLM").replace(/^\\REGISTRY\\USER/i, "HKU").replace(/^HKEY_CURRENT_USER/, "HKCU").replace(/^HKEY_LOCAL_MACHINE/, "HKLM").replace(/^HKEY_CLASSES_ROOT/, "HKCR").replace(/^HKEY_USERS/, "HKU").replace(/(?!^)\\+$/, "");

function valueText(p) {
  const bytes = Uint8Array.from((p.data_hex ?? "").match(/../g) ?? [], (x) => parseInt(x, 16)), v = new DataView(bytes.buffer);
  const cut = Number(p.size ?? 0) > bytes.length ? "…（ここまで記録）" : "";
  if ([1, 2, 7].includes(p.type)) return new TextDecoder("utf-16le").decode(bytes.subarray(0, bytes.length & ~1)).replace(/\0+$/, "").replaceAll("\0", "\n") + cut;
  if (p.type === 4 && bytes.length === 4) return `${v.getUint32(0, true)}（0x${v.getUint32(0, true).toString(16)}）`;
  if (p.type === 11 && bytes.length === 8) return String(v.getBigUint64(0, true));
  return (p.data_hex ?? "") + cut;
}

// 変更された対象ごとに一件。by は PID → 行った操作と回数
function changesOf(r, ix) {
  const all = new Map(), images = new Map();
  const entry = (kind, path, value) => {
    const key = [kind, path, value ?? ""].join("\n").toLowerCase() + (value === undefined ? "" : "\nvalue");
    if (!all.has(key)) all.set(key, { kind, path, value, by: new Map(), rules: new Set(), steps: 0, first: null, gone: false, passing: false, folder: false, done: false, saved: [], ran: [], autorun: [], data: null, type: null });
    return all.get(key);
  };
  const note = (x, e, word) => {
    const pid = e.subject.process_id, ok = e.outcome === "success", text = word + (ok ? "" : `（${OUTCOMES[e.outcome] ?? e.outcome}）`), mine = x.by.get(pid) ?? new Map();
    x.by.set(pid, mine.set(text, (mine.get(text) ?? 0) + 1));
    x.steps += 1;
    x.first ??= e.monotonic_ns;
    x.done ||= ok;
    for (const rule of ix.flagged.get(e.event_id) ?? []) x.rules.add(rule);
    return ok;
  };
  for (const e of r.behavior) {
    const p = e.parameters;
    if (!CHANGES[e.category]?.has(p.operation) || p.background || e.subject.process_id === null || !p.path) continue;
    const x = entry(e.category, tidy(p.path), p.value), ok = note(x, e, verb(e));
    if (!ok) continue;
    x.folder ||= !!p.directory;
    x.passing ||= !!p.delete_on_close; // 閉じると消える約束で開いたもの
    x.gone = x.passing || ["delete", "delete_value", "delete_key", "rename"].includes(p.operation);
    if (p.operation === "delete_key") for (const y of all.values()) if (y.kind === "registry" && y.path.toLowerCase() === x.path.toLowerCase()) y.gone = true; // 値も一緒に消える
    if (p.operation === "set_value") Object.assign(x, { data: valueText(p), type: p.type });
    if (p.operation === "rename" && p.target) {
      const to = tidy(p.target), y = entry("file", /^([a-z]:)?\\/i.test(to) ? to : x.path.slice(0, x.path.lastIndexOf("\\") + 1) + to);
      note(y, e, `${x.path.split("\\").pop()}から改名`);
      y.gone = false;
    }
  }
  const list = [...all.values()], files = new Map(list.filter((x) => x.kind === "file").map((x) => [x.path.toLowerCase(), x]));
  for (const a of saved(r)) files.get(a.name.toLowerCase())?.saved.push(a);
  for (const p of ix.processes.values()) if (p.path) files.get(tidy(p.path).toLowerCase())?.ran.push(p.pid);
  for (const x of list.filter((y) => y.kind === "registry" && y.data && isAutorun(y))) {
    for (const [path, f] of files) if (!f.folder && x.data.toLowerCase().includes(path)) f.autorun.push(x);
  }
  return { list, files };
}
const isAutorun = (x) => [...x.rules].some((rule) => rule.startsWith(AUTORUN));
const changed = (kind, pid) => ix.changes.list.filter((x) => x.kind === kind && (pid === undefined || x.by.has(pid)));
const nameOf = (pid) => `${ix.processes.get(pid)?.name || "名前は不明"}（${pid}）`;
const kindOf = (x) => x.folder ? "フォルダー" : KINDS.find(([test]) => test.test(x.path))?.[1] ?? "そのほか";
const keyName = (x) => x.value === undefined ? null : x.value || "（既定）";

// 最初のプロセスから、行ったプロセスまで
function lineOf(pid) {
  const out = [];
  for (let p = ix.processes.get(pid); p && !out.includes(p); p = ix.processes.get(p.parent)) out.unshift(p);
  return out.map((p) => p.name || `PID ${p.pid}`).join(" → ");
}
const who = (x) => h("div", { className: "who" }, [...x.by].map(([pid, did]) => h("div", {},
  h("button", { type: "button", className: "link", title: "プロセスの詳細を見る", onclick: () => showProcess(pid) }, nameOf(pid)),
  h("small", {}, [...did].map(([word, n]) => n > 1 ? `${word} ${n}回` : word).join("、")), lineOf(pid).includes(" → ") && h("small", {}, lineOf(pid)))));
const marks = (x) => {
  const flag = (text, warn, go) => h(go ? "button" : "span", { ...(go && { type: "button", onclick: go }), className: warn ? "flag" : "" }, warn && icon("alert"), text);
  const found = [...[...x.rules].map((rule) => flag(rule, true, () => explore({ rule, changes: false }))), ...x.autorun.map((y) => flag(`自動起動に登録（${keyName(y)}）`, true, () => trace("registry", null, y.path))),
    ...x.ran.map((pid) => flag(`${nameOf(pid)}として実行`, false, () => showProcess(pid))), ...(x.gone ? [flag(x.kind === "file" && !x.folder ? "後で消えた（改名を含む）" : "後で消えた", false)] : []), ...(x.done ? [] : [flag("変更は成功していない", false)])];
  return found.length > 0 && h("div", { className: "does" }, found);
};
const when = (x) => x.first === null ? "" : ix.at(x.first).toFixed(0);

// 別の画面から、プロセスや語で絞って開く。一度だけ使う
let wanting = null;
function trace(kind, pid, word = "") {
  const tab = kind === "file" ? "files" : "registry";
  wanting = { tab, pid, word };
  if (location.hash.endsWith(`/${tab}`)) draw(tab); else open(tab)();
}
function asked(tab) {
  const w = wanting?.tab === tab ? wanting : null;
  wanting = null;
  return { start: w?.word ? `"${w.word}"` : "", preset: w?.pid != null ? { "プロセス": nameOf(w.pid) } : {} };
}
const searchable = (x) => [x.path, x.value, x.data, ...x.rules, ...[...x.by.keys()].map((pid) => `${nameOf(pid)} ${lineOf(pid)}`), ...x.saved.map((a) => a.sha256)].join("\n");
const byProcess = ["プロセス", (x) => [...x.by.keys()].map(nameOf)], byVerb = ["操作", (x) => [...new Set([...x.by.values()].flatMap((m) => [...m.keys()].map((w) => w.endsWith("から改名") ? "改名" : w)))]];
const SERVICES_NOTE = "Windowsのサービスに頼んで行わせた変更（タスクの登録など）は、ここに出ないことがあります。";

// 自動起動の設定。レジストリとファイルの両方から集める
function autoruns(r) {
  const found = ix.changes.list.filter(isAutorun), about = new Map(r.matches.map((m) => [m.rule, m.description]));
  if (!found.length) return null;
  return panel(`自動起動の設定（${found.length}）`, h("ul", { className: "list" }, found.map((x) => h("li", { className: "autorun" },
    h("b", {}, [...x.rules].filter((k) => k.startsWith(AUTORUN)).map((k) => about.get(k) ?? k).join("、")),
    h("div", { className: "mono" }, x.path, keyName(x) && ` [${keyName(x)}]`), x.data !== null && h("pre", { className: "command" }, x.data || "（空）"),
    [...ix.changes.files.values()].filter((f) => f.autorun.includes(x)).map((f) => h("div", {}, "起動されるファイルは検体が作ったもの: ", h("button", { type: "button", className: "link mono", onclick: () => trace("file", null, f.path) }, f.path))),
    x.gone && h("small", {}, "実行中に消されている"), who(x)))));
}

function filesTab(r) {
  const list = changed("file").sort((a, b) => isAutorun(b) - isAutorun(a) || a.folder - b.folder || a.first - b.first), known = new Set(list.flatMap((x) => x.saved)), rest = saved(r).filter((a) => !known.has(a));
  const { start, preset } = asked("files"), from = (a) => a.kind === "dropped" ? "検体が書込み" : a.kind === "guest_file" ? "不明（実行部品を含む）" : `展開（${a.method}）`;
  return h("div", { className: "stack" }, r.execution && h("h2", {}, "作成・変更・削除されたファイル"), r.execution && finder([["ファイル", (x) => [mono(x.path), marks(x)]], ["行ったプロセスと操作", who], ["種類", kindOf, "w"], ["最初 ms", when, "n"],
    ["保存した内容", (x) => x.saved.map((a) => h("div", {}, size(a.size), h("small", { className: "mono", title: a.sha256 }, a.sha256.slice(0, 16)))), "w"]],
  list, [byProcess, byVerb, ["種類", kindOf]], "ファイルの変更は記録されていません", start, { text: searchable, preset }), r.execution && h("p", { className: "note" }, SERVICES_NOTE),
  (rest.length > 0 || !r.execution) && h("h2", {}, r.execution ? "作ったプロセスが分からないファイルと、検体から取り出したファイル" : "検体から取り出したファイル"),
  (rest.length > 0 || !r.execution) && finder([["パス", (a) => a.name], ["大きさ", (a) => size(a.size), "n"], ["由来", from], ["SHA-256", (a) => mono(a.sha256)]], rest, [["由来", from]], "保存したファイルはありません"));
}

function registryTab(r) {
  if (!r.execution) return empty("静的解析だけなので、レジストリの記録はありません");
  const { start, preset } = asked("registry"), list = changed("registry").sort((a, b) => isAutorun(b) - isAutorun(a) || (b.value !== undefined) - (a.value !== undefined) || a.first - b.first);
  return h("div", { className: "stack" }, autoruns(r) ?? h("p", { className: "note" }, "自動起動の設定に当たる変更は見つかりませんでした。調べているのは、Runキー、サービス、Winlogon、スタートアップフォルダーなど、ルールのある場所だけです。"),
    h("h2", {}, "作成・変更・削除されたキーと値"), finder([["キーと値", (x) => [mono(x.path), keyName(x) && h("div", {}, h("b", {}, keyName(x)), x.type !== null && h("span", { className: "dim" }, ` ${TYPES[x.type] ?? `種類${x.type}`}`)), marks(x)]],
      ["書き込んだ内容", (x) => x.data === null ? "" : h("div", { className: "mono value" }, x.data || "（空）")], ["行ったプロセスと操作", who], ["最初 ms", when, "n"]],
    list, [byProcess, byVerb, ["対象", (x) => x.value === undefined ? "キー" : "値"], ["場所", (x) => x.path.split("\\")[0]]], "レジストリの変更は記録されていません", start, { text: searchable, preset }),
    h("p", { className: "note" }, SERVICES_NOTE));
}

// プロセスの詳細に出す、そのプロセスが変えたもの。注意が要るものを先にする
function changedBy(pid, kind, title) {
  const weight = (x) => isAutorun(x) * 8 + (x.autorun.length > 0) * 4 + (x.ran.length > 0) * 4 + (x.saved.length > 0) * 2 + (x.data !== null) - x.folder;
  const list = changed(kind, pid).sort((a, b) => weight(b) - weight(a) || a.first - b.first);
  return list.length > 0 && h("div", {}, h("h3", {}, `${title}（${list.length}）`), h("ul", { className: "list" }, list.slice(0, 8).map((x) => h("li", {}, mono(x.path + (keyName(x) ? ` [${keyName(x)}]` : "")),
    h("small", {}, [...x.by.get(pid).keys()].join("、"), x.data ? `: ${x.data.slice(0, 200)}` : ""), marks(x)))),
  h("button", { type: "button", className: "quiet", onclick: () => trace(kind, pid) }, `${kind === "file" ? "ファイル" : "レジストリ"}の変更をすべて見る`));
}
function originOf(p) {
  const f = p.path && ix.changes.files.get(tidy(p.path).toLowerCase()), by = f ? [...f.by.keys()] : [];
  return by.length > 0 && h("span", { className: "links-list" }, by.map((pid) => h("button", { type: "button", className: "link", onclick: () => showProcess(pid) }, `${nameOf(pid)}が${[...f.by.get(pid).keys()].join("、")}`)));
}
