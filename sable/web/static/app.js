"use strict";
// 検体由来の値は h() が文字列として入れる。HTMLとして解釈させず、リンクにもしない。
const $ = (id) => document.getElementById(id);
if (!location.hash.startsWith("#/")) history.replaceState(null, "", "/#/"); // 以前の認証つきのURLも、そのまま開ける

function h(tag, attrs, ...children) {
  const e = Object.assign(document.createElement(tag), attrs);
  e.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return e;
}

async function request(path, options = {}) {
  const r = await fetch("/api/v1" + path, options);
  if (r.ok) return r;
  const detail = (await r.json().catch(() => ({}))).detail;
  throw Object.assign(new Error(typeof detail === "string" ? detail : `要求が正しくありません（${r.status}）`), { status: r.status });
}
const get = async (path) => (await request(path)).json();
const post = async (path, body) => (await request(path, {
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
})).json();

function say(text) {
  $("message").textContent = text;
  $("message").hidden = !text;
}
const guard = (f) => async (...a) => {
  try { say(""); return await f(...a); } catch (e) { say(e.message); }
};

// ---- 表示の言葉
const STATES = { accepted: ["受付", "live"], validating: ["確認中", "live"], queued: ["待機中", "live"], running: ["実行中", "live"],
  processing: ["解析中", "live"], reporting: ["まとめ中", "live"], complete: ["完了", "good"], partial: ["一部のみ", "warn"],
  timed_out: ["時間切れ", "warn"], cancelled: ["中止", ""], rejected: ["拒否", "bad"], failed: ["失敗", "bad"] };
const GROUPS = { "すべて": () => true, "進行中": (j) => active(j), "完了": (j) => j.state === "complete",
  "一部のみ": (j) => ["partial", "timed_out", "cancelled"].includes(j.state), "失敗・拒否": (j) => ["failed", "rejected"].includes(j.state) };
const SOURCES = { fixture: "登録済み", upload: "アップロード", archive: "暗号化ZIP", url: "URL" };
const PROFILES = { static: "静的解析", standard: "VMで実行", diagnostic: "VMで実行（デバッガ観測）" };
const CATEGORIES = { process: "プロセス", file: "ファイル", registry: "レジストリ", network: "通信", memory: "メモリ", debug: "デバッガ", runner: "実行基盤", system: "システム", ipc: "プロセス間の合図と共有", thread: "スレッド" };
const WORDS = { start: "開始", evaluate: "スクリプトの実行", create: "作成", terminate: "終了", open: "開く", read: "読込み", write: "書込み", delete: "削除",
  undelete: "削除の取消し", rename: "改名", resize: "サイズ変更", overwrite: "上書き", supersede: "置換え", set_value: "値の設定",
  open_process: "ほかのプロセスを開く", write_process: "ほかのプロセスへの書込み", allocate_in_process: "ほかのプロセスでの領域確保",
  protect_in_process: "ほかのプロセスの保護の変更", map_into_process: "ほかのプロセスへの対応づけ", unmap_in_process: "ほかのプロセスの対応づけの解除",
  start_thread_in_process: "ほかのプロセスでのスレッド開始", queue_apc_in_process: "ほかのプロセスへのAPC", set_context_in_process: "ほかのプロセスの実行位置の変更",
  resume_process: "ほかのプロセスの再開",
  query_value: "値の参照", delete_value: "値の削除", delete_key: "キーの削除", bind: "待受け準備", connect: "接続", send: "送信",
  receive: "受信", send_to: "送信", receive_from: "受信", keep: "保存", set_point: "観測点の設置", point: "観測点に到達" };
const OUTCOMES = { success: "成功", denied: "拒否", failed: "失敗", unobserved: "未観測", unknown: "未確定" };
const ENGINES = { yara: "YARA", capa: "capa", signature: "シグネチャ", cape: "CAPEのシグネチャ", suricata: "Suricata" };
const LAYERS = { system: "操作（システムコールなど）", api: "Win32 APIの呼出し", "": "両方" };
const QUIET = new Set(["open", "read", "query_value", "bind", "open_process", "resume_process"]);
const LIMIT = 500;

const active = (j) => STATES[j.state][1] === "live";
const badge = (j) => h("span", { className: "badge " + STATES[j.state][1] }, STATES[j.state][0]);
const size = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
const mono = (text) => h("span", { className: "mono" }, text ?? "");
const title = (j) => j.name || [j.fixture_id, fixtures.find((f) => f.fixture_id === j.fixture_id)?.name].filter(Boolean).join(" ");
const panel = (name, ...children) => h("section", { className: "panel" }, name && h("h2", {}, name), ...children);
const empty = (text) => h("p", { className: "empty" }, text);
const facts = (rows) => h("dl", {}, rows.filter(([, v]) => v !== null && v !== undefined && v !== "")
  .flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));

// 列は [見出し, 値を作る関数, 種類]。種類 n は数値、w は折り返さない。
function table(columns, list, none = "なし") {
  if (!list.length) return empty(none);
  return h("div", { className: "panel flush" },
    h("table", {}, h("thead", {}, h("tr", {}, columns.map(([k, , c]) => h("th", { className: c ?? "" }, k)))),
      h("tbody", {}, list.slice(0, LIMIT).map((x) => h("tr", {}, columns.map(([, f, c]) => h("td", { className: c ?? "" }, f(x) ?? "")))))),
    list.length > LIMIT && empty(`先頭の${LIMIT}件を表示。全体はJSONで確認できます`));
}

// ---- 投入
let fixtures = [], policy = {}, files = [];

function choose(way) {
  for (const b of $("ways").children) {
    b.setAttribute("aria-selected", b.dataset.way === way);
    $("way-" + b.dataset.way).hidden = b.dataset.way !== way;
  }
}
$("ways").onclick = (e) => e.target.dataset.way && choose(e.target.dataset.way);

// 選んだファイルの種類。先頭だけを読み、見せるためにだけ使う。実際の判定はサーバーが行う
async function typeOf(f) {
  const v = new DataView(await f.slice(0, 4096).arrayBuffer()), u16 = (at) => at + 2 <= v.byteLength ? v.getUint16(at, true) : 0;
  const ends = f.name.toLowerCase().match(/\.(bat|cmd|js|jse|vbs|vbe|wsf|ps1)$/);
  if (u16(0) === 0x4b50) return "ZIP";
  if (u16(0) !== 0x5a4d) return ends ? `スクリプト（${ends[1]}）` : "その他";
  const at = v.byteLength >= 64 ? v.getUint32(60, true) : 0, cpu = { 0x8664: "x64", 0x14c: "x86", 0xaa64: "ARM64" }[u16(at + 4)];
  return u16(at) !== 0x4550 ? "MZ" : `${u16(at + 22) & 0x2000 ? "DLL" : "EXE"}${cpu ? `（${cpu}）` : ""}`;
}
function pick(list) {
  files = [...list];
  const large = files.filter((f) => f.size > policy.max_upload_bytes);
  const marks = files.map(() => h("span", { className: "badge" }));
  $("picked").replaceChildren(...files.map((f, n) => h("li", {}, h("div", { className: "grow" }, f.name), marks[n], h("span", {}, size(f.size)))));
  $("way-file").classList.remove("has-dll");
  files.forEach(async (f, n) => {
    marks[n].textContent = await typeOf(f);
    if (files[n] === f && /^(DLL|ZIP)/.test(marks[n].textContent)) $("way-file").classList.add("has-dll");
  });
  $("picked").hidden = !files.length;
  $("send-file").disabled = !files.length || large.length > 0;
  say(large.length ? `${large[0].name} は上限の${size(policy.max_upload_bytes)}を超えています` : "");
}
$("picker").onchange = () => pick($("picker").files);
for (const type of ["dragover", "dragleave", "drop"]) {
  addEventListener(type, (e) => e.preventDefault()); // 外側へ落としてもページを離れない
  $("drop").addEventListener(type, (e) => {
    $("drop").classList.toggle("over", type === "dragover");
    if (type === "drop") pick(e.dataTransfer.files);
  });
}

// 一件だけならレポートへ、複数なら一覧へ
function arrived(jobs) {
  if (jobs.length === 1) location.hash = `#/job/${jobs[0].job_id}`;
  else guard(list)();
}
// 投入した検体の実行。機器で承認されていなければ選べず、送るたびに選び直す
function offerRun(form) {
  const on = policy.execute_samples;
  const box = h("input", { type: "checkbox", disabled: !on });
  const note = h("p", { className: "note" }, on ? "選ばなければ静的解析だけを行います。実行できるのはx64版とx86版のEXEとDLL、スクリプト（bat、cmd、js、jse、vbs、vbe、wsf、ps1）です。外部へは通信せず、VMの中の模擬の相手が答えます。" :
    "静的解析だけを行います。投入した検体の実行は、この機器では承認されていません（sable execution allow）。");
  const more = h("div", { className: "row", hidden: true },
    h("label", { className: "field grow" }, "引数", h("input", { name: "arguments", maxLength: 2048, autocomplete: "off", spellcheck: false, placeholder: '必要な場合だけ。例: /silent "C:\\my folder"' })),
    h("label", { className: "field for-dll" }, "DLLで呼ぶ関数", h("input", { name: "entry", maxLength: 512, autocomplete: "off", spellcheck: false, placeholder: "自動。名前か #番号" })),
    h("label", { className: "field" }, "実行時間の上限", h("select", { name: "seconds" }, [60, 30, 15].map((n) => h("option", { value: n }, `${n}秒`)))));
  box.onchange = () => { more.hidden = !box.checked; };
  $(form).querySelector(".run").replaceChildren(h("label", {}, box, " 使い捨てのVMで実行する"), more, note);
}
const running = (form) => $(form).querySelector(".run input").checked;
const options = (form) => {
  const of = (name) => $(form).querySelector(`.run [name=${name}]`).value.trim();
  return { arguments: of("arguments"), entry: of("entry"), seconds: Number(of("seconds")) };
};
const submitting = (form, work) => {
  $(form).onsubmit = async (e) => {
    e.preventDefault();
    const button = e.submitter ?? $(form).querySelector(".primary");
    button.disabled = true;
    await guard(work)();
    if (form !== "way-fixture") offerRun(form);
    button.disabled = form === "way-file" ? !files.length : form === "way-url" && !policy.url_fetch;
  };
};
submitting("way-file", async () => {
  const done = [];
  while (files.length) {
    const headers = { "X-SABLE-Name": encodeURIComponent(files[0].name) };
    if ($("zip-password").value) headers["X-SABLE-Password"] = encodeURIComponent($("zip-password").value);
    if (running("way-file")) Object.assign(headers, { "X-SABLE-Execute": "1", "X-SABLE-Options": encodeURIComponent(JSON.stringify(options("way-file"))) });
    try {
      done.push(...await (await request("/uploads", { method: "POST", headers, body: files[0] })).json());
    } catch (e) {
      if (done.length) await list();
      throw new Error(`${files[0].name}: ${e.message}`);
    }
    pick(files.slice(1));
  }
  $("zip-password").value = $("picker").value = "";
  arrived(done);
});
submitting("way-url", async () => {
  arrived(await post("/urls", { url: $("url").value, password: $("url-password").value, execute: running("way-url"), ...(running("way-url") && { options: options("way-url") }) }));
  $("url").value = $("url-password").value = "";
});
submitting("way-fixture", async () => {
  arrived([await post("/jobs", { fixture_id: $("fixture").value, variant: $("variant").value, profile: $("profile").value })]);
});
$("fixture").onchange = () => {
  const f = fixtures.find((x) => x.fixture_id === $("fixture").value);
  $("variant").replaceChildren(...f.variants.map((v) => h("option", {}, v)));
  $("profile").replaceChildren(...f.profiles.map((v) => h("option", { value: v, selected: v === "standard" }, PROFILES[v])));
};

// ---- 一覧
let jobs = [], group = "すべて", wanted = 50, timer = 0;
const chosen = new Map(), MOST = 5; // 選んだ解析。絞込みを変えても残る。MOSTは一度に比べられる数
const finished = (j) => !active(j) && !["rejected", "failed"].includes(j.state);

function choosing() {
  const picked = [...chosen.values()], boxes = [...$("jobs").querySelectorAll("input")], on = boxes.filter((b) => b.checked).length;
  const fit = picked.length >= 2 && picked.length <= MOST && picked.every(finished);
  $("compare").disabled = !fit;
  $("compare").title = fit ? "" : `レポートのある解析を2〜${MOST}件選ぶと比べられます`;
  $("remove-chosen").disabled = !picked.length;
  $("remove-chosen").textContent = picked.length ? `まとめて削除（${picked.length}件）` : "まとめて削除";
  $("unpick").hidden = !picked.length;
  $("pick-all").disabled = !boxes.length;
  $("pick-all").checked = boxes.length > 0 && on === boxes.length;
  $("pick-all").indeterminate = on > 0 && on < boxes.length;
}
$("compare").onclick = () => { location.hash = "#/compare/" + [...chosen.keys()].join(","); };
$("remove-chosen").onclick = guard(() => removeJobs([...chosen.values()]));
$("unpick").onclick = () => { chosen.clear(); rows(); };
$("pick-all").onchange = () => {
  const on = $("pick-all").checked;
  for (const box of $("jobs").querySelectorAll("input")) if (box.checked !== on) box.click();
};
function pickBox(j) {
  const box = h("input", { type: "checkbox", checked: chosen.has(j.job_id), ariaLabel: `${title(j)}を選ぶ`,
    onchange: () => { if (box.checked) chosen.set(j.job_id, j); else chosen.delete(j.job_id); choosing(); } });
  return h("td", { onclick: (e) => e.stopPropagation() }, !active(j) && box);
}

// 確認してから消す。途中で失敗しても残りを続け、消せなかったものを最後に伝える。消したかどうかを返す
async function removeJobs(targets) {
  $("ask-text").textContent = `${targets.length === 1 ? `「${title(targets[0])}」` : `次の${targets.length}件`}の解析結果と、保存した検体を削除しますか。元には戻せません。`;
  $("ask-list").replaceChildren(...(targets.length > 1 ? targets : []).map((j) =>
    h("li", {}, title(j), h("small", {}, `${new Date(j.created).toLocaleString("ja-JP")} ${STATES[j.state][0]}`))));
  $("ask-list").hidden = targets.length < 2;
  $("ask").returnValue = "";
  $("ask").showModal();
  await new Promise((done) => $("ask").addEventListener("close", done, { once: true }));
  if ($("ask").returnValue !== "yes") return false;
  const failed = [];
  for (const j of targets) {
    try {
      await request(`/jobs/${j.job_id}`, { method: "DELETE" });
    } catch (e) {
      if (e.status !== 404) { failed.push(`${title(j)}: ${e.message}`); continue; } // 404は別の画面などで削除済み
    }
    chosen.delete(j.job_id);
    if (current?.job.job_id === j.job_id) current = null;
  }
  if (!$("home").hidden) await list();
  if (failed.length) throw new Error(`${failed.length}件を削除できませんでした。${failed.slice(0, 3).join("、")}`);
  return true;
}

function rows() {
  $("states").replaceChildren(...Object.entries(GROUPS).map(([name, test]) => {
    const b = h("button", { type: "button", onclick: () => { group = name; rows(); } }, name, h("small", {}, jobs.filter(test).length));
    b.setAttribute("aria-pressed", name === group);
    return b;
  }));
  const from = $("job-source").value, how = $("job-profile").value, type = $("job-type").value, since = Number($("job-since").value);
  const shown = jobs.filter((j) => GROUPS[group](j) && (!from || j.source === from) && (!how || j.profile === how) && (!type || (j.file_type ?? "").startsWith(type)) && (!since || Date.now() - new Date(j.created) < since * 3600000));
  $("jobs").replaceChildren(...shown.map((j) => h("tr", { onclick: () => { location.hash = `#/job/${j.job_id}`; } }, pickBox(j),
    h("td", {}, h("a", { href: `#/job/${j.job_id}` }, title(j)), h("small", { className: "mono" }, j.sample_sha256.slice(0, 16))),
    h("td", { className: "w" }, j.file_type || "—"),
    h("td", { className: "w" }, SOURCES[j.source]), h("td", { className: "w" }, PROFILES[j.profile]),
    h("td", {}, badge(j), j.reason && h("small", {}, j.reason)),
    h("td", { className: "w" }, new Date(j.created).toLocaleString("ja-JP")),
    h("td", { className: "w" }, active(j) ? "" : `${((new Date(j.updated) - new Date(j.created)) / 1000).toFixed(1)}秒`),
    h("td", { onclick: (e) => e.stopPropagation() }, !active(j) &&
      h("button", { type: "button", className: "danger small", ariaLabel: `${title(j)}を削除`, onclick: guard(() => removeJobs([j])) }, "削除")))));
  $("no-jobs").hidden = shown.length > 0;
  choosing();
  $("no-jobs").textContent = jobs.length || $("job-search").value ? "条件に合う解析はありません" : "まだ解析がありません。上から検体を投入してください";
  $("more").hidden = jobs.length < wanted;
}
async function list() {
  clearTimeout(timer);
  const found = [], word = $("job-search").value.trim();
  while (found.length < wanted) {
    const part = await get(`/jobs?limit=50&offset=${found.length}${word && "&q=" + encodeURIComponent(word)}`);
    found.push(...part);
    if (part.length < 50) break;
  }
  if (word !== $("job-search").value.trim()) return;
  jobs = found;
  rows();
  if (jobs.some(active) && !$("home").hidden) timer = setTimeout(guard(list), 1000);
}
$("job-search").oninput = () => { clearTimeout(timer); timer = setTimeout(guard(list), 250); };
for (const [id, all, names] of [["job-type", "種類: すべて", { EXE: "EXE", DLL: "DLL", "スクリプト": "スクリプト", ZIP: "ZIP", "その他": "その他" }], ["job-source", "投入元: すべて", SOURCES], ["job-profile", "解析方法: すべて", PROFILES], ["job-since", "期間: すべて", { 1: "1時間以内", 24: "24時間以内", 168: "7日以内", 720: "30日以内" }]]) {
  $(id).replaceChildren(h("option", { value: "" }, all), ...Object.entries(names).map(([k, v]) => h("option", { value: k }, v)));
  $(id).onchange = rows;
}
$("find").oninput = debounce(() => current && draw(location.hash.split("/")[3]));
$("more").onclick = guard(async () => { wanted += 50; await list(); });

// ---- レポート
let current = null, ix = null, film = { urls: [], timer: 0, number: 1 };

const time = (ns) => ix.at(ns);
// Win32 APIの記録。対象らしい引数を一つ選び、残りは内容の欄に並べる
const isApi = (e) => e.origin === "direct_api";
const ASIDE = new Set(["library", "caller", "return", "from_memory", "elapsed_ns"]);
const SUBJECTS = ["CommandLine", "CmdLine", "Command", "FilePath", "ExistingFileName", "FileName", "DirectoryName", "HandleName", "ServiceName", "MutexName", "FunctionName", "Url", "URL", "ServerName", "NodeName", "ip", "ApplicationName", "ProcessName", "Name"];
function subjectOf(p) {
  if (p.Registry !== undefined) return [["Registry", "SubKey", "ValueName"], [tidy(p.Registry), p.SubKey].filter(Boolean).join("\\") + (p.ValueName === undefined ? "" : ` [${p.ValueName || "既定"}]`)];
  if (p.FunctionName) return [["FunctionName", "ModuleName"], [p.ModuleName, p.FunctionName].filter(Boolean).join(" ")];
  if (p.ip) return [["ip", "port"], `${p.ip}:${p.port ?? ""}`];
  const key = SUBJECTS.find((k) => p[k]);
  return key ? [[key], tidy(p[key])] : [[], ""];
}
const contentOf = (p) => p.library !== undefined ? Object.entries(p).filter(([k]) => !ASIDE.has(k) && !subjectOf(p)[0].includes(k)).map(([k, v]) => `${k}=${v}`).join("  ") : p.text ?? p.data_text ?? p.data_hex ?? (p.operation === "terminate" ? `終了コード ${p.code}` : p.command ?? p.target ??
  (p.operation === "keep" ? `${size(p.size)} ${p.protect}` : ""));
const targetOf = (p) => p.library !== undefined ? subjectOf(p)[1] : (p.process === undefined ? "" : `PID ${p.process} `) + (p.point ?? (p.operation === "evaluate" ? p.name || p.host : p.path) ?? p.address ?? (p.destination ? `${p.destination}:${p.destination_port}` : "")) + (p.value === undefined ? "" : ` [${p.value}]`);
const verb = (e) => WORDS[e.parameters.operation] ?? ({ guest_start: "VM開始", guest_stop: "VM終了", debug_point_set: "観測点の設置", debug_point: "観測点に到達", yara_match: "ルールに一致" })[e.action] ?? e.action.replace(/^(\w+)_flow$/, (_, p) => `${p.toUpperCase()}の通信`);
const loud = (e) => !isApi(e) && !QUIET.has(e.parameters.operation);

const TABS = {
  overview: ["概要", () => null, overview],
  processes: ["プロセス", (r) => r.execution ? [...ix.processes.values()].filter((p) => p.start !== null && !p.service).length : 0, processes],
  behavior: ["挙動", (r) => r.behavior.length, behavior],
  screens: ["画面", (r) => r.screenshots.length, screens],
  network: ["通信", (r) => r.network.length, network],
  files: ["ファイル", (r) => changed("file").length || saved(r).length, filesTab],
  registry: ["レジストリ", () => changed("registry").length, registryTab],
  scripts: ["スクリプト", (r) => r.scripts.length, scripts],
  static: ["静的解析", () => null, statics],
  memory: ["メモリ", (r) => r.memory.length, memory],
  debug: ["デバッガ", (r) => r.debug.length, debug],
  intel: ["設定とIOC", (r) => found(r).length + r.ioc_candidates.length, intel],
  summary: ["要約", () => null, summary],
  raw: ["JSON", () => null, (r) => h("div", { className: "stack" }, panel(null, h("pre", {}, JSON.stringify(r, null, 1))))],
};
const saved = (r) => r.artifacts.filter((a) => ["dropped", "guest_file", "extracted"].includes(a.kind));
const found = (r) => r.configs.filter((c) => ["ok", "partial"].includes(c.status));
const open = (tab) => () => { location.hash = `#/job/${current.job.job_id}/${tab}`; };

function overview(r) {
  const x = r.execution, o = r.coverage.observation, check = r.coverage.record_check, hits = r.matches.filter((m) => m.status === "match")
    .sort((a, b) => ix.rules.has(b.rule) - ix.rules.has(a.rule) || (a.engine === "capa") - (b.engine === "capa"));
  const reasons = { exited: "正常に終了", timeout: "時間上限で停止", cancelled: "中止", limit: "出力量の上限で停止", runner_error: "ゲストが応答しなくなった" };
  const tile = (name, pic, n, go) => h("button", { type: "button", disabled: !n, onclick: go }, icon(pic), h("b", {}, n.toLocaleString("ja-JP")), name);
  const mine = r.behavior.filter((e) => !e.parameters.background);
  const kind = (name, c) => tile(name, c, mine.filter((e) => e.category === c && loud(e)).length, () => explore({ kinds: [c] }));
  return h("div", { className: "stack" },
    x && h("section", { className: "tiles" },
      tile("プロセス", "process", mine.filter((e) => e.action === "process_start").length, open("processes")),
      tile("APIの呼出し", "code", mine.filter(isApi).length, () => explore({ layer: "api" })), kind("ファイル操作", "file"), kind("レジストリ操作", "registry"), tile("通信", "network", r.network.filter((f) => !f.relay).length, open("network")),
      tile("画面", "screen", r.screenshots.length, open("screens")), tile("保存ファイル", "file", saved(r).length, open("files")), tile("抽出した設定", "config", found(r).length, open("intel"))),
    x && panel("いつ、何をしたか", timeline(ix, mine.filter(loud), { onpick: (c, from, to) => explore({ kinds: c ? [c] : [], from, to }) })),
    x && autoruns(r), x && panel("プロセスツリー", processTree(ix, { onpick: showProcess, onrule: (rule, pid) => explore({ rule, pid, changes: false }) })),
    h("div", { className: "cards" }, panel(`検出したもの（${hits.length}）`, hits.length ? h("ul", { className: "list" }, hits.slice(0, 30).map((m) => h("li", {},
      ix.rules.has(m.rule) ? h("button", { type: "button", className: "link", title: "根拠の記録を見る", onclick: () => explore({ rule: m.rule, changes: false }) }, m.rule) : m.rule,
      h("small", {}, [ENGINES[m.engine], m.description, m.attack.join("、"), m.synthetic && "試験用ルール"].filter(Boolean).join(" · "))))) :
      empty("一致したルールはありません"), h("p", { className: "note" }, "良性・悪性の判定はしていません。", capeNote(r))),
    r.attack_mapping.length ? panel("ATT&CKの候補", attackMap(r.attack_mapping, (rule) => explore({ rule, changes: false }), ix.rules)) : null,
    r.screenshots.length ? panel("最後の画面", lastShot(r)) : null,
    panel("解析の条件", facts([["検体", `${r.sample.name}（${size(r.sample.size)}）`], ["種類", r.job.file_type], ["投入元", SOURCES[r.job.source]],
      ["取得元", r.sample.origin], ["スクリプトの起動", x?.script && `${x.script.host}に渡した`], ["引数", x?.requested?.arguments], ["実行時間の上限", x?.requested && `${x.requested.seconds}秒`], ["DLLの起動", x?.library && `rundll32.exeで${x.library.export ? `関数${x.library.export}を呼んだ` : "読み込んだ（呼べる関数がない）"}`], ["実行", x ? `${reasons[x.stop_reason] ?? x.stop_reason}（終了コード ${x.exit_code ?? "なし"}）` : "していない（静的解析のみ）"],
      ["標準出力", x?.stdout], ["VMの破棄", x && (x.cleanup.status === "vm_destroyed" ? "確認済み" : x.cleanup.status)],
      ["記録", o && (o.complete ? `欠落なし（${o.events}件）` : `不完全: ${o.reason ?? `欠落${o.missing}、不正${o.malformed}、省略${o.omitted}、パケット損失${o.packets_lost}`}`)],
      ["Win32 APIの記録", x && apiNote(r)],
      ["記録の突合せ", check && { consistent: "食い違いなし", incomplete: "記録が途中までなので、一部だけ確認", inconsistent: `食い違いあり\n${check.findings.join("\n")}` }[check.status]],
      ["対象外", x && "表にないWin32 API、主要なもの以外のシステムコール"], ["Windows", x && r.environment.windows_build]]),
    x && !r.fixture_mode && h("p", { className: "note" }, "検体はVM内の記録を偽造できます。食い違いが見つからないことは、記録が本物である証拠にはなりません。")),
    r.errors.length ? panel("制約と問題", h("ul", { className: "list" }, r.errors.map((e) =>
      h("li", {}, e.message, h("small", {}, `${e.component} · ${e.kind === "unsupported" ? "未対応" : e.kind}`))))) : null));
}

const cut = (list, n = 12) => list.slice(0, n).join("、") + (list.length > n ? ` ほか${list.length - n}件` : "");
function apiNote(r) {
  const c = r.coverage.api;
  if (!c?.processes) return "なし";
  const lost = [!c.received_all && "受け取れなかった行がある", c.reached_limit.length && `上限に達した関数: ${cut(c.reached_limit)}`, c.not_ended && `途中で止まったプロセス${c.not_ended}件`, c.overwritten && `途中で書き換わった観測箇所${c.overwritten}か所`].filter(Boolean);
  return `${c.count}件（対象の関数${c.functions}種）${lost.length ? `\n${lost.join("\n")}` : "、欠落なし"}`;
}
function capeNote(r) {
  const c = r.coverage.cape_signatures;
  if (!c) return "";
  if (c.status !== "ok") return c.status === "not_installed" ? " CAPEのシグネチャは入っていません。" : " CAPEのシグネチャの評価は終わりませんでした。";
  return h("details", {}, h("summary", {}, `CAPEのシグネチャ${c.loaded}件: 一致${c.match}、該当なし${c.no_match}、判断できない${Object.keys(c.unknown).length}`),
    table([["シグネチャ", (x) => mono(x[0])], ["判断できない理由", (x) => x[1]]], Object.entries(c.unknown)));
}

function lastShot(r) {
  const image = h("img", { alt: "最後に記録した画面" });
  guard(async () => { image.src = await picture(r.screenshots.length); })();
  return h("button", { type: "button", className: "shot", title: "コマ送りで見る", onclick: open("screens") }, image);
}

let focus = null; // プロセスの画面で選んでいるPID
const showProcess = (pid) => { focus = pid; if (location.hash.endsWith("/processes")) draw("processes"); else open("processes")();
  const pane = $("tab").querySelector(".detail-pane"); // 幅が狭いと詳細はツリーの下に来る
  if (pane && innerWidth <= 768) pane.scrollIntoView({ block: "start" }); };
function processes(r) {
  if (!r.execution) return empty("静的解析だけなので、プロセスの記録はありません");
  const first = [...ix.processes.values()].filter((p) => p.start !== null && !p.service).sort((a, b) => a.start - b.start)[0];
  const p = ix.processes.get(focus) ?? first;
  const tree = processTree(ix, { selected: p?.pid, onpick: showProcess, onrule: (rule, pid) => explore({ rule, pid, changes: false }) });
  return h("div", { className: "stack" }, h("p", { className: "note" }, "上から下へ、起動した順に並びます。線は親子を表し、細い帯は動いていた期間です。押すと詳細を表示します。"),
    h("div", { className: "edr" }, h("section", { className: "panel" }, h("h2", {}, "プロセスツリー"), tree), p && details(r, p)));
}
function details(r, p) {
  const parent = ix.processes.get(p.parent);
  const kids = [...ix.processes.values()].filter((k) => k.parent === p.pid && k.pid !== p.pid);
  const link = (x) => h("button", { type: "button", className: "link", onclick: () => showProcess(x.pid) }, `${x.name || "名前は不明"}（PID ${x.pid}）`);
  const part = (name, items, show) => items.length > 0 && h("div", {}, h("h3", {}, `${name}（${items.length}）`), h("ul", { className: "list" }, items.slice(0, 8).map((x) => h("li", {}, show(x)))));
  const flows = r.network.filter((f) => f.related_process_id === p.pid), names = new Map(r.network.flatMap((f) => f.dns.flatMap((m) => m.answers.map((a) => [a.value, m.questions[0]?.name]))));
  return h("section", { className: "panel detail-pane", ariaLabel: "選んだプロセスの詳細" },
    h("div", { className: "title" }, icon("process"), h("h2", {}, p.name || "名前は不明"), h("small", {}, `PID ${p.pid}`)),
    h("div", {}, h("h3", {}, "コマンドライン"), h("pre", { className: "command" }, p.command || "記録なし")),
    facts([["実行ファイル", p.path && mono(tidy(p.path))], ["実行ファイルを作ったもの", originOf(p) || null], ["親", parent ? link(parent) : p.parent === null ? "なし（検体の起動）" : `PID ${p.parent}`],
      ["子", kids.length ? h("span", { className: "links-list" }, kids.map(link)) : "なし"],
      ["開始", p.start === null ? "記録なし" : seconds(p.start)], ["終了", p.stop === null ? "記録なし（止められたか、動き続けた）" : `${seconds(p.stop)}、終了コード ${p.code ?? "不明"}`]]),
    part("検出", [...p.rules], (x) => h("button", { type: "button", className: "link", onclick: () => explore({ rule: x, pid: p.pid, changes: false }) }, x)),
    part("起動に失敗したもの", p.failed, (x) => mono(x)),
    p.calls > 0 && h("button", { type: "button", onclick: () => explore({ pid: p.pid, layer: "api" }) }, `Win32 APIの呼出しを見る（${p.calls.toLocaleString("ja-JP")}件）`),
    part("スクリプト", r.scripts.filter((s) => s.process_id === p.pid), (s) => h("button", { type: "button", className: "link mono", onclick: open("scripts") }, (s.text ?? "（プログラム）").slice(0, 160))),
    part("通信", flows, (f) => [`${f.protocol.toUpperCase()} ${names.get(f.destination) ?? f.destination}:${f.destination_port}`, h("small", {}, `送信 ${size(f.sent_bytes)}、受信 ${size(f.received_bytes)}`)]),
    changedBy(p.pid, "file", "ファイルの変更"), changedBy(p.pid, "registry", "レジストリの変更"),
    h("button", { type: "button", onclick: () => explore({ pid: p.pid }) }, "このプロセスの挙動を見る"));
}

// 画面のコマ送り。再生の間隔は記録どおりとし、長い静止だけを短くする。
async function picture(number) {
  const shown = film, job = current.job.job_id;
  shown.urls[number] ??= (async () => URL.createObjectURL(await (await request(`/jobs/${job}/screenshots/${number}`)).blob()))();
  return shown.urls[number];
}

function screens(r) {
  const shots = r.screenshots;
  if (!shots.length) return empty(r.execution ? "画面の記録はありません" : "静的解析だけなので、画面の記録はありません");
  const image = h("img", { alt: "実行中の画面", width: shots[0].width, height: shots[0].height });
  const range = h("input", { type: "range", min: 1, max: shots.length, ariaLabel: "コマ" });
  const where = h("output", {}), log = h("ul", { className: "list scroll" });
  const play = h("button", { type: "button", className: "primary" }, "再生");
  const thumbs = h("div", { className: "thumbs" }, shots.map((_, n) => {
    const small = h("img", { alt: "" });
    picture(n + 1).then((url) => { small.src = url; }, () => {});
    return h("button", { type: "button", ariaLabel: `${n + 1}枚目`, onclick: () => step(n + 1) }, small);
  }));
  const stop = () => { clearTimeout(film.timer); film.timer = 0; play.textContent = "再生"; };
  const show = async (n) => {
    film.number = n = Math.min(Math.max(n, 1), shots.length);
    range.value = n;
    where.textContent = `${n} / ${shots.length}　${(time(shots[n - 1].monotonic_ns) / 1000).toFixed(2)}秒`;
    [...thumbs.children].forEach((b, i) => i === n - 1 ? b.setAttribute("aria-current", "true") : b.removeAttribute("aria-current"));
    const from = n > 1 ? shots[n - 2].monotonic_ns : 0;
    const during = r.behavior.filter((e) => e.monotonic_ns !== null && e.monotonic_ns > from && e.monotonic_ns <= shots[n - 1].monotonic_ns && loud(e));
    log.replaceChildren(...(during.length ? during.slice(-100).map((e) => h("li", {}, `${verb(e)} ${targetOf(e.parameters)}`,
      h("small", {}, `${time(e.monotonic_ns).toFixed(0)} ms · ${CATEGORIES[e.category] ?? e.category}`))) : [empty("この間の操作はありません")]));
    const url = await picture(n);
    if (film.number === n) image.src = url;
  };
  const step = (n) => { stop(); return guard(show)(n); };
  const run = (shown) => {
    const n = film.number;
    if (n >= shots.length) return stop();
    const gap = (shots[n].monotonic_ns - shots[n - 1].monotonic_ns) / 1e6;
    film.timer = setTimeout(guard(async () => { await show(n + 1); if (shown === film && film.timer && image.isConnected) run(shown); }), Math.min(Math.max(gap, 100), 1500));
  };
  play.onclick = guard(async () => {
    if (film.timer) return stop();
    if (film.number >= shots.length) await show(1);
    play.textContent = "停止";
    run(film);
  });
  range.oninput = () => step(Number(range.value));
  const box = h("div", { className: "theater", onkeydown: (e) => {
    const by = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (by && e.target !== range) { e.preventDefault(); step(film.number + by); }
  } }, h("section", { className: "panel stage" }, h("div", { className: "player" },
    h("button", { type: "button", onclick: () => step(film.number - 1) }, "前"), play,
    h("button", { type: "button", onclick: () => step(film.number + 1) }, "次"), range, where), image, thumbs,
  !r.coverage.screenshots?.complete && h("p", { className: "note" }, "記録は途中までです。")),
  panel("前のコマからの操作", log));
  guard(show)(film.number);
  return box;
}

// ---- 挙動の絞り込み
const CLEAR = { layer: "system", word: "", kinds: [], pid: null, operation: "", outcome: "", rule: "", changes: true, services: false, from: null, to: null, grouped: false };
const view = { ...CLEAR };
function explore(filter) {
  Object.assign(view, CLEAR, { layer: filter.rule || filter.word ? "" : "system" }, filter);
  if (location.hash.endsWith("/behavior")) draw("behavior"); else open("behavior")();
}

// 空白区切りはすべてを含む。"..." は一語、先頭の - は除外、pid:数字 はプロセス
function wordsOf(text) {
  return (text.toLowerCase().match(/-?"[^"]*"|\S+/g) ?? []).map((t) => {
    const no = t.length > 1 && t.startsWith("-"), body = (no ? t.slice(1) : t).replaceAll('"', "");
    return { no, pid: /^pid:\d+$/.test(body) ? Number(body.slice(4)) : null, body };
  }).filter((t) => t.body);
}
const texts = new WeakMap();
function textOf(e) {
  if (!texts.has(e)) texts.set(e, [e.action, verb(e), CATEGORIES[e.category], e.subject.process_name, ...Object.values(e.parameters).map((v) => typeof v === "object" ? JSON.stringify(v) : String(v))].join("\n").toLowerCase());
  return texts.get(e);
}
function matches(e, skip = {}) {
  const ms = e.monotonic_ns === null ? null : ix.at(e.monotonic_ns);
  return (skip.kinds || !view.kinds.length || view.kinds.includes(e.category)) && (view.pid === null || e.subject.process_id === view.pid) &&
    (!view.operation || verb(e) === view.operation) && (!view.outcome || e.outcome === view.outcome) && (!view.rule || (view.rule === "*" ? ix.flagged.has(e.event_id) : ix.rules.get(view.rule)?.has(e.event_id))) &&
    (!view.layer || isApi(e) === (view.layer === "api")) && (!view.changes || isApi(e) || loud(e)) && (view.services || !e.parameters.background) &&
    (skip.time || view.from === null || (ms !== null && ms >= view.from && ms <= view.to)) &&
    wordsOf(view.word).every((t) => (t.pid === null ? textOf(e).includes(t.body) : e.subject.process_id === t.pid) !== t.no);
}

const choice = (label, value, options, set) => {
  const s = h("select", { ariaLabel: label, onchange: () => set(s.value) }, options.map(([v, name]) => h("option", { value: v, selected: String(v) === String(value) }, name)));
  return s;
};
function debounce(f, wait = 150) {
  let t = 0;
  return () => { clearTimeout(t); t = setTimeout(f, wait); };
}

function behavior(r) {
  if (!r.behavior.length) return empty("静的解析だけなので、挙動の記録はありません");
  const box = h("div", { className: "stack" }), chart = h("div", {}), chips = h("div", { className: "chips", role: "group", ariaLabel: "種類で絞る" }), active_ = h("div", { className: "chips on" });
  const out = h("div", {}), count = h("output", {});
  let shown = 200;
  const set = (change) => { Object.assign(view, change); shown = 200; fill(); };
  const word = h("input", { type: "search", value: view.word, placeholder: "対象や内容で探す。例: temp -\"open\" pid:1200", ariaLabel: "対象や内容で探す", oninput: debounce(() => set({ word: word.value })) });
  const selects = h("div", { className: "filters" }), names = [...ix.processes.values()].filter((p) => p.name);
  const pressed = (b, on) => { b.setAttribute("aria-pressed", on); return b; };
  const check = (key, text, flip = false) => { const b = h("input", { type: "checkbox", checked: view[key] !== flip, onchange: () => set({ [key]: b.checked !== flip }) }); return h("label", {}, b, " " + text); };

  // 条件の欄は作り直すので、キーボードの位置を戻す
  function fill() {
    const area = [chips, selects].find((x) => x.contains(document.activeElement)), parts = () => [...area.querySelectorAll("button, select, input")];
    const n = area && parts().indexOf(document.activeElement);
    refill();
    if (area) parts()[n]?.focus();
  }
  function refill() {
    const list = r.behavior.filter((e) => matches(e));
    const wide = r.behavior.filter((e) => matches(e, { kinds: true }));
    chips.replaceChildren(...[...new Set(r.behavior.map((e) => e.category))].map((c) => pressed(h("button", { type: "button", onclick: () => set({ kinds: view.kinds.includes(c) ? view.kinds.filter((k) => k !== c) : [...view.kinds, c] }) },
      ICONS[c] && icon(c), CATEGORIES[c] ?? c, h("small", {}, wide.filter((e) => e.category === c).length)), view.kinds.includes(c))));
    const operations = [...new Set(r.behavior.filter((e) => (!view.layer || isApi(e) === (view.layer === "api")) && (!view.kinds.length || view.kinds.includes(e.category))).map(verb))].sort();
    if (view.operation && !operations.includes(view.operation)) return set({ operation: "" });
    selects.replaceChildren(
      choice("記録", view.layer, Object.entries(LAYERS), (v) => set({ layer: v, operation: "" })),
      choice("プロセス", view.pid ?? "", [["", "すべてのプロセス"], ...names.filter((p) => view.services || !p.service).map((p) => [p.pid, `${p.name}（${p.pid}）`])], (v) => set({ pid: v === "" ? null : Number(v) })),
      choice("操作", view.operation, [["", "すべての操作"], ...operations.map((o) => [o, o])], (v) => set({ operation: v })),
      choice("結果", view.outcome, [["", "すべての結果"], ...[...new Set(r.behavior.map((e) => e.outcome))].map((o) => [o, OUTCOMES[o] ?? o])], (v) => set({ outcome: v })),
      choice("検出", view.rule, [["", "検出で絞らない"], ...(ix.rules.size ? [["*", "検出の根拠だけ"]] : []), ...[...ix.rules.keys()].map((k) => [k, k])], (v) => set({ rule: v, changes: !v && view.changes, layer: v ? "" : view.layer })),
      check("changes", "読み取りと参照を隠す"), check("services", "Windowsのサービスも表示"), check("grouped", "同じ操作をまとめる"));
    const p = ix.processes.get(view.pid);
    const tags = [view.layer === "api" && [LAYERS.api, { layer: "system" }], view.word && [`「${view.word}」`, { word: "" }], view.pid !== null && [`${p?.name || "プロセス"}（${view.pid}）`, { pid: null }], view.operation && [view.operation, { operation: "" }],
      view.outcome && [OUTCOMES[view.outcome] ?? view.outcome, { outcome: "" }], view.rule && [view.rule === "*" ? "検出の根拠" : view.rule, { rule: "" }], view.from !== null && [`${seconds(view.from)} 〜 ${seconds(view.to)}`, { from: null, to: null }],
      ...view.kinds.map((k) => [CATEGORIES[k] ?? k, { kinds: view.kinds.filter((x) => x !== k) }])].filter(Boolean);
    active_.replaceChildren(...tags.map(([text, off]) => h("button", { type: "button", title: "この条件を外す", onclick: () => { set(off); if ("word" in off) word.value = ""; } }, text, " ×")),
      ...(tags.length ? [h("button", { type: "button", className: "link", onclick: () => { set({ ...CLEAR }); word.value = ""; } }, "条件をすべて外す")] : []));
    count.textContent = `${list.length.toLocaleString("ja-JP")}件（全${r.behavior.length.toLocaleString("ja-JP")}件）`;
    chart.replaceChildren(timeline(ix, r.behavior.filter((e) => matches(e, { time: true })), { range: view.from === null ? null : [view.from, view.to],
      onpick: (c, from, to) => set({ from, to, ...(c ? { kinds: [c] } : {}) }) }));
    out.replaceChildren(view.grouped ? together(list) : lines(list));
  }

  function lines(list) {
    if (!list.length) return empty("条件に合う記録はありません。条件を外すと見つかるかもしれません");
    const body = h("tbody", {}, list.slice(0, shown).map((e) => {
      const rules = ix.flagged.get(e.event_id);
      const more = h("button", { type: "button", className: "fold", ariaLabel: "詳細" }, "＋");
      const row = h("tr", { className: rules ? "hit" : "", onclick: (ev) => {
        if (getSelection().toString() || ev.target.closest("a")) return;
        const is = row.nextSibling?.classList.contains("detail");
        more.textContent = is ? "＋" : "−";
        more.setAttribute("aria-expanded", !is);
        if (is) row.nextSibling.remove(); else row.after(h("tr", { className: "detail" }, h("td", { colSpan: 7 }, detail(e, rules))));
      } }, h("td", {}, more), h("td", { className: "n" }, e.monotonic_ns === null ? "" : ix.at(e.monotonic_ns).toFixed(1)),
      h("td", { className: "w" }, e.subject.process_name ?? "", e.subject.process_id !== null && h("small", {}, `PID ${e.subject.process_id}`)),
      h("td", { className: "w" }, h("span", { className: "verb" }, ICONS[e.category] && icon(e.category), verb(e))), h("td", {}, targetOf(e.parameters), rules && h("small", { className: "warn" }, `検出: ${rules.join("、")}`)),
      h("td", { className: "clip" }, contentOf(e.parameters)), h("td", { className: "w" + (["failed", "denied"].includes(e.outcome) ? " dim" : "") }, OUTCOMES[e.outcome]));
      more.setAttribute("aria-expanded", "false");
      return row;
    }));
    return h("div", {}, h("div", { className: "panel flush" }, h("table", { className: "events" }, h("thead", {}, h("tr", {}, ["", "時刻 ms", "プロセス", "操作", "対象", "内容", "結果"].map((k, n) => h("th", { className: n === 1 ? "n" : "" }, k)))), body)),
      list.length > shown && h("button", { type: "button", className: "further", onclick: () => { shown += 500; out.replaceChildren(lines(list)); } }, `さらに表示（残り${(list.length - shown).toLocaleString("ja-JP")}件）`));
  }
  const detail = (e, rules) => facts([["記録元", e.action], ["分類", CATEGORIES[e.category] ?? e.category], ["プロセス", e.subject.process_id !== null && `${e.subject.process_name ?? ""}（PID ${e.subject.process_id}、スレッド ${e.subject.thread_id ?? "不明"}）`],
    ["検出", rules?.join("、")], ...Object.entries(e.parameters).filter(([k]) => k !== "operation").map(([k, v]) => [k, typeof v === "object" ? JSON.stringify(v) : String(v)]), ["根拠", e.evidence_refs.join("\n")]]);
  function together(list) {
    const groups = new Map();
    for (const e of list) {
      const key = JSON.stringify([e.subject.process_id, verb(e), targetOf(e.parameters)]), g = groups.get(key) ?? { first: e, n: 0, last: e };
      groups.set(key, Object.assign(g, { n: g.n + 1, last: e }));
    }
    return table([["回数", (g) => g.n.toLocaleString("ja-JP"), "n"], ["プロセス", (g) => `${g.first.subject.process_name ?? ""}（${g.first.subject.process_id ?? ""}）`, "w"], ["操作", (g) => verb(g.first), "w"], ["対象", (g) => targetOf(g.first.parameters)],
      ["最初 ms", (g) => g.first.monotonic_ns === null ? "" : ix.at(g.first.monotonic_ns).toFixed(1), "n"], ["最後 ms", (g) => g.last.monotonic_ns === null ? "" : ix.at(g.last.monotonic_ns).toFixed(1), "n"]], [...groups.values()].sort((a, b) => b.n - a.n), "条件に合う記録はありません");
  }
  box.append(h("section", { className: "panel finder" }, h("div", { className: "bar" }, word, count), chips, selects, active_), h("section", { className: "panel" }, chart), out);
  fill();
  return box;
}

// 語と、列ごとの選択肢で絞れる表。picks は [見出し, 値か値の配列を作る関数]。text は語で探す文字列、preset は初めに選ぶ値
function finder(columns, list, picks, none, start = "", { text = JSON.stringify, preset = {} } = {}) {
  if (!list.length) return empty(none);
  const out = h("div", {}), count = h("output", {}), chosen = { ...preset }, word = h("input", { type: "search", value: start, placeholder: "この表の中を探す", ariaLabel: "この表の中を探す" });
  const fill = () => {
    const words = wordsOf(word.value);
    const left = list.filter((x) => picks.every(([k, f]) => !chosen[k] || [f(x)].flat().map(String).includes(chosen[k])) && words.every((t) => text(x).toLowerCase().includes(text === JSON.stringify ? JSON.stringify(t.body).slice(1, -1) : t.body) !== t.no));
    count.textContent = `${left.length} / ${list.length}件`;
    out.replaceChildren(table(columns, left, "条件に合うものはありません"));
  };
  word.oninput = debounce(fill);
  const selects = picks.map(([k, f]) => [k, [...new Set(list.flatMap((x) => [f(x)].flat().map(String)))].sort()]).filter(([, v]) => v.length > 1)
    .map(([k, values]) => choice(k, chosen[k] ?? "", [["", `${k}: すべて`], ...values.map((v) => [v, v])], (v) => { chosen[k] = v; fill(); }));
  fill();
  return h("div", {}, h("div", { className: "bar" }, selects, count, word), out);
}

// ---- 解析結果の横断検索
function everywhere(r, text) {
  const words = wordsOf(text), has = (s) => words.every((t) => String(s).toLowerCase().includes(t.body) !== t.no);
  const events = r.behavior.filter((e) => has(`${textOf(e)}\npid:${e.subject.process_id}`));
  const sets = [
    ["挙動", events, (e) => [`${verb(e)} ${targetOf(e.parameters)}`, `${e.subject.process_name ?? ""} ${e.monotonic_ns === null ? "" : `${ix.at(e.monotonic_ns).toFixed(0)} ms`}`], () => explore({ word: text, changes: false, services: true })],
    ["通信", r.network.filter((f) => has(JSON.stringify(f))), (f) => [`${f.protocol.toUpperCase()} ${f.destination}:${f.destination_port}`, [...f.dns.flatMap((m) => m.questions.map((q) => q.name)), ...f.http.map((x) => x.host + x.uri)].join("、")], open("network")],
    ["検出", r.matches.filter((m) => m.status === "match" && has(JSON.stringify(m))), (m) => [m.rule, m.description], open("overview")],
    ["ファイル", [...changed("file").filter((x) => has(searchable(x))).map((x) => [x.path, [...x.by.keys()].map(nameOf).join("、")]), ...saved(r).filter((a) => !ix.changes.files.has(a.name.toLowerCase()) && has(`${a.name} ${a.sha256}`)).map((a) => [a.name, a.sha256])], (x) => x, () => trace("file", null, text.replaceAll('"', ""))],
    ["レジストリ", changed("registry").filter((x) => has(searchable(x))), (x) => [x.path + (keyName(x) ? ` [${keyName(x)}]` : ""), `${[...x.by.keys()].map(nameOf).join("、")} ${x.data ?? ""}`], () => trace("registry", null, text.replaceAll('"', ""))],
    ["設定とIOC", [...found(r).filter((c) => has(JSON.stringify(c))).map((c) => [c.parser_id, c.CNCs.join("、")]), ...r.ioc_candidates.filter((i) => has(i.value)).map((i) => [i.value, i.type])], (x) => x, open("intel")],
    ["スクリプト", r.scripts.filter((s) => has(`${s.host}\n${s.name}\n${s.text ?? ""}`)), (s) => [(s.text ?? s.name).slice(0, 200), `${s.host.split("_")[0]} PID ${s.process_id}`], open("scripts")],
    ["文字列", (r.static.strings?.strings ?? []).filter((x) => has(x.value)), (x) => [x.value, `0x${x.offset.toString(16)}`], open("static")]].filter(([, l]) => l.length);
  return h("div", { className: "stack" }, sets.length ? sets.map(([name, list, show, go]) => panel(`${name}（${list.length}）`, h("ul", { className: "list" }, list.slice(0, 8).map((x) => {
    const [a, b] = show(x);
    return h("li", {}, a, b && h("small", {}, b));
  })), h("button", { type: "button", onclick: () => { $("find").value = ""; go(); if (!location.hash.endsWith("/behavior")) draw(location.hash.split("/")[3]); } }, `${name}を開く`))) : empty("見つかりませんでした"));
}

function network(r) {
  const asked = r.network.flatMap((f) => [
    ...f.dns.filter((m) => m.response || !f.dns.some((x) => x.response)).flatMap((m) => m.questions.map((q) =>
      ["DNS", q.name, q.type, m.answers.map((a) => a.value).join("、")])),
    ...f.http.map((x) => [f.tls ? "HTTPS（復号）" : "HTTP", x.host, `${x.method} ${x.uri}`, x.status ?? "応答なし"]),
    ...(f.tls ? [["TLS", f.tls.server_name, "", ""]] : [])]);
  const peer = r.coverage.network_peer;
  const place_ = h("div", {}), flows = (word) => place_.replaceChildren(finder([["種別", (f) => f.protocol.toUpperCase(), "w"],
    ["宛先", (f) => `${f.destination}:${f.destination_port}${f.relay ? "（実行部品の中継）" : ""}`], ["送信", (f) => [(f.decrypted ?? f).sent_text ?? (f.decrypted ?? f).sent_hex, f.decrypted && h("small", {}, "復号した内容 "), h("small", {}, size(f.sent_bytes))]],
    ["受信", (f) => [(f.decrypted ?? f).received_text ?? (f.decrypted ?? f).received_hex, f.decrypted && h("small", {}, "復号した内容 "), h("small", {}, size(f.received_bytes))]], ["PID（推定）", (f) => f.related_process_id, "n"]],
  r.network, [["種別", (f) => f.protocol.toUpperCase()], ["宛先", (f) => `${f.destination}:${f.destination_port}`]], "通信の記録はありません", word));
  flows("");
  const map = networkMap(r, ix, (where) => flows(`"${where.slice(0, where.lastIndexOf(":"))}"`));
  return h("div", { className: "stack" }, peer && peer.mode !== "none" && h("p", { className: "note" }, `通信相手: ${peer.note}。`),
    map && panel("誰がどこと通信したか", map), place_,
  asked.length ? h("h2", {}, "要求の内訳") : null,
  asked.length ? table([["種別", (x) => x[0], "w"], ["接続先", (x) => x[1]], ["要求", (x) => x[2]], ["結果", (x) => x[3]]], asked) : null);
}

function statics(r) {
  const s = r.static, pe = s.pe, strings = s.strings?.strings ?? [], out = h("div", {});
  const word = h("input", { type: "search", placeholder: "文字列を絞る", ariaLabel: "文字列を絞る" });
  const draw = () => out.replaceChildren(table([["位置", (x) => mono("0x" + x.offset.toString(16)), "w"], ["形式", (x) => x.encoding, "w"], ["文字列", (x) => mono(x.value)]],
    strings.filter((x) => x.value.toLowerCase().includes(word.value.toLowerCase())), "該当する文字列はありません"));
  word.oninput = draw;
  draw();
  return h("div", { className: "stack" },
    panel("ファイル", facts(Object.entries(s.hashes ?? { sha256: r.sample.sha256, size: r.sample.size }).map(([k, v]) =>
      [k === "size" ? "大きさ" : k.toUpperCase(), k === "size" ? size(v) : mono(String(v))]))),
    pe && panel("PE", facts([["形式", pe.format], ["CPU", pe.machine], ["作成時刻", pe.timestamp ? new Date(pe.timestamp * 1000).toLocaleString("ja-JP") : "なし"],
      ["署名", pe.signature.present ? "あり（検証はしていない）" : "なし"]])),
    pe && pe.sections.length > 0 && panel("セクションのエントロピー", entropyChart(pe.sections)),
    pe && h("h2", {}, "セクション"), pe && table([["名前", (x) => mono(x.name)], ["RVA", (x) => mono("0x" + x.rva.toString(16)), "n"],
      ["大きさ", (x) => size(x.raw_size), "n"], ["エントロピー", (x) => x.entropy.toFixed(2), "n"], ["SHA-256", (x) => mono(x.sha256)]], pe.sections),
    pe && panel("インポート", Object.keys(pe.imports).length ? Object.entries(pe.imports).map(([dll, names]) =>
      h("details", {}, h("summary", {}, `${dll}（${names.length}）`), h("p", { className: "mono" }, names.join("  ")))) : empty("なし")),
    (s.containers ?? []).map((c) => [h("h2", {}, "ZIPの中身"), table([["名前", (m) => m.name], ["大きさ", (m) => size(m.size ?? m.declared_size), "n"],
      ["状態", (m) => m.status === "ok" ? (m.duplicate ? "重複" : "展開") : m.status], ["SHA-256", (m) => mono(m.sha256)]], c.members)]),
    h("div", { className: "bar" }, h("h2", {}, `文字列（${strings.length}）`), word), out);
}

function scripts(r) {
  const c = r.coverage.scripts, word = h("input", { type: "search", placeholder: "内容を絞る", ariaLabel: "内容を絞る" }), out = h("div", { className: "stack" });
  const notes = [r.errors.filter((e) => e.component === "scripts").map((e) => e.message).join("。"), c?.windows_own > 0 && `Windows自身の内容${c.windows_own}件は省いています。`].filter(Boolean);
  if (!r.scripts.length) return empty([r.execution ? "検査へ渡された内容はありません。" : "VMで実行すると、実行の直前のスクリプトを記録します。", ...notes].join(""));
  const draw = () => {
    const list = r.scripts.filter((s) => `${s.host}\n${s.name}\n${s.text ?? ""}\n${s.rules.join("\n")}`.toLowerCase().includes(word.value.toLowerCase()));
    out.replaceChildren(...(list.length ? list.map((s, n) => h("details", { className: "panel", open: n < 5 },
      h("summary", {}, `${s.order}. ${s.host.split("_")[0] || "不明なプログラム"}`, h("small", {}, ` PID ${s.process_id}、${time(s.monotonic_ns).toFixed(0)} ms、${size(s.size)}${s.complete ? "" : "（先頭だけ）"}${s.name ? `、${s.name}` : ""}`),
        s.rules.map((x) => h("span", { className: "badge bad" }, x))),
      s.text === null ? h("p", {}, s.program ? "実行形式のプログラムです。静的解析の結果はルールと設定にあります。" : "文章として読めない内容です。", h("small", { className: "mono" }, s.sha256)) : h("pre", { className: "script" }, s.text),
      s.text_cut && h("p", { className: "note" }, "長いため、画面には先頭だけを表示しています。"))) : [empty("該当する内容はありません")]));
  };
  word.oninput = debounce(draw);
  draw();
  return h("div", { className: "stack" }, h("p", { className: "note" }, "PowerShell、JScript、VBScript、.NETが、実行の直前にWindowsの検査へ渡した内容です。難読化を解いた後の文字列が読めます。JScriptとVBScriptでは、プログラムの起動などの直前に、それまでの呼出しと引数の一覧が渡されます。"),
    notes.length > 0 && h("p", { className: "note" }, notes.join("")), h("div", { className: "bar" }, h("h2", {}, `内容（${r.scripts.length}）`), word), out);
}

function memory(r) {
  if (!r.memory.length) return empty(r.execution ? "保存できたメモリはありません。ほかのプロセスに強制終了されたものは残らないことがあります" : "メモリの記録はありません");
  return h("div", { className: "stack" }, h("p", { className: "note" }, "プロセスが終わる時と時間切れの時に加え、書き込んだ内容を実行可能に変えた時、実行可能な領域を解放する時に写したものです。"),
    r.imports.length > 0 && panel("復元したインポート情報", h("p", { className: "note" }, "メモリに残っていた番地を、読み込まれていたDLLの関数と照合したものです。プログラムには、解析ツールで読めるようインポート表を書き足しています。"),
      r.imports.map((i) => h("details", {}, h("summary", {}, `${i.kind === "program" ? "プログラム" : "プログラムの外の番地の表"} ${i.address}`, h("small", {}, ` PID ${i.process_id}、関数${i.functions.length}件${i.kind === "program" && !i.table_written ? "、表は書き足せなかった" : ""}`)),
        table([["番地", (f) => mono(f.address), "w"], ["DLL", (f) => f.library, "w"], ["関数", (f) => mono(f.function)]], i.functions)))),
    r.memory.map((m) => [h("h2", {}, `PID ${m.process_id}${m.complete ? "" : "（途中まで）"}`), table([
      ["番地", (p) => mono("0x" + p.address.toString(16)), "w"], ["大きさ", (p) => size(p.size), "n"], ["保護", (p) => mono(p.protect), "w"],
      ["種類", (p) => p.image ? "実行ファイルの領域" : "確保したメモリ"],
      ["写した時", (p) => ({ made_executable: "実行可能に変えた時", freed: "解放する時", stopped: "時間切れの時", injected: `PID ${p.target}へ書いた時` })[p.when] ?? "終了時", "w"]], m.pieces)]),
    r.artifacts.some((a) => a.method.startsWith("memory:")) && panel("メモリから取り出したもの", h("ul", { className: "list" },
      r.artifacts.filter((a) => a.method.startsWith("memory:")).map((a) => h("li", {}, a.name, h("small", { className: "mono" }, `${size(a.size)} ${a.sha256}`))))));
}

function debug(r) {
  const c = r.coverage.debugger;
  if (!r.debug.length) return empty(!c || c.status === "not_requested" ? "デバッガ観測は使っていません。F13を「VMで実行（デバッガ観測）」で解析すると記録されます" :
    c.not_placed?.length ? `観測点を設置できませんでした: ${c.not_placed.join("、")}` : "観測点に着いた記録はありません");
  return h("div", { className: "stack" }, h("p", { className: "note" }, c.method === "fixture_replay" ?
    "保存済みの架空の記録を再生したもので、実行して観測したものではありません。" : "登録済みの公開関数に着いた時点の引数を読み取ったものです。プログラムの動作は変えていません。"),
  table([["順", (d) => d.order, "n"], ["時刻 ms", (d) => time(d.monotonic_ns).toFixed(1), "n"], ["関数", (d) => mono(d.point), "w"],
    ["番地", (d) => mono(d.address), "w"], ["引数", (d) => mono(d.arguments.join(" "))], ["先頭のデータ", (d) => d.data_text ?? mono(d.data_hex)],
    ["一致したルール", (d) => d.rules.join("、")]], r.debug));
}

function intel(r) {
  const names = { family_candidate: "系統の候補", CNCs: "接続先", campaign: "キャンペーン", botnet: "ボットネット", version: "版", mutex: "Mutex", user_agent: "User-Agent", build: "ビルド" };
  const basis = { string: "文字列", config: "設定", observed: "実行中に観測", replay: "保存済みパケット" };
  const missed = r.configs.filter((c) => c.parser_id.startsWith("cape") && ["not_found", "unsupported", "error", "timeout"].includes(c.status));
  return h("div", { className: "stack" }, found(r).map((c) => panel(`設定（${c.parser_id}${c.synthetic ? "、架空のデータ" : ""}）`, facts([
    ...Object.entries(names).map(([k, v]) => [v, Array.isArray(c[k]) ? c[k].join("\n") : c[k]]), ...Object.entries(c.extra).map(([k, v]) => [k, String(v)])]))),
  !found(r).length && empty("取り出せた設定はありません"),
  missed.length > 0 && panel("系統は分かったが、設定を取り出せなかったもの", h("ul", { className: "list" }, missed.map((c) => h("li", {}, c.parser_id.replace("cape:", ""), h("small", {}, c.reason))))),
  h("h2", {}, "IOCの候補"),
  finder([["種類", (i) => i.type, "w"], ["値", (i) => mono(i.value)], ["根拠", (i) => basis[i.basis], "w"], ["注記", (i) => i.synthetic ? "合成データ" : "", "w"]], r.ioc_candidates, [["種類", (i) => i.type], ["根拠", (i) => basis[i.basis]]], "候補はありません"),
  r.attack_mapping.length ? h("h2", {}, "ATT&CKの候補") : null,
  r.attack_mapping.length ? table([["技法", (a) => a.technique, "w"], ["ルール", (a) => a.source_rule], ["条件", (a) => a.condition]], r.attack_mapping) : null);
}

// ---- 要約。LLMは、利用者がボタンを押したときだけ使う
const cited = (x) => h("small", {}, x.evidence.length ? `根拠 ${x.evidence.join("、")}` : "根拠なし");
function summary(r) {
  const box = h("div", { className: "stack" }, empty("読み込んでいます")), id = r.job.job_id;
  const lang = h("select", { ariaLabel: "要約の言語", onchange: guard(load) }, h("option", { value: "ja" }, "日本語"), h("option", { value: "en" }, "English"));
  async function load() { show(await get(`/reports/${id}/summary?lang=${lang.value}`)); }
  function show({ brief, llm, summary: made }, failed = "") {
    const lines = (list) => h("ul", { className: "list" }, list);
    const claims = (status) => made.claims.filter((c) => c.status === status).map((c) => h("li", {}, c.text, cited(c),
      h("small", {}, c.reason || (c.kind === "observation" ? "記録に基づく文" : "推測を含む文"))));
    const ask = h("button", { type: "button", onclick: guard(async () => {
      ask.disabled = true;
      ask.textContent = "作っています";
      try {
        const out = await post(`/reports/${id}/summary`, { lang: lang.value, approval: llm.external ? llm.approval : null, again: !!made });
        show({ brief: out.brief, llm, summary: out.summary ?? made }, out.reason);
      } finally { ask.disabled = false; }
    }) }, llm.external ? "下の内容を確かめたので、外部へ送って文章を作る" : made ? "作り直す" : "文章を作る");
    box.replaceChildren(h("div", { className: "row end" }, lang),
      ...brief.sections.map((s) => panel(s.title, lines(s.lines.map((x) => h("li", {}, x.text, cited(x)))))),
      panel("LLMによる文章（任意）",
        failed && h("p", { className: "warn" }, `LLMは使えませんでした: ${failed}。上の要約はLLMを使っていません。`),
        made && h("div", { className: "stack" },
          h("p", { className: "note" }, `${made.provider} / ${made.model}、${new Date(made.generated_at).toLocaleString("ja-JP")}。解析結果の一部ではありません。根拠の番号は確かめていますが、文の正しさは保証しません。`),
          claims("referenced").length ? lines(claims("referenced")) : null,
          claims("unverified").length ? h("div", {}, h("h3", {}, "未確認（根拠をたどれない文）"), lines(claims("unverified"))) : null,
          made.next_steps.length ? h("div", {}, h("h3", {}, "LLMの提案（実行はされません）"), lines(made.next_steps.map((x) => h("li", {}, x.text, cited(x))))) : null),
        llm.enabled ? h("p", { className: "note" }, `送信先: ${llm.destination}（${llm.external ? "外部" : "このPC"}）、モデル: ${llm.model}`) :
          h("p", { className: "note" }, llm.reason || "無効です。", " ", h("a", { href: "#/system" }, "環境の画面で設定する")),
        llm.enabled && (llm.allowed ? h("div", { className: "row" }, ask) : h("p", { className: "warn" }, llm.reason)),
        llm.enabled && h("details", { open: llm.external }, h("summary", {}, "送る内容"), h("pre", {}, JSON.stringify(llm.payload, null, 1)))));
  }
  guard(load)();
  return box;
}

function draw(tab) {
  if (!TABS[tab]) tab = "overview";
  clearTimeout(film.timer);
  film.timer = 0;
  $("tabs").replaceChildren(...Object.entries(TABS).map(([key, [name, count]]) => {
    const n = count(current), b = h("button", { type: "button", role: "tab", onclick: () => { const was = $("find").value; $("find").value = ""; if (was && location.hash.endsWith("/" + key)) draw(key); else if (was && key === "overview" && !location.hash.split("/")[3]) draw(key); else open(key)(); } }, name, n !== null && h("small", {}, n));
    b.setAttribute("aria-selected", key === tab);
    return b;
  }));
  tip.hidden = true;
  const word = $("find").value.trim();
  $("tab").replaceChildren(word ? everywhere(current, word) : TABS[tab][2](current));
}

async function save(format, name, type) {
  const url = URL.createObjectURL(new Blob([await (await request(`/jobs/${current.job.job_id}/report?format=${format}`)).blob()], { type }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

const FORMATS = { html: "HTML", json: "JSON", cape: "CAPE形式", stix: "STIX 2.1", misp: "MISPイベント" };
function exporter(id) {
  const pick = h("select", { ariaLabel: "レポートを保存する形式", onchange: guard(async () => {
    const format = pick.value;
    pick.value = "";
    await save(format, `sable-${id}.${{ html: "html", json: "json" }[format] ?? format + ".json"}`, format === "html" ? "text/html" : "application/json");
  }) }, h("option", { value: "" }, "保存"), ...Object.entries(FORMATS).map(([k, v]) => h("option", { value: k }, v)));
  return pick;
}

async function remove(j) {
  if (await removeJobs([j])) location.hash = "#/";
}

async function report(id, tab) {
  if (current?.job.job_id === id) return draw(tab);
  const j = await get(`/jobs/${id}`), live = active(j), has = !live && !["rejected", "failed"].includes(j.state);
  if (!location.hash.startsWith(`#/job/${id}`)) return;
  $("name").textContent = title(j);
  $("ident").textContent = `SHA-256 ${j.sample_sha256}`;
  $("progress").hidden = has;
  $("body").hidden = !has;
  $("progress").replaceChildren(h("p", {}, live ? "解析しています。終わると自動で表示します。" : j.reason || "レポートはありません"));
  const act = (text, work, className = "") => h("button", { type: "button", className, onclick: guard(work) }, text);
  $("actions").replaceChildren(badge(j), ...(live ? [act("中止", () => post(`/jobs/${id}/cancel`, {}))] : []),
    ...(has ? [exporter(id)] : []),
    ...(live ? [] : [act("削除", () => remove(j), "danger")]));
  if (live) { timer = setTimeout(guard(() => report(id, tab)), 700); return; }
  if (!has) return;
  film.urls.forEach((u) => u.then(URL.revokeObjectURL, () => {}));
  film = { urls: [], timer: 0, number: 1 };
  Object.assign(view, CLEAR);
  $("find").value = "";
  const r = await get(`/jobs/${id}/report`);
  if (!location.hash.startsWith(`#/job/${id}`)) return;
  current = r;
  ix = indexOf(r);
  ix.changes = changesOf(r, ix);
  focus = null;
  draw(tab);
}

// ---- 比較
const SECTIONS = { file: "ファイル", config: "抽出した設定", rules: "一致したルール", iocs: "IOCの候補", behavior: "挙動（回数）", apis: "Win32 API（回数）", files: "取り出したファイル", imports: "インポート" };
const recorded = (x) => Object.entries(x.basis).map(([k, n]) => `${{ observed: "実行中に観測", derived: "記録から導出", synthetic: "保存済みの記録を再生", inferred: "推定" }[k] ?? k} ${n}件`).join("、") || (x.executed ? "なし" : "なし（実行していない）");
async function differences(ids) {
  const [d, s] = await Promise.all([post("/compare", { job_ids: ids }), post("/similar", { job_ids: [...new Set(ids)] })]);
  if (!location.hash.startsWith("#/compare/")) return;
  const value = (v) => v === true ? "あり" : Array.isArray(v) ? v.join("\n") : String(v);
  const cell = (c) => c.state === "present" ? h("span", { title: c.evidence_refs.join("\n") }, value(c.value)) :
    h("span", { className: "dim" }, c.state === "absent" ? "なし" : "観測できず");
  const only = h("input", { type: "checkbox", checked: true, onchange: () => fill() }), out = h("div", { className: "stack" });
  const fill = () => out.replaceChildren(...d.sections.filter((s) => s.rows.length).map((s) => {
    const list = only.checked ? s.rows.filter((r) => r.status !== "same") : s.rows;
    return h("section", {}, h("div", { className: "bar" }, h("h2", {}, SECTIONS[s.name] ?? s.name),
      h("span", { className: "dim" }, `違い ${s.counts.different}、同じ ${s.counts.same}${s.counts.unknown ? `、比べられない ${s.counts.unknown}` : ""}`)),
    table([["項目", (r) => mono(r.key)], ...d.reports.map((r, n) => [`${n + 1}`, (row) => cell(row.cells[n])]),
      ["結果", (r) => h("span", { className: "badge " + { same: "good", different: "warn", unknown: "" }[r.status] },
        { same: "同じ", different: "違う", unknown: "不明" }[r.status]), "w"]], list, "違いはありません"));
  }));
  fill();
  $("diff-body").replaceChildren(table([["", (r) => d.reports.indexOf(r) + 1, "n"], ["検体", (r) => h("a", { href: `#/job/${r.job_id}` }, `${r.name} ${r.variant}`)],
    ["SHA-256", (r) => mono(r.sha256)], ["解析", (r) => PROFILES[r.profile], "w"], ["状態", (r) => STATES[r.state][0], "w"],
    ["注記", (r) => r.fixture_mode ? "合成データ" : "投入された検体", "w"], ["挙動の記録", (r) => recorded(r.records)], ["開始", (r) => new Date(r.created).toLocaleString("ja-JP"), "w"]], d.reports),
  d.warnings.length ? panel("比べるときの注意", h("ul", { className: "list" }, d.warnings.map((w) => h("li", {}, w)))) : "",
  panel("似ている度合い", table([["組", (p) => p.job_ids.map((j) => d.reports.findIndex((r) => r.job_id === j) + 1).sort().join(" と "), "w"],
    ["一致", (p) => p.score === null ? p.reason : `${Math.round(p.score * 100)}%`, "w"],
    ["区分ごと（一致 / 比べた項目）", (p) => p.sections.map((x) => `${SECTIONS[x.name]} ${x.counts.shared}/${x.counts.shared + x.counts.different}${x.counts.unknown ? `（不明 ${x.counts.unknown}）` : ""}`).join("、")]], s.pairs),
    h("p", { className: "note" }, "比べられる項目のうち、一致した割合です。設定を重く数えます。同じ系統や作者であることは示しません。")),
  h("label", {}, only, " 違いがある項目だけを表示"), out,
  h("p", { className: "note" }, "「観測できず」は、記録が揃っていないために有無を言えない項目です。良性か悪性かの判定はしていません。"));
}

// ---- 環境
async function system() {
  const [health, caps] = await Promise.all([get("/health"), get("/capabilities")]);
  const yes = { supported: "対応", partial: "一部対応", unsupported: "未対応", not_tested: "未試験" };
  const names = { nt_events: "NTシステムコール", win32_api_events: "Win32 API", process: "プロセス", registry: "レジストリ", file: "ファイル", network: "通信",
    memory_read: "メモリ", debugger_observation: "デバッガ", advanced_unpacking: "高度なアンパック", screenshot: "画面の記録", interactive_view: "画面の操作" };
  $("health").replaceChildren(...[
    panel("状態", facts([["静的解析", health.static_analysis ? "使える" : `使えない: ${health.static_reason}`],
      ["VMでの実行", health.dynamic_analysis ? "使える" : `使えない\n${health.dynamic_reasons.join("\n")}`],
      ["実行できる検体", health.policy.execute_samples ? "登録済みの検体と、投入時に実行を選んだ検体" : "登録済みの無害な検体だけ"], ["URLからの取得", health.policy.url_fetch ? "有効" : "無効"],
      ["VMの外部通信", "なし"], ["ホストとの共有", "なし"], ["SABLEの版", health.version]])),
    caps && panel("観測できるもの", facts(Object.entries(names).map(([k, v]) => [v, yes[caps[k]]]))),
    caps?.limitations.length ? panel("制限", h("ul", { className: "list" }, caps.limitations.map((t) => h("li", {}, t)))) : null].filter(Boolean));
  llmSettings(await get("/llm"));
}

// ---- LLMの設定。キーは送るだけで、サーバーからは返ってこない
const LLMS = { // 名前: [形式, 接続先, モデルの例]
  "Ollama": ["openai", "http://127.0.0.1:11434/v1", "ollama list で出る名前"], "OpenAI": ["openai", "https://api.openai.com/v1", "使うモデルの名前"],
  "Anthropic": ["anthropic", "https://api.anthropic.com", "claude-opus-5-6"], "そのほか": ["openai", "", "サーバーが受け付ける名前"] };
function llmSettings(now, note = "", good = true) {
  const s = now.settings, field = (label, control, hint) => h("label", { className: "field" }, label, control, hint && h("small", {}, hint));
  const input = (name, value, more = {}) => h("input", { name, value: value ?? "", autocomplete: "off", spellcheck: false, ...more });
  const known = Object.keys(LLMS).find((k) => s && LLMS[k][0] === s.api && LLMS[k][1] === s.base_url);
  const preset = h("select", { name: "preset" }, Object.keys(LLMS).map((k) => h("option", {}, k)));
  preset.value = known ?? (s ? "そのほか" : "Ollama");
  const api = h("select", { name: "api" }, h("option", { value: "openai" }, "OpenAI形式"), h("option", { value: "anthropic" }, "Anthropic形式"));
  api.value = s?.api ?? "openai";
  const url = input("base_url", s?.base_url ?? LLMS.Ollama[1], { required: true, maxLength: 2048, placeholder: "https://" });
  const model = input("model", s?.model, { required: true, maxLength: 200 });
  const key = input("api_key", "", { type: "password", maxLength: 4096, autocomplete: "new-password" });
  const external = h("input", { type: "checkbox", name: "external", checked: !!s?.external });
  const number = (name, value, min, max) => input(name, value, { type: "number", required: true, min, max });
  const wait = number("timeout_seconds", s?.timeout_seconds ?? 120, 1, 300), limit = number("max_output_tokens", s?.max_output_tokens ?? 8000, 100, 32000);
  const sent = number("max_input_chars", s?.max_input_chars ?? 24000, 1000, 100000);
  const bare = h("p", { className: "warn" }, "httpは暗号化されません。APIキーと送る内容が途中の経路で読めるので、信頼できるネットワークの中で使ってください。");
  const allow = h("label", { className: "check" }, external, " 外部への送信を許す。要約を作るたびに、送る内容を見て承認します");
  const clear = h("button", { type: "button", onclick: guard(async () => { await keep({ api_key: "" }, "キーを消しました。"); }) }, "キーを消す");
  const inside = () => { try { return ["127.0.0.1", "[::1]", "localhost"].includes(new URL(url.value).hostname); } catch { return !url.value; } };
  function adjust() {
    const same = s && url.value.trim().replace(/\/+$/, "") === s.base_url;
    allow.hidden = inside();
    bare.hidden = inside() || !/^http:/i.test(url.value.trim());
    model.placeholder = `例: ${LLMS[preset.value][2]}`;
    key.placeholder = !same || now.key === "none" ? "不要なら空のまま" : now.key === "saved" ? "保存済み。変えるときだけ入力" : "環境変数のキーを使用中";
    clear.hidden = !(same && now.key === "saved");
  }
  preset.onchange = () => {
    if (preset.value === "そのほか") url.select(); // 入力済みの値を土台にして直せるよう、消さない
    else { [api.value, url.value] = LLMS[preset.value]; model.value = key.value = ""; external.checked = false; }
    adjust();
  };
  url.oninput = api.onchange = () => {
    preset.value = Object.keys(LLMS).find((k) => LLMS[k][0] === api.value && LLMS[k][1] === url.value.trim()) ?? "そのほか";
    adjust();
  };
  async function keep(more = {}, done = "保存しました。") {
    if (!form.reportValidity()) return;
    if (!inside() && !external.checked) throw new Error("接続先がSABLEを動かしているPCの外にあります。使うには「外部への送信を許す」を選んでください");
    const body = { api: api.value, base_url: url.value.trim(), model: model.value.trim(), external: !inside() && external.checked,
      provider: preset.value === "そのほか" ? "" : preset.value,
      timeout_seconds: +wait.value, max_output_tokens: +limit.value, max_input_chars: +sent.value, ...(key.value && { api_key: key.value.trim() }), ...more };
    const r = await (await request("/llm", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })).json();
    llmSettings(r, done);
    return r;
  }
  const test = h("button", { type: "button", onclick: guard(async () => {
    test.disabled = true;
    test.textContent = "確かめています";
    try {
      const saved = await keep();
      if (!saved) return;
      llmSettings(saved, "保存しました。接続を確かめています。");
      const r = await post("/llm/test", {});
      llmSettings(saved, r.ok ? `つながりました（${r.model}、${r.seconds}秒）。` : `保存しましたが、使えませんでした: ${r.reason}`, r.ok);
    } finally { test.disabled = false; test.textContent = "保存して接続を確かめる"; }
  }) }, "保存して接続を確かめる");
  const off = h("button", { type: "button", className: "danger", onclick: guard(async () => {
    await request("/llm", { method: "DELETE" });
    llmSettings(await get("/llm"), "無効にして、設定とキーを消しました。");
  }) }, "無効にする");
  const form = h("form", { className: "stack", onsubmit: (e) => { e.preventDefault(); guard(keep)(); } },
    h("div", { className: "fields" }, field("入力の候補", preset, "選ぶと形式とURLが入ります"), field("形式", api), field("Base URL", url, "自由に入力できます"), field("モデル", model, "自由に入力できます"), field("APIキー", key)),
    allow, bare,
    h("details", {}, h("summary", {}, "詳細"), h("div", { className: "fields" }, field("応答を待つ秒数", wait), field("出力の上限（トークン）", limit, "考える過程も含みます"), field("送る事実の上限（文字）", sent))),
    h("div", { className: "row" }, h("button", { className: "primary" }, "保存"), test, clear, (s || now.reason) && off));
  $("llm").replaceChildren(panel("LLMによる要約（任意）",
    h("p", { className: "note" }, now.enabled ? `有効です。${s.base_url} の ${s.model} を使います。` : now.reason || "無効です。保存すると、各解析の「要約」で文章を作れるようになります。"),
    h("p", { role: "status", className: good ? "" : "warn" }, note), form,
    h("p", { className: "note" }, "127.0.0.1は、SABLEを動かしているPCを指します。キーはそのPCのファイルに平文で保存し、この画面には表示しません。接続先を変えると、キーの入れ直しが要ります。")));
  adjust();
}

// ---- 画面の切替え
async function route() {
  const [page, id, tab] = location.hash.slice(2).split("/");
  clearTimeout(timer);
  clearTimeout(film.timer);
  const name = page === "job" && id ? "job" : page === "compare" && id ? "diff" : page === "system" ? "system" : "home";
  for (const p of ["home", "job", "diff", "system"]) $(p).hidden = p !== name;
  for (const a of document.querySelectorAll("[data-nav]")) {
    const here = a.dataset.nav === name || (["job", "diff"].includes(name) && a.dataset.nav === "home");
    if (here) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  if (name === "job") await report(id, tab); else if (name === "diff") await differences(id.split(",")); else if (name === "system") await system(); else await list();
}
addEventListener("hashchange", () => location.hash.startsWith("#/") ? guard(route)() : location.reload());

guard(async () => {
  const health = await get("/health");
  policy = health.policy;
  const light = (name, on) => h("span", { className: "light" + (on ? "" : " off") }, `${name}${on ? "" : " 停止中"}`);
  $("lights").replaceChildren(light("静的解析", health.static_analysis), light("VM実行", health.dynamic_analysis));
  $("drop-note").textContent = `1件${size(policy.max_upload_bytes)}まで。EXE、DLL、スクリプト、ZIP、PCAPなど`;
  $("url-note").textContent = policy.url_fetch ? "このサーバーが直接取得するので、接続元のIPアドレスが相手に伝わります。内部のアドレスには接続しません。" :
    "URLからの取得は無効です。sable serve --allow-url で起動すると使えます。";
  $("send-url").disabled = !policy.url_fetch;
  offerRun("way-file");
  offerRun("way-url");
  fixtures = await get("/fixtures");
  $("fixture").replaceChildren(...fixtures.map((f) => h("option", { value: f.fixture_id }, `${f.fixture_id} ${f.name}`)));
  $("fixture").onchange();
  choose("file");
  await route();
})();
