"""コマンドライン。出力はJSONまたはHTML。"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

from . import __version__, app
from .compatibility.cape.report import convert
from .core.controller import Rejected
from .core.fixtures import MAX_UPLOAD_BYTES, RunOptions
from .core.models import JobState, Profile, utcnow
from .core.store import ReadOnlyStore, StoreError, restore
from .integrations import llm, push
from .reporting.brief import brief
from .reporting.compare import compare
from .reporting.html import render
from .reporting.misp import to_event
from .reporting.similar import DEFAULT_THRESHOLD, similar
from .reporting.stix import to_bundle

CONDITIONS = """投入した検体を、この機器のVMで実行できるようにします。次を満たす機器でだけ承認してください。
- 専用機で、仕事の鍵、認証情報、失って困るデータがない
- 社内や家庭のほかの機器から切り離したネットワークにある
- ホストのカーネル、CPUのマイクロコード、QEMUを更新している
VMと囲いで隔離しますが、QEMU、KVM、カーネル、CPUの未知の欠陥は防げません。
取り消すには sable execution deny を使います。"""


def show(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=1, default=str))


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sable", description="使い捨てVMを実行境界とする解析基盤")
    p.add_argument("--version", action="version", version=__version__)
    s = p.add_subparsers(dest="command", required=True)
    s.add_parser("health", help="状態と、動的解析ができない理由")
    s.add_parser("capabilities", help="実行バックエンドの能力")
    s.add_parser("fixtures", help="登録済みfixture")
    a = s.add_parser("submit", help="解析して終了まで待つ")
    a.add_argument("fixture_id")
    a.add_argument("--variant")
    a.add_argument("--profile", choices=[x.value for x in Profile], default="static")
    a.add_argument("--point", action="append", help="diagnosticで観測する公開関数。省くと登録済みのすべて")
    a = s.add_parser("submit-file", help="手元のファイルを解析する。--execute がなければ静的解析だけ")
    a.add_argument("path", type=Path)
    a.add_argument("--encrypted", action="store_true", help="暗号化ZIP。パスワードは端末で尋ねる")
    a.add_argument("--execute", action="store_true", help="VMで実行する。この機器での承認（sable execution）も必要")
    a.add_argument("--arguments", default="", help="実行時の引数。空白を含む語は二重引用符で囲む")
    a.add_argument("--entry", default="", help="DLLで呼ぶ関数の名前か #番号。省くと自動で選ぶ")
    a.add_argument("--seconds", type=int, default=60, help="実行時間の上限（5〜60秒）")
    a = s.add_parser("execution", help="投入した検体を、この機器のVMで実行してよいか")
    a.add_argument("action", choices=["status", "allow", "deny"])
    a.add_argument("--note", default="", help="allow で必須。確認した内容（監査ログに残る）")
    s.add_parser("jobs", help="ジョブ一覧")
    a = s.add_parser("report", help="レポート")
    a.add_argument("job_id")
    a.add_argument("--format", choices=["json", "cape", "html", "stix", "misp"], default="json")
    a.add_argument("--lang", choices=["ja", "en"], default="ja")
    a.add_argument("--output", type=Path)
    a = s.add_parser("audit", help="監査ログ")
    a.add_argument("job_id", nargs="?")
    a = s.add_parser("delete", help="終了したジョブと結果を消す")
    a.add_argument("job_id")
    a = s.add_parser("compare", help="保存済みレポートを比べる（実行はしない）")
    a.add_argument("job_id", nargs="+")
    a = s.add_parser("similar", help="保存済みレポートの類似度と、グループ分け（実行はしない）")
    a.add_argument("job_id", nargs="+")
    a.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    a = s.add_parser("search", help="名前、ハッシュ、設定、ルールから解析を探す")
    a.add_argument("word")
    a = s.add_parser("prune", help="指定した日数より前に終わった解析を消す")
    a.add_argument("--days", type=int, required=True)
    s.add_parser("verify", help="保存した内容が壊れていないか確かめる")
    a = s.add_parser("restore", help="バックアップを、空の保存先へ戻す")
    a.add_argument("source", type=Path)
    a = s.add_parser("backup", help="整合の取れた複製を作る")
    a.add_argument("target", type=Path)
    a = s.add_parser("release-lockdown", help="安全事故を調査した後に停止を解除する")
    a.add_argument("--note", required=True, help="確認した内容（監査ログに残る）")
    a = s.add_parser("push", help="連携先へ送る内容を表示する。--send で、このホスト上の設定済みの相手へ送る")
    a.add_argument("job_id")
    a.add_argument("--to", choices=["opencti", "misp"], required=True)
    a.add_argument("--send", action="store_true")
    a = s.add_parser("summary", help="根拠つきの要約。LLMは --llm を付けたときだけ使う")
    a.add_argument("job_id")
    a.add_argument("--lang", choices=["ja", "en"], default="ja")
    a.add_argument("--llm", action="store_true", help="llm.json のLLMに文章を作らせる")
    a.add_argument("--preview", action="store_true", help="LLMに送る内容と approval を表示する（送らない）")
    a.add_argument("--approve", metavar="APPROVAL", help="外部のLLMへ送る内容を承認する")
    a.add_argument("--again", action="store_true", help="保存済みの文を使わず、作り直す")
    s.add_parser("mcp", help="保存済みの結果を読むだけのMCPサーバー（標準入出力）")
    s.add_parser("runner-selftest", help="検体なしでVMの隔離を診断する (KVM)")
    a = s.add_parser("serve", help="ローカルの画面とAPI")
    a.add_argument("--port", type=int, default=8765)
    a.add_argument("--allow-url", action="store_true", help="URLからの検体取得を許す。このホストから外部へ接続する")
    return p


def run(a: argparse.Namespace) -> int:
    if a.command == "runner-selftest":
        from .runners.selftest import probe

        home = app.data_dir()
        (home / "runtime").mkdir(parents=True, exist_ok=True, mode=0o700)
        ok, seen, result = probe(app.backend(home).guest_dir, home / "runtime", "kvm")
        show({"ok": ok, "observed": seen, "result": result.model_dump(exclude={"stdout", "stderr", "trace"})})
        return 0 if ok else 1
    if a.command == "mcp":
        from .integrations import mcp

        mcp.serve(ReadOnlyStore(app.data_dir() / "store"))
        return 0
    if a.command == "restore":
        with app.exclusive() as home:
            restore(a.source, home / "store")
        return 0
    with app.controller() as c:
        if a.command == "health":
            show(c.health())
        elif a.command == "capabilities":
            caps = c.capabilities()
            show(caps.model_dump() if caps else None)
        elif a.command == "fixtures":
            show([{"id": f.fixture_id, "name": f.name, "kind": f.fixture_kind, "variants": f.variants,
                   "profiles": f.profiles, "points": f.points} for f in c.allowlist.catalog.fixtures])  # fmt: skip
        elif a.command == "submit":
            job = c.submit(a.fixture_id, a.variant, Profile(a.profile), a.point)
            try:
                job = c.wait(job.job_id)
            except KeyboardInterrupt:
                c.cancel(job.job_id)
                job = c.wait(job.job_id)
            show(job.model_dump())
            return 0 if job.state is JobState.complete else 1
        elif a.command == "submit-file":
            with a.path.open("rb") as f:
                data = f.read(MAX_UPLOAD_BYTES + 1)
            password = getpass.getpass("ZIPのパスワード: ") if a.encrypted else ""
            options = RunOptions(arguments=a.arguments, entry=a.entry, seconds=a.seconds)
            jobs = c.submit_bytes(a.path.name, data, password, execute=a.execute, options=options)
            done = [c.wait(j.job_id) for j in jobs]
            show([j.model_dump() for j in done])
            return 0 if all(j.state is JobState.complete for j in done) else 1
        elif a.command == "execution":
            if a.action == "allow":
                print(CONDITIONS, file=sys.stderr)
                c.store.permit_execution(a.note)
            elif a.action == "deny":
                c.store.forbid_execution()
            show({"execute_samples": c.store.execution_permitted()})
        elif a.command == "jobs":
            show([j.model_dump() for j in c.store.list_jobs()])
        elif a.command == "report":
            r = c.store.get_report(a.job_id)
            if a.format == "html":
                text = render(r, a.lang, c.store.screens(r))
            elif a.format == "cape":
                text = json.dumps(convert(r), ensure_ascii=False, indent=1)
            elif a.format in ("stix", "misp"):
                text = json.dumps(to_bundle(r) if a.format == "stix" else to_event(r), ensure_ascii=False, indent=1)
            else:
                text = r.model_dump_json(indent=1)
            if a.output:
                a.output.write_text(text, encoding="utf-8")
            else:
                print(text)
        elif a.command == "audit":
            show(c.store.audit_log(a.job_id))
        elif a.command == "delete":
            c.store.delete_job(a.job_id)
        elif a.command == "compare":
            show(compare([c.store.get_report(j) for j in a.job_id]))
        elif a.command == "similar":
            show(similar([c.store.get_report(j) for j in a.job_id], a.threshold))
        elif a.command == "search":
            show([j.model_dump() for j in c.store.search(a.word)])
        elif a.command == "prune":
            if a.days < 0:
                raise StoreError("日数は0以上")
            show({"deleted": c.store.prune(utcnow() - timedelta(days=a.days))})
        elif a.command == "verify":
            bad = c.store.verify()
            show({"ok": not bad, "problems": bad})
            return 1 if bad else 0
        elif a.command == "push":
            home = app.data_dir()
            show(push.push(c.store, a.to, c.store.get_report(a.job_id), push.load(home, a.to), a.send))
        elif a.command == "summary":
            r, home = c.store.get_report(a.job_id), app.data_dir()
            if a.preview:
                show(llm.preview(r, llm.load(home)))
            elif a.llm:
                out = llm.assist(c.store, r, home, a.lang, a.approve, a.again)
                show(out)
                return 0 if out["used"] else 1
            else:
                show(brief(r, a.lang))
        elif a.command == "backup":
            c.store.backup(a.target)
        elif a.command == "release-lockdown":
            c.store.release_lockdown(a.note)
        elif a.command == "serve":
            from .web.server import serve

            c.allow_url = a.allow_url
            serve(c, a.port)
    return 0


def main() -> int:
    try:
        return run(parser().parse_args())
    except KeyError as e:
        print(f"見つからない: {e.args[0]}", file=sys.stderr)
    except (Rejected, StoreError, push.PushError, llm.LlmError, app.Busy, OSError, ValueError) as e:
        print(f"エラー: {e}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
