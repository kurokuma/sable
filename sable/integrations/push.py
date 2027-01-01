"""OpenCTIとMISPへの送信。既定は試し（dry-run）で、送る内容を返すだけ。

送れる相手は、利用者が integrations.json に書いた、このホスト自身 (127.0.0.1, ::1) のサーバーだけ。
合成データは、さらに試験用と明記した相手にしか送らない。
"""

from __future__ import annotations

import http.client
import json
import os
import secrets
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from ..core.models import Model, Report
from ..core.store import Store
from ..reporting.misp import SYNTHETIC_TAG, to_event
from ..reporting.stix import SYNTHETIC_LABEL, is_synthetic, to_bundle
from . import transport

Name = Literal["opencti", "misp"]
ATTEMPTS, TIMEOUT = 3, 10.0
# 取り込む前に人が確認する場所へ置く。その場では登録されない
MUTATION = "mutation SablePending($file: Upload!) { uploadPending(file: $file, errorOnExisting: false) { id name } }"


class PushError(Exception):
    pass


class Blocked(PushError):
    """方針による拒否。送信を始めていない。"""


class Endpoint(Model):
    url: str
    token_env: str
    """APIキーを入れた環境変数の名前。キー自体は設定ファイルに書かない。"""
    test_stub: bool = False


def load(home: Path, name: Name) -> Endpoint | None:
    path = home / "integrations.json"
    if not path.is_file():
        return None
    try:
        entry = json.loads(path.read_bytes()).get(name)
        return Endpoint.model_validate(entry) if entry else None
    except (ValueError, AttributeError) as e:
        raise PushError(f"integrations.json を読めない: {type(e).__name__}") from None


def payload(name: Name, r: Report) -> dict[str, Any]:
    return to_bundle(r) if name == "opencti" else to_event(r)


def refusal(r: Report, body: dict[str, Any], e: Endpoint | None) -> str | None:
    if e is None:
        return "送信先が設定されていない"
    if why := transport.problem_with(e.url):
        return why
    text = json.dumps(body, ensure_ascii=False)
    marked = f'"{SYNTHETIC_LABEL}"' in text or json.dumps(SYNTHETIC_TAG) in text
    if (is_synthetic(r) or marked) and not e.test_stub:
        return "合成データは、試験用 (test_stub) と明記した相手にしか送らない"
    return None


def _request(name: Name, body: dict[str, Any], token: str) -> tuple[str, dict[str, str], bytes]:
    data = json.dumps(body, ensure_ascii=False).encode()
    if name == "misp":
        return "/events/add", {"Authorization": token, "Accept": "application/json",
                               "Content-Type": "application/json"}, data  # fmt: skip
    edge = secrets.token_hex(16)
    parts = [("operations", None, json.dumps({"query": MUTATION, "variables": {"file": None}}).encode()),
             ("map", None, b'{"0": ["variables.file"]}'), ("0", f"{body['id']}.json", data)]  # fmt: skip
    out = b""
    for field, filename, value in parts:
        extra = f'; filename="{filename}"\r\nContent-Type: application/json' if filename else ""
        out += f'--{edge}\r\nContent-Disposition: form-data; name="{field}"{extra}\r\n\r\n'.encode() + value + b"\r\n"
    out += f"--{edge}--\r\n".encode()
    return "/graphql", {"Authorization": f"Bearer {token}", "Accept": "application/json",
                        "Content-Type": f"multipart/form-data; boundary={edge}"}, out  # fmt: skip


def push(
    store: Store,
    name: Name,
    r: Report,
    e: Endpoint | None,
    send: bool = False,
    timeout: float = TIMEOUT,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    body = payload(name, r)
    why = refusal(r, body, e)
    if not send:
        return {"sent": False, "dry_run": True, "target": name, "allowed": why is None, "reason": why, "payload": body}
    if e is None or why:
        store.audit("integration_blocked", r.job.job_id, target=name, reason=why)
        raise Blocked(why)
    token = os.environ.get(e.token_env, "")
    if not token:
        raise PushError(f"環境変数 {e.token_env} にAPIキーがない")
    path, headers, data = _request(name, body, token)
    problem = ""
    for attempt in range(1, ATTEMPTS + 1):
        try:
            status, answer = transport.post(e.url, path, headers, data, timeout)
        except TimeoutError:
            problem = "時間超過"
        except transport.TooLarge:
            problem = "応答が大きすぎる"
        except (OSError, http.client.HTTPException) as x:
            problem = f"通信の失敗: {type(x).__name__}"
        else:
            problem = _judge(name, status, answer)
            if not problem:
                store.audit("integration_sent", r.job.job_id, target=name, attempts=attempt, bytes=len(data))
                return {"sent": True, "dry_run": False, "target": name, "attempts": attempt}
            if status < 500:  # 認証の失敗や、内容の拒否は、繰り返しても変わらない
                break
        if attempt < ATTEMPTS:
            sleep(0.5 * 2 ** (attempt - 1))
    store.audit("integration_failed", r.job.job_id, target=name, attempts=attempt, reason=problem)
    raise PushError(f"{name}: {problem}（{attempt}回試行）")


def _judge(name: Name, status: int, answer: bytes) -> str:
    """応答の本文は、相手が書いた信頼できないデータなので、メッセージに写さない。"""
    if status in (401, 403):
        return f"認証または権限の失敗 ({status})"
    if status != 200:
        return f"受け付けられなかった ({status})"
    try:
        value = json.loads(answer)
        if name == "opencti":
            ok = not value.get("errors") and bool(value["data"]["uploadPending"]["id"])
        else:
            ok = bool(value["Event"]["uuid"])
    except (ValueError, KeyError, TypeError, AttributeError):
        ok = False
    return "" if ok else "応答が想定した形ではない、または登録できなかった"
