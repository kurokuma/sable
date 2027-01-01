"""外へ出す通信の共通部分。プロキシの環境変数も転送も使わず、全体の時間と応答の大きさに上限を設ける。"""

from __future__ import annotations

import http.client
import ssl
import time
from urllib.parse import urlsplit

LOOPBACK = {"127.0.0.1", "::1"}
MAX_RESPONSE = 1 << 20


class TooLarge(Exception):
    pass


def problem_with(url: str, external: bool = False) -> str | None:
    """送ってよい宛先か。external を許した場合も、暗号化されていない外部への通信は認めない。"""
    try:
        u = urlsplit(url)
        _ = u.port
    except ValueError:
        return "送信先のURLが不正"
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment:
        return "送信先のURLが不正"
    if u.hostname in LOOPBACK:
        return None
    if not external:
        return "このホスト自身 (127.0.0.1, ::1) 以外へは送らない"
    return None if u.scheme == "https" else "外部へはhttpsでしか送らない"


def post(url: str, path: str, headers: dict[str, str], data: bytes, timeout: float) -> tuple[int, bytes]:
    u = urlsplit(url)
    assert u.hostname
    deadline = time.monotonic() + timeout
    c: http.client.HTTPConnection
    if u.scheme == "https":
        c = http.client.HTTPSConnection(u.hostname, u.port, timeout=timeout, context=ssl.create_default_context())
    else:
        c = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
    try:
        c.request("POST", u.path.rstrip("/") + path, data, headers)
        sock = c.sock
        r = c.getresponse()
        body = bytearray()
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            if sock is not None and sock.fileno() >= 0:
                sock.settimeout(left)
            chunk = r.read1(65536)
            if not chunk:
                return r.status, bytes(body)
            body += chunk
            if len(body) > MAX_RESPONSE:
                raise TooLarge
    finally:
        c.close()
