"""URLから検体を取得する。既定では無効で、起動時に許可したときだけ使う。取得した内容は実行しない。

接続先は公開アドレスに限る。名前解決の結果へ直接つなぐので、確認後に宛先を差し替えられない。
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
from urllib.parse import unquote, urljoin, urlsplit

MAX_REDIRECTS, DEADLINE = 3, 30.0
_TRANSLATED = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")]


class FetchError(Exception):
    """取得しない、またはできない理由。利用者に見せてよい文言にする。"""


def public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped or any(ip in n for n in _TRANSLATED)):
        return False  # IPv4の内部アドレスを包んで渡せる形式
    return ip.is_global and not ip.is_multicast


def _connect(url: str, deadline: float) -> tuple[http.client.HTTPConnection, str]:
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise FetchError("URLの形式が正しくない") from None
    if parts.scheme not in ("http", "https") or not host:
        raise FetchError("httpかhttpsのURLだけを扱う")
    if parts.username is not None or parts.password is not None:
        raise FetchError("認証情報を含むURLは扱わない")
    if re.search(r"[\x00-\x20\x7f]", url) or not url.isascii():
        raise FetchError("URLの空白や非ASCII文字はエンコードして渡す")
    port = port or (443 if parts.scheme == "https" else 80)
    try:
        found = [str(a[4][0]) for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        raise FetchError("名前解決に失敗した") from None
    if not found or not all(public(a) for a in found):
        raise FetchError("内部または予約済みのアドレスには接続しない")
    s = socket.create_connection((found[0], port), timeout=max(0.1, min(10.0, deadline - time.monotonic())))
    try:
        if parts.scheme == "https":
            s = ssl.create_default_context().wrap_socket(s, server_hostname=host)
    except BaseException:
        s.close()
        raise
    connection = http.client.HTTPConnection(host, port)
    connection.sock = s
    return connection, (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def fetch(url: str, limit: int) -> tuple[str, bytes, str]:
    """(ファイル名, 内容, 最終的なURL)"""
    deadline = time.monotonic() + DEADLINE
    for _ in range(MAX_REDIRECTS + 1):
        try:
            connection, target = _connect(url, deadline)
        except (OSError, ssl.SSLError) as e:
            raise FetchError(f"接続できない: {type(e).__name__}") from None
        peer = connection.sock

        def expire(s: socket.socket = peer) -> None:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = threading.Timer(max(0.1, deadline - time.monotonic()), expire)  # 少しずつ送り続ける相手も止める
        timer.daemon = True
        timer.start()
        try:
            port = urlsplit(url).port
            name = urlsplit(url).hostname or ""
            host = (f"[{name}]" if ":" in name else name) + (f":{port}" if port else "")
            connection.putrequest("GET", target, skip_host=True, skip_accept_encoding=True)
            for key, value in (("Host", host), ("User-Agent", "sample-fetcher/1.0"), ("Accept", "*/*"),
                               ("Accept-Encoding", "identity"), ("Connection", "close")):  # fmt: skip
                connection.putheader(key, value)
            connection.endheaders()
            response = connection.getresponse()
            if response.status in (301, 302, 303, 307, 308) and (where := response.getheader("Location")):
                url = urljoin(url, where)
                continue
            if response.status != 200:
                raise FetchError(f"サーバーの応答が{response.status}")
            data = response.read(limit + 1)
            if len(data) > limit:
                raise FetchError(f"大きさが上限（{limit >> 20}MB）を超える")
            if time.monotonic() >= deadline or response.length:
                raise FetchError("取得が途中で切れた")
            return unquote(urlsplit(url).path).rsplit("/", 1)[-1] or name, data, url
        except (OSError, http.client.HTTPException) as e:
            raise FetchError(f"取得に失敗した: {type(e).__name__}") from None
        finally:
            timer.cancel()
            connection.close()
            peer.close()
    raise FetchError("転送の回数が多すぎる")
