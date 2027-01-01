"""パケットの中身からDNS、HTTP/1、TLSの最初の挨拶だけを読む。読めないものは作らず、Noneか途中までの結果を返す。"""

from __future__ import annotations

import re
import struct
from ipaddress import ip_address
from typing import Any

MAX_ITEMS = 100
TYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 65: "HTTPS"}
REQUEST = re.compile(rb"([A-Z]{3,10}) ([^\s]{1,2048}) HTTP/1\.[01]$")
RESPONSE = re.compile(rb"HTTP/1\.[01] (\d{3})(?: [^\r\n]{0,256})?$")


def _name(data: bytes, at: int) -> tuple[str, int]:
    """(名前, 次の位置)。圧縮ポインタは必ず前を指すものだけを認め、循環させない。"""
    labels: list[str] = []
    after, limit = None, at
    while True:
        size = data[at]
        if size >= 0xC0:
            target = (size & 0x3F) << 8 | data[at + 1]
            if target >= limit:
                raise ValueError("DNSの名前の参照が不正")
            after, at, limit = at + 2 if after is None else after, target, target
            continue
        if size > 63:
            raise ValueError("DNSの名前が不正")
        at += 1
        if not size:
            return ".".join(labels), at if after is None else after
        if at + size > len(data) or sum(map(len, labels)) + size > 253:
            raise ValueError("DNSの名前が長すぎる")
        labels.append(data[at : at + size].decode("ascii", "backslashreplace"))
        at += size


def dns(data: bytes) -> dict[str, Any] | None:
    try:
        number, flags, questions, answers = struct.unpack_from(">4H", data)
        if not 1 <= questions <= 4:
            return None
        at, asked, found = 12, [], []
        for _ in range(questions):
            name, at = _name(data, at)
            kind, _class = struct.unpack_from(">2H", data, at)
            at += 4
            asked.append({"name": name, "type": TYPES.get(kind, str(kind))})
        for _ in range(min(answers, MAX_ITEMS)):
            name, at = _name(data, at)
            kind, _class, _ttl, size = struct.unpack_from(">2HIH", data, at)
            at += 10
            body = data[at : at + size]
            if len(body) < size:
                return None
            value = body.hex()
            if (kind, size) in ((1, 4), (28, 16)):
                value = str(ip_address(body))
            elif kind in (2, 5, 12):
                value = _name(data, at)[0]
            found.append({"name": name, "type": TYPES.get(kind, str(kind)), "value": value[:512]})
            at += size
    except (struct.error, IndexError, ValueError):
        return None
    return {"id": number, "response": bool(flags & 0x8000), "code": flags & 15, "questions": asked, "answers": found}


def _messages(stream: bytes, first: re.Pattern[bytes]) -> list[tuple[re.Match[bytes], dict[str, str], int]]:
    out: list[tuple[re.Match[bytes], dict[str, str], int]] = []
    at = 0
    while len(out) < MAX_ITEMS:
        end = stream.find(b"\r\n\r\n", at, at + (64 << 10))
        if end < 0:
            break
        lines = stream[at:end].split(b"\r\n")
        line = first.match(lines[0])
        if line is None:
            break
        headers: dict[str, str] = {}
        for raw in lines[1 : MAX_ITEMS + 1]:
            key, colon, value = raw.partition(b":")
            if colon:
                headers.setdefault(key.decode("latin-1").strip().lower(), value.decode("latin-1").strip()[:2048])
        length = headers.get("content-length", "0")
        size = int(length) if re.fullmatch(r"[0-9]{1,12}", length) else 0
        out.append((line, headers, min(size, len(stream) - end - 4)))
        at = end + 4 + size
    return out


def http(sent: bytes, received: bytes) -> list[dict[str, Any]]:
    """要求と応答を順番で対応づける。"""
    answers = [m for m in _messages(received, RESPONSE) if m[0][1] != b"100"]  # 本文を促すだけの応答は数えない
    out = []
    for n, (line, headers, size) in enumerate(_messages(sent, REQUEST)):
        row: dict[str, Any] = {
            "method": line[1].decode(), "uri": line[2].decode("latin-1"), "host": headers.get("host"),
            "user_agent": headers.get("user-agent"), "request_body_bytes": size,
        }  # fmt: skip
        if n < len(answers):
            answer, answer_headers, answer_size = answers[n]
            row |= {"status": int(answer[1]), "content_type": answer_headers.get("content-type"),
                    "response_body_bytes": answer_size}  # fmt: skip
        out.append(row)
    return out


def tls(sent: bytes) -> dict[str, Any] | None:
    """ClientHelloの接続先名。暗号化された内容は読まない。"""
    try:
        if sent[0] != 22 or sent[1] != 3:
            return None
        body = sent[5 : 5 + int.from_bytes(sent[3:5])]
        if body[0] != 1:
            return None
        at = 4 + 2 + 32
        at += 1 + body[at]
        at += 2 + int.from_bytes(body[at : at + 2])
        at += 1 + body[at]
        end = at + 2 + int.from_bytes(body[at : at + 2])
        at += 2
        name = None
        while at + 4 <= min(end, len(body)):
            kind, size = struct.unpack_from(">2H", body, at)
            value = body[at + 4 : at + 4 + size]
            if kind == 0 and len(value) >= 5 and value[2] == 0:
                name = value[5 : 5 + int.from_bytes(value[3:5])].decode("ascii")
            at += 4 + size
    except (IndexError, ValueError, struct.error):
        return None
    return {"server_name": name}
