"""Configパーサーのプラグイン契約と登録簿。登録したものだけを使う。

パーサーは隔離ワーカーの中で動く。ネットワーク、プロセス起動、ファイル書込みはできない。
"""

from __future__ import annotations

import json
import struct
import time
import zlib
from typing import Any, Protocol

FIELDS = {"family_candidate", "CNCs", "campaign", "botnet", "version", "mutex", "user_agent", "build", "extra"}
MAX_INPUT = 64 << 10
MARKER = b"SAFE_FIXTURE_CONFIG_V1"


class Parser(Protocol):
    parser_id: str
    parser_version: str

    def locate(self, data: bytes) -> list[tuple[int, int]]:
        """自分の形式が置かれた範囲。なければ空。"""
        ...

    def parse(self, data: bytes) -> dict[str, Any]: ...


def _fixture_fields(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw)
    if not isinstance(value, dict) or value.get("fixture") is not True:
        raise ValueError("fixtureの印がない")
    if value.get("source") == "fixture_replay" and isinstance(value.get("config"), dict):
        value = value["config"]  # 架空レポートは、中に設定を持つ
    return {k: v for k, v in value.items() if k in FIELDS}


class FixtureJson:
    parser_id, parser_version = "fixture_json", "1.1"

    def locate(self, data: bytes) -> list[tuple[int, int]]:
        # 全体がJSONの場合だけ。埋め込みはバイナリ形式が担当する。
        return [(0, len(data))] if data.lstrip()[:1] == b"{" and MARKER in data else []

    def parse(self, data: bytes) -> dict[str, Any]:
        return _fixture_fields(data)


class FixtureBinary:
    """b"SFXC" | u16 版 | u32 長さ | u32 CRC32 | JSON（リトルエンディアン）。ダンプ等に埋め込まれていてもよい。"""

    parser_id, parser_version = "fixture_binary", "1.0"
    head = struct.Struct("<4sHII")

    def locate(self, data: bytes) -> list[tuple[int, int]]:
        out: list[tuple[int, int]] = []
        at = data.find(b"SFXC")
        while at >= 0 and len(out) < 16:
            size = struct.unpack_from("<I", data, at + 6)[0] if at + self.head.size <= len(data) else 0
            out.append((at, min(len(data), at + self.head.size + min(size, MAX_INPUT))))
            at = data.find(b"SFXC", at + 4)
        return out

    def parse(self, data: bytes) -> dict[str, Any]:
        if len(data) < self.head.size:
            raise ValueError("ヘッダーが途中で切れている")
        _, version, size, crc = self.head.unpack_from(data)
        body = data[self.head.size :]
        if version != 1:
            raise ValueError(f"未対応の版: {version}")
        if len(body) != size:
            raise ValueError("本体が途中で切れている")
        if zlib.crc32(body) != crc:
            raise ValueError("CRCが一致しない")
        return _fixture_fields(body)


class TestHang:
    """T30-11用。止まらないパーサーの代わり。既定では呼ばれない。"""

    parser_id, parser_version = "test_hang", "1.0"

    def locate(self, data: bytes) -> list[tuple[int, int]]:
        return [(0, len(data))]

    def parse(self, data: bytes) -> dict[str, Any]:
        while True:
            time.sleep(1)


PARSERS: dict[str, Parser] = {p.parser_id: p for p in (FixtureJson(), FixtureBinary())}
TEST_PARSERS: dict[str, Parser] = {"test_hang": TestHang()}
REQUIRED = ("family_candidate", "CNCs", "version")
