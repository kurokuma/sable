"""投入された暗号化ZIPを展開する。パスワードは標準入力の先頭で受け取り、引数にも記録にも残さない。

入力は u16 パスワード長 | パスワード (UTF-8) | ZIP。暗号化されていないZIPは展開せず、そのまま解析に回す。
"""

from __future__ import annotations

import base64
import io
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pyzipper

MAX_FILES, MAX_TOTAL = 16, 32 << 20


def read_paths() -> list[Path]:
    return []


def pack(password: str, data: bytes) -> bytes:
    secret = password.encode()
    return struct.pack("<H", len(secret)) + secret + data


def run(raw: bytes, _: list[str]) -> dict[str, Any]:
    (length,) = struct.unpack_from("<H", raw)
    password, data = raw[2 : 2 + length], raw[2 + length :]
    try:
        z = pyzipper.AESZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, pyzipper.BadZipFile):
        return {"encrypted": False, "files": []}  # 壊れたものも検体として静的解析に回す
    infos = [i for i in z.infolist() if not i.is_dir()]
    if not any(i.flag_bits & 1 for i in infos):
        return {"encrypted": False, "files": []}
    if not password:
        raise ValueError("暗号化ZIPにはパスワードが必要")
    if len(infos) > MAX_FILES:
        raise ValueError(f"ZIP内のファイルが多すぎる（上限{MAX_FILES}件）")
    files, total = [], 0
    for info in infos:
        try:
            with z.open(info, pwd=password if info.flag_bits & 1 else None) as f:  # 申告サイズは信用しない
                body = f.read(MAX_TOTAL - total + 1)
        except (RuntimeError, zipfile.BadZipFile, pyzipper.BadZipFile, zlib.error, EOFError):
            raise ValueError("パスワードが違うか、ZIPが壊れている") from None
        except NotImplementedError:
            raise ValueError("対応していない圧縮または暗号の方式") from None
        total += len(body)
        if total > MAX_TOTAL:
            raise ValueError("展開後の大きさが上限を超える")
        files.append({"name": info.filename[:512], "data": base64.b64encode(body).decode()})
    return {"encrypted": True, "files": files}
