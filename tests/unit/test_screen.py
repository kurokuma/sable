"""画面の記録。ゲスト由来の壊れた記録を、画像や完全な記録として通さないこと。"""

import struct
import zlib

from sable.core.models import Cleanup, ExecutionResult
from sable.processing import pipeline, screen


def shot(ns=1, width=4, height=2, rows=None, size=None):
    rows = b"".join(b"\0" + bytes([ns % 256] * 3) * width for _ in range(height)) if rows is None else rows
    body = zlib.compress(rows)
    return screen.HEAD.pack(ns, width, height, len(body) if size is None else size) + body


def screens(data, end=(900, 10900)):
    x = ExecutionResult(started=True, stop_reason="exited", screen=data, clock_start=(0, 10000), clock_end=end,
                        cleanup=Cleanup(status="vm_destroyed"))  # fmt: skip
    r = pipeline.Result()
    pipeline.screens("j", x, r)
    return r


def test_frames_become_png():
    r = screens(shot(5) + shot(9))
    assert [(s.monotonic_ns, s.width, s.height) for s in r.screenshots] == [(5, 4, 2), (9, 4, 2)]
    assert r.coverage["screenshots"] == {"count": 2, "complete": True} and not r.errors
    for data, a, s in zip(r.blobs, r.artifacts, r.screenshots, strict=True):
        assert data.startswith(screen.SIGNATURE) and a.sha256 == s.sha256 and a.kind == "screenshot"
        assert struct.unpack(">II", data[16:24]) == (4, 2)
        at = data.index(b"IDAT")
        assert len(zlib.decompress(data[at + 4 : at + 4 + struct.unpack(">I", data[at - 4 : at])[0]])) == 26


def test_broken_or_limited_records_are_partial():
    good = shot(5)
    bomb = shot(6, rows=b"\0" * (64 << 20))
    for bad in (good[:10], good[:-3], shot(6, width=0), shot(6, height=99999), bomb, shot(6, rows=b"\1" * 26),
                shot(6, size=0), screen.HEAD.pack(6, 4, 2, 4) + b"junk"):  # fmt: skip
        r = screens(good + bad)
        assert r.coverage["screenshots"] == {"count": 1, "complete": False} and r.errors, bad[:40]
    assert screens(shot() * (screen.MAX_FRAMES + 1)).coverage["screenshots"] == {"count": 60, "complete": False}
    assert screens(good, end=None).coverage["screenshots"]["complete"] is False
