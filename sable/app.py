"""設定の読取りと部品の組立て。"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .backends.pocketnt import PocketNT
from .core.controller import Controller
from .core.fixtures import Allowlist
from .core.store import Store


def data_dir() -> Path:
    if value := os.environ.get("SABLE_HOME"):
        return Path(value)
    base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
    return Path(base) / "sable"


def fixtures_dir() -> Path:
    return Path(os.environ.get("SABLE_FIXTURES") or Path(__file__).resolve().parents[1] / "fixtures")


def backend(home: Path) -> PocketNT:
    guest = Path(os.environ.get("SABLE_GUEST_DIR") or home / "guest")
    base = Path(os.environ.get("SABLE_BASE_DIR") or home / "base")
    return PocketNT(home / "runtime", guest, base)


class Busy(Exception):
    pass


@contextmanager
def exclusive() -> Iterator[Path]:
    """書込み側は一つだけ。起動時の復旧処理が、別プロセスの実行中ジョブを壊さないようにする。"""
    if sys.platform != "linux":
        raise Busy("管理コアはLinuxで動かす（Windowsではdev.shを使う）")
    import fcntl

    home = data_dir()
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (home / "lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Busy("別のsableが動作中。画面またはAPIから操作する") from None
        yield home


@contextmanager
def controller() -> Iterator[Controller]:
    with exclusive() as home:
        store = Store(home / "store")
        c = Controller(store, Allowlist(fixtures_dir()), backend(home))
        try:
            yield c
        finally:
            c.close()
            store.close()
