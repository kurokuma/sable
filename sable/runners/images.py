"""ゲスト部品とWindows基底イメージの照合。利用者が用意したイメージをハッシュで固定する。"""

from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path

from ..core.models import Model, Sha256

_cache: dict[tuple[int, ...], str] = {}
_lock = threading.Lock()


class ImageError(Exception):
    pass


class GuestFiles(Model):
    kernel: str
    initrd: str
    kernel_version: str
    digests: dict[str, Sha256]


class BaseImage(Model):
    """runners/linux/make_base.sh が出力する base.json。"""

    schema_version: str = "1.0"
    file: str
    sha256: Sha256
    arch: str
    windows_build: str
    windows_source_sha256: Sha256
    backend_version: str
    backend_sha256: Sha256
    observer_sha256: Sha256
    """観測用の変更 (runtime/patch) のハッシュ。"""


def file_sha256(path: Path) -> str:
    """大きなイメージの再計算を避けるため、同一inodeで更新のないファイルだけ結果を使い回す。"""
    if path.is_symlink() or not path.is_file():
        raise ImageError(f"通常ファイルではない: {path.name}")
    with path.open("rb") as f:
        st = path.stat()
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        with _lock:
            if key not in _cache:
                _cache[key] = hashlib.file_digest(f, "sha256").hexdigest()
            return _cache[key]


def load_guest(directory: Path) -> GuestFiles:
    sums = directory / "SHA256SUMS"
    if not sums.is_file():
        raise ImageError("ゲストのカーネルとinitrdがない")
    digests = {name: digest for digest, name in (line.split() for line in sums.read_text().splitlines())}
    for name in ("vmlinuz", "initrd", "kernel-version"):
        if name not in digests or file_sha256(directory / name) != digests[name]:
            raise ImageError(f"ゲスト部品がチェックサムと一致しない: {name}")
    return GuestFiles(
        kernel=str(directory / "vmlinuz"),
        initrd=str(directory / "initrd"),
        kernel_version=(directory / "kernel-version").read_text().strip(),
        digests=digests,
    )


def load_base(directory: Path) -> tuple[Path, BaseImage]:
    manifest = directory / "base.json"
    if not manifest.is_file():
        raise ImageError("Windows基底イメージがない。docs/linux-runner.mdの手順で用意する")
    info = BaseImage.model_validate(json.loads(manifest.read_bytes()))
    path = directory / info.file
    if Path(info.file).name != info.file or file_sha256(path) != info.sha256:
        raise ImageError("Windows基底イメージがmanifestと一致しない")
    return path, info
