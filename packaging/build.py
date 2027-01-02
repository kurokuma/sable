#!/usr/bin/env python3
"""配布用アーカイブを作る。同じ入力からは同じバイト列になる。標準ライブラリだけで動く。

使い方: python packaging/build.py [出力先、既定dist]
中身のハッシュは SHA256SUMS、部品表は sbom.cdx.json（CycloneDX 1.6）。Windows、PocketNT、ゲストのカーネルは含まない。
SABLE_SIGN_KEY に利用者のSSH鍵を指定すると、アーカイブの SHA256SUMS に ssh-keygen -Y で署名する。
"""

import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TREES = ["sable", "fixtures", "runners", "runtime", "licenses", "docs"]
FILES = [".dockerignore", "LICENSE", "README.md", "spec.md", "pyproject.toml", "packaging/build.py",
         "packaging/install.sh", "packaging/setup.sh", "packaging/engines.Dockerfile",
         "packaging/requirements-runtime.lock"]  # fmt: skip
SKIP = {"__pycache__", ".mypy_cache", ".ruff_cache"}
EPOCH = 1767225600


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def contents() -> dict[str, bytes]:
    paths = [ROOT / f for f in FILES]
    for tree in TREES:
        paths += [p for p in (ROOT / tree).rglob("*") if p.is_file() and not SKIP & set(p.parts)]
    out = {}
    for p in paths:
        data = p.read_bytes()
        if p.suffix in (".sh", ".py", ".yaml", ".yar", ".lock", ".md", ".toml") or p.name == "Dockerfile":
            data = data.replace(b"\r\n", b"\n")
        out[p.relative_to(ROOT).as_posix()] = data
    return out


def pins(lock: str) -> dict[str, tuple[str, list[str]]]:
    """名前から、版とハッシュへ。"""
    found = {}
    for block in re.split(r"\n(?=\S)", lock):
        if m := re.match(r"([A-Za-z0-9_.-]+)==([^\s;\\]+)", block):
            found[m[1].lower()] = (m[2], re.findall(r"sha256:([0-9a-f]{64})", block))
    return found


def sbom(version: str, files: dict[str, bytes]) -> bytes:
    locked = pins(files["packaging/requirements-runtime.lock"].decode())
    parts = [{"type": "library", "name": n, "version": v, "purl": f"pkg:pypi/{n}@{v}",
              "properties": [{"name": "sable:allowed-sha256", "value": h} for h in hashes]}
             for n, (v, hashes) in sorted(locked.items())]  # fmt: skip
    for name in ("runners/linux/guest/Dockerfile", "runtime/Dockerfile"):
        for image, digest in sorted(set(re.findall(r"^FROM (\S+?)@sha256:(\w{64})", files[name].decode(), re.M))):
            parts.append({"type": "container", "name": image, "version": f"sha256:{digest}", "scope": "excluded",
                          "description": f"{name} が利用者の手元でのビルドに使う。同梱しない"})  # fmt: skip
    parts.append({"type": "application", "name": "PocketNT", "version": "0.6.1", "scope": "excluded",
                  "licenses": [{"license": {"id": "GPL-3.0-only"}}],
                  "description": "追加条項あり。利用者の手元で取得し、変更を加えてビルドする。同梱しない"})  # fmt: skip
    for name, data in sorted(files.items()):
        if name.startswith("fixtures/build/") and name.endswith((".exe", ".dll")):
            parts.append({"type": "file", "name": name, "hashes": [{"alg": "SHA-256", "content": sha(data)}],
                          "description": "ソースから再現ビルドした無害な検体"})  # fmt: skip
    unique = {json.dumps(p, sort_keys=True): p for p in parts}
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                       "metadata": {"component": {"type": "application", "name": "sable", "version": version,
                                                  "licenses": [{"license": {"id": "GPL-3.0-only"}}]}},
                       "components": list(unique.values())}, ensure_ascii=False, indent=1).encode()  # fmt: skip


def build(out: Path) -> Path:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    files = contents()
    files["VERSION"] = f"{version}\n".encode()
    files["sbom.cdx.json"] = sbom(version, files)
    files["SHA256SUMS"] = "".join(f"{sha(d)}  {n}\n" for n, d in sorted(files.items())).encode()
    top = f"sable-{version}"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size, info.mtime = len(data), EPOCH
            info.mode = 0o755 if name.endswith(".sh") or name.endswith("build.py") else 0o644
            tar.addfile(info, io.BytesIO(data))
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"{top}-linux-x64.tar.gz"
    target.write_bytes(gzip.compress(raw.getvalue(), 9, mtime=0))
    sums = out / "SHA256SUMS"
    sums.write_text(f"{sha(target.read_bytes())}  {target.name}\n", "utf-8", newline="\n")
    if key := os.environ.get("SABLE_SIGN_KEY"):
        Path(f"{sums}.sig").unlink(missing_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", key, "-n", "sable-release", str(sums)], check=True)  # noqa: S607
    return target


if __name__ == "__main__":
    done = build(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist")
    print(done, done.stat().st_size, "bytes", sha(done.read_bytes()))
