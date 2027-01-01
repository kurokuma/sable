#!/usr/bin/env python3
"""無害なPE fixtureを固定ツールチェーンで再現ビルドし、来歴を build/manifest.json に残す。標準ライブラリだけで動く。

同じ入力を二度ビルドし、全バイトが一致しなければ失敗する。
"""

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
IMAGE = "mstorsjo/llvm-mingw@sha256:2fc94d9f1dcaec79bbbaf90b382be558f5577a9d89b6317bc49082301b41c3d0"
ARCHES = {"x64": ("x86_64", 0x8664), "x86": ("i686", 0x14C), "arm64": ("aarch64", 0xAA64)}
LIBS = {"F05": ["-ladvapi32"], "F07": ["-lws2_32"], "F25": ["-lws2_32"], "F15": ["-luser32", "-lgdi32"]}
LIBRARIES = {"F27"}
FLAGS = [
    "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-stack-protector", "-ffile-prefix-map=/src=.",
    "-nostdlib", "-Wl,--no-insert-timestamp", "-Wl,--subsystem,console",
]  # fmt: skip


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def script() -> str:
    lines = ["set -eu", "cd /src"]
    for folder in sorted(p for p in (ROOT / "src").iterdir() if p.name != "common"):
        fid = folder.name[:3]
        for arch, (triple, _) in ARCHES.items():
            extra = list(LIBS.get(fid, []))
            if (folder / "resource.rc").exists():
                res = f"/tmp/{fid}.{arch}.o"
                lines.append(f"(cd {folder.name} && {triple}-w64-mingw32-windres resource.rc -o {res})")
                extra.insert(0, res)
            kind = "dll" if fid in LIBRARIES else "exe"
            entry = "-Wl,-e," + ("_entry" if arch == "x86" else "entry")
            if kind == "dll":
                entry = "-shared -Wl,-e," + ("_DllMain@12" if arch == "x86" else "DllMain")
            lines.append(
                f"{triple}-w64-mingw32-clang {' '.join(FLAGS)} {entry} {folder.name}/main.c"
                f" -o /out/{fid}.{arch}.{kind} {' '.join(extra)} -lkernel32"
            )
    return "\n".join(lines)


def build(out: Path) -> None:
    out.chmod(0o777)
    # 権限を落としたrootでは、umask 077で取得したソースを読めない。Linuxでは利用者自身として動かす
    user = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", "--cap-drop", "ALL", *user,
         "--mount", f"type=bind,src={ROOT / 'src'},dst=/src,readonly",
         "--mount", f"type=bind,src={out},dst=/out", IMAGE, "sh", "-s"],
        input=script().encode(), check=True,
    )  # fmt: skip


def machine(data: bytes) -> int:
    return int(struct.unpack_from("<H", data, struct.unpack_from("<I", data, 0x3C)[0] + 4)[0])


def main() -> int:
    sources = {
        p.relative_to(ROOT).as_posix(): digest(p.read_bytes().replace(b"\r\n", b"\n"))
        for p in sorted((ROOT / "src").rglob("*"))
        if p.is_file()
    }
    with tempfile.TemporaryDirectory() as tmp:
        outs = [Path(tmp) / "a", Path(tmp) / "b"]
        for o in outs:
            o.mkdir()
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(build, outs))
        first, second = ({p.name: p.read_bytes() for p in sorted(o.iterdir())} for o in outs)
        if first != second:
            print("再現ビルドに失敗:", [n for n in first if first[n] != second.get(n)], file=sys.stderr)
            return 1
        target = ROOT / "build"
        target.mkdir(exist_ok=True)
        artifacts = {}
        for name, data in first.items():
            fid, arch, _ = name.split(".")
            if machine(data) != ARCHES[arch][1]:
                print("machineが違う:", name, file=sys.stderr)
                return 1
            shutil.copyfile(outs[0] / name, target / name)
            artifacts[f"{fid}:{arch}"] = {"file": name, "sha256": digest(data), "size": len(data), "arch": arch}
    manifest = {
        "schema_version": "1.0",
        "toolchain": IMAGE,
        "flags": FLAGS,
        "sources": sources,
        "artifacts": artifacts,
    }
    (target / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(artifacts)}個を二度ビルドし、全て一致")
    return 0


if __name__ == "__main__":
    sys.exit(main())
