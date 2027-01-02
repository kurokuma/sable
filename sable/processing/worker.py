"""ワーカープロセスの入口。`python -I worker.py 処理名` で起動され、標準入力の検体を一つだけ処理する。"""

from __future__ import annotations

import importlib
import json
import os
import sys
from pathlib import Path

TASKS = {
    "pe": "sable.processing.pe",
    "strings": "sable.processing.strings",
    "yara": "sable.processing.yara_scan",
    "container": "sable.processing.container",
    "archive": "sable.processing.archive",
    "cape": "sable.processing.cape_scan",
    "config": "sable.processing.config",
    "replay": "sable.processing.replay",
    "behavior": "sable.processing.behavior",
    "screen": "sable.processing.screen",
    "files": "sable.processing.files",
    "scripts": "sable.processing.scripts",
    "memory": "sable.processing.memory",
    "apis": "sable.processing.apis",
    "imports": "sable.processing.imports",
    "cape_signatures": "sable.processing.cape_signatures",
    "suricata": "sable.processing.suricata_scan",
    "capa": "sable.processing.capa_scan",
    "floss": "sable.processing.floss_scan",
}


MAX_SAMPLE = 64 << 20


def main() -> int:
    task, memory, cpu = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    package = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(package.parent))
    from sable.processing import sandbox

    # 結果は専用のfdへ。ライブラリが標準出力へ書いても結果と混ざらない。
    result = os.dup(1)
    null = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null, 1)
    module = importlib.import_module(TASKS[task])
    reads = [Path(p) for p in {sys.prefix, sys.base_prefix, "/usr/lib", "/lib", "/lib64", "/etc/ld.so.cache"}]
    reads += [package, Path("/dev/null"), Path("/dev/urandom"), Path("/proc/self/maps"), *module.read_paths()]
    # ファイルパスしか受けないライブラリには、ディスクではなくmemfdで渡す
    memory_file = os.memfd_create("sample") if getattr(module, "NEEDS_PATH", False) else None
    executables = module.exec_paths() if hasattr(module, "exec_paths") else []
    sandbox.enter(reads, memory, cpu, MAX_SAMPLE if memory_file is not None else 0, executables)
    data = sys.stdin.buffer.read(MAX_SAMPLE + 1)
    args = sys.argv[4:]
    if memory_file is not None:
        os.write(memory_file, data)
        args = [f"/proc/self/fd/{memory_file}"]
    if getattr(module, "RAW_OUTPUT", False):
        os.dup2(result, 1)
        module.run(data, args)  # 成功すれば戻らない
    try:
        out = {"ok": True, "result": module.run(data, args)}
    except Exception as e:  # noqa: BLE001 検体由来の失敗は結果として返す
        out = {"ok": False, "error": f"{type(e).__name__}: {e}"[:1000]}
    body = json.dumps(out, ensure_ascii=True).encode()
    while body:
        body = body[os.write(result, body) :]
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
