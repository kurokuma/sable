"""CAPEの挙動シグネチャの許可一覧を作る（開発用。ネットワークのないコンテナーの中で動かす）。

    python packaging/signature_allowlist.py 上流を取り出したフォルダー コミット > allowlist.json

載せるのは、GPLの表記があり、互換の基底クラスで読み込めるWindows向けのファイルだけ。ファイルそのものは配布物に含めない。
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sable.compatibility.cape import host  # noqa: E402

NOTICE = "GNU General Public License"
SKIP = {"linux", "deprecated"}


def main() -> None:
    root = Path(sys.argv[1])
    files, left = {}, {"no_licence": 0, "not_loadable": 0}
    for path in sorted((root / "modules/signatures").rglob("*.py")):
        name = path.relative_to(root).as_posix()
        if SKIP & set(path.relative_to(root).parts):
            continue
        body = path.read_bytes()
        if NOTICE not in body.decode("utf-8"):
            left["no_licence"] += 1
            continue
        digest = hashlib.sha256(body).hexdigest()
        found, failed = host.load(root, {name: digest})
        if failed or not found:
            left["not_loadable"] += 1
            print(name, *failed, file=sys.stderr)
            continue
        files[name] = digest
    everything, _ = host.load(root, files)
    lacking = [host.missing(*s["needs"]) for s in everything]
    print(
        json.dumps(
            {
                "source": "https://github.com/CAPEsandbox/community",
                "commit": sys.argv[2],
                "left_out": left,
                "signatures": len(everything),
                "unusable": sum(bool(k) for k, _ in lacking),
                "only_partly_visible": sum(
                    not k and bool(n or s["needs"][2]) for (k, n), s in zip(lacking, everything, strict=True)
                ),
                "files": files,
            },
            indent=1,
        )
    )


main()
