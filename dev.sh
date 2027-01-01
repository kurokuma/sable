#!/usr/bin/env bash
# 開発用の入口。例: ./dev.sh core pytest tests/unit   （イメージ: core / analysis / selftest）
# ソースはコンテナ内へ複製して使う。Docker Desktopの共有ではLandlockの許可が効かないため。
set -euo pipefail
image=sable-$1; shift
root=$(cd "$(dirname "$0")" && { pwd -W 2>/dev/null || pwd; })
export MSYS_NO_PATHCONV=1
exec docker run --rm -i --network none --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:size=2g,mode=1777,exec --tmpfs /work:size=64m,mode=1777 -v "$root:/src:ro" "$image" \
  sh -c 'cd /src && cp -r pyproject.toml dev.sh sable fixtures tests runners packaging runtime docs licenses /work/ && cd /work && exec "$@"' sh "$@"
