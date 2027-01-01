#!/usr/bin/env bash
# 実行環境を作る。ゲストのカーネルとinitrdをビルドし、ハッシュを固定したPython依存を専用のvenvへ入れる。
#   setup.sh 出力先 ロックファイル   （出力先に guest, stub, venv を作る。再実行してよい）
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd) lock=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
user=$(id -u):$(id -g) python=python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
python3 -c 'import sys; sys.exit(sys.version_info[:2] != (3, 12))' || { echo "Python 3.12が必要" >&2; exit 1; }
log=$(mktemp); trap 'rm -f "$log"' EXIT
docker build -q -f "$root/runners/linux/guest/Dockerfile" --target build -t sable-guest-build "$root" > "$log" 2>&1 ||
  { tail -n 20 "$log" >&2; exit 1; }
docker run --rm --network none -u "$user" -v "$out:/o" sable-guest-build \
  sh -c 'mkdir -p /o/guest /o/stub && cp /out/* /o/guest/ && cp /stub-out/* /o/stub/'
# ワーカーは python -I で動くため、PYTHONPATHではなくvenvに入れる
python3 -m venv --without-pip "$out/venv"
site=$("$out/venv/bin/python" -c "import sysconfig; print(sysconfig.get_path('purelib'))")
docker run --rm -u "$user" -e HOME=/tmp -v "$out:/o" -v "$lock:/lock:ro" "$python" \
  pip install -q --no-cache-dir --disable-pip-version-check --upgrade --require-hashes --only-binary :all: \
  --target "/o/${site#"$out/"}" -r /lock
echo "$root" > "$site/sable.pth"
