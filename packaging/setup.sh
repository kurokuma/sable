#!/usr/bin/env bash
# 実行環境を作る。ゲストのカーネルとinitrdをビルドし、固定した版のPython依存と解析ルールを取得する。
#   setup.sh 出力先 ロックファイル   （出力先に guest, stub, venv, rules を作る。再実行してよい）
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd) lock=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
user=$(id -u):$(id -g)
python3 -c 'import sys; sys.exit(sys.version_info[:2] != (3, 12))' || { echo "Python 3.12が必要" >&2; exit 1; }
log=$(mktemp); trap 'rm -f "$log"' EXIT
docker build -q -f "$root/runners/linux/guest/Dockerfile" --target build -t sable-guest-build "$root" > "$log" 2>&1 ||
  { tail -n 20 "$log" >&2; exit 1; }
docker run --rm --network none -u "$user" -v "$out:/o" sable-guest-build \
  sh -c 'mkdir -p /o/guest /o/stub && cp /out/* /o/guest/ && cp /stub-out/* /o/stub/'
# 解析エンジンとルール。ワーカーは python -I で動くため、PYTHONPATHではなくvenvに入れる
case $lock in "$root"/packaging/*) ;; *) echo "ロックファイルは packaging/ のものだけ" >&2; exit 1;; esac
docker build -q -f "$root/packaging/engines.Dockerfile" --target build --build-arg LOCK="$(basename "$lock")" \
  -t sable-engines-build "$root" > "$log" 2>&1 || { tail -n 20 "$log" >&2; exit 1; }
rm -rf "$out/venv" "$out/rules"; hash -r  # 消したvenvのpython3を、覚えたまま呼ばない
python3 -m venv --without-pip "$out/venv"
site=$("$out/venv/bin/python" -c "import sysconfig; print(sysconfig.get_path('purelib'))")
docker run --rm --network none -u "$user" -v "$out:/o" sable-engines-build \
  sh -c "cp -r /site/. '/o/${site#"$out/"}/' && cp -r /rules /o/rules"
echo "$root" > "$site/sable.pth"
