#!/usr/bin/env bash
# PocketNTを取得し、付属のsetup.shでWindowsを用意して基底イメージを作る。約14GBの空きが必要。
# ライセンスの確認にはsetup.shの質問へ利用者自身が答える。このスクリプトは同意を代行しない。Windowsの展開だけを行い、実行はしない。
# 2回目以降は、展開済みのWindowsを使って基底イメージだけを作り直す。
#   prepare_windows.sh [言語、既定en]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd)
export SABLE_HOME=${SABLE_HOME:-$root/.sable}
language=${1:-en}
name=PocketNT-0.6.1-linux-x64.tar.gz
expected=c58e43980c0685afff99504fda9875267e7426b7bb407924b8e47c9f8fab22a1
work=$SABLE_HOME/windows; umask 077; mkdir -p "$work"; cd "$work"
if [ ! -f "$name" ]; then
  curl -fL --proto =https --retry 3 -o "$name.part" "https://github.com/everettjf/PocketNT/releases/download/v0.6.1/$name"
  mv "$name.part" "$name"
fi
echo "$expected  $name" | sha256sum -c -
[ -d PocketNT-linux-x64 ] || tar -xzf "$name" --no-same-owner
if [ ! -d rootfs ]; then
  [ -t 0 ] || { echo "ライセンスの確認があるため、端末から利用者自身が実行する" >&2; exit 1; }
  PocketNT-linux-x64/setup.sh --language "$language" --keep-image --root "$work/rootfs"  # 途中までの取得は再開される
fi
docker build -q -f "$root/runtime/Dockerfile" --target out -o "$SABLE_HOME/runtime-bin" "$root"
source=$(cat "$SABLE_HOME/runtime-bin/observer-source")
if grep -qs "$source" "$SABLE_HOME/base/base.json"; then echo "基底イメージは最新: $SABLE_HOME/base"; exit 0; fi
rm -rf "$SABLE_HOME/base.new"
"$here/make_base.sh" "$name" rootfs "windows-$language.esd" "$SABLE_HOME/runtime-bin" "$SABLE_HOME/base.new"
# 新しいイメージが完成してから入れ替える
rm -rf "$SABLE_HOME/base"; mv "$SABLE_HOME/base.new" "$SABLE_HOME/base"
ls -l "$SABLE_HOME/base"
echo PREPARE_WINDOWS_DONE
