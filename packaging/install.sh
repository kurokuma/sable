#!/usr/bin/env bash
# SABLEの導入、更新、巻き戻し、削除。利用者の権限だけで動き、sudoは使わない。
#   install.sh install             このアーカイブの版を入れて使う版にする。入れ替える前に保存データを複製する
#   install.sh windows [言語]      Windowsの基底イメージを用意する。ライセンスの質問には利用者自身が答える
#   install.sh health              使える機能と、使えない理由を表示する
#   install.sh rollback            一つ前に使っていた版へ戻す
#   install.sh uninstall [--purge] 取り除く。--purge を付けたときだけ、解析結果とWindowsの基底イメージも消す
# 置き場所: SABLE_PREFIX（既定 ~/.local/opt/sable）、SABLE_BIN（既定 ~/.local/bin）、SABLE_HOME（既定 ~/.local/share/sable）
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
prefix=${SABLE_PREFIX:-$HOME/.local/opt/sable} bin=${SABLE_BIN:-$HOME/.local/bin}
data=${SABLE_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/sable}
mark="# sable launcher"
die() { echo "$*" >&2; exit 1; }

idle() { # 動作中のものがあれば何もしない
  [ -e "$data/lock" ] || return 0
  flock -n "$data/lock" true || die "SABLEが動作中。終了してからやり直す"
}
use() { ln -sfn "releases/$1" "$prefix/current.new" && mv -T "$prefix/current.new" "$prefix/current"; }
current() { [ -L "$prefix/current" ] && basename "$(readlink "$prefix/current")" || true; }

launcher() {
  mkdir -p "$bin"
  [ ! -e "$bin/sable" ] || grep -qF "$mark" "$bin/sable" || die "$bin/sable は別のもの。上書きしない"
  cat > "$bin/sable.new" <<L
#!/bin/sh
$mark
SABLE_HOME=\${SABLE_HOME:-$(printf %q "$data")} SABLE_GUEST_DIR=$(printf %q "$prefix/current/env/guest")
SABLE_CAPA_RULES=$(printf %q "$prefix/current/env/rules/capa") SABLE_CAPE_RULES=$(printf %q "$prefix/current/env/rules/cape")
SABLE_CAPE_SIGNATURES=$(printf %q "$prefix/current/env/rules/cape-signatures")
export SABLE_HOME SABLE_GUEST_DIR SABLE_CAPA_RULES SABLE_CAPE_RULES SABLE_CAPE_SIGNATURES PYTHONDONTWRITEBYTECODE=1
exec $(printf %q "$prefix/current/env/venv/bin/python") -m sable.cli "\$@"
L
  chmod 755 "$bin/sable.new"; mv "$bin/sable.new" "$bin/sable"
}

case ${1:-} in
install)
  [ "$(uname -sm)" = "Linux x86_64" ] || die "この版が対応するのはLinux x86_64だけ（$(uname -sm)）"
  ! grep -qi microsoft /proc/sys/kernel/osrelease || die "WSL2は対象外"
  [ "$(id -u)" != 0 ] || die "rootでは入れない"
  for c in docker python3 qemu-system-x86_64 bwrap mksquashfs flock; do command -v "$c" > /dev/null || die "$c がない"; done
  [ -r /dev/kvm ] && [ -w /dev/kvm ] || die "/dev/kvm を使えない。kvmグループを確認する"
  cd "$here"; [ -f VERSION ] || die "配布用アーカイブを展開した場所から実行する"
  sha256sum -c --quiet --strict SHA256SUMS || die "中身がチェックサムと一致しない"
  version=$(cat VERSION); [[ $version =~ ^[0-9A-Za-z.+-]+$ ]] || die "版の表記が不正"
  idle; old=$(current)
  umask 077; mkdir -p "$prefix/releases" "$data"
  target=$prefix/releases/$version
  if [ -e "$target" ]; then
    cmp -s SHA256SUMS "$target/SHA256SUMS" || die "中身の違う $version が既に入っている"
  else
    rm -rf "$target.part"; mkdir "$target.part"
    { cut -c67- SHA256SUMS; echo SHA256SUMS; } | tar -cf - -T - | tar -xf - -C "$target.part"
    mv "$target.part" "$target"
  fi
  echo "実行環境を作成: $version"
  bash "$target/packaging/setup.sh" "$target/env" "$target/packaging/requirements-runtime.lock"
  echo "検体なしの隔離診断"
  SABLE_HOME=$data SABLE_GUEST_DIR=$target/env/guest "$target/env/venv/bin/python" -m sable.cli runner-selftest > "$target/env/selftest.json" ||
    { cat "$target/env/selftest.json" >&2; die "隔離を確かめられないので、使う版は変えない"; }
  if [ -n "$old" ] && [ -d "$data/store" ] && [ "$old" != "$version" ]; then
    copy=$data/backups/$old-$(date +%Y%m%d%H%M%S); mkdir -p "$data/backups"
    SABLE_HOME=$data "$prefix/current/env/venv/bin/python" -m sable.cli backup "$copy"; echo "保存データの複製: $copy"
  fi
  launcher; use "$version"
  [ -z "$old" ] || [ "$old" = "$version" ] || echo "$old" > "$prefix/previous"
  echo "導入した: $version  コマンド: $bin/sable"
  [ -f "$data/base/base.json" ] || echo "VMで実行するには、続けて $target/packaging/install.sh windows を実行する";;
windows)
  [ -L "$prefix/current" ] || die "先に install を実行する"
  idle; SABLE_HOME=$data bash "$prefix/current/runners/linux/prepare_windows.sh" "${2:-en}";;
health)
  [ -L "$prefix/current" ] || die "入っていない"
  echo "版: $(current)"; exec "$bin/sable" health;;
rollback)
  [ -s "$prefix/previous" ] || die "戻せる版がない"
  idle; old=$(current) to=$(cat "$prefix/previous"); [ -d "$prefix/releases/$to/env" ] || die "$to が残っていない"
  use "$to"
  if ! "$bin/sable" jobs > /dev/null; then use "$old"; die "$to では今の保存データを開けない。$data/backups の複製を restore で戻してから使う"; fi
  echo "$old" > "$prefix/previous"; echo "戻した: $old から $to";;
uninstall)
  [ "${2:-}" = "" ] || [ "${2:-}" = --purge ] || die "不明な指定: $2"
  [ -d "$prefix/releases" ] || die "入っていない: $prefix"
  idle
  if [ -f "$bin/sable" ] && grep -qF "$mark" "$bin/sable"; then rm "$bin/sable"; fi
  rm -rf "$prefix/releases" "$prefix/current" "$prefix/previous"; rmdir "$prefix" 2> /dev/null || true
  if [ "${2:-}" = --purge ]; then
    # SABLEが作る名前だけを消す
    for n in store backups runtime base base.new runtime-bin windows lock token llm.json llm-key.json; do rm -rf "${data:?}/$n"; done
    rmdir "$data" 2> /dev/null || echo "ほかのファイルがあるので残した: $data"
  else
    echo "解析結果は残した: $data"
  fi
  echo "取り除いた";;
*) sed -n 2,8p "$0"; exit 2;;
esac
