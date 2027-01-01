#!/usr/bin/env bash
# 利用者が用意したPocketNTのrootfsから、読み取り専用の基底イメージを作る。Windowsの取得もライセンス同意も代行しない。
#   make_base.sh PocketNT-0.6.1-linux-x64.tar.gz ROOTFS WINDOWS_ESD 実行部品のディレクトリ 出力先
set -euo pipefail
[ $# = 5 ] || { sed -n 2,3p "$0" >&2; exit 2; }
archive=$1 rootfs=$2 esd=$3 runtime=$4 out=$5
version=0.6.1 expected=c58e43980c0685afff99504fda9875267e7426b7bb407924b8e47c9f8fab22a1
sum() { sha256sum "$1" | cut -d' ' -f1; }
[ "$(sum "$archive")" = "$expected" ] || { echo "PocketNTのアーカイブが固定した版と異なる" >&2; exit 1; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
tar -xzf "$archive" -C "$work" --no-same-owner
list=$work/PocketNT-linux-x64/windows-images.txt
source=$(sum "$esd")
grep -q "$source" "$list" || { echo "このWindowsイメージは上流のmanifestにない" >&2; exit 1; }
[ "$(basename "$(realpath "$rootfs")")" = rootfs ] && [ -d "$rootfs/Windows/System32" ] || { echo "rootfsではない: $rootfs" >&2; exit 1; }
mkdir -p "$out"
[ ! -e "$out/base.squashfs" ] || { echo "出力先に既にイメージがある" >&2; exit 1; }
(cd "$runtime" && sha256sum -c --quiet SHA256SUMS)
install -m 755 "$runtime/sable-runtime" "$work/sable-runtime"
# 所有者はVM内の非特権ユーザーにそろえる。書込みはVM側の差分領域にだけ行われる。
mksquashfs "$work/sable-runtime" "$(realpath "$rootfs")" "$out/base.squashfs" -keep-as-directory \
  -force-uid 1000 -force-gid 1000 -comp zstd -no-progress -quiet
cat > "$out/base.json" <<J
{"schema_version": "1.0", "file": "base.squashfs", "sha256": "$(sum "$out/base.squashfs")", "arch": "x64",
 "windows_build": "26300.10251", "windows_source_sha256": "$source",
 "backend_version": "$version", "backend_sha256": "$(sum "$runtime/sable-runtime")",
 "observer_sha256": "$(cat "$runtime/observer-source")"}
J
echo "作成: $out/base.json"
