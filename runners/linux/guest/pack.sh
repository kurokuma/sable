#!/bin/sh
set -eu
version=$(ls /lib/modules)
root=/tmp/root
mkdir -p $root/modules $root/proc $root/sys $root/dev $root/base $root/scratch $root/vm $root/sbin $root/etc /out
gcc -static -O2 -Wall -Wextra -Werror -o $root/init /src/init.c /src/tls.c -lssl -lcrypto -lzstd -lz
cp "$(command -v mke2fs)" $root/sbin/
ldd $root/sbin/mke2fs | grep -o '/[^ ]*' | while read -r lib; do mkdir -p "$root$(dirname "$lib")"; cp "$lib" "$root$lib"; done
: > $root/modules/order
for m in virtio_mmio virtio_blk virtio_console squashfs overlay ext4 dummy; do
    modprobe -S "$version" --show-depends $m | while read -r kind path _; do
        [ "$kind" = insmod ] || continue
        file=$(basename "$path"); plain=${file%.xz}; plain=${plain%.zst}
        [ -e "$root/modules/$plain" ] && continue
        case $file in *.xz) xz -dc "$path" ;; *.zst) zstd -dc "$path" ;; *) cat "$path" ;; esac > "$root/modules/$plain"
        # dummyは読み込むだけでインターフェースができるので、模擬の通信相手を使うときだけinitが読み込む
        [ $m = dummy ] || echo "/modules/$plain" >> $root/modules/order
    done
done
cat $root/modules/order
find $root -exec touch -h -d @0 {} +
(cd $root && find . | LC_ALL=C sort | cpio -o -H newc -R 0:0 --reproducible 2>/dev/null) | gzip -n9 > /out/initrd
cp "/boot/vmlinuz-$version" /out/vmlinuz
echo "$version" > /out/kernel-version
(cd /out && sha256sum vmlinuz initrd kernel-version > SHA256SUMS)
