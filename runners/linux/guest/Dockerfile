# ゲストのカーネルとinitramfsを作る。Windowsのファイルは含まない。
#   docker build -f runners/linux/guest/Dockerfile --target out -o build/guest .
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
      linux-image-cloud-amd64 gcc libc6-dev zlib1g-dev libssl-dev libzstd-dev cpio e2fsprogs kmod xz-utils zstd squashfs-tools
COPY runners/linux/guest/init.c runners/linux/guest/tls.c runners/linux/guest/tls.h /src/
COPY runners/linux/guest/pack.sh /src/pack.sh
RUN sh /src/pack.sh
# 自己診断専用の代役。Windowsもpocketntも含まない。
COPY runners/linux/guest/stub.c /src/stub.c
RUN mkdir -p /stub/rootfs/Windows/System32 /stub-out && gcc -static -O2 -Wall -Wextra -Werror -o /stub/sable-runtime /src/stub.c \
 && mksquashfs /stub/sable-runtime /stub/rootfs /stub-out/stub.squashfs -keep-as-directory -force-uid 1000 -force-gid 1000 \
      -comp zstd -no-progress -quiet

FROM scratch AS out
COPY --from=build /out/ /

# ランナー自己診断用。QEMUのソフトウェア実行だけを使い、/dev/kvmも検体も要らない。
FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS selftest
RUN apt-get update && apt-get install -y --no-install-recommends qemu-system-x86 && rm -rf /var/lib/apt/lists/*
COPY packaging/requirements-core.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock
COPY --from=build /out/ /opt/sable-guest/
COPY --from=build /stub-out/ /opt/sable-stub/
ENV PYTHONPATH=/work PYTHONDONTWRITEBYTECODE=1 SABLE_GUEST_DIR=/opt/sable-guest SABLE_RUNNER_SELFTEST=1
RUN useradd -m -u 1000 sable
USER sable
WORKDIR /work
