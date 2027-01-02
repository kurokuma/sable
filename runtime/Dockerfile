# PocketNT 0.6.1の固定コミットに観測用の変更を加えた、SABLE専用の実行部品を作る。Windowsのファイルは含まない。
#   docker build -f runtime/Dockerfile --target out -o .sable/runtime-bin .
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS build
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git clang libc++-dev libc++abi-dev cmake ninja-build patch
ARG COMMIT=8b2bb724510be2ce4b52c4f07e7e26afa8883ca7
RUN git init -q /src && cd /src && git fetch -q --depth 1 https://github.com/everettjf/PocketNT $COMMIT \
 && git checkout -q FETCH_HEAD && [ "$(git rev-parse HEAD)" = "$COMMIT" ]
# 上流はプログラムと重ならない高い番地に静的リンクする。通常の起動用部品は低い番地が前提なので、位置に依存しないものと、
# 固定番地では要らない自己再配置の空の定義（crt1.oにあるのと同じもの）を使う。
# 高い番地からは「未定義の弱いシンボル」を表せないため、-u でlibcの実装を取り込む
COPY runtime/patch/ /patch/
RUN cd /src && patch -p1 < /patch/syscall.patch && cp /patch/observe.cpp /patch/observe.hpp /patch/apis.hpp kernel/src/ \
 && echo 'void _dl_relocate_static_pie(void) {} void __pthread_initialize_minimal(void) {}' | clang -c -O2 -x c -o /fixed.o - \
 && lib=/usr/lib/x86_64-linux-gnu && cmake -S kernel -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_ASM_COMPILER=clang -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
      -DCMAKE_CXX_FLAGS=-stdlib=libc++ -DCMAKE_CXX_STANDARD_LIBRARIES=$lib/crtn.o \
      -DCMAKE_EXE_LINKER_FLAGS="-nostartfiles $lib/Scrt1.o $lib/crti.o /fixed.o -Wl,--no-relax,--eh-frame-hdr,--defsym=__dso_handle=__executable_start,-u,__glibc_tls_internal_free,-u,__mq_notify_fork_subprocess,-u,__printf_buffer_flush_dprintf,-u,__printf_buffer_flush_obstack,-u,__timer_fork_subprocess" \
      >/dev/null && cmake --build /build --target pocketnt \
 && strip /build/pocketnt && mkdir /out && cp /build/pocketnt /out/sable-runtime \
 && cat /patch/syscall.patch /patch/observe.cpp /patch/observe.hpp /patch/apis.hpp | sha256sum | cut -d' ' -f1 > /out/observer-source \
 && (cd /out && sha256sum sable-runtime > SHA256SUMS)

FROM scratch AS out
COPY --from=build /out/ /
COPY runtime/patch/LICENSE runtime/patch/ADDITIONAL-TERMS.md /
