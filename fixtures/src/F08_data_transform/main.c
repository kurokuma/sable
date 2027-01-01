#include "../common/fixture.h"

#include "data.h"

// 逆順で同梱した非実行データを、自分のメモリ上で元の順へ戻し、既知の内容と照合する。暗号もコードも扱わない。

void entry(void) {
    unsigned char *place = HeapAlloc(GetProcessHeap(), 0, sizeof reversed);
    DWORD hash = 2166136261u;
    if (!place) finish(10, "SABLE_F08_MEMORY\r\n");
    for (DWORD i = 0; i < sizeof reversed; ++i) ((volatile unsigned char *)place)[i] = reversed[sizeof reversed - 1 - i];
    for (DWORD i = 0; i < sizeof reversed; ++i) hash = (hash ^ place[i]) * 16777619u;
    finish(hash == EXPECTED_FNV1A ? 0 : 11, "SABLE_F08_OK\r\n");
}
