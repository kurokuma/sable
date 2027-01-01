#include "../common/fixture.h"

#include "../F08_data_transform/data.h"

// 展開を模す。逆順の非実行データを自分のメモリに戻し、その領域を一度だけ実行可能な保護に変え、消してから解放する。
// 中身は設定の文字列で、コードではない。呼び出しも飛び込みもしない。
void entry(void) {
    DWORD before, hash = 2166136261u;
    volatile unsigned char *place = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!place) finish(10, "SABLE_F24_MEMORY\r\n");
    for (DWORD i = 0; i < sizeof reversed; ++i) place[i] = reversed[sizeof reversed - 1 - i];
    for (DWORD i = 0; i < sizeof reversed; ++i) hash = (hash ^ place[i]) * 16777619u;
    if (!VirtualProtect((void *)place, 4096, PAGE_EXECUTE_READ, &before)) finish(11, "SABLE_F24_PROTECT\r\n");
    if (!VirtualProtect((void *)place, 4096, PAGE_READWRITE, &before)) finish(12, "SABLE_F24_PROTECT\r\n");
    for (DWORD i = 0; i < 4096; ++i) place[i] = 0;
    if (!VirtualFree((void *)place, 0, MEM_RELEASE)) finish(13, "SABLE_F24_FREE\r\n");
    finish(hash == EXPECTED_FNV1A ? 0 : 14, "SABLE_F24_OK\r\n");
}
