#include "../common/fixture.h"

#include "../F08_data_transform/data.h"

// 自分のイメージを書き換えるプログラムを模す。書き込みも実行もできるセクションに、逆順の非実行データを戻し、ふだんどおりにインポートした
// 関数の番地を並べる。そこにはコードを置かず、呼び出しも飛び込みもしない。保護を変える関数も、名前から番地を求める関数も使わない。
#define LABEL__(prefix, name) #prefix name
#define LABEL_(prefix, name) LABEL__(prefix, name)
#define LABEL(name) LABEL_(__USER_LABEL_PREFIX__, name)
__asm__(".section .sblrwx,\"wx\"\n.globl " LABEL("sable_place") "\n" LABEL("sable_place") ":\n.fill 4096,1,0xCC\n.text\n");
extern volatile unsigned char sable_place[4096];

void entry(void) {
    DWORD hash = 2166136261u;
    for (DWORD i = 0; i < 4096; ++i) sable_place[i] = 0;
    for (DWORD i = 0; i < sizeof reversed; ++i) sable_place[i] = reversed[sizeof reversed - 1 - i];
    for (DWORD i = 0; i < sizeof reversed; ++i) hash = (hash ^ sable_place[i]) * 16777619u;
    volatile ULONG_PTR *table = (volatile ULONG_PTR *)(sable_place + 2048);
    table[0] = (ULONG_PTR)&CreateFileA;
    table[1] = (ULONG_PTR)&ReadFile;
    table[2] = (ULONG_PTR)&WriteFile;
    table[3] = (ULONG_PTR)&DeleteFileA;
    table[4] = (ULONG_PTR)&GetTickCount;
    table[5] = (ULONG_PTR)&GetCurrentProcessId;
    finish(hash == EXPECTED_FNV1A ? 0 : 10, "SABLE_F28_OK\r\n");
}
