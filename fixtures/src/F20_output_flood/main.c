#include "../common/fixture.h"

// 標準出力へ8MiBだけ書いた後、マーカーのファイルを一つ作って消す。大量の出力が、ほかの記録を押し出さないことの確認用。
static char block[32768];

void entry(void) {
    char temp[MAX_PATH];
    DWORD done = GetTempPathA(sizeof temp, temp);
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE), f;
    if (!done || done >= sizeof temp || !SetCurrentDirectoryA(temp)) finish(10, "SABLE_F20_NO_TEMP\r\n");
    for (DWORD i = 0; i < sizeof block; ++i) ((volatile char *)block)[i] = i % 64 == 63 ? '\n' : 'A';
    for (int i = 0; i < 256; ++i)
        if (!WriteFile(out, block, sizeof block, &done, NULL) || done != sizeof block) finish(11, "SABLE_F20_WRITE\r\n");
    f = CreateFileA("sable_f20.txt", GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, "SABLE_F20_AFTER_FLOOD", 21, &done, NULL)) finish(12, "SABLE_F20_MARKER\r\n");
    CloseHandle(f);
    DeleteFileA("sable_f20.txt");
    ExitProcess(0);
}
