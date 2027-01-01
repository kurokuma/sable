#include "../common/fixture.h"

// %TEMP%\sable_f22 に小さいファイルを100個だけ作り、すべて消す。保存する件数の上限を超えたときの確認用。
void entry(void) {
    char temp[MAX_PATH], name[] = "sable_f22\\00.txt";
    DWORD done = GetTempPathA(sizeof temp, temp);
    if (!done || done >= sizeof temp || !SetCurrentDirectoryA(temp)) finish(10, "SABLE_F22_NO_TEMP\r\n");
    if (!CreateDirectoryA("sable_f22", NULL)) finish(11, "SABLE_F22_SCOPE_EXISTS\r\n");
    for (int i = 0; i < 100; ++i) {
        name[10] = (char)('0' + i / 10), name[11] = (char)('0' + i % 10);
        HANDLE f = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE || !WriteFile(f, name, sizeof name - 1, &done, NULL)) finish(12, "SABLE_F22_WRITE\r\n");
        CloseHandle(f);
        if (!DeleteFileA(name)) finish(13, "SABLE_F22_DELETE\r\n");
    }
    RemoveDirectoryA("sable_f22");
    finish(0, "SABLE_F22_OK\r\n");
}
