#include "../common/fixture.h"

// 同じディレクトリの F00.exe を一度だけ起動して終了を待つ。名前と引数は固定。
void entry(void) {
    char path[MAX_PATH];
    STARTUPINFOA start;
    PROCESS_INFORMATION child;
    DWORD n = GetModuleFileNameA(NULL, path, sizeof path), code = 1;
    while (n && path[n - 1] != '\\') --n;
    if (!n || n + 8 >= sizeof path) finish(10, "SABLE_F06_PATH\r\n");
    for (DWORD i = 0; i < 8; ++i) path[n + i] = "F00.exe"[i];
    GetStartupInfoA(&start);
    if (!CreateProcessA(path, NULL, NULL, NULL, TRUE, 0, NULL, NULL, &start, &child)) finish(11, "SABLE_F06_START\r\n");
    if (WaitForSingleObject(child.hProcess, 10000) != WAIT_OBJECT_0) finish(12, "SABLE_F06_WAIT\r\n");
    if (!GetExitCodeProcess(child.hProcess, &code) || code) finish(13, "SABLE_F06_CHILD\r\n");
    finish(0, "SABLE_F06_OK\r\n");
}
