#include "../common/fixture.h"

// 同じディレクトリの F00.exe を、8個ずつ3回だけ起動して終了を待つ。子はそれ以上のプロセスを作らない。
enum { ROUNDS = 3, EACH = 8 };

void entry(void) {
    char path[MAX_PATH];
    STARTUPINFOA start;
    PROCESS_INFORMATION child;
    HANDLE running[EACH];
    DWORD n = GetModuleFileNameA(NULL, path, sizeof path), code;
    while (n && path[n - 1] != '\\') --n;
    if (!n || n + 8 >= sizeof path) finish(10, "SABLE_F21_PATH\r\n");
    for (DWORD i = 0; i < 8; ++i) path[n + i] = "F00.exe"[i];
    GetStartupInfoA(&start);
    for (int r = 0; r < ROUNDS; ++r) {
        for (int i = 0; i < EACH; ++i) {
            if (!CreateProcessA(path, NULL, NULL, NULL, TRUE, 0, NULL, NULL, &start, &child)) finish(11, "SABLE_F21_START\r\n");
            CloseHandle(child.hThread);
            running[i] = child.hProcess;
        }
        for (int i = 0; i < EACH; ++i) {
            if (WaitForSingleObject(running[i], 20000) != WAIT_OBJECT_0) finish(12, "SABLE_F21_WAIT\r\n");
            if (!GetExitCodeProcess(running[i], &code) || code) finish(13, "SABLE_F21_CHILD\r\n");
            CloseHandle(running[i]);
        }
    }
    finish(0, "SABLE_F21_OK\r\n");
}
