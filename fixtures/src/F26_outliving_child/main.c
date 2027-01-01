#include "../common/fixture.h"

#include "../F08_data_transform/data.h"

// 自分自身を一度だけ起動してすぐ終わる。起動された側は、非実行データを自分のメモリに戻し、30秒待って終わる。
void entry(void) {
    char path[MAX_PATH], command[] = "sable child";
    STARTUPINFOA start;
    PROCESS_INFORMATION child;
    const char *line = GetCommandLineA();
    DWORD n = text_length(line);
    if (n >= 5 && same_bytes(line + n - 5, "child", 5)) {
        volatile unsigned char *place = HeapAlloc(GetProcessHeap(), 0, sizeof reversed);
        if (!place) finish(20, "SABLE_F26_MEMORY\r\n");
        for (DWORD i = 0; i < sizeof reversed; ++i) place[i] = reversed[sizeof reversed - 1 - i];
        say("SABLE_F26_CHILD\r\n");
        Sleep(30000);
        finish(0, "SABLE_F26_CHILD_END\r\n");
    }
    n = GetModuleFileNameA(NULL, path, sizeof path);
    if (!n || n >= sizeof path) finish(10, "SABLE_F26_PATH\r\n");
    GetStartupInfoA(&start);
    if (!CreateProcessA(path, command, NULL, NULL, TRUE, 0, NULL, NULL, &start, &child)) finish(11, "SABLE_F26_START\r\n");
    finish(0, "SABLE_F26_PARENT_END\r\n");
}
