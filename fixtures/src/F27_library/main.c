#include "../common/fixture.h"

// 無害なDLL。読み込まれた時は何もしない。公開した関数は、固定のファイルを一つ作って消し、プロセスを終える。
BOOL WINAPI DllMain(HINSTANCE self, DWORD reason, LPVOID unused) {
    (void)self, (void)reason, (void)unused;
    return TRUE;
}

__declspec(dllexport) HRESULT WINAPI DllCanUnloadNow(void) { return S_FALSE; }

__declspec(dllexport) void CALLBACK sable_f27_entry(HWND window, HINSTANCE self, LPSTR line, int show) {
    static const char text[] = "SABLE_F27_LIBRARY";
    DWORD done;
    (void)window, (void)self, (void)line, (void)show;
    HANDLE f = CreateFileA("C:\\Users\\Public\\sable_f27.txt", GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, text, sizeof text - 1, &done, NULL)) finish(10, "SABLE_F27_CREATE\r\n");
    CloseHandle(f);
    if (!DeleteFileA("C:\\Users\\Public\\sable_f27.txt")) finish(11, "SABLE_F27_DELETE\r\n");
    finish(0, "SABLE_F27_OK\r\n");
}
