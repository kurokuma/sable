// 無害な検証用プログラムの共通部。CRTに依存せず、importを最小で既知のものに保つ。
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>

static inline DWORD text_length(const char *s) {
    DWORD n = 0;
    while (s[n]) ++n;
    return n;
}

static inline void say(const char *s) {
    DWORD done;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, text_length(s), &done, NULL);
}

static inline BOOL same_bytes(const void *a, const void *b, DWORD n) {
    const volatile char *x = (const volatile char *)a, *y = (const volatile char *)b;
    while (n--)
        if (*x++ != *y++) return FALSE;
    return TRUE;
}

// 失敗した段階を終了コードで返す。再試行も待機もしない。
static inline void finish(UINT code, const char *message) {
    say(message);
    ExitProcess(code);
}
