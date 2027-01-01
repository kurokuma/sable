#include "../common/fixture.h"

const char *volatile ascii_marker = "SABLE_F02_ASCII_MARKER";
const wchar_t *volatile wide_marker = L"SABLE_F02_WIDE_MARKER";

// "SABLE_F02_DECODED_MARKER" を 0x5A とのXORで置いた固定データ。FLOSSの検証用で、値は公開している。
static const unsigned char encoded[] = {
    0x09, 0x1B, 0x18, 0x16, 0x1F, 0x05, 0x1C, 0x6A, 0x68, 0x05, 0x1E, 0x1F,
    0x19, 0x15, 0x1E, 0x1F, 0x1E, 0x05, 0x17, 0x1B, 0x08, 0x11, 0x1F, 0x08};

__attribute__((noinline)) static void decode(char *out, const unsigned char *in, DWORD n, unsigned char key) {
    volatile char *o = out;
    for (DWORD i = 0; i < n; ++i) o[i] = (char)(in[i] ^ key);
    o[n] = 0;
}

void entry(void) {
    char text[sizeof encoded + 1];
    decode(text, encoded, sizeof encoded, 0x5A);
    say(ascii_marker);
    say("\r\n");
    say(text);
    finish(wide_marker[0] == L'S' ? 0 : 1, "\r\nSABLE_F02_OK\r\n");
}
