#include "../common/fixture.h"

// 既知のセクション、リソース、import、固有marker。
__attribute__((section(".fixture"), used)) const char section_marker[] = "SABLE_F01_SECTION_MARKER_V1";
const char *volatile yara_marker = "SABLE_FIXTURE_YARA_MARKER_7f3a91";

void entry(void) {
    char value[64];
    // capaの「環境変数の取得」に対応する、無害で既知の機能
    DWORD n = GetEnvironmentVariableA("SABLE_FIXTURE", value, sizeof value);
    say(yara_marker);
    finish(0, n ? "\r\nSABLE_F01_ENV\r\n" : "\r\nSABLE_F01_OK\r\n");
}
