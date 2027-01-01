#include "../common/fixture.h"

// 30秒の有限待機。停止試験はこれより短い上限を掛ける。
void entry(void) {
    say("SABLE_F16_WAITING\r\n");
    Sleep(30000);
    finish(0, "SABLE_F16_OK\r\n");
}
