#include "../common/fixture.h"

// 決まった不正命令で必ず異常終了する。終了の記録がない終わり方の確認用。
void entry(void) {
    say("SABLE_F23_BEFORE\r\n");
    __builtin_trap();
}
