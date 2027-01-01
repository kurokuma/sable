#include "../common/fixture.h"

// 観測点にする、公開された関数を持つだけのプログラム。自分が観測されているかは調べず、結果も変えない。
#define POINT __declspec(dllexport) __attribute__((noinline)) ULONG_PTR

static const char marker[] = "SABLE_F13_POINT_MARKER_5c20d8";
static volatile ULONG_PTR total;

POINT sable_point_begin(ULONG_PTR rounds) { return total = rounds; }

// (データ, 大きさ, 何回目か)。記録する側はこの並びを前提に、先頭のデータも読む。
POINT sable_point_value(const char *data, ULONG_PTR size, ULONG_PTR round) {
    for (ULONG_PTR i = 0; i < size; ++i) total += (unsigned char)data[i] * round;
    return total;
}

POINT sable_point_end(ULONG_PTR sum) { return total = sum; }

void entry(void) {
    ULONG_PTR sum = 0, rounds = sable_point_begin(3), expected = 0;
    for (ULONG_PTR i = 0; i < sizeof marker - 1; ++i) expected += (unsigned char)marker[i];
    for (ULONG_PTR i = 1; i <= rounds; ++i) sum = sable_point_value(marker, sizeof marker - 1, i);
    finish(sable_point_end(sum) == expected * 6 + 3 ? 0 : 11, "SABLE_F13_OK\r\n");
}
