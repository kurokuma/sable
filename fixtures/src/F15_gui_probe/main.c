#include "../common/fixture.h"

// 固定文字とボタンのある小さなウィンドウを一つ開き、色と文字を3回変えて閉じる。入力は待たず、他のウィンドウには触れない。
static const COLORREF colors[] = {RGB(200, 40, 40), RGB(40, 160, 40), RGB(40, 40, 200)};
static const char *const texts[] = {"SABLE_F15_STEP_1", "SABLE_F15_STEP_2", "SABLE_F15_STEP_3"};
static int step;

static LRESULT CALLBACK on_message(HWND w, UINT message, WPARAM a, LPARAM b) {
    PAINTSTRUCT paint;
    RECT area;
    HBRUSH brush;
    switch (message) {
        case WM_PAINT:
            BeginPaint(w, &paint);
            GetClientRect(w, &area);
            brush = CreateSolidBrush(colors[step]);
            FillRect(paint.hdc, &area, brush);
            DeleteObject(brush);
            SetBkMode(paint.hdc, TRANSPARENT);
            SetTextColor(paint.hdc, RGB(255, 255, 255));
            TextOutA(paint.hdc, 24, 24, texts[step], (int)text_length(texts[step]));
            EndPaint(w, &paint);
            return 0;
        case WM_TIMER:
            if (++step < 3) InvalidateRect(w, NULL, FALSE);
            else step = 2, DestroyWindow(w);
            return 0;
        case WM_DESTROY:
            KillTimer(w, 1);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcA(w, message, a, b);
}

void entry(void) {
    WNDCLASSA kind;
    MSG message;
    HWND w;
    for (DWORD i = 0; i < sizeof kind; ++i) ((volatile char *)&kind)[i] = 0;
    kind.lpfnWndProc = on_message;
    kind.hInstance = GetModuleHandleA(NULL);
    kind.lpszClassName = "SableFixtureWindow";
    if (!RegisterClassA(&kind)) finish(10, "SABLE_F15_CLASS\r\n");
    w = CreateWindowExA(0, kind.lpszClassName, "SABLE F15", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE, 100, 100, 480, 320, NULL, NULL,
                        kind.hInstance, NULL);
    if (!w) finish(11, "SABLE_F15_WINDOW\r\n");
    if (!CreateWindowExA(0, "BUTTON", "SABLE_F15_BUTTON", WS_CHILD | WS_VISIBLE, 24, 220, 200, 32, w, NULL, kind.hInstance, NULL))
        finish(13, "SABLE_F15_BUTTON\r\n");
    if (!SetTimer(w, 1, 1000, NULL)) finish(12, "SABLE_F15_TIMER\r\n");
    while (GetMessageA(&message, NULL, 0, 0) > 0) DispatchMessageA(&message);
    finish(0, "SABLE_F15_OK\r\n");
}
