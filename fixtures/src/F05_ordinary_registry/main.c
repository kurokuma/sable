#include "../common/fixture.h"

// HKCU\Software\SableFixture だけを使い、最後に消す。
#define KEY_NAME "Software\\SableFixture"
static const char value[] = "SABLE_F05_VALUE";

void entry(void) {
    HKEY key;
    DWORD how, type, size;
    char buffer[64];
    if (RegCreateKeyExA(HKEY_CURRENT_USER, KEY_NAME, 0, NULL, REG_OPTION_VOLATILE, KEY_READ | KEY_WRITE, NULL, &key, &how))
        finish(10, "SABLE_F05_CREATE\r\n");
    if (how != REG_CREATED_NEW_KEY) finish(11, "SABLE_F05_KEY_EXISTS\r\n");
    if (RegSetValueExA(key, "Marker", 0, REG_SZ, (const BYTE *)value, sizeof value)) finish(12, "SABLE_F05_WRITE\r\n");
    size = sizeof buffer;
    if (RegQueryValueExA(key, "Marker", NULL, &type, (BYTE *)buffer, &size) || type != REG_SZ || size != sizeof value ||
        !same_bytes(buffer, value, size))
        finish(13, "SABLE_F05_READ\r\n");
    if (RegDeleteValueA(key, "Marker")) finish(14, "SABLE_F05_DELETE_VALUE\r\n");
    RegCloseKey(key);
    if (RegDeleteKeyA(HKEY_CURRENT_USER, KEY_NAME)) finish(15, "SABLE_F05_DELETE_KEY\r\n");
    finish(0, "SABLE_F05_OK\r\n");
}
