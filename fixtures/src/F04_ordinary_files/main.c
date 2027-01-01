#include "../common/fixture.h"

// %TEMP%\fixture_scope\marker.txt だけを作成、読込、変更、削除する。
static const char first[] = "SABLE_F04_MARKER_CREATED";
static const char second[] = "SABLE_F04_MARKER_MODIFIED";

static HANDLE open_marker(DWORD access, DWORD how) {
    return CreateFileA("fixture_scope\\marker.txt", access, 0, NULL, how, FILE_ATTRIBUTE_NORMAL, NULL);
}

void entry(void) {
    char temp[MAX_PATH], buffer[64];
    DWORD done;
    HANDLE f;
    done = GetTempPathA(sizeof temp, temp);
    if (!done || done >= sizeof temp || !SetCurrentDirectoryA(temp)) finish(10, "SABLE_F04_NO_TEMP\r\n");
    if (!CreateDirectoryA("fixture_scope", NULL)) finish(11, "SABLE_F04_SCOPE_EXISTS\r\n");

    f = open_marker(GENERIC_WRITE, CREATE_NEW);
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, first, sizeof first - 1, &done, NULL)) finish(12, "SABLE_F04_CREATE\r\n");
    CloseHandle(f);

    f = open_marker(GENERIC_READ, OPEN_EXISTING);
    if (f == INVALID_HANDLE_VALUE || !ReadFile(f, buffer, sizeof buffer, &done, NULL) || done != sizeof first - 1 ||
        !same_bytes(buffer, first, done))
        finish(13, "SABLE_F04_READ\r\n");
    CloseHandle(f);

    f = open_marker(GENERIC_WRITE, TRUNCATE_EXISTING);
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, second, sizeof second - 1, &done, NULL)) finish(14, "SABLE_F04_MODIFY\r\n");
    CloseHandle(f);

    if (!DeleteFileA("fixture_scope\\marker.txt")) finish(15, "SABLE_F04_DELETE\r\n");
    RemoveDirectoryA("fixture_scope");
    finish(0, "SABLE_F04_OK\r\n");
}
