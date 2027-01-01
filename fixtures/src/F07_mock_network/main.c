#include "../common/fixture.h"

// 宛先は 192.0.2.10:8080 (RFC 5737 TEST-NET-1) に固定。ゲスト内のdummyインターフェースにだけ存在する。
// 応答は固定文との比較にしか使わない。サービスがなければ何もせず終了する。
static const char request[] = "SABLE_F07_HELLO\n";
static const char reply[] = "SABLE_MOCK_REPLY\n";

void entry(void) {
    WSADATA data;
    struct sockaddr_in to;
    char buffer[sizeof reply - 1];
    DWORD timeout = 3000;
    u_long nonblocking = 1, blocking = 0;
    struct timeval wait = {3, 0};
    fd_set writable;
    int have = 0;
    SOCKET s;
    if (WSAStartup(MAKEWORD(2, 2), &data)) finish(10, "SABLE_F07_WINSOCK\r\n");
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) finish(11, "SABLE_F07_SOCKET\r\n");
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof timeout);
    to.sin_family = AF_INET;
    to.sin_port = htons(8080);
    to.sin_addr.s_addr = htonl(0xC000020A);
    for (int i = 0; i < 8; ++i) to.sin_zero[i] = 0;
    ioctlsocket(s, FIONBIO, &nonblocking);
    connect(s, (struct sockaddr *)&to, sizeof to);
    writable.fd_count = 1;
    writable.fd_array[0] = s;
    if (select(0, NULL, &writable, NULL, &wait) != 1) finish(3, "SABLE_F07_NO_SERVICE\r\n");
    ioctlsocket(s, FIONBIO, &blocking);
    if (send(s, request, sizeof request - 1, 0) != sizeof request - 1) finish(12, "SABLE_F07_SEND\r\n");
    while (have < (int)sizeof buffer) {
        int n = recv(s, buffer + have, (int)sizeof buffer - have, 0);
        if (n <= 0) finish(13, "SABLE_F07_RECEIVE\r\n");
        have += n;
    }
    closesocket(s);
    finish(same_bytes(buffer, reply, sizeof buffer) ? 0 : 14, "SABLE_F07_DONE\r\n");
}
