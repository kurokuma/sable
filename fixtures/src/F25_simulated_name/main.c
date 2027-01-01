#include "../common/fixture.h"

#include <ws2tcpip.h>

// 実在しえない名前 (.invalid, RFC 2606) を一度だけ引き、答えが固定の番地 198.18.0.1 (試験用, RFC 2544) のときだけHTTPで一度尋ねる。
// それ以外の番地には接続しない。応答は長さを数えるだけで使わない。
static const char request[] = "GET /sable-f25 HTTP/1.1\r\nHost: simulated.example.invalid\r\nUser-Agent: SABLE-F25\r\nConnection: close\r\n\r\n";

void entry(void) {
    WSADATA data;
    struct addrinfo hints, *found = NULL;
    struct sockaddr_in to;
    char buffer[512];
    DWORD timeout = 5000;
    int have = 0;
    SOCKET s;
    for (DWORD i = 0; i < sizeof hints; ++i) ((volatile char *)&hints)[i] = 0;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (WSAStartup(MAKEWORD(2, 2), &data)) finish(10, "SABLE_F25_WINSOCK\r\n");
    if (getaddrinfo("simulated.example.invalid", "80", &hints, &found) || !found) finish(3, "SABLE_F25_NO_NAME\r\n");
    to = *(struct sockaddr_in *)found->ai_addr;
    if (to.sin_addr.s_addr != htonl(0xC6120001u)) finish(4, "SABLE_F25_OTHER_ADDRESS\r\n");
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) finish(11, "SABLE_F25_SOCKET\r\n");
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof timeout);
    if (connect(s, (struct sockaddr *)&to, sizeof to)) finish(12, "SABLE_F25_CONNECT\r\n");
    if (send(s, request, sizeof request - 1, 0) != sizeof request - 1) finish(13, "SABLE_F25_SEND\r\n");
    while (have < (int)sizeof buffer) {
        int n = recv(s, buffer + have, (int)sizeof buffer - have, 0);
        if (n <= 0) break;
        have += n;
    }
    closesocket(s);
    finish(have > 15 && same_bytes(buffer, "HTTP/1.1 200 OK", 15) ? 0 : 14, "SABLE_F25_OK\r\n");
}
