// VMの中だけで使う、模擬の相手のTLS。認証局はVMごとに作り、VMと一緒に消える。
#pragma once
int tls_prepare(const char *authority);  // 鍵を作り、ルート証明書を authority へ書く。成功なら0
_Noreturn void tls_answer(int client);   // 一つの接続を受け持ち、復号した内容をloopbackのHTTPへ中継して終わる
