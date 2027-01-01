// 接続先の名前で証明書を作ってTLSに答え、復号した内容を 127.0.0.2 のHTTPへ流す。
// init がloopbackのパケットを記録しているので、中身は普通のHTTPと同じ記録に残る。送信元のポートは元の接続に合わせ、対応をたどれるようにする。
#include "tls.h"

#include <arpa/inet.h>
#include <openssl/ocsp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static EVP_PKEY *authority_key, *server_key;
static X509 *authority_certificate;

static int extend(X509 *c, int kind, const char *value) {
    X509V3_CTX x;
    X509V3_set_ctx(&x, authority_certificate ? authority_certificate : c, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &x, kind, value);
    int ok = e && X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    return ok;
}

static X509 *certificate(const char *name, EVP_PKEY *key, long days) {
    X509 *c = X509_new();
    BIGNUM *n = BN_new();
    if (!c || !n || !X509_set_version(c, 2) || !BN_rand(n, 120, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY) ||
        !BN_to_ASN1_INTEGER(n, X509_get_serialNumber(c)) || !X509_gmtime_adj(X509_getm_notBefore(c), -30 * 86400L) ||
        !X509_gmtime_adj(X509_getm_notAfter(c), days * 86400L) || !X509_set_pubkey(c, key) ||
        !X509_NAME_add_entry_by_txt(X509_get_subject_name(c), "CN", MBSTRING_ASC, (const unsigned char *)name, -1, -1, 0))
        return NULL;
    BN_free(n);
    return c;
}

int tls_prepare(const char *authority) {
    authority_key = EVP_EC_gen("P-256"), server_key = EVP_RSA_gen(2048);
    if (!authority_key || !server_key) return -1;
    X509 *c = certificate("SABLE simulated root", authority_key, 3650);
    if (!c || !X509_set_issuer_name(c, X509_get_subject_name(c)) || !extend(c, NID_basic_constraints, "critical,CA:TRUE") ||
        !extend(c, NID_key_usage, "critical,keyCertSign,cRLSign") || !extend(c, NID_subject_key_identifier, "hash") ||
        !X509_sign(c, authority_key, EVP_sha256()))
        return -1;
    authority_certificate = c;
    FILE *f = fopen(authority, "wx");
    int ok = f && PEM_write_X509(f, c);
    return f && !fclose(f) && ok ? 0 : -1;
}

// 名前は検体が決めるので、設定の文字列には混ぜず、値として入れる
static int offer(SSL *s, const char *name) {
    struct sockaddr_in here = {0};
    socklen_t size = sizeof here;
    int number = name == NULL;
    if (number && getsockname(SSL_get_fd(s), (struct sockaddr *)&here, &size)) return 0;
    char text[65];
    snprintf(text, sizeof text, "%.64s", number ? inet_ntoa(here.sin_addr) : name);
    X509 *c = certificate(text, server_key, 365);
    GENERAL_NAMES *names = GENERAL_NAMES_new();
    GENERAL_NAME *one = GENERAL_NAME_new();
    ASN1_STRING *value = number ? ASN1_OCTET_STRING_new() : ASN1_IA5STRING_new();
    if (!c || !names || !one || !value || !ASN1_STRING_set(value, number ? (const void *)&here.sin_addr : name, number ? 4 : -1)) return 0;
    GENERAL_NAME_set0_value(one, number ? GEN_IPADD : GEN_DNS, value);
    return sk_GENERAL_NAME_push(names, one) && X509_add1_ext_i2d(c, NID_subject_alt_name, names, 0, 0) &&
           extend(c, NID_basic_constraints, "critical,CA:FALSE") && extend(c, NID_key_usage, "critical,digitalSignature,keyEncipherment") &&
           extend(c, NID_ext_key_usage, "serverAuth") && extend(c, NID_authority_key_identifier, "keyid") &&
           X509_set_issuer_name(c, X509_get_subject_name(authority_certificate)) && X509_sign(c, authority_key, EVP_sha256()) &&
           SSL_use_certificate(s, c) && SSL_use_PrivateKey(s, server_key);
}

static int on_hello(SSL *s, int *alert, void *unused) {
    (void)unused;
    *alert = SSL_AD_INTERNAL_ERROR;
    const char *name = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);
    return offer(s, name && *name && strlen(name) < 254 ? name : NULL) ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_ALERT_FATAL;
}

// 失効していないことの証明。これがないと、失効を調べるプログラムは接続をやめる
static int on_status(SSL *s, void *unused) {
    (void)unused;
    OCSP_CERTID *id = OCSP_cert_to_id(EVP_sha1(), SSL_get_certificate(s), authority_certificate);
    OCSP_BASICRESP *basic = OCSP_BASICRESP_new();
    ASN1_TIME *from = X509_gmtime_adj(NULL, -86400), *to = X509_gmtime_adj(NULL, 7 * 86400);
    if (!id || !basic || !from || !to || !OCSP_basic_add1_status(basic, id, V_OCSP_CERTSTATUS_GOOD, 0, NULL, from, to) ||
        !OCSP_basic_sign(basic, authority_certificate, authority_key, EVP_sha256(), NULL, OCSP_NOCERTS))
        return SSL_TLSEXT_ERR_NOACK;
    OCSP_RESPONSE *r = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic);
    unsigned char *der = NULL;
    int size = r ? i2d_OCSP_RESPONSE(r, &der) : 0;
    return size > 0 && SSL_set_tlsext_status_ocsp_resp(s, der, size) ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_NOACK;
}

// HTTP/2は話せないので、選べるならHTTP/1.1にしてもらう
static int on_protocols(SSL *s, const unsigned char **out, unsigned char *size, const unsigned char *in, unsigned int length, void *unused) {
    static const unsigned char ours[] = "\x08http/1.1";
    (void)s, (void)unused;
    return SSL_select_next_proto((unsigned char **)out, size, ours, sizeof ours - 1, in, length) == OPENSSL_NPN_NEGOTIATED
               ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_NOACK;
}

_Noreturn void tls_answer(int client) {
    alarm(30);
    struct sockaddr_in from = {0}, here = {.sin_family = AF_INET, .sin_addr.s_addr = inet_addr("127.0.0.2")}, web = here;
    socklen_t size = sizeof from;
    web.sin_port = htons(80);
    SSL_CTX *x = SSL_CTX_new(TLS_server_method());
    SSL *s = NULL;
    if (!x || getpeername(client, (struct sockaddr *)&from, &size)) _exit(1);
    // 古い検体も話せるように、古い版と弱い暗号も受ける。相手はVMの中の検体だけ
    SSL_CTX_set_security_level(x, 0);
    SSL_CTX_set_min_proto_version(x, TLS1_VERSION);
    SSL_CTX_set_cipher_list(x, "ALL:!aNULL:!eNULL:@SECLEVEL=0");
    SSL_CTX_set_tlsext_servername_callback(x, on_hello);
    SSL_CTX_set_tlsext_status_cb(x, on_status);
    SSL_CTX_set_alpn_select_cb(x, on_protocols, NULL);
    SSL_CTX_set_session_cache_mode(x, SSL_SESS_CACHE_OFF);
    if (!(s = SSL_new(x)) || !SSL_set_fd(s, client) || SSL_accept(s) != 1) _exit(1);

    int inner = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), on = 1;
    here.sin_port = from.sin_port;
    setsockopt(inner, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    if (inner < 0 || bind(inner, (struct sockaddr *)&here, sizeof here) || connect(inner, (struct sockaddr *)&web, sizeof web)) _exit(1);
    static char data[16384];
    for (;;) {
        struct pollfd p[2] = {{client, POLLIN, 0}, {inner, POLLIN, 0}};
        if (!SSL_pending(s) && poll(p, 2, -1) < 0) _exit(1);
        if (SSL_pending(s) || p[0].revents) {
            int n = SSL_read(s, data, sizeof data);
            if (n <= 0) break;
            for (int at = 0; at < n;) {
                ssize_t w = send(inner, data + at, (size_t)(n - at), MSG_NOSIGNAL);
                if (w <= 0) _exit(0);
                at += (int)w;
            }
        } else if (p[1].revents) {
            ssize_t n = recv(inner, data, sizeof data, 0);
            if (n <= 0 || SSL_write(s, data, (int)n) != n) break;
        }
    }
    SSL_shutdown(s);
    _exit(0);
}
