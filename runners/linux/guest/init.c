// 使い捨てVMの中で唯一の管理プログラム (PID 1)。静的リンク。
// fixtureディスクを読み、PocketNTを非特権・chrootで動かし、出力を一方向チャネルへ流して電源を切る。
// ホストからの指示は読まない。形式は sable/runners/protocol.py と一致させる。
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#include "tls.h"

enum { READY = 1, OUT, ERR, TRACE, EXITED, ERROR_, EVENTS, PCAP, CLOCK, SCREEN, FILES, MEMORY, CUT, SCRIPTS, APIS, KINDS };
enum { RUN, PROBE, HANG, FLOOD };
#define CHUNK (32 << 10)
#define GUEST_UID 1000
#define SNAP 16384

static int channel = -1;

static void off(void) {
    sync();
    reboot(RB_AUTOBOOT);  // QEMUは -no-reboot なので終了する
    for (;;) pause();
}

// 種類ごとの上限。一つの種類を溢れさせても、ほかの記録を押し出せない。合計はホスト側の上限（models.py）より小さくする。
static const uint32_t ROOM[KINDS] = {[OUT] = 1 << 20, [ERR] = 1 << 20, [TRACE] = 4 << 20, [EVENTS] = 24 << 20, [PCAP] = 4 << 20,
                                     [SCREEN] = 5 << 20, [FILES] = 5 << 20, [MEMORY] = 9 << 20, [SCRIPTS] = 6 << 20, [APIS] = 8 << 20};
static int unlimited;  // 上限を試す自己診断だけ

static void send_frame(uint8_t kind, const void *data, uint32_t size) {
    static uint32_t sent[KINDS];
    static uint8_t full[KINDS];
    if (ROOM[kind] && !unlimited) {
        if (full[kind]) return;  // 抜けた後の続きを送ると、途中が欠けた記録を完全に見せてしまう
        if (sent[kind] + size > ROOM[kind]) {
            full[kind] = 1;
            send_frame(CUT, &kind, 1);
            return;
        }
        sent[kind] += size;
    }
    uint8_t frame[8 + CHUNK];
    frame[0] = 0x5A, frame[1] = kind, frame[2] = frame[3] = 0;
    memcpy(frame + 4, &size, 4);
    memcpy(frame + 8, data, size);
    for (uint32_t at = 0; at < size + 8;) {
        ssize_t n = write(channel, frame + at, size + 8 - at);
        if (n < 0 && errno != EINTR && errno != EAGAIN) off();
        if (n > 0) at += (uint32_t)n;
    }
}

static void fail(const char *what) {
    char text[160];
    int n = snprintf(text, sizeof text, "%s: %s", what, strerror(errno));
    if (channel >= 0) send_frame(ERROR_, text, (uint32_t)n);
    sleep(1);
    off();
}

static void need(int ok, const char *what) {
    if (!ok) fail(what);
}

static void load_modules(void) {
    char name[256];
    FILE *list = fopen("/modules/order", "r");
    while (list && fgets(name, sizeof name, list)) {
        name[strcspn(name, "\n")] = 0;
        int fd = open(name, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) syscall(SYS_finit_module, fd, "", 0), close(fd);
    }
    if (list) fclose(list);
}

static int read_line(const char *path, char *out, size_t size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read(fd, out, size - 1);
    if (fd >= 0) close(fd);
    out[n > 0 ? n : 0] = 0;
    out[strcspn(out, "\n")] = 0;
    return n > 0;
}

// /sys/<klass>/*/<attribute> が value のデバイスを /dev に探す
static int find_device(const char *klass, const char *attribute, const char *value, char *out, size_t size) {
    for (int tries = 0; tries < 200; ++tries, usleep(20000)) {
        DIR *d = opendir(klass);
        for (struct dirent *e; d && (e = readdir(d));) {
            char path[600], text[64];
            snprintf(path, sizeof path, "%s/%s/%s", klass, e->d_name, attribute);
            if (e->d_name[0] != '.' && read_line(path, text, sizeof text) && !strcmp(text, value)) {
                if (strlen(e->d_name) > 40) continue;
                snprintf(out, size, "/dev/%.40s", e->d_name);
                closedir(d);
                if (!access(out, F_OK)) return 1;
                d = NULL;
                break;
            }
        }
        if (d) closedir(d);
    }
    return 0;
}

static void run_tool(const char *const argv[], const char *what) {
    int status = 0;
    pid_t pid = fork();
    if (!pid) {
        int null = open("/dev/null", O_RDWR);
        dup2(null, 0), dup2(null, 1), dup2(null, 2);
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    need(pid > 0 && waitpid(pid, &status, 0) == pid && status == 0, what);
}

static void loopback(int mock) {
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, "lo");
    r.ifr_flags = IFF_UP | IFF_RUNNING;
    ioctl(s, SIOCSIFFLAGS, &r);
    if (mock) {  // 192.0.2.10 (TEST-NET-1) はVM内のloopbackにだけある
        struct sockaddr_in *a = (struct sockaddr_in *)&r.ifr_addr;
        strcpy(r.ifr_name, "lo:1");
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = inet_addr("192.0.2.10");
        need(!ioctl(s, SIOCSIFADDR, &r), "mock address");
    }
    close(s);
}

// 固定応答だけを返すmock。受信内容は解釈しない。
static void mock_service(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(8080), .sin_addr.s_addr = inet_addr("192.0.2.10")};
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    need(s >= 0 && !bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 4), "mock service");
    if (fork()) {
        close(s);
        return;
    }
    need(!setgid(GUEST_UID + 1) && !setuid(GUEST_UID + 1), "mock user");
    for (int i = 0; i < 16; ++i) {
        char buffer[64];
        int c = accept4(s, NULL, NULL, SOCK_CLOEXEC);
        struct timeval limit = {3, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
        if (c >= 0 && read(c, buffer, sizeof buffer) > 0 && write(c, "SABLE_MOCK_REPLY\n", 17) < 0) {}
        close(c);
    }
    _exit(0);
}

static int64_t now_ms(void);

// ---- 模擬の通信相手。VMにNICはなく、すべての宛先をこのloopbackで受ける。受信内容は解釈せず、固定文だけを返す。----
enum { NAMES = 256, CONNECTIONS = 256 };
static void attribute(struct nlmsghdr *n, unsigned short type, const void *data, unsigned short size) {
    struct rtattr *a = (struct rtattr *)((char *)n + NLMSG_ALIGN(n->nlmsg_len));
    a->rta_type = type, a->rta_len = (unsigned short)RTA_LENGTH(size);
    memcpy(RTA_DATA(a), data, size);
    n->nlmsg_len = (uint32_t)(NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(a->rta_len));
}

static void ask_kernel(struct nlmsghdr *n, const char *what) {
    struct {
        struct nlmsghdr n;
        struct nlmsgerr e;
        char rest[512];
    } reply;
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    n->nlmsg_flags |= NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    need(s >= 0 && send(s, n, n->nlmsg_len, 0) == (ssize_t)n->nlmsg_len && recv(s, &reply, sizeof reply, 0) > 0, what);
    errno = reply.n.nlmsg_type == NLMSG_ERROR ? -reply.e.error : EPROTO;
    need(!errno || errno == EEXIST, what);
    close(s);
}

static void route(unsigned char type, unsigned char table, const char *device, const char *gateway, const char *to, unsigned char bits) {
    struct {
        struct nlmsghdr n;
        struct rtmsg r;
        char room[128];
    } q = {.n = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)), .nlmsg_type = RTM_NEWROUTE},
           .r = {.rtm_family = AF_INET, .rtm_dst_len = bits, .rtm_table = table, .rtm_protocol = RTPROT_STATIC, .rtm_type = type,
                 .rtm_scope = type == RTN_LOCAL ? RT_SCOPE_HOST : RT_SCOPE_UNIVERSE}};
    uint32_t index = if_nametoindex(device), source = inet_addr("192.0.2.2"), via = gateway ? inet_addr(gateway) : 0, target = inet_addr(to);
    attribute(&q.n, RTA_OIF, &index, 4), attribute(&q.n, RTA_PREFSRC, &source, 4);
    if (bits) attribute(&q.n, RTA_DST, &target, 4);
    if (gateway) attribute(&q.n, RTA_GATEWAY, &via, 4);
    ask_kernel(&q.n, "simulated route");
}

static void simulated_network(void) {
    int module = open("/modules/dummy.ko", O_RDONLY | O_CLOEXEC);
    need(module >= 0 && !syscall(SYS_finit_module, module, "numdummies=0", 0), "simulated interface module");
    close(module);
    struct {
        struct nlmsghdr n;
        struct ifinfomsg i;
        char room[128];
    } q = {.n = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), .nlmsg_type = RTM_NEWLINK}};
    struct rtattr *info = (struct rtattr *)((char *)&q + NLMSG_ALIGN(q.n.nlmsg_len));
    attribute(&q.n, IFLA_IFNAME, "eth0", 5);
    info = (struct rtattr *)((char *)&q + NLMSG_ALIGN(q.n.nlmsg_len));
    attribute(&q.n, IFLA_LINKINFO, "", 0);
    attribute(&q.n, IFLA_INFO_KIND, "dummy", 5);
    info->rta_len = (unsigned short)((char *)&q + q.n.nlmsg_len - (char *)info);
    ask_kernel(&q.n, "simulated interface");
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct ifreq r = {0};
    struct sockaddr_in *a = (struct sockaddr_in *)&r.ifr_addr;
    strcpy(r.ifr_name, "eth0");
    a->sin_family = AF_INET, a->sin_addr.s_addr = inet_addr("192.0.2.2");
    need(!ioctl(s, SIOCSIFADDR, &r), "simulated address");
    a->sin_addr.s_addr = inet_addr("255.255.255.0");
    need(!ioctl(s, SIOCSIFNETMASK, &r), "simulated netmask");
    r.ifr_flags = IFF_UP | IFF_RUNNING;
    need(!ioctl(s, SIOCSIFFLAGS, &r), "simulated interface up");
    close(s);
    route(RTN_UNICAST, RT_TABLE_MAIN, "eth0", "192.0.2.1", "0.0.0.0", 0);  // プログラムから見える既定の経路
    // カーネルは二つの表を一つにまとめ、最も長く一致する経路を選ぶ。見せるための経路より細かく分けて、必ずこちらを選ばせる
    route(RTN_LOCAL, RT_TABLE_LOCAL, "lo", NULL, "0.0.0.0", 1), route(RTN_LOCAL, RT_TABLE_LOCAL, "lo", NULL, "128.0.0.0", 1);
    route(RTN_LOCAL, RT_TABLE_LOCAL, "lo", NULL, "192.0.2.0", 25), route(RTN_LOCAL, RT_TABLE_LOCAL, "lo", NULL, "192.0.2.128", 25);
    mkdir("/vm/etc", 0755);
    unlink("/vm/etc/resolv.conf");
    int f = open("/vm/etc/resolv.conf", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644);
    need(f >= 0 && write(f, "nameserver 192.0.2.53\n", 22) == 22, "simulated resolver");
    close(f);
}

// 名前ごとに 198.18.0.0/15 (RFC 2544) の別の番地を返し、後の接続がどの名前に向けたものか分かるようにする。
static size_t answer_name(uint8_t *p, size_t size, size_t room) {
    static uint8_t names[NAMES][256];
    static unsigned count;
    size_t at = 12;
    if (size < 17 || p[2] & 0x80 || p[4] || p[5] != 1) return 0;
    while (at < size && p[at]) {
        if (p[at] > 63) return 0;
        at += p[at] + 1u;
    }
    size_t length = at - 12, end = at + 5;
    if (end > size || length > 255 || end + 16 > room) return 0;
    int address = !p[at + 1] && p[at + 2] == 1;
    p[2] = (uint8_t)(0x80 | (p[2] & 1)), p[3] = 0x80;
    memset(p + 6, 0, 6);
    if (!address || !length) return end;
    uint8_t name[256] = {0};
    for (size_t i = 0; i < length; ++i) name[i] = (uint8_t)tolower(p[12 + i]);
    unsigned n = 0;
    while (n < count && memcmp(names[n], name, sizeof name)) ++n;
    if (n == count && count < NAMES) memcpy(names[count++], name, sizeof name);
    if (n == NAMES) n = NAMES - 1;
    uint8_t record[16] = {0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 18, (uint8_t)((n + 1) >> 8), (uint8_t)(n + 1)};
    p[7] = 1;
    memcpy(p + end, record, sizeof record);
    return end + sizeof record;
}

static void answer_names(int s) {
    uint8_t packet[1500], control[128] __attribute__((aligned(8)));
    struct sockaddr_in from;
    struct iovec v = {packet, sizeof packet};
    struct msghdr m = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &v, .msg_iovlen = 1,
                       .msg_control = control, .msg_controllen = sizeof control};
    ssize_t n = recvmsg(s, &m, 0);
    struct cmsghdr *c = n > 0 ? CMSG_FIRSTHDR(&m) : NULL;
    if (!c || c->cmsg_type != IP_PKTINFO) return;
    struct in_pktinfo *to = (struct in_pktinfo *)CMSG_DATA(c);
    to->ipi_spec_dst = to->ipi_addr, to->ipi_ifindex = 0;  // 尋ねられた番地から答える
    if ((v.iov_len = answer_name(packet, (size_t)n, sizeof packet))) sendmsg(s, &m, MSG_NOSIGNAL);
}

static const char PAGE[] = "<html><body>SABLE simulated response</body></html>\n";

static void answer_page(int fd, int head_only) {
    char reply[256];
    int size = snprintf(reply, sizeof reply, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %zu\r\n"
                        "Connection: close\r\n\r\n%s", sizeof PAGE - 1, head_only ? "" : PAGE);
    if (send(fd, reply, (size_t)size, MSG_NOSIGNAL) > 0) shutdown(fd, SHUT_WR);
}

// 先頭がHTTPの要求に見えるときだけ、本文を受け取り終えるか二秒たったところで固定のページを返す。TLSの挨拶なら、答える子に任せる。ほかは受け取るだけで、答えない。
static void serve(int listening, int names) {
    static struct {
        int fd;
        int64_t until;
        int64_t answer;  // 本文を待つのをやめる時刻。0は、まだヘッダーの途中
        uint64_t body;
        uint32_t got, tail;
        char head[4096];
        uint8_t done, chunked;
    } c[CONNECTIONS];
    struct pollfd p[2 + CONNECTIONS];
    struct rlimit children = {96, 96};
    setrlimit(RLIMIT_NPROC, &children), signal(SIGCHLD, SIG_IGN);
    for (;;) {
        int64_t now = now_ms();
        p[0] = (struct pollfd){listening, POLLIN, 0}, p[1] = (struct pollfd){names, POLLIN, 0};
        for (int i = 0; i < CONNECTIONS; ++i) {
            if (c[i].fd && now > c[i].until) close(c[i].fd), c[i].fd = 0;
            if (c[i].fd && c[i].answer && !c[i].done && (now > c[i].answer || (!c[i].body && !c[i].chunked)))
                c[i].done = 1, c[i].until = now + 3000, answer_page(c[i].fd, c[i].head[0] == 'H');
            p[2 + i] = (struct pollfd){c[i].fd ? c[i].fd : -1, POLLIN, 0};
        }
        if (poll(p, 2 + CONNECTIONS, 200) <= 0) continue;
        if (p[1].revents) answer_names(names);
        for (int i = 0; i < CONNECTIONS; ++i) {
            uint8_t data[4096];
            if (!p[2 + i].revents) continue;
            if (!c[i].got && recv(c[i].fd, data, 3, MSG_PEEK) == 3 && data[0] == 22 && data[1] == 3) {
                if (!fork()) fcntl(c[i].fd, F_SETFL, 0), tls_answer(c[i].fd);
                close(c[i].fd), c[i].fd = 0;
                continue;
            }
            ssize_t n = recv(c[i].fd, data, sizeof data, 0);
            if (n <= 0) {
                if (n < 0 && errno == EAGAIN) continue;
                close(c[i].fd), c[i].fd = 0;
                continue;
            }
            for (ssize_t k = 0; k < n && !c[i].done; ++k) {
                c[i].tail = c[i].tail << 8 | data[k];
                if (c[i].answer) {
                    if (c[i].body) --c[i].body;
                    if (c[i].chunked && c[i].tail == 0x0D0A0D0A) c[i].chunked = 0;
                    continue;
                }
                if (c[i].got < sizeof c[i].head - 1) c[i].head[c[i].got++] = (char)data[k];
                static const char *const verbs[] = {"GET ", "POST", "HEAD", "PUT "};
                int http = 0;
                for (int j = 0; j < 4; ++j) http |= !memcmp(c[i].head, verbs[j], 4);
                if (!http || c[i].tail != 0x0D0A0D0A) continue;
                const char *length = strcasestr(c[i].head, "\ncontent-length:");
                c[i].answer = now + 2000;
                c[i].body = length ? strtoull(length + 16, NULL, 10) : 0;
                c[i].chunked = strcasestr(c[i].head, "\ntransfer-encoding: chunked") != NULL;
                if (strcasestr(c[i].head, "\nexpect: 100-continue")) send(c[i].fd, "HTTP/1.1 100 Continue\r\n\r\n", 25, MSG_NOSIGNAL);
            }
        }
        for (int fd; p[0].revents && (fd = accept4(listening, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK)) >= 0;) {
            int k = 0;  // 空きがなければ、最も早く期限の来るものを閉じて譲る。多数のポートを調べる検体でも、後の接続を受けられる
            for (int i = 0; i < CONNECTIONS && c[k].fd; ++i)
                if (!c[i].fd || c[i].until < c[k].until) k = i;
            if (c[k].fd) close(c[k].fd);
            memset(&c[k], 0, sizeof c[k]);
            c[k].fd = fd, c[k].until = now + 30000;
        }
    }
}

static int ask_bpf(int command, union bpf_attr *a, const char *what) {
    int fd = (int)syscall(SYS_bpf, command, a, sizeof *a);
    need(fd >= 0, what);
    return fd;
}

// VMの外を指すTCPの接続を、ポートによらず一つの受け口に渡す。宛先は書き換えないので、記録には元の番地とポートが残る。
// VM自身の番地（127.0.0.0/8と192.0.2.2）は検体が待ち受けるために残す。127.0.0.2だけは復号した内容の受け口にする。
static void receive_every_port(int listening) {
    uint32_t key = 0;
    uint64_t value = (uint64_t)listening;
    int map = ask_bpf(BPF_MAP_CREATE, &(union bpf_attr){.map_type = BPF_MAP_TYPE_SOCKMAP, .key_size = 4, .value_size = 8, .max_entries = 1},
                      "simulated ports map");
    ask_bpf(BPF_MAP_UPDATE_ELEM, &(union bpf_attr){.map_fd = (uint32_t)map, .key = (uintptr_t)&key, .value = (uintptr_t)&value},
            "simulated ports listener");
#define FIELD(name) {BPF_LDX | BPF_MEM | BPF_W, 2, 6, offsetof(struct bpf_sk_lookup, name), 0}
#define TO(here, there) ((there) - (here) - 1)
    struct bpf_insn code[] = {
        /* 0*/ {BPF_ALU64 | BPF_MOV | BPF_X, 6, 1, 0, 0},
        /* 1*/ FIELD(family),
        /* 2*/ {BPF_JMP | BPF_JNE | BPF_K, 2, 0, TO(2, 24), AF_INET},
        /* 3*/ FIELD(protocol),
        /* 4*/ {BPF_JMP | BPF_JNE | BPF_K, 2, 0, TO(4, 24), IPPROTO_TCP},
        /* 5*/ FIELD(local_ip4),
        /* 6*/ {BPF_JMP32 | BPF_JEQ | BPF_K, 2, 0, TO(6, 24), (int32_t)inet_addr("192.0.2.2")},
        /* 7*/ {BPF_JMP32 | BPF_JEQ | BPF_K, 2, 0, TO(7, 10), (int32_t)inet_addr("127.0.0.2")},
        /* 8*/ {BPF_ALU64 | BPF_AND | BPF_K, 2, 0, 0, 0xFF},  // 番地の先頭の一組
        /* 9*/ {BPF_JMP | BPF_JEQ | BPF_K, 2, 0, TO(9, 24), 127},
        /*10*/ {BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0},
        /*11*/ {BPF_LD | BPF_IMM | BPF_DW, 1, BPF_PSEUDO_MAP_FD, 0, map},
        /*12*/ {0, 0, 0, 0, 0},
        /*13*/ {BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0},
        /*14*/ {BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4},
        /*15*/ {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem},
        /*16*/ {BPF_JMP | BPF_JEQ | BPF_K, 0, 0, TO(16, 24), 0},
        /*17*/ {BPF_ALU64 | BPF_MOV | BPF_X, 7, 0, 0, 0},
        /*18*/ {BPF_ALU64 | BPF_MOV | BPF_X, 1, 6, 0, 0},
        /*19*/ {BPF_ALU64 | BPF_MOV | BPF_X, 2, 7, 0, 0},
        /*20*/ {BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, 0},
        /*21*/ {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_sk_assign},
        /*22*/ {BPF_ALU64 | BPF_MOV | BPF_X, 1, 7, 0, 0},
        /*23*/ {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_sk_release},
        /*24*/ {BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, SK_PASS},
        /*25*/ {BPF_JMP | BPF_EXIT, 0, 0, 0, 0},
    };
#undef FIELD
#undef TO
    int program = ask_bpf(BPF_PROG_LOAD, &(union bpf_attr){.prog_type = BPF_PROG_TYPE_SK_LOOKUP, .expected_attach_type = BPF_SK_LOOKUP,
                                                          .insns = (uintptr_t)code, .insn_cnt = sizeof code / sizeof *code,
                                                          .license = (uintptr_t)"GPL"}, "simulated ports program");
    int here = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    need(here >= 0, "simulated ports namespace");
    // 閉じると受け渡しも止まるので、この印は電源を切るまで持ち続ける（close-on-execなので検体へは渡らない）
    ask_bpf(BPF_LINK_CREATE, &(union bpf_attr){.link_create = {.prog_fd = (uint32_t)program, .target_fd = (uint32_t)here,
                                                              .attach_type = BPF_SK_LOOKUP}}, "simulated ports");
    close(here), close(program), close(map);
}

static void simulated_service(void) {
    int listening, on = 1;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(53)};
    int names = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    need(names >= 0 && !setsockopt(names, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) && !bind(names, (struct sockaddr *)&a, sizeof a),
         "simulated names");
    // 受け口そのものは検体が使わない番地に置き、検体が待ち受けるポートとぶつからないようにする
    a.sin_port = htons(1), a.sin_addr.s_addr = inet_addr("127.0.0.3");
    listening = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    need(listening >= 0 && !bind(listening, (struct sockaddr *)&a, sizeof a) && !listen(listening, CONNECTIONS), "simulated service");
    receive_every_port(listening);
    // 実行部品は、ここにある証明書をWindowsの信頼するルートとして見せる
    need((!mkdir("/vm/etc/ssl", 0755) || errno == EEXIST) && (!mkdir("/vm/etc/ssl/certs", 0755) || errno == EEXIST), "simulated authority");
    need(!tls_prepare("/vm/etc/ssl/certs/ca-certificates.crt"), "simulated authority");
    pid_t pid = fork();
    need(pid >= 0, "simulated service");
    if (!pid) {
        need(!setgroups(0, NULL) && !setgid(GUEST_UID + 1) && !setuid(GUEST_UID + 1) && !prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
             "simulated user");
        serve(listening, names);
    }
    close(names), close(listening);
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000ll + t.tv_nsec / 1000000;
}

static uint64_t now_ns(clockid_t clock) {
    struct timespec t;
    clock_gettime(clock, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

static void send_clock(uint64_t lost) {
    uint64_t data[3] = {now_ns(CLOCK_MONOTONIC), now_ns(CLOCK_REALTIME), lost};
    send_frame(CLOCK, data, sizeof data);
}

// VM内で唯一のネットワークであるloopbackを記録する。形式はpcap（ns精度、Ethernet）。
static int capture(void) {
    int s = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, htons(ETH_P_ALL)), on = 1, size = 4 << 20;
    struct sockaddr_ll a = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = (int)if_nametoindex("lo")};
    need(s >= 0 && !bind(s, (struct sockaddr *)&a, sizeof a) && !setsockopt(s, SOL_SOCKET, SO_TIMESTAMPNS, &on, sizeof on) &&
             !setsockopt(s, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof size),
         "packet capture");
    uint32_t head[6] = {0xA1B23C4D, 2 | 4 << 16, 0, 0, SNAP, 1};
    send_frame(PCAP, head, sizeof head);
    return s;
}

static void forward_packets(int s) {
    static uint8_t record[16 + SNAP];
    for (int i = 0; i < 4096; ++i) {  // 通信が続いても時間上限の確認に戻る
        struct sockaddr_ll from;
        char control[128];
        struct iovec v = {record + 16, SNAP};
        struct msghdr m = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &v, .msg_iovlen = 1,
                           .msg_control = control, .msg_controllen = sizeof control};
        ssize_t n = recvmsg(s, &m, MSG_TRUNC);
        if (n < 0) return;
        if (from.sll_pkttype == PACKET_OUTGOING) continue;  // loopbackでは送信側と受信側で二度見える
        struct timespec t = {0};
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMPNS) memcpy(&t, CMSG_DATA(c), sizeof t);
        uint32_t kept = n < SNAP ? (uint32_t)n : SNAP, head[4] = {(uint32_t)t.tv_sec, (uint32_t)t.tv_nsec, kept, (uint32_t)n};
        memcpy(record, head, sizeof head);
        send_frame(PCAP, record, 16 + kept);
    }
}

static uint64_t packets_lost(int s) {
    struct tpacket_stats st = {0};
    socklen_t size = sizeof st;
    return getsockopt(s, SOL_PACKET, PACKET_STATISTICS, &st, &size) ? ~0ull : st.tp_drops;
}

// ホストから見えるはずのないものが見えないことをゲスト側から確かめる（検体なし）
static void probe(const char *scratch) {
    char text[4096];
    int at = 0, interfaces = 0, foreign = 0, links = 0;
    DIR *d = opendir("/sys/class/net");
    for (struct dirent *e; d && (e = readdir(d));)
        if (e->d_name[0] != '.' && strcmp(e->d_name, "lo")) ++interfaces;
    if (d) closedir(d);
    FILE *f = fopen("/proc/net/route", "r");
    while (f && fgets(text, sizeof text, f)) ++links;
    if (f) fclose(f);
    f = fopen("/proc/mounts", "r");
    while (f && fgets(text, sizeof text, f))
        if (strstr(text, "9p") || strstr(text, "virtiofs") || strstr(text, "nfs")) ++foreign;
    if (f) fclose(f);
    int marker_before = !access("/scratch/marker", F_OK);
    int fd = open("/scratch/marker", O_CREAT | O_WRONLY, 0600);
    int written = fd >= 0 && write(fd, "x", 1) == 1;
    close(fd);
    char disk[64] = "";
    int fixture_writable = 0;
    if (find_device("/sys/block", "serial", "fixture", disk, sizeof disk)) {
        fd = open(disk, O_WRONLY);
        fixture_writable = fd >= 0 && pwrite(fd, "x", 1, 0) == 1 && !fsync(fd);
        if (fd >= 0) close(fd);
    }
    at = snprintf(text, sizeof text,
                  "{\"interfaces\":%d,\"routes\":%d,\"host_mounts\":%d,\"scratch_marker_before\":%d,\"scratch_written\":%d,"
                  "\"fixture_writable\":%d,\"scratch\":\"%s\"}",
                  interfaces, links > 1 ? links - 1 : 0, foreign, marker_before, written, fixture_writable, scratch);
    send_frame(OUT, text, (uint32_t)at);
}

static void finish(uint32_t code, uint32_t timed_out) {
    uint32_t data[2] = {code, timed_out};
    send_frame(EXITED, data, sizeof data);
    sleep(1);
    off();
}

static void copy_file(int disk, const char *name, uint32_t offset, uint32_t size) {
    char path[128], buffer[4096];
    snprintf(path, sizeof path, "/vm/rootfs/sable/%.31s", name);
    int out = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0755);
    need(out >= 0, "fixture copy");
    while (size) {
        ssize_t n = pread(disk, buffer, size < sizeof buffer ? size : sizeof buffer, offset);
        need(n > 0 && write(out, buffer, (size_t)n) == n, "fixture copy");
        offset += (uint32_t)n, size -= (uint32_t)n;
    }
    close(out);
}

static void device(const char *name, int major_, int minor_) {
    char path[64];
    snprintf(path, sizeof path, "/vm/dev/%s", name);
    need(!mknod(path, S_IFCHR | 0666, makedev(major_, minor_)) && !chmod(path, 0666), "device");
}

static void prepare_root(void) {
    char base[64];
    need(find_device("/sys/block", "serial", "base", base, sizeof base), "base disk");
    need(!mount(base, "/base", "squashfs", MS_RDONLY | MS_NODEV | MS_NOSUID, NULL), "base mount");
    need(!mkdir("/scratch/upper", 0755) && !mkdir("/scratch/work", 0755), "scratch");
    need(!mount("overlay", "/vm", "overlay", MS_NODEV | MS_NOSUID, "lowerdir=/base,upperdir=/scratch/upper,workdir=/scratch/work"),
         "overlay");
    const char *dirs[] = {"/vm/proc", "/vm/dev", "/vm/tmp", "/vm/out", "/vm/rootfs/sable"};
    for (unsigned i = 0; i < sizeof dirs / sizeof *dirs; ++i) need(!mkdir(dirs[i], 0755) || errno == EEXIST, "directories");
    need(!mount("proc", "/vm/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL), "proc");
    need(!mount("tmpfs", "/vm/dev", "tmpfs", MS_NOSUID | MS_NOEXEC, "mode=755,size=64k"), "dev");
    device("null", 1, 3), device("zero", 1, 5), device("full", 1, 7), device("random", 1, 8), device("urandom", 1, 9);
    need(!mkdir("/vm/dev/shm", 01777) && !mount("tmpfs", "/vm/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777,size=50%"), "shm");
    need(!chown("/vm/out", GUEST_UID, GUEST_UID) && !chown("/vm/tmp", GUEST_UID, GUEST_UID), "owners");
}

// 観測できる関数。名前はここに固定し、ホストからは番号だけを受け取る。protocol.py の POINTS と一致させる。
static const char *const POINTS[] = {"sable_point_begin", "sable_point_value", "sable_point_end"};
enum { POINT_COUNT = sizeof POINTS / sizeof *POINTS, POINT_SHIFT = 8 };

// 検体がDLLなら、Windows付属のrundll32に読み込ませ、番号で指定した関数を呼ばせる。protocol.py と一致させる。
enum { LIBRARY = 4, WIN32 = 8, ORDINAL_SHIFT = 16 };

// 検体がスクリプトなら、Windows付属のプログラムに渡す。番号は protocol.py の HOSTS と一致させる。
enum { HOST_SHIFT = 4, HOST_MASK = 7, ARGUMENTS = 128, MAX_ARGUMENTS = 4096, MAX_WORDS = 24 };
static char *const HOSTS[][7] = {
    {NULL},
    {"C:\\Windows\\System32\\cmd.exe", "/d", "/c", NULL},
    {"C:\\Windows\\System32\\cscript.exe", "//NoLogo", NULL},
    {"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", NULL},
};
enum { HOST_COUNT = sizeof HOSTS / sizeof *HOSTS };

// arguments は、0で終わる語の並び
static void program(const char *name, int out, int err, unsigned processes, uint32_t flags, char *arguments, uint32_t length) {
    const uint32_t points = flags >> POINT_SHIFT & ((1u << POINT_COUNT) - 1);
    char library[80], path[64], places[256] = "POCKETNT_BREAK=";
    struct rlimit p = {processes, processes}, none = {0, 0};
    char *env[] = {"HOME=/tmp", "TMPDIR=/tmp", "PATH=/", "POCKETNT_NTTRACE=all", "POCKETNT_LOGTIME=1",
                   "POCKETNT_LOG_LIMIT=4000000", "SABLE_OBSERVE=/out/events.jsonl", "SABLE_MEMORY=/out/memory", "SABLE_STOP=/out/stop", "SABLE_SCRIPTS=/out/scripts", "SABLE_APIS=/out/apis.jsonl",
                   "POCKETNT_SCREEN=/out/screen.bmp", "POCKETNT_SCREEN_SIZE=1024x768", "POCKETNT_GPU=0", points ? places : NULL, NULL};
    snprintf(path, sizeof path, "C:\\sable\\%s", name);
    for (unsigned i = 0; i < POINT_COUNT; ++i) {
        size_t used = strlen(places);
        if (!(points >> i & 1)) continue;
        snprintf(places + used, sizeof places - used, "%s%s+%s", places[used - 1] == '=' ? "" : ",", name, POINTS[i]);
        for (char *c = places + used; *c && *c != '+'; ++c) *c = (char)tolower((unsigned char)*c);
    }
    char *argv[] = {"/sable-runtime", "--root", "/rootfs", "--log", "/out/trace.log", "-v", [6 + 8 + MAX_WORDS] = NULL};
    unsigned words = 6;
    for (char *const *w = HOSTS[flags >> HOST_SHIFT & HOST_MASK]; *w; ++w) argv[words++] = *w;
    argv[words++] = path;
    if (flags & LIBRARY) {
        snprintf(library, sizeof library, "%s,#%u", path, flags >> ORDINAL_SHIFT);
        snprintf(path, sizeof path, "C:\\Windows\\%s\\rundll32.exe", flags & WIN32 ? "SysWOW64" : "System32");
        argv[words++] = library;
    }
    for (char *w = arguments; w < arguments + length && words < 6 + 8 + MAX_WORDS; w += strlen(w) + 1) argv[words++] = w;
    int null = open("/vm/dev/null", O_RDONLY);
    setsid();
    dup2(null, 0), dup2(out, 1), dup2(err, 2);
    if (chroot("/vm") || chdir("/") || setrlimit(RLIMIT_CORE, &none) || setgroups(0, NULL) ||
        setresgid(GUEST_UID, GUEST_UID, GUEST_UID) || setresuid(GUEST_UID, GUEST_UID, GUEST_UID) ||
        setrlimit(RLIMIT_NPROC, &p) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        _exit(126);
    close_range(3, ~0u, 0);
    execve(argv[0], argv, env);
    _exit(127);
}

static void forward_file(const char *path, int *fd, uint8_t kind, char *buffer, int rounds) {
    if (*fd < 0) *fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    ssize_t n;
    for (; *fd >= 0 && rounds && (n = read(*fd, buffer, CHUNK)) > 0; --rounds) send_frame(kind, buffer, (uint32_t)n);
}

enum { MAX_FILES = 64, MAX_FILE = 1 << 20, MAX_FILES_TOTAL = 4 << 20 };

// Windowsのドライブで、書込み用に開かれて閉じられたファイルをカーネルに知らせてもらう。削除された後でも内容を読める。
static int watch_files(void) {
    int f = fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_NOTIF, O_RDONLY | O_CLOEXEC | O_NOATIME | O_LARGEFILE);
    need(f >= 0 && !fanotify_mark(f, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_CLOSE_WRITE, AT_FDCWD, "/vm"), "file watch");
    return f;
}

// 一件は {時刻 ns, パスの長さ, 元の大きさ, 送る大きさ}、パス、内容。パスの長さ0は、上限か取りこぼしで途中までという印。
static void forward_files(int watch) {
    static uint32_t count, total;
    static uint8_t content[MAX_FILE];
    char events[4096] __attribute__((aligned(8)));
    for (ssize_t n; (n = read(watch, events, sizeof events)) > 0;)
        for (struct fanotify_event_metadata *e = (void *)events; FAN_EVENT_OK(e, n); e = FAN_EVENT_NEXT(e, n)) {
            char link[32], path[1024];
            uint8_t head[20] = {0};
            uint64_t at = now_ns(CLOCK_MONOTONIC);
            struct stat st;
            memcpy(head, &at, 8);
            if (count > MAX_FILES) {
                if (e->fd >= 0) close(e->fd);
                continue;
            }
            if (e->mask & FAN_Q_OVERFLOW || e->fd < 0) {
                send_frame(FILES, head, sizeof head);
                continue;
            }
            snprintf(link, sizeof link, "/proc/self/fd/%d", e->fd);
            ssize_t length = readlink(link, path, sizeof path);
            if (length > 11 && !memcmp(path, "/vm/rootfs/", 11) && !fstat(e->fd, &st) && S_ISREG(st.st_mode) && st.st_size) {
                uint32_t size = 0;
                for (ssize_t r; size < MAX_FILE && (r = pread(e->fd, content + size, MAX_FILE - size, size)) > 0;) size += (uint32_t)r;
                uint32_t sizes[3] = {(uint32_t)length - 10, st.st_size > 0xFFFFFFFFll ? ~0u : (uint32_t)st.st_size, size};
                if (count == MAX_FILES || total + size > MAX_FILES_TOTAL || length == sizeof path) {
                    send_frame(FILES, head, sizeof head);
                    count = MAX_FILES + 1;
                } else {
                    memcpy(head + 8, sizes, 12);
                    send_frame(FILES, head, sizeof head), send_frame(FILES, path + 10, sizes[0]);
                    for (uint32_t i = 0; i < size; i += CHUNK) send_frame(FILES, content + i, size - i < CHUNK ? size - i : CHUNK);
                    ++count, total += size;
                }
            }
            close(e->fd);
        }
}

// 終了したプロセスが残したメモリの記録。一件ごとに長さを前に付ける。長さ0は、上限で送れなかったものがある印。
static void forward_memory(char *buffer) {
    uint32_t left = 8 << 20;
    struct dirent **names = NULL;
    int count = scandir("/vm/out", &names, NULL, versionsort);  // 番号の小さい、先に始まったプロセスから
    int dir = open("/vm/out", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (int i = 0; i < count; ++i) {
        struct dirent *e = names[i];
        struct stat st;
        if (strncmp(e->d_name, "memory.", 7)) continue;
        int fd = openat(dir, e->d_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size) {
            uint32_t size = st.st_size > left ? 0 : (uint32_t)st.st_size;
            send_frame(MEMORY, &size, sizeof size);
            left -= size;
            for (ssize_t n; size && (n = read(fd, buffer, size < CHUNK ? size : CHUNK)) > 0; size -= (uint32_t)n)
                send_frame(MEMORY, buffer, (uint32_t)n);
        }
        if (fd >= 0) close(fd);
    }
    if (dir >= 0) close(dir);
}

// 検体と、そこから始まったプロセスが残っているか。実行部品はすべて GUEST_UID で動く。
static int programs_left(void) {
    DIR *d = opendir("/proc");
    int left = 0;
    for (struct dirent *e; d && !left && (e = readdir(d));) {
        char path[300], state[256];
        struct stat st;
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        snprintf(path, sizeof path, "/proc/%s", e->d_name);
        if (stat(path, &st) || st.st_uid != GUEST_UID) continue;
        snprintf(path, sizeof path, "/proc/%s/stat", e->d_name);
        char *after = read_line(path, state, sizeof state) ? strrchr(state, ')') : NULL;
        left = after && after[1] && after[2] != 'Z';
    }
    if (d) closedir(d);
    return left;
}

// 時間切れのプロセスに、自分のメモリを書き残させる。書き終えた印（大きさ0の記録）が揃うか、二秒で先へ進む。
static void ask_for_memory(void) {
    int fd = open("/vm/out/stop", O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
    if (fd >= 0) close(fd);
    for (int64_t began = now_ms(), waited = 0; waited < 2000; usleep(50000), waited = now_ms() - began) {
        DIR *d = opendir("/vm/out");
        int writing = 0;
        for (struct dirent *e; d && (e = readdir(d));) {
            uint32_t last[10];
            struct stat st;
            if (strncmp(e->d_name, "memory.", 7)) continue;
            int f = openat(dirfd(d), e->d_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            if (f >= 0 && !fstat(f, &st) && S_ISREG(st.st_mode))
                writing |= pread(f, last, sizeof last, st.st_size - (off_t)sizeof last) != sizeof last || last[6] != 0;
            if (f >= 0) close(f);
        }
        if (d) closedir(d);
        if (!writing && waited >= 400) return;
    }
}

enum { MAX_FRAMES = 60, MAX_SCREEN = 4 << 20, MAX_SIDE = 2048, INTERVAL_MS = 300 };

// 実行部品は画面が変わるたびに新しいBMP（上から下、32bit）へ置き換える。変わった画面だけをRGBにして縮めて送る。
// 上限に達したら大きさ0の記録を一つ送り、以後は送らない。受け手はこれで、記録が途中までだと分かる。
static void forward_screen(int last) {
    static uint8_t bmp[54 + MAX_SIDE * 4 * 1024], rows[(MAX_SIDE * 3 + 1) * 1024], packed[2 << 20];
    static struct timespec seen;
    static int64_t sent_at = -INTERVAL_MS;
    static uint32_t total, frames, previous;
    struct stat st;
    if (frames > MAX_FRAMES || (!last && now_ms() - sent_at < INTERVAL_MS)) return;
    int fd = open("/vm/out/screen.bmp", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return;
    ssize_t size = -1;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && (st.st_mtim.tv_sec != seen.tv_sec || st.st_mtim.tv_nsec != seen.tv_nsec)) {
        seen = st.st_mtim;
        size = 0;
        for (ssize_t n; (size_t)size < sizeof bmp && (n = read(fd, bmp + size, sizeof bmp - (size_t)size)) > 0;) size += n;
    }
    close(fd);
    if (size < 54) return;
    int32_t width, height;
    memcpy(&width, bmp + 18, 4), memcpy(&height, bmp + 22, 4);
    if (width <= 0 || width > MAX_SIDE || height >= 0 || height < -1024 || size != 54 + (ssize_t)width * -height * 4) return;
    height = -height;
    uint8_t *to = rows;
    const uint8_t *from = bmp + 54;
    for (int y = 0; y < height; ++y) {
        *to++ = 0;
        for (int x = 0; x < width; ++x, from += 4) *to++ = from[2], *to++ = from[1], *to++ = from[0];
    }
    uint32_t length = (uint32_t)(to - rows), check = (uint32_t)crc32(0, rows, length);
    if (frames && check == previous) return;
    uLongf small = sizeof packed;
    if (frames == MAX_FRAMES || compress2(packed, &small, rows, length, 1) != Z_OK || total + small > MAX_SCREEN)
        small = 0, frames = MAX_FRAMES;
    uint64_t at = (uint64_t)st.st_mtim.tv_sec * 1000000000u + (uint64_t)st.st_mtim.tv_nsec;
    at = now_ns(CLOCK_MONOTONIC) - (now_ns(CLOCK_REALTIME) - at);  // ファイルの時刻を、他の記録と同じ時計へ
    uint8_t head[20];
    uint32_t sizes[3] = {(uint32_t)width, (uint32_t)height, (uint32_t)small};
    memcpy(head, &at, 8), memcpy(head + 8, sizes, 12);
    send_frame(SCREEN, head, sizeof head);
    for (uint32_t i = 0; i < small; i += CHUNK) send_frame(SCREEN, packed + i, small - i < CHUNK ? (uint32_t)small - i : CHUNK);
    previous = check, total += (uint32_t)small, ++frames, sent_at = now_ms();
}

int main(void) {
    struct {
        char magic[8];
        uint32_t mode, flags, seconds, count;
    } head;
    struct {
        char name[32];
        uint32_t offset, size;
    } files[4];
    static char buffer[CHUNK];
    char path[64], scratch[64];

    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", MS_RDONLY, NULL);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    load_modules();
    if (!find_device("/sys/class/virtio-ports", "name", "sable.obs", path, sizeof path)) off();
    channel = open(path, O_WRONLY | O_CLOEXEC);
    if (channel < 0) off();

    need(find_device("/sys/block", "serial", "fixture", path, sizeof path), "fixture disk");
    int disk = open(path, O_RDONLY | O_CLOEXEC);
    need(disk >= 0 && pread(disk, &head, sizeof head, 0) == sizeof head && !memcmp(head.magic, "SABLEFX1", 8) && head.count <= 4 &&
             pread(disk, files, sizeof files, sizeof head) == sizeof files,
         "fixture header");

    need(find_device("/sys/block", "serial", "scratch", scratch, sizeof scratch), "scratch disk");
    const char *mkfs[] = {"/sbin/mke2fs", "-q", "-F", "-t", "ext4", "-O", "^has_journal", scratch, NULL};
    run_tool(mkfs, "scratch format");
    need(!mount(scratch, "/scratch", "ext4", MS_NODEV | MS_NOSUID, NULL), "scratch mount");
    loopback(head.flags & 1);

    if (head.mode != RUN) {
        send_frame(READY, "", 0);
        if (head.mode == PROBE) probe(scratch), finish(0, 0);
        if (head.mode == FLOOD) memset(buffer, 'A', sizeof buffer), unlimited = 1;
        for (;;) head.mode == FLOOD ? send_frame(OUT, buffer, sizeof buffer) : (void)sleep(1);
    }

    need(head.count > 0, "no program");
    uint32_t host = head.flags >> HOST_SHIFT & HOST_MASK;
    need(host < HOST_COUNT && !(host && head.flags & LIBRARY) && (head.flags & 3) != 3 && !((head.flags & 0xffff) >> POINT_SHIFT >> POINT_COUNT) &&
             !(head.flags & LIBRARY) == !(head.flags >> ORDINAL_SHIFT), "flags");
    // 引数は最後の項目に入っている。ファイルとしては置かない
    static char arguments[MAX_ARGUMENTS + 1];
    uint32_t length = 0;
    if (head.flags & ARGUMENTS) {
        need(head.count > 1, "arguments");
        length = files[--head.count].size;
        need(length && length <= MAX_ARGUMENTS && pread(disk, arguments, length, files[head.count].offset) == (ssize_t)length &&
                 !arguments[length - 1], "arguments");
    }
    prepare_root();
    for (uint32_t i = 0; i < head.count; ++i) {
        files[i].name[31] = 0;
        need(!strchr(files[i].name, '/') && files[i].name[0] != '.' && files[i].size <= 32 << 20, "fixture entry");
        copy_file(disk, files[i].name, files[i].offset, files[i].size);
    }
    if (head.flags & 2) simulated_network();
    int packets = capture(), files_written = watch_files();
    if (head.flags & 1) mock_service();
    if (head.flags & 2) simulated_service();

    int out[2], err[2], trace = -1, events = -1, scripts = -1, apis = -1, status = 0, code = 0, ended = 0;
    need(!pipe2(out, O_CLOEXEC | O_NONBLOCK) && !pipe2(err, O_CLOEXEC | O_NONBLOCK), "pipes");
    fcntl(out[1], F_SETFL, 0), fcntl(err[1], F_SETFL, 0);
    send_clock(0);
    send_frame(READY, "", 0);
    int64_t deadline = now_ms() + head.seconds * 1000ll;
    pid_t pid = fork();
    need(pid >= 0, "fork");
    if (!pid) program(files[0].name, out[1], err[1], 1024, head.flags, arguments, length);
    close(out[1]), close(err[1]);
    int left = 1;
    while (left && now_ms() < deadline) {
        struct pollfd p[3] = {{out[0], POLLIN, 0}, {err[0], POLLIN, 0}, {files_written, POLLIN, 0}};
        poll(p, 3, 50);
        forward_files(files_written);
        for (int i = 0; i < 2; ++i)
            for (ssize_t n; (n = read(p[i].fd, buffer, CHUNK)) > 0;) send_frame(i ? ERR : OUT, buffer, (uint32_t)n);
        forward_file("/vm/out/events.jsonl", &events, EVENTS, buffer, 64);
        forward_file("/vm/out/scripts", &scripts, SCRIPTS, buffer, 64);
        forward_file("/vm/out/apis.jsonl", &apis, APIS, buffer, 64);
        forward_file("/vm/out/trace.log", &trace, TRACE, buffer, 64);
        forward_packets(packets);
        forward_screen(0);
        for (pid_t w; (w = waitpid(-1, &status, WNOHANG)) > 0;)
            if (w == pid) {
                ended = 1, code = status;
                break;
            }
        // 最初のプロセスが先に終わっても、起動された側を時間まで見続ける
        if (ended) left = programs_left();
    }
    if (left) ask_for_memory();
    kill(-1, SIGKILL);
    for (int i = 0; i < 2; ++i)
        for (ssize_t n; (n = read(i ? err[0] : out[0], buffer, CHUNK)) > 0;) send_frame(i ? ERR : OUT, buffer, (uint32_t)n);
    // 全プロセスを止めた後なので、ファイルはもう伸びない
    forward_file("/vm/out/events.jsonl", &events, EVENTS, buffer, -1);
    forward_file("/vm/out/scripts", &scripts, SCRIPTS, buffer, -1);
    forward_file("/vm/out/apis.jsonl", &apis, APIS, buffer, -1);
    forward_packets(packets);
    forward_files(files_written);
    forward_screen(1);
    forward_memory(buffer);
    send_clock(packets_lost(packets));
    forward_file("/vm/out/trace.log", &trace, TRACE, buffer, -1);
    finish(ended ? (WIFEXITED(code) ? (uint32_t)WEXITSTATUS(code) : 0x80000000u | (uint32_t)WTERMSIG(code)) : 0, left);
}
