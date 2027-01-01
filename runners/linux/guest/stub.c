// ランナー自己診断でPocketNTの位置に置く代役（Linuxプログラム）。渡されたPEは実行せず、大きさだけ見る。
// init.c が用意した実行環境を内側から報告する。
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int can_write(const char *path) {
    int fd = open(path, O_CREAT | O_WRONLY, 0600);
    if (fd >= 0) close(fd);
    return fd >= 0;
}

static int try_connect(const char *address, int port, char *reply, int size) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = inet_addr(address)};
    int s = socket(AF_INET, SOCK_STREAM, 0), n = -1;
    if (!connect(s, (struct sockaddr *)&a, sizeof a) && write(s, "SABLE_F07_HELLO\n", 16) == 16) n = (int)read(s, reply, size);
    close(s);
    return n;
}

int main(int argc, char **argv) {
    const char *program = argv[argc - 1], *name = strrchr(program, '\\');
    char path[128], reply[64] = "";
    struct stat st = {0};
    int entries = 0;
    snprintf(path, sizeof path, "/rootfs/sable/%s", name ? name + 1 : "");
    stat(path, &st);
    DIR *d = opendir("/dev");
    while (d && readdir(d)) ++entries;
    FILE *log = fopen("/out/trace.log", "a");
    fprintf(log, "stub trace %s\n", program);
    fclose(log);
    FILE *events = fopen(getenv("SABLE_OBSERVE"), "a");
    fprintf(events, "{\"stub\":1}\n");
    fclose(events);
    int n = try_connect("192.0.2.10", 8080, reply, sizeof reply - 1);
    reply[n > 0 ? n - 1 : 0] = 0;
    int outside = try_connect("198.51.100.1", 80, path, 1);  // TEST-NET-2。経路がないことだけを見る
    int before = !access("/rootfs/marker", F_OK);  // 書き込む前に見る
    int written = can_write("/rootfs/marker");
    printf("{\"uid\":%d,\"no_new_privs\":%d,\"size\":%lld,\"marker_before\":%d,\"marker_written\":%d,\"block_devices\":%d,"
           "\"root_write\":%d,\"mock\":\"%s\",\"outside\":%d,\"dev_entries\":%d,\"init_visible\":%d}",
           getuid(), prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), (long long)st.st_size, before,
           written, !access("/dev/vda", F_OK), can_write("/escape"), reply, outside >= 0, entries,
           !access("/proc/1/root/modules", F_OK));
    fflush(stdout);
    fprintf(stderr, "stub stderr");
    if (name && !strcmp(name, "\\F16.exe"))
        for (int i = 0; i < 4 && fork(); ++i) {}
    if (name && !strcmp(name, "\\F16.exe")) sleep(30);
    return 7;
}
