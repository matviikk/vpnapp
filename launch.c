// Запускает программу в группе happonly: файл ставится с setgid на эту группу.
//   launch --probe             0 = файрвол режет группу мимо туннеля, 1 = не режет,
//                              2 = проверить нечем (нет сети), 3 = отказ получают все, а не только группа
//   launch --exec cmd args...  выполнить команду в группе (для проверок)
//   launch --open exe args...  открыть приложение; только если проверка вернула 0
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
// Без этого запросы на микрофон и камеру мак припишет ярлыку, а не самому приложению.
int responsibility_spawnattrs_setdisclaim(posix_spawnattr_t *attrs, int disclaim);

enum { BLOCKED, OPEN, NOPATH, UNSURE };     // итог по одному интерфейсу
enum { PENDING, REFUSED, ANSWERED, DEAD };  // что стало с одним соединением

static gid_t group_gid, user_gid;

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

// Начинает соединение через ifname от имени группы gid на адрес из документации (RFC 5737 и 3849).
// TTL 1: пакет не уходит дальше первого роутера, провайдер проверку не видит.
static int begin(const char *ifname, int family, gid_t gid, int *fd) {
    unsigned idx = if_nametoindex(ifname);
    int one = 1, rc;
    if (!idx) return DEAD;
    if (setegid(gid) < 0) { perror("setegid"); exit(70); }  // группу сокет запоминает при создании
    int s = *fd = socket(family, SOCK_STREAM, 0);
    if (s < 0) { perror("socket"); exit(70); }
    fcntl(s, F_SETFL, O_NONBLOCK);
    if (family == AF_INET) {
        struct sockaddr_in to = {.sin_len = sizeof to, .sin_family = AF_INET, .sin_port = htons(443)};
        inet_pton(AF_INET, "192.0.2.1", &to.sin_addr);
        if (setsockopt(s, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof idx) < 0) { perror("IP_BOUND_IF"); exit(70); }
        setsockopt(s, IPPROTO_IP, IP_TTL, &one, sizeof one);
        rc = connect(s, (struct sockaddr *)&to, sizeof to);
    } else {
        struct sockaddr_in6 to = {.sin6_len = sizeof to, .sin6_family = AF_INET6, .sin6_port = htons(443)};
        inet_pton(AF_INET6, "2001:db8::1", &to.sin6_addr);
        if (setsockopt(s, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, sizeof idx) < 0) { perror("IPV6_BOUND_IF"); exit(70); }
        setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &one, sizeof one);
        rc = connect(s, (struct sockaddr *)&to, sizeof to);
    }
    if (rc == 0) return ANSWERED;
    if (errno == EINPROGRESS) return PENDING;
    return errno == ECONNREFUSED ? REFUSED : DEAD;  // DEAD: через этот интерфейс маршрута нет
}

static int settled(int fd) {
    int err = 0;
    socklen_t len = sizeof err;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
    return err == ECONNREFUSED ? REFUSED : ANSWERED;
}

// Два одинаковых соединения разом: обычное и от группы. Файрвол отказывает только группе.
// Если отказ получило и обычное, отказывает кто-то другой (сеть или чужой файрвол),
// и по этому адресу нашу блокировку не проверить.
static int test_path(const char *ifname, int family) {
    int fd[2] = {-1, -1};
    int usual = begin(ifname, family, user_gid, &fd[0]);
    int group = begin(ifname, family, group_gid, &fd[1]);
    struct pollfd p[2] = {{.fd = usual == PENDING ? fd[0] : -1, .events = POLLOUT},
                          {.fd = group == PENDING ? fd[1] : -1, .events = POLLOUT}};
    for (long end = now_ms() + 400, left; (usual == PENDING || group == PENDING) && (left = end - now_ms()) > 0;) {
        if (poll(p, 2, (int)left) <= 0) continue;
        if (p[0].revents) { usual = settled(fd[0]); p[0].fd = -1; }
        if (p[1].revents) { group = settled(fd[1]); p[1].fd = -1; }
    }
    if (fd[0] >= 0) close(fd[0]);
    if (fd[1] >= 0) close(fd[1]);
    if (usual == DEAD) return NOPATH;
    if (group != REFUSED) return OPEN;
    return usual == REFUSED ? UNSURE : BLOCKED;
}

// Есть ли через интерфейс выход в интернет: маршрут по умолчанию через шлюз. У сети виртуальных машин
// и раздачи интернета с мака (bridge100) маршрут по умолчанию бывает, но без шлюза: в интернет через
// неё не выйти, а проверка даёт там ложную тревогу. Соединению точка-точка (ppp) шлюз не нужен.
static int leads_out(const char *ifname, int family, unsigned ifflags) {
    static const char zero[sizeof(struct in6_addr)];
    unsigned idx = if_nametoindex(ifname);
    int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0}, rc, found = 0;
    size_t len;
    char *buf = NULL;
    do {  // между двумя вызовами таблица может вырасти, тогда ENOMEM и ещё раз
        if (sysctl(mib, 6, NULL, &len, NULL, 0) < 0) { perror("sysctl"); exit(70); }
        len += len / 4 + 1024;
        if (!(buf = reallocf(buf, len))) { perror("reallocf"); exit(70); }
        rc = sysctl(mib, 6, buf, &len, NULL, 0);
    } while (rc < 0 && errno == ENOMEM);
    if (rc < 0) { perror("sysctl"); exit(70); }
    for (char *p = buf; p < buf + len && !found; p += ((struct rt_msghdr *)p)->rtm_msglen) {
        struct rt_msghdr *r = (struct rt_msghdr *)p;
        if (r->rtm_index != idx || !(r->rtm_flags & RTF_UP) || (r->rtm_flags & RTF_HOST) || !(r->rtm_addrs & RTA_DST)) continue;
        if (!(r->rtm_flags & RTF_GATEWAY) && !(ifflags & IFF_POINTOPOINT)) continue;
        void *dst = r + 1;  // адрес назначения идёт сразу за заголовком; у маршрута по умолчанию он нулевой
        found = family == AF_INET6 ? !memcmp(&((struct sockaddr_in6 *)dst)->sin6_addr, zero, sizeof(struct in6_addr))
                                   : !memcmp(&((struct sockaddr_in *)dst)->sin_addr, zero, sizeof(struct in_addr));
    }
    free(buf);
    return found;
}

static int probe(void) {
    struct ifaddrs *list;
    if (getifaddrs(&list) < 0) { perror("getifaddrs"); exit(70); }
    int count[4] = {0};
    char done[2][IFNAMSIZ] = {"", ""};  // один интерфейс проверяем один раз на каждое семейство адресов
    for (struct ifaddrs *i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || !(i->ifa_flags & IFF_RUNNING) || (i->ifa_flags & IFF_LOOPBACK)) continue;
        if (!strncmp(i->ifa_name, "utun", 4)) continue;
        int family = i->ifa_addr->sa_family, v6 = family == AF_INET6;
        if (family != AF_INET && !v6) continue;
        // С адресом fe80:: в интернет не выйти, а в домашнюю сеть группе можно.
        if (v6 && IN6_IS_ADDR_LINKLOCAL(&((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr)) continue;
        if (!strncmp(done[v6], i->ifa_name, IFNAMSIZ)) continue;
        strlcpy(done[v6], i->ifa_name, IFNAMSIZ);
        if (!leads_out(i->ifa_name, family, i->ifa_flags)) continue;
        int r = test_path(i->ifa_name, family);
        count[r]++;
        if (r == OPEN) fprintf(stderr, "%s (%s): не блокируется\n", i->ifa_name, v6 ? "IPv6" : "IPv4");
        if (r == UNSURE) fprintf(stderr, "%s (%s): отказ получают все, а не только группа\n", i->ifa_name, v6 ? "IPv6" : "IPv4");
    }
    freeifaddrs(list);
    return count[OPEN] ? 1 : count[UNSURE] ? 3 : count[BLOCKED] ? 0 : 2;
}

int main(int argc, char **argv) {
    const char *cmd = argc >= 2 ? argv[1] : "";
    int only_probe = !strcmp(cmd, "--probe") && argc == 2;
    int exec = !strcmp(cmd, "--exec") && argc >= 3;
    int open = !strcmp(cmd, "--open") && argc >= 3;
    if (!only_probe && !exec && !open) {
        fprintf(stderr, "launch --probe | --exec cmd ... | --open exe ...\n");
        return 64;
    }
    group_gid = getegid();
    user_gid = getgid();
    int verdict = exec ? 0 : probe();
    // Сразу после пробуждения сети ещё нет: ждём её до 5 секунд, а не отказываем.
    for (int i = 0; open && verdict == 2 && i < 10; i++) {
        usleep(500000);
        verdict = probe();
    }
    if (setregid(group_gid, group_gid) < 0) { perror("setregid"); return 70; }
    if (only_probe || verdict) return verdict;
    if (exec) {
        execvp(argv[2], argv + 2);
        perror(argv[2]);
        return 127;
    }

    unsetenv("__CFBundleIdentifier");
    unsetenv("XPC_SERVICE_NAME");
    chdir("/");
    posix_spawnattr_t a;
    posix_spawn_file_actions_t f;
    posix_spawnattr_init(&a);
    posix_spawnattr_setflags(&a, POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT);
    responsibility_spawnattrs_setdisclaim(&a, 1);
    posix_spawn_file_actions_init(&f);
    posix_spawn_file_actions_addopen(&f, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&f, 1, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&f, 2, "/dev/null", O_WRONLY, 0);
    pid_t pid;
    int rc = posix_spawn(&pid, argv[2], &f, &a, argv + 2, environ);
    if (rc) { fprintf(stderr, "%s: %s\n", argv[2], strerror(rc)); return 127; }
    printf("%d\n", pid);
    return 0;
}
