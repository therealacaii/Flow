#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <systemd/sd-bus.h>
#include <time.h>
#include <unistd.h>
#include "watch.h"

#define SERVICE "org.flowvpn.Net1"
#define PATH_NET "/org/flowvpn/Net1"
#define TUN "flowtun0"
#define SIZE 32768
#ifdef FLOW_TEST
#define DIR "/run/flow-netd-test"
#else
#define DIR "/run/flow-netd"
#endif

static int has_owner(sd_bus *bus, const char *name) {
    sd_bus_message *reply = NULL;
    int alive;
    int rc = sd_bus_call_method(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
        "org.freedesktop.DBus", "NameHasOwner", NULL, &reply, "s", name);
    if (rc < 0 || sd_bus_message_read(reply, "b", &alive) <= 0) alive = -1;
    sd_bus_message_unref(reply);
    return alive;
}

// Single-threaded dispatcher. Only literal programs and validated argv; no
// shell, inherited environment, or child diagnostics in the system journal.
static char out[SIZE];
static bool copy_text(char *dst, size_t capacity, const char *src) {
    size_t n = strnlen(src, capacity);
    if (n >= capacity) return false;
    memcpy(dst, src, n + 1);
    return true;
}

static bool run_watched(unsigned seconds, const char *input, char *const argv[], sd_bus_message *caller) {
    int p[2];
    out[0] = 0;
    if (pipe2(p, O_CLOEXEC)) return false;
    if ((input && write(p[1], input, strlen(input)) != (ssize_t)strlen(input))) {
        close(p[0]); close(p[1]); return false;
    }
    close(p[1]);
    int q[2];
    if (pipe2(q, O_CLOEXEC)) { close(p[0]); return false; }
    pid_t parent = getpid(), pid = fork();
    if (!pid) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent ||
            dup2(p[0], 0) < 0 || dup2(q[1], 1) < 0 ||
            dup2(open("/dev/null", O_WRONLY | O_CLOEXEC), 2) < 0 ||
            close_range(3, UINT_MAX, 0)) _exit(126);
        execve(argv[0], argv, (char *const[]){NULL});
        _exit(127);
    }
    close(p[0]); close(q[1]);
    if (pid < 0) { close(q[0]); return false; }
    size_t n = 0;
    int status;
    int64_t next_check = 0, deadline = 0;
    if (!fcntl(q[0], F_SETFL, O_NONBLOCK)) {
        for (unsigned i = 0; i < seconds * 200; i++) {
            // Invalidate even while a polkit prompt or network tool is open.
            check_watch();
            if (caller) {
                struct timespec ts;
                if (clock_gettime(CLOCK_MONOTONIC, &ts)) break;
                int64_t now = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
                if (!deadline) deadline = now + seconds * 1000;
                if (now >= deadline) break;
                if (now >= next_check) {
                    if (has_owner(sd_bus_message_get_bus(caller), sd_bus_message_get_sender(caller)) != 1)
                        break;
                    next_check = now + 100;
                }
            }
            ssize_t r = read(q[0], out+n, SIZE-1-n);
            if (r > 0) {
                n += r;
                if (n == SIZE-1) break;
                continue;
            }
            if (r < 0 && errno != EAGAIN && errno != EINTR) break;
            if (!r && waitpid(pid, &status, WNOHANG) == pid) {
                close(q[0]); out[n] = 0;
                return WIFEXITED(status) && WEXITSTATUS(status) == 0 && !memchr(out, 0, n);
            }
            usleep(5000);
        }
    }
    close(q[0]);
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    return false;
}
static bool run(unsigned seconds, const char *input, char *const argv[]) {
    return run_watched(seconds, input, argv, NULL);
}
#define CMD(...) run(3, NULL, (char *const[]){__VA_ARGS__, NULL})

enum phase { PREPARE, BLOCKED, EXTENDING, READY, RELEASING, REMOVING };
#define RULE_COUNT 5
struct record {
    uint32_t version;
    uid_t uid;
    uint64_t session;
    uint32_t mark;
    sd_id128_t bus;
    char name[256], ip[INET6_ADDRSTRLEN], port[6], hex[11], marker[32];
    int family;
    enum phase phase;
    unsigned index, pending;
    char rules[RULE_COUNT][512];
    char firewall[4096];
};
static struct record s;
static int tun = -1;
static int dir;

static bool updating(void) {
    struct stat st;
    return !lstat("/run/flow-package", &st) || errno != ENOENT;
}

#ifdef FLOW_TEST
static void crash_at(const char *point);
#else
#define crash_at(point) ((void)0)
#define fail_alias() false
#endif

static bool same_file(const char *path, const struct stat *st) {
    struct stat now;
    return !fstatat(dir, path, &now, AT_SYMLINK_NOFOLLOW) &&
        now.st_ino == st->st_ino && now.st_dev == st->st_dev && now.st_nlink == 1;
}

static bool save(void) {
    int fd = open("next", O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY|O_CLOEXEC, 0600);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st)) { close(fd); return false; }
    bool ok = write(fd, &s, sizeof s) == sizeof s && !fsync(fd);
    if (close(fd)) ok = false;
    if (ok && s.phase == PREPARE) crash_at("crash-next");
    if (!same_file("next", &st)) return false;
    if (!ok || rename("next", "session")) {
        unlink("next"); // Only the inode created by this call.
        return false;
    }
    // After rename the disk copy is authoritative, even on an I/O error.
    if (fsync(dir)) _exit(1);
    return true;
}

static bool endpoint(const char *, uint16_t, int, struct record *);

static bool read_record(const char *path, struct record *result, struct stat *identity) {
    int fd = open(path, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd < 0) return errno == ENOENT;
    struct record s;
    struct stat st;
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && !st.st_uid && st.st_nlink == 1 &&
        (st.st_mode & 07777) == 0600 &&
        st.st_size == sizeof s && read(fd, &s, sizeof s) == sizeof s &&
        (s.version == 2 || s.version == 3) && s.uid && s.session && s.mark && s.pending <= RULE_COUNT &&
        s.phase <= REMOVING && s.marker[0] && s.name[0] == ':' &&
        !s.marker[sizeof s.marker-1] && !s.name[sizeof s.name-1] &&
        !s.ip[sizeof s.ip-1] && !s.hex[sizeof s.hex-1] && !s.port[sizeof s.port-1] &&
        !s.firewall[sizeof s.firewall-1] && (s.family == 4 || s.family == 6);
    for (int i = 0; i < RULE_COUNT; i++) ok = ok && !s.rules[i][sizeof s.rules[i]-1];
    close(fd);
    if (!ok) return false;
    struct record check = {0};
    snprintf(check.hex, sizeof check.hex, "0x%x", s.mark);
    ok = !strcmp(check.hex, s.hex) && sd_bus_service_name_is_valid(s.name) > 0 &&
        !strncmp(s.marker, "flow_", 5) && strlen(s.marker) == 21 &&
        strspn(s.marker + 5, "0123456789abcdef") == 16 &&
        endpoint(s.ip, (uint16_t)atoi(s.port), 0, &check) && check.family == s.family &&
        !strcmp(s.ip, check.ip) && !strcmp(s.port, check.port);
    if (ok) { *result = s; *identity = st; }
    return ok;
}

#ifdef FLOW_TEST
#include "tests/stubs.h"
#else
static bool authorize(sd_bus_message *caller, bool acquire, uid_t uid) {
    (void)uid;
    return run_watched(60, NULL, (char *const[]){
        "/usr/bin/pkcheck", "--action-id",
        acquire ? "org.flowvpn.net1.acquire" : "org.flowvpn.net1.release",
        "--system-bus-name", (char *)sd_bus_message_get_sender(caller),
        "--allow-user-interaction", NULL}, caller);
}

#define STUB_PATH "/run/systemd/resolve/stub-resolv.conf"
static bool trusted_config(const struct stat *st) {
    if (!S_ISREG(st->st_mode) || (st->st_mode & 022)) return false;
    if (st->st_uid == 0) return true;
    // resolved can own its generated file. Require that exact inode and
    // the owner of the service's protected runtime directory.
    struct stat runtime, stub;
    return !lstat("/run/systemd/resolve", &runtime) && S_ISDIR(runtime.st_mode) &&
        !(runtime.st_mode & 022) && runtime.st_uid == st->st_uid &&
        !lstat(STUB_PATH, &stub) && S_ISREG(stub.st_mode) &&
        stub.st_dev == st->st_dev && stub.st_ino == st->st_ino;
}

// A static stub-only resolv.conf is also valid (e.g. an immutable mount).
// Refuse any additional nameserver or unknown directive. Never rewrite it.
static bool uses_stub(void) {
    int fd = open("/etc/resolv.conf", O_CLOEXEC | O_RDONLY | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st;
    char config[8193];
    bool safe = !fstat(fd, &st) && trusted_config(&st) &&
                st.st_size > 0 && st.st_size < (off_t)sizeof config;
    ssize_t n = safe ? read(fd, config, sizeof config) : -1;
    close(fd);
    if (n <= 0 || n >= (ssize_t)sizeof config || n != st.st_size || memchr(config, 0, n)) return false;
    config[n] = 0;
    bool found = false;
    char *next = NULL;
    for (char *line = strtok_r(config, "\n", &next); line; line = strtok_r(NULL, "\n", &next)) {
        line[strcspn(line, "#;")] = 0;
        char key[32], value[64], extra;
        int fields = sscanf(line, "%31s %63s %c", key, value, &extra);
        if (fields < 1) continue;
        if (!strcmp(key, "nameserver")) {
            struct in_addr address;
            if (fields != 2) return false;
            // inet_pton requires four decimal octets and consumes the entire
            // token. Only the local systemd-resolved stub is supported.
            if (inet_pton(AF_INET, value, &address) != 1) return false;
            if (address.s_addr != htonl(0x7f000035u)) return false; // 127.0.0.53
            found = true;
        } else if (strcmp(key, "options") && strcmp(key, "search") && strcmp(key, "domain")) return false;
    }
    return found;
}

static bool resolver(void) {
    return uses_stub() && access(STUB_PATH, R_OK) == 0 &&
        CMD("/usr/bin/resolvectl", "status");
}
#define RES(...) CMD("/usr/bin/resolvectl", __VA_ARGS__)
static bool dns_ok(char *index) {
    char expect[128];
    if (!uses_stub()) return false;
    snprintf(expect, sizeof expect, "Link %u (" TUN "): 172.30.254.2\n", s.index);
    if (!RES("dns", index) || strcmp(out, expect)) return false;
    snprintf(expect, sizeof expect, "Link %u (" TUN "): ~.\n", s.index);
    return RES("domain", index) && !strcmp(out, expect);
}
static bool dns_set(char *index) {
    return RES("dns", index, "172.30.254.2") && RES("domain", index, "~.") && dns_ok(index);
}
static bool dns_revert(char *index) {
    return RES("revert", index) && RES("dns", index) && !strstr(out, "172.30.254.2") &&
        RES("domain", index) && !strstr(out, "~.");
}
#endif
static bool endpoint(const char *text, uint16_t port, int udp, struct record *r) {
    struct in_addr a;
    struct in6_addr b;
    if (udp || !port || port == 53 || port == 853 || strlen(text) >= sizeof r->ip) return false;
    if (inet_pton(AF_INET, text, &a) == 1) {
        uint32_t x = ntohl(a.s_addr);
        if (!(x >> 24) || x >> 24 == 127 || x >> 28 >= 14 ||
            x >> 16 == 0xa9fe || (x & ~3u) == 0xac1efe00) return false;
        r->family = 4;
        inet_ntop(AF_INET, &a, r->ip, sizeof r->ip);
    } else if (inet_pton(AF_INET6, text, &b) == 1 && (b.s6_addr[0] & 0xe0) == 0x20) {
        r->family = 6;
        inet_ntop(AF_INET6, &b, r->ip, sizeof r->ip);
    } else return false;
    snprintf(r->port, sizeof r->port, "%u", port);
    return true;
}

static bool same_sender(sd_bus *bus, const char *name, uid_t uid) {
    sd_bus_creds *creds = NULL;
    uid_t actual;
    int rc = sd_bus_get_name_creds(bus, name, SD_BUS_CREDS_EUID, &creds);
    bool ok = rc >= 0 && sd_bus_creds_get_euid(creds, &actual) >= 0 && uid == actual;
    sd_bus_creds_unref(creds);
    return ok;
}

static bool live(sd_bus_message *m) {
    return same_sender(sd_bus_message_get_bus(m), sd_bus_message_get_sender(m), s.uid);
}

#include "network.h"

static bool load(void) {
    struct record next = {0};
    struct stat st;
    if (!read_record("session", &s, &st) || !read_record("next", &next, &st)) return false;
    if (!next.uid) return true;
    // The committed record is authoritative. Only discard a complete,
    // identifiable draft while holding the private directory's lock.
    if (s.uid) {
        if (next.session != s.session || next.uid != s.uid || next.mark != s.mark ||
            strcmp(next.marker, s.marker) || strcmp(next.name, s.name) ||
            !sd_id128_equal(next.bus, s.bus) || strcmp(next.ip, s.ip) ||
            strcmp(next.port, s.port)) return false;
    } else {
        if (next.phase != PREPARE || next.index || next.pending || next.firewall[0] ||
            !network_clear() || !no_table()) return false;
        for (int i = 0; i < RULE_COUNT; i++) if (next.rules[i][0]) return false;
    }
    return same_file("next", &st) && !unlink("next") && !fsync(dir);
}

static bool transport_budget(void) {
    static int64_t last, credit;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return false;
    int64_t ms = (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
    // Burst of 16, refill one request per 25 ms. Charge failed attempts too.
    credit = !last || ms-last >= 400 ? 400 : credit + ms-last;
    if (credit > 400) credit = 400;
    last = ms;
    if (credit < 25) return false;
    credit -= 25;
    return true;
}

static int transport(sd_bus_message *m) {
    if (s.version != 3 || (s.family != 4 && s.family != 6)) return -EAFNOSUPPORT;
    if (!transport_budget()) return -EAGAIN;
    if (sd_bus_can_send(sd_bus_message_get_bus(m), 'h') <= 0 ||
        !ours() || !transport_route() || !guard_ok() || !live(m)) return -EACCES;
    union { struct sockaddr_in v4; struct sockaddr_in6 v6; } dst = {0};
    int af = s.family == 4 ? AF_INET : AF_INET6;
    socklen_t size;
    if (af == AF_INET) {
        dst.v4.sin_family = AF_INET;
        dst.v4.sin_port = htons((uint16_t)atoi(s.port));
        if (inet_pton(af, s.ip, &dst.v4.sin_addr) != 1) return -EINVAL;
        size = sizeof dst.v4;
    } else {
        dst.v6.sin6_family = AF_INET6;
        dst.v6.sin6_port = htons((uint16_t)atoi(s.port));
        if (inet_pton(af, s.ip, &dst.v6.sin6_addr) != 1) return -EINVAL;
        size = sizeof dst.v6;
    }
    int fd = socket(af, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0) return -errno;
    int rc;
    if (setsockopt(fd, SOL_SOCKET, SO_MARK, &s.mark, sizeof s.mark) ||
        (connect(fd, (struct sockaddr *)&dst, size) && errno != EINPROGRESS))
        rc = -errno;
    else rc = sd_bus_reply_method_return(m, "h", fd);
    close(fd);
    return rc;
}

static int method(sd_bus_message *m, void *userdata, sd_bus_error *error) {
    (void)userdata;
    sd_bus *bus = sd_bus_message_get_bus(m);
    const char *sender = sd_bus_message_get_sender(m);
    uid_t uid;
    sd_id128_t id;
    sd_bus_creds *creds = NULL;
    int rc = sd_bus_query_sender_creds(m, SD_BUS_CREDS_EUID, &creds);
    bool valid = rc >= 0 && sd_bus_creds_get_euid(creds, &uid) >= 0 && uid &&
        uid != (uid_t)-1 && sender && sender[0] == ':' && strlen(sender) < sizeof s.name &&
        sd_bus_get_bus_id(bus, &id) >= 0;
    sd_bus_creds_unref(creds);
    if (!valid) return -EACCES;

    bool check = sd_bus_message_is_method_call(m, SERVICE, "Check");
    bool watched = sd_bus_message_is_method_call(m, SERVICE, "AcquireWatched");
    bool acquire = watched || sd_bus_message_is_method_call(m, SERVICE, "Acquire");
    bool get = sd_bus_message_is_method_call(m, SERVICE, "GetSession");
    bool open_tcp = sd_bus_message_is_method_call(m, SERVICE, "OpenTransport");
    bool watch = sd_bus_message_is_method_call(m, SERVICE, "WatchGuard");
    if (!check && !get && !open_tcp && !watch && !acquire && !sd_bus_message_is_method_call(m, SERVICE, "Release"))
        return -EINVAL;
    bool same_bus = sd_id128_equal(id, s.bus);
    bool owner = s.uid == uid && same_bus && !strcmp(sender, s.name);
    bool busy = s.uid && s.uid != uid;
    if (s.uid && !busy && same_bus && !owner) busy = has_owner(bus, s.name) != 0;
    if (get) return sd_bus_reply_method_return(m, "t", busy ? (uint64_t)0 : s.session);
    if (check) return sd_bus_reply_method_return(m, "s", busy ? "busy" : state(owner));
    if (busy || (acquire && (s.uid || updating()))) return -EBUSY;
    if (sd_bus_message_get_expect_reply(m) <= 0) return -EINVAL;
    struct record next = {.version=3, .uid=uid, .bus=id};
    if (acquire) {
#ifdef FLOW_TEST
        if (watched && !access("old-methods", F_OK)) return -EOPNOTSUPP;
#endif
        const char *ip;
        int udp;
        uint16_t port;
        if (sd_bus_message_read(m, "sqbt", &ip, &port, &udp, &next.session) <= 0 || !next.session ||
            !endpoint(ip, port, udp, &next) || sd_bus_can_send(bus, 'h') <= 0) return -EINVAL;
    } else {
        uint64_t session;
        if (sd_bus_message_read(m, "t", &session) <= 0 || !session) return -EINVAL;
        if (!s.uid || s.session != session) return -ESTALE;
        if (open_tcp) return owner && s.phase == READY ? transport(m) : -EACCES;
        if (watch) {
            // Only the owner or a same-UID recovery client after owner loss.
            // Subscribe before checking the actual table. Never trust a journal
            // entry, or issue a live descriptor for an already stale observation.
            if (sd_bus_can_send(bus, 'h') <= 0 || !arm_watch()) return -EIO;
#ifdef FLOW_TEST
            if (!test_watch_reply(m)) return -ECANCELED;
#endif
            if (!guard_ok() || !live(m)) {
                retire_watch();
                return -ESTALE;
            }
            check_watch();
            if (listener < 0) return -ESTALE;
            return sd_bus_reply_method_return(m, "h", signal_pipe[0]);
        }
    }
    if (!authorize(m, acquire, uid) || !same_sender(bus, sender, uid)) return -EACCES;
    if (acquire) {
        uint64_t random;
        if (getrandom(&random, sizeof random, 0) != sizeof random ||
            getrandom(&next.mark, sizeof next.mark, 0) != sizeof next.mark || !next.mark) return -EIO;
        if (!copy_text(next.name, sizeof next.name, sender)) return -EACCES;
        snprintf(next.marker, sizeof next.marker, "flow_%016llx", (unsigned long long)random);
        snprintf(next.hex, sizeof next.hex, "0x%x", next.mark);
        if (updating() || !preflight(&next)) return -EBUSY;
        if (!same_sender(bus, sender, uid)) return -EACCES;
        s = next;
        if (!save()) { memset(&s, 0, sizeof s); return -EIO; }
        if (setup(m) && live(m))
            return sd_bus_reply_method_return(m, "h", tun);
    } else if (release(m)) return sd_bus_reply_method_return(m, "");
    return sd_bus_error_set_const(error, SERVICE ".Incomplete",
        "Network state unconfirmed. Check status and explicitly release the session.");
}

static const sd_bus_vtable api[] = {
    SD_BUS_VTABLE_START(0),
    SD_BUS_METHOD("Acquire", "sqbt", "h", method, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("AcquireWatched", "sqbt", "h", method, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("OpenTransport", "t", "h", method, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("WatchGuard", "t", "h", method, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("GetSession", "", "t", method, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("Check", "", "s", method, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("Release", "t", "", method, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_VTABLE_END
};

int main(void) {
    if (close_range(3, UINT_MAX, 0)) return 1;
    umask(0077);
    if (geteuid() || clearenv() || (mkdir(DIR, 0700) && errno != EEXIST)) return 1;
    iptool = access("/usr/sbin/ip", X_OK) == 0 ? "/usr/sbin/ip" : "/usr/bin/ip";
    dir = open(DIR, O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;
    if (dir < 0 || fstat(dir, &st) || st.st_uid || (st.st_mode & 077) ||
        flock(dir, LOCK_EX|LOCK_NB) || fchdir(dir) || !load() || (!s.uid && updating())) return 1;
    sd_bus *bus = NULL;
    if (sd_bus_open_system(&bus) < 0 ||
        sd_bus_add_object_vtable(bus, NULL, PATH_NET, SERVICE, api, NULL) < 0 ||
        sd_bus_request_name(bus, SERVICE, 0) < 0 ||
        sd_bus_set_method_call_timeout(bus, 100000) < 0) return 1;
    for (;;) {
        check_watch();
        int rc = sd_bus_process(bus, NULL);
        if (rc < 0 || (!rc && wait_for_activity(bus) < 0)) return 1;
    }
}
