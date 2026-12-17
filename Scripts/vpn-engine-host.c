// FlowVPNHost receives one framed configuration and supervises the VPN core.
// Ordinary sessions end on EOF. Strict sessions require an explicit release.
#include <CommonCrypto/CommonDigest.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <stdio.h>
#include <sys/file.h>
#include <uuid/uuid.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <poll.h>
#include <spawn.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopping = 0;
static void handle_stop(int sig) { (void)sig; stopping = 1; }
static int worker_lifeline[2] = {-1, -1};
static int worker_presence = -1;
static int ordinary_worker_lock = -1;

static sigset_t stop_signals(void) {
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGINT);
    return signals;
}

static bool install_stop_handler(void) {
    struct sigaction action = {.sa_handler = handle_stop};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) != 0 || sigaction(SIGINT, &action, NULL) != 0) return false;
    // Authorization Services may exec the privileged shell with both signals
    // blocked. Handler installation alone does not change the inherited mask.
    sigset_t signals = stop_signals();
    return sigprocmask(SIG_UNBLOCK, &signals, NULL) == 0;
}

static void close_worker_lifeline(void) {
    if (worker_lifeline[1] >= 0) {
        close(worker_lifeline[1]);
        worker_lifeline[1] = -1;
    }
}

static bool read_all(int fd, void *target, size_t count) {
    unsigned char *p = target;
    while (count && !stopping) {
        ssize_t n = read(fd, p, count);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        count -= (size_t)n;
    }
    return count == 0;
}

static struct sockaddr_in local_address(uint16_t port) {
    struct sockaddr_in addr = {0};
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return addr;
}

// This must be the child's own IPv4 loopback listening socket. A successful
// connect alone could be a different service already listening on this port.
static bool owns_listener(pid_t pid, uint16_t port) {
    struct proc_fdinfo initial[256], *fds = initial;
    int capacity = (int)sizeof(initial);
    bool found = false;
    for (;;) {
        int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, capacity);
        for (int i = 0; i < bytes / (int)sizeof(fds[0]); ++i) {
            if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo info;
            if (proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info)) != sizeof(info)) continue;
            if (info.psi.soi_family != AF_INET || info.psi.soi_kind != SOCKINFO_TCP) continue;
            const struct tcp_sockinfo *tcp = &info.psi.soi_proto.pri_tcp;
            if (tcp->tcpsi_state == TSI_S_LISTEN && tcp->tcpsi_ini.insi_lport == htons(port) &&
                tcp->tcpsi_ini.insi_laddr.ina_46.i46a_addr4.s_addr == htonl(INADDR_LOOPBACK)) {
                found = true;
                break;
            }
        }
        if (found || bytes < capacity || capacity >= (int)(65536 * sizeof(*fds))) break;
        capacity *= 2;
        if (fds != initial) free(fds);
        fds = malloc((size_t)capacity);
        if (!fds) break;
    }
    if (fds != initial) free(fds);
    return found;
}

static bool socks_ready(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct sockaddr_in addr = local_address(port);
    struct timeval limit = {.tv_sec = 0, .tv_usec = 250000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    const unsigned char greeting[] = {5, 1, 0};
    unsigned char reply[2];
    bool ok = connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
              write(fd, greeting, sizeof(greeting)) == sizeof(greeting) &&
              read_all(fd, reply, sizeof(reply)) && reply[0] == 5 && reply[1] == 0;
    close(fd);
    return ok;
}

// Keep checking the GUI control pipe even while feeding a large configuration.
static bool control_closed(void) {
    unsigned char byte;
    ssize_t count = recv(STDIN_FILENO, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    return count == 0 || (count < 0 && errno != EAGAIN && errno != EINTR);
}

static bool send_config(int fd, const unsigned char *p, size_t n, bool guarded) {
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) return false;
    struct pollfd fds[] = {{STDIN_FILENO, POLLIN, 0}, {fd, POLLOUT, 0}};
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 10000000000ULL;
    while (n && !stopping) {
        int result = poll(fds + (guarded ? 1 : 0), guarded ? 1 : 2, guarded ? 100 : 10000);
        if (result < 0 && errno == EINTR) continue;
        if (guarded && (control_closed() || clock_gettime_nsec_np(CLOCK_UPTIME_RAW) >= deadline)) return false;
        if (guarded && result == 0) continue;
        if (result <= 0 || fds[0].revents || !(fds[1].revents & POLLOUT)) return false;
        ssize_t written = write(fd, p, n);
        if (written < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (written <= 0) return false;
        p += written;
        n -= (size_t)written;
    }
    return n == 0;
}

static bool child_exited(pid_t pid) {
    pid_t state;
    do { state = waitpid(pid, NULL, WNOHANG); } while (state < 0 && errno == EINTR);
    return state != 0;
}

static void reap_with_grace(pid_t pid, int attempts) {
    if (pid <= 0 || child_exited(pid)) return;
    kill(pid, SIGTERM);
    for (int i = 0; i < attempts; ++i) {
        if (child_exited(pid)) return;
        usleep(20000);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
}

static void reap(pid_t pid) { reap_with_grace(pid, 250); }

static void exec_core(const char *core, bool xray, int input[2], int broker, int retained_tun, bool staged) {
    signal(SIGPIPE, SIG_DFL);
    int channel = broker >= 0 ? fcntl(broker, F_DUPFD_CLOEXEC, 5) : -1;
    int tun = retained_tun >= 0 ? fcntl(retained_tun, F_DUPFD_CLOEXEC, 5) : -1;
    if ((broker >= 0 && channel < 0) || (retained_tun >= 0 && tun < 0)) _exit(126);
    int nullfd = open("/dev/null", O_WRONLY);
    if (nullfd < 0 || dup2(input[0], STDIN_FILENO) < 0 ||
        dup2(nullfd, STDOUT_FILENO) < 0 || dup2(nullfd, STDERR_FILENO) < 0) _exit(126);
    close(nullfd); close(input[0]); close(input[1]);
    if (staged && setenv("POTOK_TUN_STAGED", "1", 1) != 0) _exit(126);
    if (channel >= 0 && (dup2(channel, 3) < 0 || setenv("POTOK_TUN_GUARD_FD", "3", 1) != 0)) _exit(126);
    if (tun >= 0 && (dup2(tun, 4) < 0 || setenv("POTOK_TUN_INHERITED_FD", "4", 1) != 0)) _exit(126);
    execl(core, core, "run", "-c", xray ? "stdin:" : "stdin", (char *)NULL);
    _exit(127);
}

// Each strict core has a root reaper that can wait for it after the main
// supervisor is killed. EOF on the inherited lifeline cannot be forged by
// another process and avoids signaling a PID that may have been reused.
static void supervise_core_lifetime(const char *core, bool xray, int input[2], int broker,
                                    int retained_tun, bool staged) {
    close(worker_lifeline[1]);
    // The backup ignores process signals while retaining protection. Its
    // child reapers must still honor a normal explicit shutdown or restart.
    stopping = 0;
    if (!install_stop_handler()) _exit(126);
    if (stopping) _exit(0);
    pid_t core_pid = fork();
    if (core_pid == 0) exec_core(core, xray, input, broker, retained_tun, staged);
    if (dup2(worker_lifeline[0], STDIN_FILENO) < 0) _exit(126);
    if (worker_presence >= 0 && dup2(worker_presence, 3) < 0) _exit(126);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
    int maximum = getdtablesize();
    for (int fd = worker_presence >= 0 ? 4 : 3; fd < maximum; ++fd) {
        if (fd != ordinary_worker_lock) close(fd);
    }
    if (core_pid < 0) _exit(126);
    struct pollfd parent = {STDIN_FILENO, POLLIN, 0};
    while (!stopping && !child_exited(core_pid)) {
        int event = poll(&parent, 1, 100);
        if (event > 0 || (event < 0 && errno != EINTR)) break;
    }
    reap_with_grace(core_pid, ordinary_worker_lock >= 0 ? 200 : 50);
    _exit(0);
}

static pid_t fork_core_reaper(void) {
    sigset_t signals = stop_signals(), previous_mask;
    if (sigprocmask(SIG_BLOCK, &signals, &previous_mask) != 0) return -1;
    // The standby may ignore these signals. Set a real disposition while
    // blocked so a stop sent immediately after fork is queued for the reaper.
    struct sigaction action = {.sa_handler = handle_stop}, previous_term, previous_int;
    sigemptyset(&action.sa_mask);
    bool term = sigaction(SIGTERM, &action, &previous_term) == 0;
    bool interrupt = term && sigaction(SIGINT, &action, &previous_int) == 0;
    pid_t pid = interrupt ? fork() : -1;
    if (pid != 0) {
        if (interrupt) sigaction(SIGINT, &previous_int, NULL);
        if (term) sigaction(SIGTERM, &previous_term, NULL);
        sigprocmask(SIG_SETMASK, &previous_mask, NULL);
    }
    return pid;
}

static pid_t launch_core_with_guard(const char *core, const unsigned char *json, size_t size, bool xray,
                                   int broker, int retained_tun, bool staged) {
    int input[2];
    if (pipe(input) < 0) return -1;
    bool reaper = worker_lifeline[0] >= 0;
    pid_t child = reaper ? fork_core_reaper() : fork();
    if (child == 0) {
        if (reaper) supervise_core_lifetime(core, xray, input, broker, retained_tun, staged);
        exec_core(core, xray, input, broker, retained_tun, staged);
    }
    close(input[0]);
    bool sent = child > 0 && send_config(input[1], json, size, broker >= 0);
    close(input[1]);
    if (sent) return child;
    reap(child);
    return -1;
}

static pid_t launch_core(const char *core, const unsigned char *json, size_t size, bool xray) {
    return launch_core_with_guard(core, json, size, xray, -1, -1, false);
}

enum guard_status {
    GUARD_ARMED = 0x80, GUARD_PAUSED = 0x81, GUARD_READY = 0x82, GUARD_POLICY_COMMITTED = 0x83,
    GUARD_HOST_LOST = 0x84, GUARD_BACKUP_LOST = 0x85
};

static void publish_guard_status(enum guard_status status) {
    unsigned char byte = status;
    (void)send(STDIN_FILENO, &byte, 1, MSG_DONTWAIT);
}

// The broker is private to this child. Check that the descriptor given to the
// host really names a utun socket before making it the session's route owner.
static int receive_guard_message(int broker, int *descriptor) {
    unsigned char byte;
    struct iovec bytes = {.iov_base = &byte, .iov_len = 1};
    union {
        struct cmsghdr alignment;
        unsigned char bytes[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct msghdr msg = {.msg_iov = &bytes, .msg_iovlen = 1,
                         .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    *descriptor = -1;
    ssize_t count = recvmsg(broker, &msg, MSG_DONTWAIT);
    if (count != 1) return -1;
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    if (header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
        header->cmsg_len == CMSG_LEN(sizeof(int))) memcpy(descriptor, CMSG_DATA(header), sizeof(int));
    if ((byte == 'R' || byte == 'S') && *descriptor < 0 && !(msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) return byte;
    if (byte == 'T' && *descriptor >= 0 && !(msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) {
        char name[IFNAMSIZ] = {0};
        socklen_t length = sizeof(name);
        if (fcntl(*descriptor, F_SETFD, FD_CLOEXEC) == 0 &&
            getsockopt(*descriptor, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &length) == 0 &&
            length > 4 && memcmp(name, "utun", 4) == 0) return byte;
    }
    if (*descriptor >= 0) close(*descriptor);
    *descriptor = -1;
    return -1;
}

static pid_t launch_guarded_router(const char *core, const unsigned char *json, size_t size,
                                   int retained_tun, int *broker, bool staged) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) != 0) return -1;
    pid_t router = -1;
    if (fcntl(pair[0], F_SETFD, FD_CLOEXEC) == 0 && fcntl(pair[1], F_SETFD, FD_CLOEXEC) == 0)
        router = launch_core_with_guard(core, json, size, false, pair[1], retained_tun, staged);
    close(pair[1]);
    if (router <= 0) close(pair[0]);
    else *broker = pair[0];
    return router;
}

static void drop_waiting_packets(int tun) {
    // In-flight packets belong to the discarded network stack. A replacement
    // must classify fresh traffic, with a live endpoint and new protocol state.
    unsigned char packet[4096];
    for (int i = 0; i < 4096; ++i) {
        if (recv(tun, packet, sizeof(packet), MSG_DONTWAIT) <= 0) break;
    }
}

static int ordinary_stop(bool *preserve_cache) {
    // Older clients close the channel to stop. P is a one-shot request from
    // the owning client to carry the DNS mapping into its next configuration.
    if (preserve_cache) {
        unsigned char command[2];
        ssize_t count;
        do { count = recv(STDIN_FILENO, command, sizeof(command), MSG_DONTWAIT); } while (count < 0 && errno == EINTR);
        if (count == 1 && command[0] == 'P') *preserve_cache = true;
    }
    return 0;
}

static int supervise_scoped(pid_t router, const char *core, CFDataRef relay_config, bool *preserve_cache) {
    struct pollfd control = {STDIN_FILENO, POLLIN, 0};
    pid_t relay = -1;
    uint64_t next_attempt = 0;
    int result = 0;
    while (!stopping) {
        int event = poll(&control, 1, 200);
        if (event > 0) { result = ordinary_stop(preserve_cache); break; }
        if (event < 0) {
            if (errno == EINTR) continue;
            result = 21;
            break;
        }
        if (child_exited(router)) { result = 21; break; }
        if (relay > 0 && child_exited(relay)) relay = -1;
        uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        if (relay < 0 && now >= next_attempt) {
            next_attempt = now + 2000000000ULL;
            relay = launch_core(core, CFDataGetBytePtr(relay_config), (size_t)CFDataGetLength(relay_config), false);
        }
    }
    close_worker_lifeline();
    reap(relay);
    return result;
}

static int supervise(pid_t pid, uint16_t port, bool xray, bool *preserve_cache) {
    int kq = kqueue();
    if (kq < 0) return 21;
    struct kevent watch[2];
    EV_SET(&watch[0], STDIN_FILENO, EVFILT_READ, EV_ADD, 0, 0, NULL);
    EV_SET(&watch[1], pid, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
    if (kevent(kq, watch, 2, NULL, 0, NULL) < 0) { close(kq); return 21; }

    bool ready = port == 0;
    int result = 21;
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 10000000000ULL;
    struct timespec tick = {.tv_sec = 0, .tv_nsec = 50000000};
    while (!stopping) {
        if (!ready && owns_listener(pid, port) && (xray || socks_ready(port))) {
            if (write(STDOUT_FILENO, "READY\n", 6) != 6) { result = 0; break; }
            ready = true;
        }
        if (!ready && clock_gettime_nsec_np(CLOCK_UPTIME_RAW) >= deadline) break;
        struct kevent event;
        int n = kevent(kq, NULL, 0, &event, 1, ready ? NULL : &tick);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (n == 1) {
            if (event.filter == EVFILT_READ) result = ordinary_stop(preserve_cache);
            break;
        }
    }
    close(kq);
    return stopping ? 0 : result;
}

// The app's listener is private to its UID. The hash binds the exact
// configuration to this single administrator-authorized launch.
static int connect_tunnel(const char *path, const char *user, const char *digest) {
    if (geteuid() != 0 || path[0] != '/' || strlen(digest) != CC_SHA256_DIGEST_LENGTH * 2) return 20;
    char *end;
    errno = 0;
    unsigned long uid = strtoul(user, &end, 10);
    if (errno || *end || !uid || uid != (uid_t)uid) return 20;

    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t length = strlen(path);
    if (length >= sizeof(addr.sun_path)) return 20;
    memcpy(addr.sun_path, path, length + 1);
    addr.sun_len = sizeof(addr);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 21;
    uid_t peer;
    gid_t group;
    struct timeval timeout = {.tv_sec = 15};
    bool connected = connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
                     getpeereid(fd, &peer, &group) == 0 && peer == (uid_t)uid &&
                     setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                     dup2(fd, STDIN_FILENO) >= 0;
    close(fd);
    return connected ? 0 : 21;
}

static bool matches_digest(const unsigned char *config, uint32_t length, const char *expected) {
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    const char hex[] = "0123456789abcdef";
    if (!CC_SHA256(config, length, hash)) return false;
    for (size_t i = 0; i < sizeof(hash); ++i) {
        if (expected[2 * i] != hex[hash[i] >> 4] || expected[2 * i + 1] != hex[hash[i] & 15]) return false;
    }
    return true;
}

// Supplemental DNS affects only listed domains. configd removes the entry
// automatically on session close, including an unexpected helper exit.
static CFStringRef site_dns_key(int number, bool replacement, bool primary_copy) {
    if (primary_copy) {
        return replacement ? CFStringCreateWithFormat(NULL, NULL, CFSTR("State:/Network/Service/io.github.therealacaii.Flow.host.%d/DNS"), number)
                           : CFRetain(CFSTR("State:/Network/Service/io.github.therealacaii.Flow.host/DNS"));
    }
    return replacement ? CFStringCreateWithFormat(NULL, NULL, CFSTR("State:/Network/Service/io.github.therealacaii.Flow.%d/DNS"), number)
                       : CFRetain(CFSTR("State:/Network/Service/io.github.therealacaii.Flow/DNS"));
}

static bool register_site_dns(CFArrayRef domains, CFNumberRef port, SCDynamicStoreRef *ret, bool replacement, bool primary_copy) {
    CFIndex count = CFArrayGetCount(domains);
    if (!count) return true;
    // Keep in sync with VPNTunnelConfig.maxScopedDNSDomains.
    if (count > 512) return false;
    for (CFIndex i = 0; i < count; ++i) {
        CFStringRef name = CFArrayGetValueAtIndex(domains, i);
        if (CFGetTypeID(name) != CFStringGetTypeID() || CFStringGetLength(name) < 1 ||
            CFStringGetLength(name) > 253) return false;
    }
    int number;
    if (!CFNumberGetValue(port, kCFNumberIntType, &number) || number <= 1023 || number > 65535) return false;
    const void *address = CFSTR("127.0.0.1");
    CFArrayRef addresses = CFArrayCreate(NULL, &address, 1, &kCFTypeArrayCallBacks);
    int enabled = 1;
    CFNumberRef noSearch = CFNumberCreate(NULL, kCFNumberIntType, &enabled);
    if (!addresses || !noSearch) {
        if (addresses) CFRelease(addresses);
        if (noSearch) CFRelease(noSearch);
        return false;
    }
    const void *keys[] = { kSCPropNetDNSServerAddresses, kSCPropNetDNSServerPort,
                           kSCPropNetDNSSupplementalMatchDomains, CFSTR("SupplementalMatchDomainsNoSearch") };
    const void *values[] = { addresses, port, domains, noSearch };
    CFDictionaryRef settings = CFDictionaryCreate(NULL, keys, values, 4,
                                                &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("Поток"), NULL, NULL);
    CFStringRef key = site_dns_key(number, replacement, primary_copy);
    bool success = store && settings && key && SCDynamicStoreAddTemporaryValue(store, key, settings);
    if (key) CFRelease(key);
    CFRelease(addresses);
    CFRelease(noSearch);
    if (settings) CFRelease(settings);
    if (success) *ret = store;
    else if (store) CFRelease(store);
    return success;
}

#include "vpn-policy-update.h"
#include "vpn-system-guard.h"
#include "vpn-site-cache.h"

// In the backup this loop starts without a router and only restores the
// committed configuration on an explicit R. The old GUI can stop either
// host via S. A closed GUI leaves the backup able to take an authorized
// release request independently on its root-validated socket.
static int supervise_guarded(char **argv, int lock, struct guarded_policy *active, uid_t user,
                             int *retained_tun, int *staging_owner, int *release_listener, int *release_client) {
    const char *core = argv[1], *control = argv[3];
    bool takeover = *retained_tun >= 0;
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)] = {};
    if (takeover) {
        struct sockaddr_un previous = {};
        if (policy_address(control, &previous)) unlink(previous.sun_path);
    }
    int listener = policy_listener(control, path);
    if (listener < 0 && !takeover) return 21;
    int broker = -1;
    pid_t router = takeover ? -1 : start_policy_router(core, active, -1, &broker, false);
    pid_t relay = -1;
    bool armed = takeover, router_ready = false, recovering = !takeover, gui_open = !takeover || !control_closed();
    bool explicit_stop = false, guard_failed = false, primary_only = false;
    uint64_t ready_deadline = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 10000000000ULL;
    uint64_t next_router_attempt = 0, next_relay_attempt = 0;
    int result = 21;
    while (!stopping) {
        if ((primary_only || (takeover && !gui_open)) && *release_listener < 0) {
            *release_listener = guard_listener(user);
        }
        // Darwin reports the standby socket's EOF only with read interest.
        struct pollfd fds[] = {{gui_open ? STDIN_FILENO : -1, POLLIN, 0}, {broker, POLLIN, 0},
                               {listener, POLLIN, 0}, {*release_listener, POLLIN, 0}, {backup, POLLIN, 0}};
        int event = poll(fds, 5, 100);
        if (event < 0 && errno == EINTR) continue;
        if (event < 0) break;
        if (fds[4].revents || backup_commit_uncertain) {
            if (!armed || !backup_has_exited()) { guard_failed = true; break; }
            close(backup);
            backup = -1;
            backup_commit_uncertain = false;
            primary_only = true;
            recovering = false;
            signal(SIGTERM, SIG_IGN);
            signal(SIGINT, SIG_IGN);
            reap(router);
            reap(relay);
            router = relay = -1;
            router_ready = false;
            if (broker >= 0) close(broker);
            broker = -1;
            publish_guard_status(GUARD_BACKUP_LOST);
            continue;
        }
        bool restart = false;
        if (fds[0].revents) {
            unsigned char requests[64];
            ssize_t count = recv(STDIN_FILENO, requests, sizeof(requests), MSG_DONTWAIT);
            if (count == 0 || (count < 0 && errno != EAGAIN && errno != EINTR)) {
                if (!takeover && !primary_only) break;
                gui_open = false;
                recovering = false;
                reap(router);
                reap(relay);
                router = relay = -1;
                router_ready = false;
                if (broker >= 0) close(broker);
                broker = -1;
            } else if (count > 0) {
                if (memchr(requests, 'S', (size_t)count)) { explicit_stop = true; break; }
                if (armed && !primary_only && memchr(requests, 'R', (size_t)count)) {
                    if (takeover) {
                        if (!rearm_backup(argv, lock, active, *retained_tun)) {
                            publish_guard_status(GUARD_HOST_LOST);
                            continue;
                        }
                        // Transfer staging cleanup to the new independent
                        // standby before starting another packet reader.
                        if (*staging_owner >= 0) close(*staging_owner);
                        *staging_owner = -1;
                        takeover = false;
                        if (!install_stop_handler()) { guard_failed = true; break; }
                    }
                    restart = router_ready;
                    recovering = true;
                }
            }
        }
        if (fds[3].revents & POLLIN) {
            *release_client = accept_guard_release(*release_listener, user);
            if (*release_client >= 0) { explicit_stop = true; break; }
        }
        if ((fds[1].revents & POLLIN) != 0) {
            int descriptor;
            int message = receive_guard_message(broker, &descriptor);
            if (message == 'T') {
                if (*retained_tun < 0) {
                    *retained_tun = descriptor;
                    if (backup >= 0 && (!share_descriptor(backup, 'T', descriptor) || !backup_reply(backup))) {
                        guard_failed = true;
                        break;
                    }
                } else close(descriptor);
            } else if (message == 'R' && *retained_tun >= 0) {
                if (!armed && !send_backup_command(backup, 'M')) { guard_failed = true; break; }
                publish_guard_status(armed ? GUARD_READY : GUARD_ARMED);
                armed = true;
                router_ready = true;
                close(broker);
                broker = -1;
            }
        }
        if (fds[2].revents & POLLIN) {
            int update = accept(listener, NULL, NULL);
            if (update >= 0) {
                if (router_ready && !restart && root_peer(update)) {
                    replace_policy(core, update, user, active, &router, &relay, *retained_tun);
                    router_ready = router > 0;
                }
                close(update);
                if (backup_commit_uncertain) continue;
            }
        }
        uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        if (router > 0 && (restart || child_exited(router) || (!router_ready && now >= ready_deadline))) {
            if (armed) publish_guard_status(GUARD_PAUSED);
            reap(router);
            router = -1;
            router_ready = false;
            if (broker >= 0) close(broker);
            broker = -1;
            next_router_attempt = now + 500000000ULL;
        }
        if (router < 0) {
            if (!armed) break;
            if (recovering && now >= next_router_attempt) {
                next_router_attempt = now + 2000000000ULL;
                drop_waiting_packets(*retained_tun);
                router = start_policy_router(core, active, *retained_tun, &broker, false);
                ready_deadline = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 10000000000ULL;
            }
        }
        if (relay > 0 && child_exited(relay)) relay = -1;
        if (recovering && active->relay && relay < 0 && now >= next_relay_attempt) {
            next_relay_attempt = now + 2000000000ULL;
            relay = start_policy_relay(core, active);
        }
    }
    close_worker_lifeline();
    if (broker >= 0) close(broker);
    reap(relay);
    reap(router);
    if (listener >= 0) { close(listener); unlink(path); }
    if (primary_only) {
        release_policy(active);
        if (*retained_tun >= 0) close(*retained_tun);
        *retained_tun = -1;
        if (*release_listener >= 0) {
            close(*release_listener);
            *release_listener = -1;
            unlink(guard_path);
        }
        const char *directory = root_staging(core);
        if (directory) clean_staging(open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), directory);
        if (explicit_stop && *release_client >= 0) {
            (void)write_bytes(*release_client, &valid_reply, 1);
            close(*release_client);
            *release_client = -1;
        }
        return explicit_stop ? 0 : result;
    }
    if (takeover) return explicit_stop ? 0 : result;
    if (backup >= 0 && (explicit_stop || !armed) && !guard_failed && !stopping) {
        return send_backup_command(backup, 'S') ? (explicit_stop ? 0 : result) : 21;
    }
    return armed ? -1 : result; // The backup, not the failed host, reports status.
}

static int supervisor_backup(char **argv) {
    int connection = 3, lock = 4, presence = 5;
    uid_t user, gui_user;
    gid_t group;
    char *end;
    unsigned long requested = strtoul(argv[4], &end, 10);
    user = (uid_t)requested;
    struct sockaddr_un checked = {};
    struct stat identity;
    if (geteuid() != 0 || !user || requested != user || *end || !policy_address(argv[3], &checked) ||
        fstat(lock, &identity) != 0 || !S_ISREG(identity.st_mode) || identity.st_uid != 0 ||
        fcntl(lock, F_SETFD, FD_CLOEXEC) != 0 || !root_peer(connection) ||
        fcntl(presence, F_SETFD, FD_CLOEXEC) != 0 ||
        getpeereid(STDIN_FILENO, &gui_user, &group) != 0 || gui_user != user ||
        setsid() < 0 || open_worker_lifeline() != 0) return 21;
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    int listener = -1;
    const char *directory = root_staging(argv[1]);
    int staging = -1;
    bool staging_owned = false;
    struct guarded_policy active = {}, candidate = {};
    int tun = -1, release_client = -1, result = 21;
    bool armed = false;
    for (;;) {
        struct pollfd main_host = {connection, POLLIN, 0};
        int event = poll(&main_host, 1, -1);
        if (event < 0 && errno == EINTR) continue;
        if (event < 0) break;
        if (!main_host.revents) continue;
        unsigned char opcode;
        if (recv(connection, &opcode, 1, MSG_PEEK) != 1) break;
        if (opcode == 'T') {
            int descriptor;
            if (receive_guard_message(connection, &descriptor) != 'T') break;
            if (tun < 0) tun = descriptor;
            else close(descriptor);
            if (!write_bytes(connection, &valid_reply, 1)) break;
            continue;
        }
        if (!read_all(connection, &opcode, 1)) break;
        bool success = false;
        switch (opcode) {
        case 'I': case 'J': case 'K':
            if (!active.profile && staging < 0) {
                staging = claim_staging(directory, opcode != 'I');
                staging_owned = opcode == 'I' && staging >= 0;
                success = (staging >= 0 || !getenv("FLOW_VPN_ROOT_STAGING")) &&
                    stage_backup_dns(connection, &active, false, opcode == 'J');
            }
            break;
        case 'M':
            success = active.profile && tun >= 0;
            armed = success;
            if (armed && staging >= 0) staging_owned = true;
            break;
        case 'P':
            release_policy(&candidate);
            success = armed && stage_backup_dns(connection, &candidate, true, active.primary_dns_copy);
            if (!success) release_policy(&candidate);
            break;
        case 'C':
            if (candidate.profile) {
                release_policy(&active);
                active = candidate;
                candidate = (struct guarded_policy){};
                publish_guard_status(GUARD_POLICY_COMMITTED);
                success = true;
            }
            break;
        case 'A':
            release_policy(&candidate);
            success = true;
            break;
        case 'S':
            result = 0;
            goto cleanup;
        default: break;
        }
        unsigned char reply = success ? 0 : 21;
        if (!write_bytes(connection, &reply, 1) || ((opcode == 'I' || opcode == 'J' || opcode == 'K') && !success)) break;
    }
    release_policy(&candidate);
    close(connection);
    connection = -1;
    if (armed && tun >= 0) {
        publish_guard_status(GUARD_HOST_LOST);
        // Keep TUN and DNS while the independent root reapers finish the old
        // host's cores. A replacement must never share their packet readers.
        struct pollfd old_workers = {presence, POLLIN, 0};
        for (;;) {
            int event = poll(&old_workers, 1, -1);
            if (event > 0 && (old_workers.revents & POLLHUP)) break;
            if (event < 0 && errno == EINTR) continue;
            // An unrecognized event cannot prove that the old readers have
            // exited. Keep protection and avoid spinning on a broken pipe.
            sleep(1);
        }
        close(presence);
        result = supervise_guarded(argv, lock, &active, user, &tun, &staging, &listener, &release_client);
    }
cleanup:
    if (backup >= 0) close(backup);
    release_policy(&candidate);
    release_policy(&active);
    if (tun >= 0) close(tun);
    if (listener >= 0) { close(listener); unlink(guard_path); }
    if (staging_owned) clean_staging(staging, directory);
    else if (staging >= 0) close(staging);
    if (connection >= 0) {
        (void)write_bytes(connection, &valid_reply, 1);
        close(connection);
    } else if (result == 0) {
        (void)write_bytes(STDIN_FILENO, &valid_reply, 1);
        if (release_client >= 0) {
            (void)write_bytes(release_client, &valid_reply, 1);
            close(release_client);
        }
    }
    return result;
}

static int run_host(int argc, char **argv, bool tunnel) {
    bool xray = argc == 4 && strcmp(argv[2], "xray") == 0;
    if ((!tunnel && !xray && argc != 3) || argv[1][0] != '/') return 20;
    long port = 0;
    if (!tunnel) {
        char *end = NULL;
        port = strtol(argv[xray ? 3 : 2], &end, 10);
        if (*end || port < 1 || port > 65535) return 20;
    }
    if (!install_stop_handler()) return 21;
    if (tunnel && signal(SIGCHLD, SIG_DFL) == SIG_ERR) return 21;
    signal(SIGPIPE, SIG_IGN);

    uint32_t length;
    if (!read_all(STDIN_FILENO, &length, sizeof(length))) return 0;
    length = ntohl(length);
    if (!length || length > 2 * 1024 * 1024) return 20;
    unsigned char *config = malloc(length);
    if (!config) return 20;
    if (!read_all(STDIN_FILENO, config, length)) { free(config); return 0; }
    CFPropertyListRef profile = NULL;
    CFDataRef relay_config = NULL;
    int lock = -1;
    bool retain_protection = false;
    char site_session[37] = {0};
    int cache_directory = -1, staging = -1;
    uid_t user = 0;
    SCDynamicStoreRef dns = NULL;
    const unsigned char *json = config;
    size_t json_size = length;
    if (tunnel) {
        if (!matches_digest(config, length, argv[5])) return 20;
        CFDataRef data = CFDataCreateWithBytesNoCopy(NULL, config, length, kCFAllocatorNull);
        if (!data) return 20;
        profile = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
        CFRelease(data);
        if (!profile || CFGetTypeID(profile) != CFDictionaryGetTypeID()) return 20;
        if (CFDictionaryContainsKey(profile, CFSTR("session"))) {
            int result = forward_policy(profile, argv[4]);
            CFRelease(profile);
            memset_s(config, length, 0, length);
            free(config);
            return result;
        }
        if (CFDictionaryGetValue(profile, CFSTR("releaseGuard")) == kCFBooleanTrue) {
            bool valid = CFDictionaryGetCount(profile) == 1;
            CFRelease(profile);
            memset_s(config, length, 0, length);
            free(config);
            return valid && forward_guard_release((uid_t)strtoul(argv[4], NULL, 10)) ? 0 : 21;
        }
        // One system-wide session, even if two instances authorize at once.
        lock = open_tunnel_lock();
        if (lock < 0) return 21;
        if (flock(lock, LOCK_EX | LOCK_NB) != 0) return 23;

        CFDataRef body = CFDictionaryGetValue(profile, CFSTR("configuration"));
        CFArrayRef domains = CFDictionaryGetValue(profile, CFSTR("domains"));
        CFNumberRef port_number = CFDictionaryGetValue(profile, CFSTR("dnsPort"));
        relay_config = CFDictionaryGetValue(profile, CFSTR("relayConfiguration"));
        CFBooleanRef retain = CFDictionaryGetValue(profile, CFSTR("retainProtection"));
        if (!body || CFGetTypeID(body) != CFDataGetTypeID() || !domains || CFGetTypeID(domains) != CFArrayGetTypeID() ||
            !port_number || CFGetTypeID(port_number) != CFNumberGetTypeID()) return 20;
        if (relay_config && (CFGetTypeID(relay_config) != CFDataGetTypeID() || !CFDataGetLength(relay_config))) return 20;
        if (retain && CFGetTypeID(retain) != CFBooleanGetTypeID()) return 20;
        retain_protection = retain && CFBooleanGetValue(retain);
        CFTypeRef session = CFDictionaryGetValue(profile, CFSTR("siteCacheSession"));
        CFTypeRef resume = CFDictionaryGetValue(profile, CFSTR("resumeSiteCache"));
        if ((resume && CFGetTypeID(resume) != CFBooleanGetTypeID()) ||
            (resume == kCFBooleanTrue && !session) ||
            (session && ((retain_protection && resume != kCFBooleanTrue) ||
                         !valid_site_session(session, site_session)))) return 20;
        user = (uid_t)strtoul(argv[4], NULL, 10);
        if (relay_config) CFRetain(relay_config);
        json = CFDataGetBytePtr(body);
        json_size = (size_t)CFDataGetLength(body);
        if (!json_size) return 20;
        if (open_worker_lifeline() != 0) return 21;
        if (!retain_protection) {
            // A new helper must wait until the reaper has closed the old root
            // core's TUN even when its supervisor was killed.
            ordinary_worker_lock = lock;
        }
        cache_directory = open_site_cache_directory(session != NULL);
        if (session) {
            const char *directory = root_staging(argv[1]);
            if (directory && cache_directory >= 0) staging = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (staging < 0 || !restore_site_cache(cache_directory, staging, user, site_session, resume == kCFBooleanTrue)) {
                close(lock);
                return 27;
            }
        } else if (cache_directory >= 0) {
            discard_site_cache(cache_directory, user);
        }
        if (retain_protection) {
            backup = start_backup(argv, lock, profile, 'I');
            if (backup < 0) return 26;
        }
        if (!register_site_dns(domains, port_number, &dns, false, retain_protection)) return 26;
    } else {
        // Check again after startup to handle another process winning the bind.
        int test = socket(AF_INET, SOCK_STREAM, 0);
        if (test < 0) return 21;
        int yes = 1;
        setsockopt(test, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        struct sockaddr_in addr = local_address((uint16_t)port);
        int bind_result = bind(test, (struct sockaddr *)&addr, sizeof(addr));
        int bind_error = errno;
        close(test);
        if (bind_result < 0) return bind_error == EADDRINUSE ? 22 : 21;
    }

    if (retain_protection) {
        struct guarded_policy active = policy_from_dictionary(profile);
        active.dns = dns;
        active.primary_dns_copy = true;
        int retained_tun = -1, staging_owner = -1, release_listener = -1, release_client = -1;
        int result = supervise_guarded(argv, lock, &active, (uid_t)strtoul(argv[4], NULL, 10),
                                       &retained_tun, &staging_owner, &release_listener, &release_client);
        if (backup >= 0) close(backup);
        if (retained_tun >= 0) close(retained_tun);
        release_policy(&active);
        if (relay_config) CFRelease(relay_config);
        CFRelease(profile);
        memset_s(config, length, 0, length);
        free(config);
        return result;
    }

    pid_t pid = launch_core(argv[1], json, json_size, xray);
    if (profile) CFRelease(profile);
    memset_s(config, length, 0, length);
    free(config);
    int result = 21;
    bool preserve_cache = false;
    if (pid > 0) {
        bool *request = staging >= 0 ? &preserve_cache : NULL;
        result = relay_config ? supervise_scoped(pid, argv[1], relay_config, request) : supervise(pid, (uint16_t)port, xray, request);
    }
    if (relay_config) CFRelease(relay_config);
    close_worker_lifeline();
    reap(pid);
    if (result == 0 && preserve_cache && !save_site_cache(cache_directory, staging, user, site_session)) result = 27;
    if (staging >= 0) close(staging);
    if (cache_directory >= 0) close(cache_directory);
    if (dns) CFRelease(dns);
    if (lock >= 0) close(lock);
    return result;
}

// A background shell still shares authtrampoline's process group. Leave it
// before accepting the GUI connection so the core and its reapers inherit
// a separate session. The private control socket still owns the lifetime.
static bool isolate_temporary_session(void) {
    const char *temporary = getenv("FLOW_VPN_TEMPORARY");
    if (!temporary) return true;
    return strcmp(temporary, "1") == 0 && unsetenv("FLOW_VPN_TEMPORARY") == 0 && setsid() >= 0;
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[2], "guard-backup") == 0) return supervisor_backup(argv);
    bool tunnel = argc == 6 && strcmp(argv[2], "tunnel") == 0;
    if (!tunnel) return run_host(argc, argv, false);
    if (!isolate_temporary_session()) return 21;
    int result = connect_tunnel(argv[3], argv[4], argv[5]);
    if (result) return result;
    signal(SIGPIPE, SIG_IGN);
    // sing-box consults sudo metadata to change ownership of database files.
    // A privileged TUN only stores these files inside its root-owned stage.
    bool clean_owner = unsetenv("SUDO_UID") == 0 && unsetenv("SUDO_GID") == 0 && unsetenv("SUDO_USER") == 0;
    int result_code = clean_owner ? run_host(argc, argv, true) : 21;
    if (result_code < 0) return 0;
    unsigned char status = (unsigned char)result_code;
    while (write(STDIN_FILENO, &status, 1) < 0 && errno == EINTR) {}
    return status;
}
