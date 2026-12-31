#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <systemd/sd-bus.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define NET "org.flowvpn.Net1"
#define DEST NET, "/org/flowvpn/Net1", NET
#define SESSION UINT64_C(0xe123456789abcdef)
#define PORT 8443

static struct sockaddr_in upstream(void) {
    struct sockaddr_in dst = {.sin_family=AF_INET, .sin_port=htons(PORT)};
    assert(inet_pton(AF_INET, "192.0.2.2", &dst.sin_addr) == 1);
    return dst;
}

static void server(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in dst = upstream();
    assert(fd >= 0 && !bind(fd, (struct sockaddr *)&dst, sizeof dst) && !listen(fd, 16));
    puts("ready");
    fflush(stdout);
    int peer = accept(fd, NULL, NULL);
    char c;
    assert(peer >= 0 && read(peer, &c, 1) == 1 && c == 'Q');
    assert(write(peer, "A", 1) == 1);
    close(peer);
    close(fd);
    // Keep this veth pair alive for the remainder of the test.
    for (;;) pause();
}

static void session(sd_bus *bus, uint64_t want) {
    uint64_t id;
    sd_bus_message *reply = NULL;
    assert(sd_bus_call_method(bus, DEST, "GetSession", NULL, &reply, "") >= 0);
    assert(sd_bus_message_read(reply, "t", &id) > 0 && id == want);
    sd_bus_message_unref(reply);
}

static void transport(sd_bus *bus, int handshake) {
    sd_bus_message *reply = NULL;
    assert(sd_bus_call_method(bus, DEST, "OpenTransport", NULL, &reply, "t", SESSION) >= 0);
    int fd, type;
    uint32_t mark;
    socklen_t len = sizeof type;
    assert(sd_bus_message_read(reply, "h", &fd) > 0);
    assert(fcntl(fd, F_GETFL) & O_NONBLOCK);
    assert(fcntl(fd, F_GETFD) & FD_CLOEXEC);
    assert(!getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) && type == SOCK_STREAM);
    len = sizeof mark;
    assert(!getsockopt(fd, SOL_SOCKET, SO_MARK, &mark, &len) && mark);
    if (handshake) {
        struct pollfd p = {.fd=fd, .events=POLLOUT};
        assert(poll(&p, 1, 3000) == 1);
        int err;
        len = sizeof err;
        assert(!getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) && !err);
        struct sockaddr_in dst = upstream(), actual;
        len = sizeof actual;
        assert(!getpeername(fd, (struct sockaddr *)&actual, &len));
        assert(actual.sin_addr.s_addr == dst.sin_addr.s_addr && actual.sin_port == dst.sin_port);
        assert(write(fd, "Q", 1) == 1);
        p.events = POLLIN;
        char c;
        assert(poll(&p, 1, 3000) == 1 && read(fd, &c, 1) == 1 && c == 'A');
    }
    sd_bus_message_unref(reply);
}

static void check(sd_bus *bus, const char *want) {
    sd_bus_message *reply = NULL;
    const char *actual;
    assert(sd_bus_call_method(bus, DEST, "Check", NULL, &reply, "") >= 0);
    assert(sd_bus_message_read(reply, "s", &actual) > 0);
    fprintf(stderr, "Check: %s (expected %s)\n", actual, want);
    assert(!strcmp(actual, want));
    sd_bus_message_unref(reply);
}

int main(int argc, char **argv) {
    assert(argc == 3);
    uid_t uid = atoi(argv[1]);
    assert(setgroups(0, NULL) == 0 && setgid(uid) == 0 && setuid(uid) == 0);
    char *op = argv[2];
    if (!strcmp(op, "server")) { server(); return 0; }
    if (!strcmp(op, "direct")) {
        int fd = socket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0);
        struct sockaddr_in dst = upstream();
        assert(fd >= 0 && !setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "uplink0", sizeof "uplink0"));
        assert(connect(fd, (struct sockaddr *)&dst, sizeof dst) < 0);
        assert(errno == EINPROGRESS || errno == EPERM || errno == EACCES);
        close(fd);
        return 0;
    }
    if (!strcmp(op, "blocked") || !strcmp(op, "open")) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        assert(fd >= 0);
        assert(!setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "uplink0", sizeof "uplink0"));
        struct sockaddr_in dst = upstream();
        ssize_t n = sendto(fd, "x", 1, 0, (struct sockaddr *)&dst, sizeof dst);
        if (!strcmp(op, "blocked")) assert(n == -1 && errno == EPERM);
        else assert(n == 1);
        return 0;
    }
    sd_bus *bus = NULL;
    assert(sd_bus_open_system(&bus) >= 0);
    if (!strcmp(op, "ownership")) {
        assert(sd_bus_request_name(bus, NET, 0) < 0);
    } else if (!strcmp(op, "policy")) {
        sd_bus_error error = SD_BUS_ERROR_NULL;
        assert(sd_bus_call_method(bus, DEST, "Unexpected", &error, NULL, "") < 0);
        assert(sd_bus_error_has_name(&error, SD_BUS_ERROR_ACCESS_DENIED));
        sd_bus_error_free(&error);
        assert(sd_bus_call_method(bus, DEST, "WatchGuard", &error, NULL, "h", STDOUT_FILENO) < 0);
        assert(sd_bus_error_has_name(&error, SD_BUS_ERROR_ACCESS_DENIED));
        sd_bus_error_free(&error);
        assert(sd_bus_call_method(bus, DEST, "Check", &error, NULL, "h", STDOUT_FILENO) < 0);
        assert(sd_bus_error_has_name(&error, SD_BUS_ERROR_ACCESS_DENIED));
        sd_bus_error_free(&error);
    } else if (!strcmp(op, "release") || !strcmp(op, "reject-release") || !strcmp(op, "stale")) {
        uint64_t id = !strcmp(op, "stale") ? SESSION-1 : SESSION;
        int rc = sd_bus_call_method(bus, DEST, "Release", NULL, NULL, "t", id);
        assert((rc >= 0) == !strcmp(op, "release"));
    } else if (!strcmp(op, "acquire") || !strcmp(op, "reject") || !strcmp(op, "invalid") ||
               !strcmp(op, "udp") || !strcmp(op, "zero") || !strcmp(op, "handshake") ||
                !strcmp(op, "retain") || !strcmp(op, "normal") || !strcmp(op, "invalid-v6")) {
        sd_bus_message *reply = NULL;
        sd_bus_error err = SD_BUS_ERROR_NULL;
        int rc = sd_bus_call_method(bus, DEST, "Acquire", &err, &reply, "sqbt",
            !strcmp(op, "invalid") ? "127.0.0.1" :
            !strcmp(op, "invalid-v6") ? "fe80::2" : "192.0.2.2", PORT, !strcmp(op, "udp"),
            !strcmp(op, "zero") ? UINT64_C(0) : SESSION);
        if (rc < 0) fprintf(stderr, "Acquire: %s\n", err.message);
        assert((rc >= 0) == (!strcmp(op, "acquire") || !strcmp(op, "handshake") ||
                             !strcmp(op, "retain") || !strcmp(op, "normal")));
        if (rc >= 0) {
            int fd;
            assert(sd_bus_message_read(reply, "h", &fd) > 0 && fd >= 0);
            check(bus, "active");
            session(bus, SESSION);
            assert(sd_bus_call_method(bus, DEST, "WatchGuard", NULL, NULL, "t", SESSION-1) < 0);
            sd_bus_message *watch = NULL;
            assert(sd_bus_call_method(bus, DEST, "WatchGuard", NULL, &watch, "t", SESSION) >= 0);
            int reader;
            struct stat st;
            assert(sd_bus_message_read(watch, "h", &reader) > 0);
            assert(!fstat(reader, &st) && S_ISFIFO(st.st_mode));
            assert((fcntl(reader, F_GETFL) & O_ACCMODE) == O_RDONLY);
            assert(fcntl(reader, F_GETFD) & FD_CLOEXEC);
            struct pollfd notify = {.fd=reader, .events=POLLIN};
            assert(poll(&notify, 1, 0) == 0);
            assert(sd_bus_call_method(bus, DEST, "OpenTransport", NULL, NULL, "t", SESSION-1) < 0);
            assert(sd_bus_call_method(bus, DEST, "Release", NULL, NULL, "t", SESSION-1) < 0);
            transport(bus, !strcmp(op, "handshake"));
            sd_bus *peer = NULL;
            assert(sd_bus_open_system(&peer) >= 0);
            check(peer, "busy");
            session(peer, 0);
            assert(sd_bus_call_method(peer, DEST, "WatchGuard", NULL, NULL, "t", SESSION) < 0);
            assert(sd_bus_call_method(peer, DEST, "OpenTransport", NULL, NULL, "t", SESSION) < 0);
            assert(sd_bus_call_method(peer, DEST, "Release", NULL, NULL, "t", SESSION) < 0);
            sd_bus_unref(peer);
            if (!strcmp(op, "retain")) {
                assert(sd_bus_call_method(bus, DEST, "Release", NULL, NULL, "t", SESSION) < 0);
                check(bus, "held");
                assert(sd_bus_call_method(bus, DEST, "OpenTransport", NULL, NULL, "t", SESSION) < 0);
            }
            if (!strcmp(op, "normal") || !strcmp(op, "retain")) {
                sd_bus_message_unref(reply);
                assert(sd_bus_call_method(bus, DEST, "Release", NULL, NULL, "t", SESSION) >= 0);
                check(bus, "idle");
                session(bus, 0);
                assert(poll(&notify, 1, 1000) == 1 && (notify.revents & POLLHUP));
                assert(sd_bus_call_method(bus, DEST, "WatchGuard", NULL, NULL, "t", SESSION) < 0);
            }
            // Abrupt loss of the owner, including its copy of the TUN fd.
            _exit(0);
        }
        sd_bus_error_free(&err);
    } else {
        check(bus, op);
        session(bus, !strcmp(op, "idle") || !strcmp(op, "busy") || !strcmp(op, "conflict") ? 0 : SESSION);
        if (strcmp(op, "held")) {
            assert(sd_bus_call_method(bus, DEST, "WatchGuard", NULL, NULL, "t", SESSION) < 0);
        } else {
            sd_bus_message *watch = NULL;
            int reader;
            assert(sd_bus_call_method(bus, DEST, "WatchGuard", NULL, &watch, "t", SESSION) >= 0);
            assert(sd_bus_message_read(watch, "h", &reader) > 0);
            struct pollfd notify = {.fd=reader, .events=POLLIN};
            assert(poll(&notify, 1, 0) == 0);
            sd_bus_message_unref(watch);
        }
        assert(sd_bus_call_method(bus, DEST, "OpenTransport", NULL, NULL, "t", SESSION) < 0);
    }
    sd_bus_unref(bus);
}
