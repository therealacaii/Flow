// The privileged netlink socket stays here. Its only observable output to
// the current session is EOF on a read-only pipe. Any event (including a
// receive error or an unrelated table change) retires the entire observation.
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <poll.h>

static int listener = -1;
static int signal_pipe[2] = {-1, -1};

static int listen_nft(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_NETFILTER);
    if (fd < 0) return -1;
    struct sockaddr_nl addr = {
        .nl_family = AF_NETLINK, .nl_groups = 1U << (NFNLGRP_NFTABLES - 1)
    };
    if (!bind(fd, (struct sockaddr *)&addr, sizeof addr)) return fd;
    close(fd);
    return -1;
}

static bool can_watch(void) {
    int fd = listen_nft();
    if (fd < 0) return false;
    close(fd);
    return true;
}

static void retire_watch(void) {
    if (listener < 0) return;
    close(signal_pipe[1]);
    close(signal_pipe[0]);
    close(listener);
    listener = signal_pipe[0] = signal_pipe[1] = -1;
}

static void check_watch(void) {
    if (listener < 0) return;
    struct pollfd fd = {.fd = listener, .events = POLLIN};
    if (poll(&fd, 1, 0) != 0) retire_watch();
}

static bool arm_watch(void) {
    check_watch();
    if (listener >= 0) return true;
    int fd = listen_nft();
    if (fd < 0) return false;
    if (pipe2(signal_pipe, O_NONBLOCK | O_CLOEXEC)) {
        close(fd);
        return false;
    }
    listener = fd;
    return true;
}

static int wait_for_activity(sd_bus *bus) {
    if (listener < 0) return sd_bus_wait(bus, UINT64_MAX);
    int bus_fd = sd_bus_get_fd(bus), events = sd_bus_get_events(bus);
    uint64_t deadline;
    if (bus_fd < 0 || events < 0 || sd_bus_get_timeout(bus, &deadline) < 0) return -1;
    struct pollfd fds[] = {{.fd = bus_fd, .events = events}, {.fd = listener, .events = POLLIN}};
    struct timespec limit;
    if (deadline != UINT64_MAX) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
        uint64_t us = (uint64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
        if (us >= deadline) return 0;
        limit.tv_sec = (deadline - us) / 1000000;
        limit.tv_nsec = ((deadline - us) % 1000000) * 1000;
    }
    int rc = ppoll(fds, 2, deadline == UINT64_MAX ? NULL : &limit, NULL);
    if (rc < 0 && errno != EINTR) return -1;
    if (rc > 0 && fds[1].revents) retire_watch();
    return 0;
}
