// Compiled only into tests/netd. The private directory is owned by root.
static void crash_at(const char *point) {
    if (!access(point, F_OK)) _exit(77);
}
static bool fail_alias(void) { return !access("alias-failure", F_OK); }
static bool test_watch_reply(sd_bus_message *caller) {
    crash_at("crash-watch");
    if (access("pause-watch", F_OK)) return true;
    int fd = open("waiting", O_CREAT|O_EXCL|O_WRONLY, 0600);
    if (fd < 0) return false;
    close(fd);
    return run_watched(60, NULL, (char *const[]){"/usr/bin/sleep", "30", NULL}, caller);
}
static bool authorize(sd_bus_message *caller, bool acquire, uid_t uid) {
    if (!access(acquire ? "pause-acquire" : "pause-release", F_OK)) {
        int fd = open("waiting", O_CREAT|O_EXCL|O_WRONLY, 0600);
        if (fd < 0) return false;
        close(fd);
        if (!run_watched(60, NULL, (char *const[]){"/usr/bin/sleep", "30", NULL}, caller))
            return false;
    }
    return (uid == 10001 || uid == 10002) && access("deny", F_OK) < 0 && errno == ENOENT;
}
static bool resolver(void) { return access("resolver-down", F_OK) < 0 && errno == ENOENT; }
static bool dns_ok(char *index) {
    return resolver() && atoi(index) > 0 && access("dns-failure", F_OK) < 0 && errno == ENOENT;
}
static bool dns_set(char *index) { return dns_ok(index); }
static bool dns_revert(char *index) {
    return resolver() && atoi(index) > 0 && access("revert-failure", F_OK) < 0 && errno == ENOENT;
}
