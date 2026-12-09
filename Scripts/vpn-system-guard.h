// Root-only backup for one strict session. The main host still owns its
// router and a TUN descriptor; this process retains a second descriptor and
// the scoped resolver. Their private channel never reaches the GUI.
static const char guard_path[] = "/private/var/run/io.github.therealacaii.Flow.guard";
// Both installation identities must exclude each other while either owns the system tunnel.
static const char tunnel_lock_path[] = "/private/var/run/local.potok.FlowMeter.tunnel.lock";
static pid_t backup_pid = -1;
static const unsigned char valid_reply = 0;
static const unsigned char stop_request = 'S';

static bool share_descriptor(int fd, unsigned char byte, int shared) {
    struct iovec bytes = {.iov_base = &byte, .iov_len = 1};
    union { struct cmsghdr alignment; unsigned char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr message = {.msg_iov = &bytes, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &shared, sizeof(shared));
    return sendmsg(fd, &message, 0) == 1;
}

static bool backup_reply(int fd) {
    unsigned char status = 21;
    return read_all(fd, &status, 1) && status == valid_reply;
}

static bool send_backup_command(int fd, unsigned char opcode) {
    return write_bytes(fd, &opcode, 1) && backup_reply(fd);
}

static bool send_backup_profile(int fd, unsigned char opcode, CFDictionaryRef profile) {
    CFDataRef data = CFPropertyListCreateData(NULL, profile, kCFPropertyListBinaryFormat_v1_0, 0, NULL);
    if (!data) return false;
    CFIndex length = CFDataGetLength(data);
    uint32_t size = htonl((uint32_t)length);
    bool success = length > 0 && length <= 2 * 1024 * 1024 && write_bytes(fd, &opcode, 1) &&
        write_bytes(fd, (const unsigned char *)&size, sizeof(size)) &&
        write_bytes(fd, CFDataGetBytePtr(data), (size_t)length) && backup_reply(fd);
    CFRelease(data);
    return success;
}

static bool stage_backup_dns(int fd, struct guarded_policy *policy, bool replacement, bool primary_dns_copy) {
    uint32_t header;
    if (!read_all(fd, &header, sizeof(header))) return false;
    size_t size = ntohl(header);
    if (!size || size > 2 * 1024 * 1024) return false;
    CFMutableDataRef raw = CFDataCreateMutable(NULL, (CFIndex)size);
    if (!raw) return false;
    CFDataSetLength(raw, (CFIndex)size);
    bool read_ok = read_all(fd, CFDataGetMutableBytePtr(raw), size);
    CFPropertyListRef plist = read_ok ? CFPropertyListCreateWithData(NULL, raw, kCFPropertyListImmutable, NULL, NULL) : NULL;
    memset_s(CFDataGetMutableBytePtr(raw), size, 0, size);
    CFRelease(raw);
    if (!plist) return false;
    if (CFGetTypeID(plist) == CFDictionaryGetTypeID() &&
        CFDictionaryGetValue(plist, CFSTR("retainProtection")) == kCFBooleanTrue) {
        *policy = policy_from_dictionary(plist);
        policy->replacement = replacement;
        policy->primary_dns_copy = primary_dns_copy;
    }
    CFRelease(plist);
    return valid_data(policy->body) && (!policy->relay || valid_data(policy->relay)) &&
        policy->domains && CFGetTypeID(policy->domains) == CFArrayGetTypeID() &&
        policy->port && CFGetTypeID(policy->port) == CFNumberGetTypeID() &&
        register_site_dns(policy->domains, policy->port, &policy->dns, replacement, primary_dns_copy);
}

static struct sockaddr_un guard_address(void) {
    struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_len = sizeof(address)};
    strlcpy(address.sun_path, guard_path, sizeof(address.sun_path));
    return address;
}

static int open_tunnel_lock(void) {
    int fd = open(tunnel_lock_path, O_CREAT | O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    struct stat identity;
    if (fd < 0 || (fstat(fd, &identity) == 0 && S_ISREG(identity.st_mode) && identity.st_uid == 0)) return fd;
    close(fd);
    return -1;
}

// The system-wide session lock is held by both hosts. Only this UID can
// observe the active socket. Release commands still require a root peer.
static int guard_listener(uid_t user) {
    struct sockaddr_un address = guard_address();
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    unlink(guard_path); // The shared session lock excludes another owner.
    bool bound = fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 &&
        bind(fd, (struct sockaddr *)&address, sizeof(address)) == 0;
    if (!bound || chmod(guard_path, 0600) != 0 || chown(guard_path, user, 0) != 0 || listen(fd, 4) != 0) {
        close(fd);
        if (bound) unlink(guard_path);
        return -1;
    }
    return fd;
}

static bool forward_guard_release(uid_t user) {
    struct sockaddr_un address = guard_address();
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return false;
    uint32_t peer_user = htonl(user);
    bool ok = connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0 && root_peer(fd) &&
        write_bytes(fd, (const unsigned char *)&peer_user, sizeof(peer_user)) && backup_reply(fd);
    close(fd);
    if (ok) return true;
    // Both owners may have disappeared while the app was waiting. A free
    // system-wide lock confirms absence without touching a different VPN.
    int lock = open_tunnel_lock();
    if (lock < 0) return false;
    bool absent = flock(lock, LOCK_EX | LOCK_NB) == 0;
    close(lock);
    return absent;
}

static int accept_guard_release(int listener, uid_t user) {
    int fd = accept(listener, NULL, NULL);
    if (fd < 0) return -1;
    uid_t peer;
    gid_t group;
    if (getpeereid(fd, &peer, &group) == 0 && peer == user) {
        // This listener exists only after the router has been taken out of
        // service. The owning UID can query that fact but cannot release it.
        const unsigned char known_blocked = GUARD_HOST_LOST;
        (void)send(fd, &known_blocked, 1, MSG_DONTWAIT);
        close(fd);
        return -1;
    }
    uint32_t expected;
    if (root_peer(fd) && read_all(fd, &expected, sizeof(expected)) && ntohl(expected) == user) return fd;
    close(fd);
    return -1;
}

static bool backup_has_exited(void) {
    // The kernel can close a dying process's end before waitpid observes its
    // exit. Retain the main descriptor during this short handoff decision.
    for (int attempt = 0; attempt < 25; ++attempt) {
        if (child_exited(backup_pid)) return true;
        usleep(10000);
    }
    return false;
}

static int open_worker_lifeline(void) {
    if (pipe(worker_lifeline) != 0) return -1;
    return fcntl(worker_lifeline[0], F_SETFD, FD_CLOEXEC) == 0 &&
        fcntl(worker_lifeline[1], F_SETFD, FD_CLOEXEC) == 0 ? 0 : -1;
}

static const char *root_staging(const char *core) {
    const char prefix[] = "/private/tmp/flow-vpn-root.";
    const char *directory = getenv("FLOW_VPN_ROOT_STAGING");
    struct stat status;
    size_t base = sizeof(prefix) - 1;
    if (!directory || strlen(directory) != base + 8 || strncmp(directory, prefix, base) != 0 ||
        strspn(directory + base, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != 8 ||
        strncmp(core, directory, base + 8) != 0 || strcmp(core + base + 8, "/core") != 0 ||
        lstat(directory, &status) != 0 || !S_ISDIR(status.st_mode) || status.st_uid != 0 ||
        (status.st_mode & 0777) != 0700) return NULL;
    return directory;
}

static int claim_staging(const char *directory, bool existing) {
    if (!directory) return -1;
    int fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    int options = existing ? O_RDONLY : O_CREAT | O_EXCL | O_WRONLY;
    int marker = openat(fd, ".guard-owner", options | O_CLOEXEC | O_NOFOLLOW, 0600);
    struct stat identity;
    bool valid = marker >= 0 && fstat(marker, &identity) == 0 &&
        S_ISREG(identity.st_mode) && identity.st_uid == 0 && (identity.st_mode & 0777) == 0600;
    if (marker >= 0) close(marker);
    if (valid) return fd;
    close(fd);
    return -1;
}

static void clean_staging(int fd, const char *directory) {
    if (fd < 0) return;
    const char *files[] = {"host", "core", "flow-fakeip.db", ".guard-owner"};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) unlinkat(fd, files[i], 0);
    close(fd);
    rmdir(directory);
}

static int start_backup(char **argv, int lock, CFDictionaryRef profile, unsigned char initial_op) {
    int pair[2], presence[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return -1;
    if (pipe(presence) != 0) { close(pair[0]); close(pair[1]); return -1; }
    worker_presence = presence[1];
    int channel = fcntl(pair[1], F_DUPFD_CLOEXEC, 10);
    int inherited_lock = fcntl(lock, F_DUPFD_CLOEXEC, 10);
    int presence_read = fcntl(presence[0], F_DUPFD_CLOEXEC, 10);
    close(pair[1]);
    close(presence[0]);
    posix_spawn_file_actions_t actions;
    bool initialized = posix_spawn_file_actions_init(&actions) == 0;
    char *args[] = {argv[0], argv[1], "guard-backup", argv[3], argv[4], NULL};
    extern char **environ;
    bool spawned = initialized && channel >= 0 && inherited_lock >= 0 && presence_read >= 0 &&
        root_peer(pair[0]) && // Includes CLOEXEC so the backup cannot hold its peer open.
        fcntl(worker_presence, F_SETFD, FD_CLOEXEC) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, channel, 3) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, inherited_lock, 4) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, presence_read, 5) == 0 &&
        posix_spawn(&backup_pid, argv[0], &actions, NULL, args, environ) == 0;
    if (initialized) posix_spawn_file_actions_destroy(&actions);
    if (channel >= 0) close(channel);
    if (inherited_lock >= 0) close(inherited_lock);
    if (presence_read >= 0) close(presence_read);
    if (spawned && send_backup_profile(pair[0], initial_op, profile)) return pair[0];
    close(worker_presence);
    worker_presence = -1;
    close(pair[0]);
    if (spawned) {
        reap(backup_pid);
        backup_pid = -1;
    }
    return -1;
}

static bool rearm_backup(char **argv, int lock, const struct guarded_policy *policy, int tun) {
    // Alternate temporary resolver names so an independent configd session
    // can install the same policy without replacing the living owner's copy.
    unsigned char initial_op = policy->primary_dns_copy ? 'K' : 'J';
    int candidate = start_backup(argv, lock, policy->profile, initial_op);
    if (candidate < 0) return false;
    if (share_descriptor(candidate, 'T', tun) && backup_reply(candidate) && send_backup_command(candidate, 'M')) {
        backup = candidate;
        return true;
    }
    // This child cannot have started any normal readers before M; even if
    // its acknowledgement was lost, reap it while we still hold the TUN.
    kill(backup_pid, SIGKILL);
    while (waitpid(backup_pid, NULL, 0) < 0 && errno == EINTR) {}
    backup_pid = -1;
    close(candidate);
    close(worker_presence);
    worker_presence = -1;
    return false;
}
