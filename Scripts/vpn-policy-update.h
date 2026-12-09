// Private to FlowVPNHost. A second authorized host checks the hash on its own
// GUI connection before forwarding bytes here. An unprivileged client cannot
// send a new core configuration on the original tunnel's control connection.
struct guarded_policy {
    CFDictionaryRef profile;
    CFDataRef body, relay, geometry;
    CFArrayRef domains;
    CFNumberRef port;
    SCDynamicStoreRef dns;
    bool replacement;
    bool primary_dns_copy;
};

static struct guarded_policy policy_from_dictionary(CFDictionaryRef profile) {
    return (struct guarded_policy) {
        .profile = CFRetain(profile),
        .body = CFDictionaryGetValue(profile, CFSTR("configuration")),
        .relay = CFDictionaryGetValue(profile, CFSTR("relayConfiguration")),
        .geometry = CFDictionaryGetValue(profile, CFSTR("captureGeometry")),
        .domains = CFDictionaryGetValue(profile, CFSTR("domains")),
        .port = CFDictionaryGetValue(profile, CFSTR("dnsPort"))
    };
}

static void release_policy(struct guarded_policy *policy) {
    if (policy->dns) {
        int number;
        if (CFNumberGetValue(policy->port, kCFNumberIntType, &number)) {
            CFStringRef key = site_dns_key(number, policy->replacement, policy->primary_dns_copy);
            if (key) {
                SCDynamicStoreRemoveValue(policy->dns, key);
                CFRelease(key);
            }
        }
        CFRelease(policy->dns);
    }
    if (policy->profile) CFRelease(policy->profile);
    *policy = (struct guarded_policy){0};
}

static pid_t start_policy_router(const char *core, const struct guarded_policy *p, int tun, int *broker, bool staged) {
    return launch_guarded_router(core, CFDataGetBytePtr(p->body), (size_t)CFDataGetLength(p->body), tun, broker, staged);
}

static pid_t start_policy_relay(const char *core, const struct guarded_policy *p) {
    return !p->relay ? -1 : launch_core_with_guard(core, CFDataGetBytePtr(p->relay),
        (size_t)CFDataGetLength(p->relay), false, -1, -1, false);
}

static bool valid_data(CFTypeRef value) {
    return value && CFGetTypeID(value) == CFDataGetTypeID() && CFDataGetLength(value) > 0;
}

static bool root_peer(int fd) {
    uid_t uid;
    gid_t gid;
    struct timeval limit = {.tv_sec = 10};
    return getpeereid(fd, &uid, &gid) == 0 && uid == 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 &&
           setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0 &&
           setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit)) == 0;
}

static bool policy_address(const char *control, struct sockaddr_un *address) {
    // Bind permission to one specific, never-reused authorized session.
    const char prefix[] = "/private/tmp/flow-vpn-";
    const char suffix[] = "/control";
    size_t off = sizeof(prefix)-1;
    if (strlen(control) != off + 36 + sizeof(suffix)-1 || strncmp(control, prefix, off) != 0 ||
        strcmp(control+off+36, suffix) != 0) return false;
    char uuid[37] = {};
    uuid_t parsed;
    memcpy(uuid, control+off, 36);
    if (uuid_parse(uuid, parsed) != 0) return false;
    uuid_string_t canonical;
    uuid_unparse_upper(parsed, canonical);
    if (strcmp(uuid, canonical) != 0) return false;
    address->sun_family = AF_UNIX;
    address->sun_len = sizeof(*address);
    snprintf(address->sun_path, sizeof(address->sun_path), "/private/var/run/io.github.therealacaii.Flow.%s", uuid);
    return true;
}

static int policy_listener(const char *control, char *path) {
    struct sockaddr_un a = {};
    if (!policy_address(control, &a)) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
        close(fd);
        return -1;
    }
    if (chmod(a.sun_path, 0600) != 0 || listen(fd, 1) != 0) {
        close(fd);
        unlink(a.sun_path);
        return -1;
    }
    strlcpy(path, a.sun_path, sizeof(a.sun_path));
    return fd;
}

static bool write_bytes(int fd, const unsigned char *p, size_t count) {
    while (count && !stopping) {
        ssize_t n = send(fd, p, count, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        count -= (size_t)n;
    }
    return count == 0;
}

// The original user and the payload were both bound by the second privileged
// launch. The secondary host never opens a TUN or writes a DNS service.
static int forward_policy(CFDictionaryRef wrapper, const char *user) {
    CFDataRef payload = CFDictionaryGetValue(wrapper, CFSTR("payload"));
    CFStringRef session = CFDictionaryGetValue(wrapper, CFSTR("session"));
    char control[sizeof(((struct sockaddr_un *)0)->sun_path)];
    struct sockaddr_un a = {};
    if (!valid_data(payload) || CFDataGetLength(payload) > 2*1024*1024 ||
        !session || CFGetTypeID(session) != CFStringGetTypeID() ||
        !CFStringGetCString(session, control, sizeof(control), kCFStringEncodingUTF8) ||
        !policy_address(control, &a)) return 20;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 21;
    uint32_t header[] = {htonl((uint32_t)strtoul(user, NULL, 10)), htonl((uint32_t)CFDataGetLength(payload))};
    int code = 21;
    bool sent = connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0 && root_peer(fd) &&
                write_bytes(fd, (unsigned char *)header, sizeof(header)) &&
                write_bytes(fd, CFDataGetBytePtr(payload), (size_t)CFDataGetLength(payload));
    bool staged = false;
    while (sent && !stopping) {
        struct pollfd fds[] = {{STDIN_FILENO, POLLIN, 0}, {fd, POLLIN, 0}};
        int n = poll(fds, 2, 45000);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        unsigned char byte;
        if (fds[1].revents) {
            if (read(fd, &byte, 1) != 1) break;
            if (byte != GUARD_READY) { code = byte; break; }
            if (staged || !write_bytes(STDIN_FILENO, &byte, 1)) break;
            staged = true;
        }
        if (fds[0].revents && (read(STDIN_FILENO, &byte, 1) != 1 ||
            byte != 'C' || !staged || !write_bytes(fd, &byte, 1))) break;
    }
    close(fd);
    return code;
}

static bool read_replacement(int fd, uid_t user, const struct guarded_policy *active, struct guarded_policy *candidate) {
    uint32_t header[2];
    if (!read_all(fd, header, sizeof(header)) || ntohl(header[0]) != user) return false;
    size_t size = ntohl(header[1]);
    if (!size || size > 2*1024*1024) return false;
    CFMutableDataRef raw = CFDataCreateMutable(NULL, (CFIndex)size);
    if (!raw) return false;
    CFDataSetLength(raw, (CFIndex)size);
    bool ok = read_all(fd, CFDataGetMutableBytePtr(raw), size);
    CFPropertyListRef plist = ok ? CFPropertyListCreateWithData(NULL, raw, kCFPropertyListImmutable, NULL, NULL) : NULL;
    memset_s(CFDataGetMutableBytePtr(raw), size, 0, size);
    CFRelease(raw);
    if (!plist) return false;
    ok = CFGetTypeID(plist) == CFDictionaryGetTypeID() &&
         CFDictionaryGetValue(plist, CFSTR("retainProtection")) == kCFBooleanTrue;
    if (ok) {
        *candidate = policy_from_dictionary(plist);
        candidate->replacement = true;
        ok = valid_data(candidate->body) && (!candidate->relay || valid_data(candidate->relay)) &&
             candidate->domains && CFGetTypeID(candidate->domains) == CFArrayGetTypeID() &&
             candidate->port && CFGetTypeID(candidate->port) == CFNumberGetTypeID() &&
             valid_data(active->geometry) && valid_data(candidate->geometry) &&
             CFEqual(candidate->geometry, active->geometry);
    }
    CFRelease(plist);
    return ok;
}

// Poll original ownership and cancellation throughout staging. A staged stack
// can answer loopback health probes, but all system packet readers wait for C.
static bool stage_policy(const char *core, const struct guarded_policy *candidate, int update, int tun,
                         int *broker, pid_t *router, pid_t *relay) {
    *relay = start_policy_relay(core, candidate);
    if (candidate->relay && *relay < 0) return false;
    *router = start_policy_router(core, candidate, tun, broker, true);
    if (*router <= 0) return false;
    bool ready = false;
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 15000000000ULL;
    while (!stopping && clock_gettime_nsec_np(CLOCK_UPTIME_RAW) < deadline) {
        struct pollfd fds[] = {{STDIN_FILENO, POLLIN, 0}, {update, POLLIN, 0}, {*broker, POLLIN, 0}};
        int n = poll(fds, 3, 100);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 || fds[0].revents || child_exited(*router) || (*relay > 0 && child_exited(*relay))) return false;
        if (fds[2].revents) {
            int descriptor = -1;
            int message = receive_guard_message(*broker, &descriptor);
            if (descriptor >= 0) close(descriptor);
            if (message != 'S' || ready) return false;
            const unsigned char staged = GUARD_READY;
            if (!write_bytes(update, &staged, 1)) return false;
            ready = true;
            deadline = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 30000000000ULL;
        }
        if (fds[1].revents) {
            unsigned char action;
            return ready && recv(update, &action, 1, MSG_DONTWAIT) == 1 && action == 'C';
        }
    }
    return false;
}

static int backup = -1;
static bool backup_commit_uncertain = false;
static bool send_backup_command(int fd, unsigned char opcode);
static bool send_backup_profile(int fd, unsigned char opcode, CFDictionaryRef profile);

static void replace_policy(const char *core, int update, uid_t user, struct guarded_policy *active,
                           pid_t *router, pid_t *relay, int tun) {
    struct guarded_policy candidate = {};
    unsigned char status = 21;
    int broker = -1;
    if (!read_replacement(update, user, active, &candidate)) goto done;
    publish_guard_status(GUARD_PAUSED);
    reap(*router);
    reap(*relay);
    *relay = -1;
    *router = -1;
    drop_waiting_packets(tun);
    candidate.primary_dns_copy = active->primary_dns_copy;
    bool staged = stage_policy(core, &candidate, update, tun, &broker, router, relay);
    if (staged && !control_closed() &&
        register_site_dns(candidate.domains, candidate.port, &candidate.dns, true, candidate.primary_dns_copy) &&
        // The backup commits the resolver and the policy together before the
        // staged router can read a system packet, even if this host dies.
        (backup < 0 || send_backup_profile(backup, 'P', candidate.profile))) {
        if (backup >= 0 && !send_backup_command(backup, 'C')) {
            // The acknowledgement may have been lost after the authoritative
            // commit. Never restart the previous router on that uncertainty.
            backup_commit_uncertain = true;
            goto abort_stage;
        }
        drop_waiting_packets(tun);
        release_policy(active);
        *active = candidate;
        candidate = (struct guarded_policy){};
        if (backup < 0) publish_guard_status(GUARD_POLICY_COMMITTED);
        status = 0;
        if (send(broker, "C", 1, MSG_DONTWAIT) == 1) {
            publish_guard_status(GUARD_READY);
        } else {
            reap(*router);
            reap(*relay);
            *router = -1;
            *relay = -1;
        }
    }
abort_stage:
    if (status != 0) {
        if (backup >= 0 && staged && !stopping && !backup_commit_uncertain) (void)send_backup_command(backup, 'A');
        if (broker >= 0) (void)send(broker, "A", 1, MSG_DONTWAIT);
        reap(*router);
        reap(*relay);
        *router = -1;
        *relay = -1;
        // The supervisor retries the last committed settings on the same fd.
    }
done:
    if (broker >= 0) close(broker);
    release_policy(&candidate);
    (void)write_bytes(update, &status, 1);
}
