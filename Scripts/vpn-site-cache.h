// A pending ordinary TUN handoff, accessed only under the system tunnel lock.
// Store a single UUID and its FakeIP database per user in a root-only directory.
static const char site_cache_directory[] = "/private/var/run/io.github.therealacaii.Flow.site-cache";
static const char site_database[] = "flow-fakeip.db";
static const off_t site_database_limit = 256 * 1024 * 1024;

static bool valid_site_session(CFTypeRef value, char session[37]) {
    uuid_t parsed;
    char canonical[37];
    if (CFGetTypeID(value) != CFStringGetTypeID() ||
        CFStringGetLength(value) != 36 ||
        !CFStringGetCString(value, session, 37, kCFStringEncodingUTF8) ||
        strlen(session) != 36 || uuid_parse(session, parsed) != 0) return false;
    uuid_unparse_lower(parsed, canonical);
    if (strcasecmp(session, canonical) != 0) return false;
    memcpy(session, canonical, sizeof(canonical));
    return true;
}

static int open_site_cache_directory(bool create) {
    if (create && mkdir(site_cache_directory, 0700) != 0 && errno != EEXIST) return -1;
    int fd = open(site_cache_directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat identity;
    if (fd < 0 || (fstat(fd, &identity) == 0 && identity.st_uid == 0 &&
                   (identity.st_mode & 0777) == 0700)) return fd;
    close(fd);
    return -1;
}

static void site_cache_names(uid_t user, char pending[32], char temporary[32]) {
    snprintf(pending, 32, "%u", (unsigned)user);
    snprintf(temporary, 32, "%u.tmp", (unsigned)user);
}

static void discard_site_cache(int directory, uid_t user) {
    char pending[32], temporary[32];
    site_cache_names(user, pending, temporary);
    unlinkat(directory, pending, 0);
    unlinkat(directory, temporary, 0);
}

static bool site_cache_file(int fd, off_t *size) {
    struct stat identity;
    if (fd < 0 || fstat(fd, &identity) != 0 || !S_ISREG(identity.st_mode) || identity.st_uid != 0 ||
        identity.st_nlink != 1 || (identity.st_mode & 0777) != 0600 || identity.st_size <= 0) return false;
    *size = identity.st_size;
    return true;
}

static bool write_site_cache(int fd, const unsigned char *data, size_t count) {
    while (count && !stopping) {
        ssize_t n = write(fd, data, count);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        data += n;
        count -= (size_t)n;
    }
    return count == 0;
}

static bool copy_site_cache(int input, int output, off_t size) {
    unsigned char buffer[32768];
    while (size > 0) {
        size_t count = size > (off_t)sizeof(buffer) ? sizeof(buffer) : (size_t)size;
        if (!read_all(input, buffer, count) || !write_site_cache(output, buffer, count)) return false;
        size -= (off_t)count;
    }
    return true;
}

static bool restore_site_cache(int directory, int staging, uid_t user, const char session[37], bool resume) {
    if (!resume) {
        discard_site_cache(directory, user);
        return true;
    }
    char pending[32], temporary[32];
    site_cache_names(user, pending, temporary);
    unlinkat(directory, temporary, 0);
    int input = openat(directory, pending, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    off_t size;
    char saved_session[36];
    if (!site_cache_file(input, &size) || size <= (off_t)sizeof(saved_session) ||
        size > site_database_limit + (off_t)sizeof(saved_session) ||
        !read_all(input, saved_session, sizeof(saved_session)) || memcmp(session, saved_session, sizeof(saved_session)) != 0) {
        if (input >= 0) close(input);
        return false;
    }
    int output = openat(staging, site_database, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    bool copied = output >= 0 && copy_site_cache(input, output, size - (off_t)sizeof(saved_session));
    close(input);
    if (output >= 0 && close(output) != 0) copied = false;
    if (copied && unlinkat(directory, pending, 0) == 0) return true;
    if (output >= 0) unlinkat(staging, site_database, 0);
    return false;
}

static bool save_site_cache(int directory, int staging, uid_t user, const char session[37]) {
    char pending[32], temporary[32];
    site_cache_names(user, pending, temporary);
    unlinkat(directory, temporary, 0);
    int input = openat(staging, site_database, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    off_t size;
    if (!site_cache_file(input, &size) || size > site_database_limit) {
        if (input >= 0) close(input);
        return false;
    }
    int output = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    bool copied = output >= 0 && write_site_cache(output, (const unsigned char *)session, 36) &&
                  copy_site_cache(input, output, size) && fsync(output) == 0;
    close(input);
    if (output >= 0 && close(output) != 0) copied = false;
    if (copied && renameat(directory, temporary, directory, pending) == 0) return true;
    unlinkat(directory, temporary, 0);
    return false;
}
