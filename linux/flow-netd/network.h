// Included by netd.c. Keep the command set private to this translation unit.
static char *iptool;
#define IP(...) CMD(iptool, "-o", __VA_ARGS__)
#define NFT(...) CMD("/usr/sbin/nft", "-n", __VA_ARGS__)
#define TABLE "52525"
#define GUARD "flow_net1"
#define V4 "172.30.254.1/30"
#define V6 "fd42:666c:6f77::1/126"

// Never resume transport grants from a journal alone. A helper restart
// keeps the filter but requires explicit recovery by the authorized owner.
static char upstream_name[IF_NAMESIZE];
static unsigned upstream_index;
static char next_hop[INET6_ADDRSTRLEN];

static bool nft_batch(char *text) {
    return run(3, text, (char *const[]){"/usr/sbin/nft", "-f", "-", NULL});
}

static bool no_table(void) {
    // Only a successful inventory proves absence. A failed lookup alone
    // could also mean lost privileges or an unavailable nft backend.
    return NFT("list", "tables") && !strstr(out, "table inet " GUARD "\n");
}

static bool no_link(void) {
    return !if_nametoindex(TUN) && errno == ENODEV;
}

static bool ours(void) {
    return s.index && if_nametoindex(TUN) == s.index &&
        IP("link", "show", "dev", TUN) && strstr(out, s.marker);
}

static bool table_handle(char *number, size_t size) {
    unsigned long long handle;
    if (sscanf(out, "table inet " GUARD " { # handle %llu", &handle) != 1 || !handle)
        return false;
    snprintf(number, size, "%llu", handle);
    return true;
}

static bool guard_read(void) {
    char handle[32], chain[64], dest[128];
    snprintf(chain, sizeof chain, "chain %s {", s.marker);
    snprintf(dest, sizeof dest, "%s daddr %s tcp dport %s accept",
             s.family == 4 ? "ip" : "ip6", s.ip, s.port);
    if (!NFT("-a", "list", "table", "inet", GUARD) || strlen(out) >= sizeof s.firewall ||
        !table_handle(handle, sizeof handle) || !strstr(out, chain) || !strstr(out, "hook output") ||
        !strstr(out, "policy drop;") || !strstr(out, "meta skuid 0 ")) return false;
    char *mark = strstr(out, "mark 0x");
    unsigned value;
    int used = 0;
    if (!mark || sscanf(mark, "mark 0x%x %n", &value, &used) != 1 || value != s.mark ||
        strncmp(mark+used, dest, strlen(dest))) return false;
    // nft may resolve the numeric ifindex to a name until last close.
    char *name = strstr(out, "oif \"" TUN "\"");
    if (name) {
        if (!s.index || if_nametoindex(TUN) != s.index) return false;
        char tail[sizeof s.firewall];
        size_t prefix = (size_t)(name - out);
        if (prefix >= sizeof s.firewall ||
            !copy_text(tail, sizeof tail, name + strlen("oif \"" TUN "\""))) return false;
        size_t available = sizeof s.firewall - prefix;
        int n = snprintf(name, available, "oif %u%s", s.index, tail);
        if (n < 0 || (size_t)n >= available) return false;
    }
    return true;
}

// Only an exact extension of the saved chain is admissible during the
// write-ahead window. Keep all old object handles in the comparison.
static bool expected_extension(void) {
    char line[128];
    snprintf(line, sizeof line, "oif %u accept comment \"%s\"", s.index, s.marker);
    char *rule = strstr(out, line);
    if (!rule || !s.index) return false;
    char *start = rule;
    while (start > out && start[-1] != '\n') start--;
    char *p = start;
    while (*p == ' ' || *p == '\t') p++;
    if (p != rule && (strncmp(p, "meta ", 5) || p+5 != rule)) return false;
    char *end = strchr(rule, '\n');
    unsigned long long handle;
    int used = 0;
    if (!end || sscanf(rule + strlen(line), " # handle %llu%n", &handle, &used) != 1 ||
        !handle || rule + strlen(line) + used != end) return false;
    size_t prefix = (size_t)(start - out);
    return prefix <= strlen(s.firewall) && !memcmp(out, s.firewall, prefix) &&
        !strcmp(end + 1, s.firewall + prefix);
}

static bool initial_guard(void) {
    // IPv6 also needs neighbor solicitation/advertisement on its uplink.
    // Legacy journals still have the original two-rule shape.
    unsigned handles = 0, accepts = 0;
    for (char *p = out; (p = strstr(p, "# handle ")); p++) handles++;
    for (char *p = out; (p = strstr(p, " accept")); p++) accepts++;
    unsigned nd = s.version == 3 && s.family == 6;
    return handles == 4 + nd && accepts == 2 + nd &&
        (!nd || (strstr(out, "ip6 hoplimit 255") && strstr(out, "icmpv6 type"))) &&
        (strstr(out, "oif 1 accept") || strstr(out, "oif \"lo\" accept"));
}

static bool guard_ok(void) {
    if (!guard_read()) return false;
    if (s.phase == PREPARE) return initial_guard();
    return s.firewall[0] && (!strcmp(out, s.firewall) ||
        (s.phase == EXTENDING && expected_extension()));
}

static bool guard_install(void) {
    char batch[1536];
    int used = snprintf(batch, sizeof batch,
        "create table inet " GUARD "\n"
        "add chain inet " GUARD " %s { type filter hook output priority 300; policy drop; }\n"
        "add rule inet " GUARD " %s meta oif 1 accept\n"
        "add rule inet " GUARD " %s meta oifname \"%s\" meta skuid 0 meta mark %s %s daddr %s tcp dport %s accept\n",
        s.marker, s.marker, s.marker, upstream_name, s.hex, s.family == 4 ? "ip" : "ip6",
        s.ip, s.port);
    if (used < 0 || (size_t)used >= sizeof batch) return false;
    if (s.family == 6) {
        // A TCP session must keep working after the neighbor cache expires.
        // Permit only immediate-link NDP, without extension headers. No echo,
        // router advertisements, remote DNS or other user transport.
        // For a routed destination the neighbor is the gateway. Restrict
        // unicast solicitation and advertisement to that verified address.
        const char *neighbor = *next_hop ? next_hop : s.ip;
        int n = snprintf(batch + used, sizeof batch - used,
            "add rule inet " GUARD " %s meta oifname \"%s\" ip6 nexthdr 58 "
            "ip6 hoplimit 255 ip6 daddr { ff02::/16, %s } "
            "icmpv6 type { 135, 136 } icmpv6 code 0 accept\n",
            s.marker, upstream_name, neighbor);
        if (n < 0 || (size_t)n >= sizeof batch - used) return false;
    }
    if (!nft_batch(batch)) return false;
    crash_at("crash-create");
    if (!guard_ok() || !copy_text(s.firewall, sizeof s.firewall, out)) return false;
    s.phase = BLOCKED;
    return save();
}

static bool free_routes(char *af) {
    // 'show table 52525' fails when the FIB does not exist. Query all
    // numerically, so a named table cannot masquerade as an empty FIB.
    return IP("-N", af, "route", "show", "table", "all") &&
        !strstr(out, " table " TABLE " ") && !strstr(out, " dev " TUN " ");
}

static char *family(int i);

static bool policy_rules(char *af, bool active) {
    if (!IP("-N", af, "rule", "show")) return false;
    unsigned seen = 0;
    for (char *line = strtok(out, "\n"); line; line = strtok(NULL, "\n")) {
        if (active) {
            bool own = false;
            size_t n = strlen(line);
            for (int i = 0; i < RULE_COUNT; i++) {
                if (!strcmp(family(i), af) && strlen(s.rules[i]) == n+1 &&
                    !memcmp(line, s.rules[i], n)) {
                    if (seen & (8u << i)) return false;
                    seen |= 8u << i;
                    own = true;
                    break;
                }
            }
            if (own) continue;
        }
        unsigned pref;
        char table[16], extra;
        if (sscanf(line, "%u: from all lookup %15s %c", &pref, table, &extra) != 2) return false;
        unsigned bit = pref == 0 && (!strcmp(table,"255") || !strcmp(table,"local")) ? 1 :
            pref == 32766 && (!strcmp(table,"254") || !strcmp(table,"main")) ? 2 :
            pref == 32767 && (!strcmp(table,"253") || !strcmp(table,"default")) ? 4 : 0;
        if (!bit || (seen & bit)) return false;
        seen |= bit;
    }
    if (active) for (int i = 0; i < RULE_COUNT; i++)
        if (!strcmp(family(i), af) && !(seen & (8u << i))) return false;
    return (seen & 3) == 3;
}

static bool stock_rules(char *af) { return policy_rules(af, false); }

static bool route_device(const char *line, char name[IF_NAMESIZE]) {
    const char *dev = strstr(line, " dev ");
    if (!dev) return false;
    dev += 5;
    size_t count = strcspn(dev, " \t\n\\");
    // Restrict interface names interpolated into the nft batch. The caller
    // supplies neither the name nor a program to run.
    if (!count || count >= IF_NAMESIZE || dev[0] == '-' ||
        strspn(dev, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-") != count)
        return false;
    memcpy(name, dev, count);
    name[count] = 0;
    return strcmp(name, "lo") && strcmp(name, TUN);
}

static bool ordinary_link(char *name) {
    return IP("-d", "link", "show", "dev", name) && strstr(out, "link/ether ") &&
        !strstr(out, "tun type ") && !strstr(out, "wireguard ") && !strstr(out, "xfrm ") &&
        !strstr(out, "gretap ") && !strstr(out, "vxlan ") && !strstr(out, "geneve ");
}

static bool route_gateway(const char *line, int family, char addr[INET6_ADDRSTRLEN]) {
    const char *via = strstr(line, " via ");
    *addr = 0;
    if (!via) return true;
    char host[INET6_ADDRSTRLEN];
    if (sscanf(via+5, "%45s", host) != 1) return false;
    if (family == 6) {
        struct in6_addr a;
        return inet_pton(AF_INET6, host, &a) == 1 && !IN6_IS_ADDR_MULTICAST(&a) &&
            !IN6_IS_ADDR_UNSPECIFIED(&a) && !IN6_IS_ADDR_LOOPBACK(&a) &&
            !IN6_IS_ADDR_V4MAPPED(&a) && inet_ntop(AF_INET6,&a,addr,INET6_ADDRSTRLEN);
    }
    struct in_addr a;
    return inet_pton(AF_INET,host,&a) == 1 && inet_ntop(AF_INET,&a,addr,INET6_ADDRSTRLEN);
}

static bool ordinary_main(char *af) {
    if (!IP("-N", af, "route", "show", "table", "main")) return false;
    char gateways[16][IF_NAMESIZE];
    size_t n = 0;
    for (char *line = strtok(out, "\n"); line; line = strtok(NULL, "\n")) {
        // A split default may coexist with the original main default and
        // no policy rules. Reject even an incomplete pair during transition.
        if (!strncmp(line,"0.0.0.0/1 ",10) || !strncmp(line,"128.0.0.0/1 ",12) ||
            !strncmp(line,"::/1 ",5) || !strncmp(line,"8000::/1 ",9)) return false;
        if (strncmp(line, "default ", 8)) continue;
        if (n >= 16 || strstr(line, " nexthop ") || !route_device(line, gateways[n++])) return false;
    }
    for (size_t i = 0; i < n; i++) if (!ordinary_link(gateways[i])) return false;
    return true;
}

static bool uplink(struct record *r) {
    upstream_index = 0;
    if (!IP(r->family == 4 ? "-4" : "-6", "route", "get", r->ip) ||
        strstr(out, "local ") || strstr(out, "broadcast ") || !route_device(out, upstream_name) ||
        !route_gateway(out, r->family, next_hop) || !ordinary_link(upstream_name))
        return false;
    upstream_index = if_nametoindex(upstream_name);
    return upstream_index > 1;
}

// Some user-mode CPU translators support TUN but cannot forward SO_MARK.
// Check the exact kernel operation before making any change to the network.
static bool can_mark(int family) {
    int fd = socket(family, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0) return false;
    uint32_t expected = 1, actual = 0;
    socklen_t len = sizeof actual;
    bool ok = !setsockopt(fd, SOL_SOCKET, SO_MARK, &expected, sizeof expected) &&
        !getsockopt(fd, SOL_SOCKET, SO_MARK, &actual, &len) &&
        len == sizeof actual && actual == expected;
    close(fd);
    return ok;
}

static bool preflight(struct record *r) {
    if ((r->family != 4 && r->family != 6) || !can_mark(r->family == 4 ? AF_INET : AF_INET6) ||
        !can_watch() || !no_link() || !no_table() || !stock_rules("-4") || !stock_rules("-6") ||
        !free_routes("-4") || !free_routes("-6") || !ordinary_main("-4") ||
        !ordinary_main("-6") || !uplink(r) || !resolver()) return false;
    // Reject more specific and encompassing routes (except the ordinary default).
    char *net[] = {"172.30.254.0/30", "fd42:666c:6f77::/126"};
    for (int i = 0; i < 2; i++) {
        char *af = i ? "-6" : "-4";
        if (!IP(af, "route", "show", "table", "all", "root", net[i]) || *out ||
            !IP(af, "route", "show", "table", "all", "match", net[i])) return false;
        for (char *line = strtok(out, "\n"); line; line = strtok(NULL, "\n"))
            if (strncmp(line, "default ", 8)) return false;
    }
    return true;
}

static char *family(int i) {
    return (i ? i % 2 == 0 : s.family == 6) ? "-6" : "-4";
}

static bool read_rule(int i) {
    return IP("-N", family(i), "rule", "show", "pref", !i ? "10" : i <= 2 ? "11" : "12");
}

static bool change_rule(int i, char *op) {
    if (!i) return IP(family(i), "rule", op, "pref", "10", "to", s.ip,
        "fwmark", s.hex, "uidrange", "0-0", "ipproto", "tcp", "dport", s.port,
        "lookup", "main");
    // Both halves of the catch-all carry the session tag. Even a marked
    // packet missing any selector above must not fall through to main.
    if (i > 2) return IP(family(i), "rule", op, "pref", "12", "fwmark", s.hex, "lookup", TABLE);
    return IP(family(i), "rule", op, "pref", "11", "not", "fwmark", s.hex, "lookup", TABLE);
}

// Read complete fields without changing the saved rule or strtok's line cursor.
static bool lookup_table(const char *line, const char *table) {
    const char *space = " \t\r\n";
    bool lookup = false;
    while (*line) {
        line += strspn(line, space);
        if (!*line) break;
        size_t len = strcspn(line, space);
        if (lookup && len == strlen(table) && !memcmp(line, table, len)) return true;
        lookup = len == 6 && !memcmp(line, "lookup", len);
        line += len;
    }
    return false;
}

static bool tagged_rule(int i) {
    if (!*out || strlen(out) >= sizeof s.rules[i] || strchr(out, '\n') != out + strlen(out)-1)
        return false;
    char *p = strstr(out, "fwmark ");
    unsigned mark;
    int n = 0;
    if (!p || sscanf(p, "fwmark 0x%x%n", &mark, &n) != 1 || p[n] != ' ' || mark != s.mark)
        return false;
    if (i) return (!!strstr(out, "not ") == (i <= 2)) && lookup_table(out, TABLE);
    char dest[64], port[32];
    snprintf(dest, sizeof dest, "to %s ", s.ip);
    snprintf(port, sizeof port, "dport %s ", s.port);
    return !strstr(out, "not ") && strstr(out, dest) && strstr(out, "uidrange 0-0 ") &&
        (strstr(out, "ipproto tcp ") || strstr(out, "ipproto 6 ") ||
         strstr(out, "ipproto ipproto-6 ")) && strstr(out, port) &&
        (lookup_table(out, "main") || lookup_table(out, "254"));
}

static bool transport_route(void) {
    char name[IF_NAMESIZE], gateway[INET6_ADDRSTRLEN];
    return upstream_index && upstream_index == if_nametoindex(upstream_name) &&
        IP(family(0), "route", "get", s.ip, "mark", s.hex, "uid", "0", "ipproto",
           "tcp", "dport", s.port) &&
        route_device(out, name) && !strcmp(upstream_name, name) &&
        route_gateway(out, s.family, gateway) && !strcmp(gateway,next_hop) &&
        !strstr(out, "local ") && !strstr(out, "broadcast ") && ordinary_link(name);
}

static bool routes_ok(void) {
    if (!policy_rules("-4", true) || !policy_rules("-6", true) ||
        !ordinary_main("-4") || !ordinary_main("-6")) return false;
    for (int i = 1; i <= 2; i++)
        if (!IP(family(i), "route", "show", "table", TABLE) ||
            strncmp(out, "default dev " TUN " ", strlen("default dev " TUN " ")) ||
            strchr(out, '\n') != out + strlen(out)-1) return false;
    char uid[16];
    snprintf(uid, sizeof uid, "%u", s.uid);
    // Check an ordinary lookup and the one exact exception without sending packets.
    return IP(family(0), "route", "get", s.ip, "uid", uid, "ipproto", "tcp", "dport", s.port) &&
        strstr(out, " dev " TUN " ") &&
        IP(family(0), "route", "get", s.ip, "mark", s.hex, "uid", uid,
           "ipproto", "tcp", "dport", s.port) && strstr(out, " dev " TUN " ") &&
        transport_route();
}

static bool configure_routes(void) {
    for (int i = 1; i <= 2; i++)
        if (!IP(family(i), "route", "add", "default", "dev", TUN, "table", TABLE)) return false;
    for (int i = 0; i < RULE_COUNT; i++) {
        s.pending = i+1;
        if (!save() || !read_rule(i) || *out || !change_rule(i, "add")) return false;
        crash_at(i == 0 ? "crash-rule0" : i == 1 ? "crash-rule1" : i == 2 ? "crash-rule2" :
                 i == 3 ? "crash-rule3" : "crash-rule4");
        if (!read_rule(i) || !tagged_rule(i) ||
            !copy_text(s.rules[i], sizeof s.rules[i], out)) return false;
        s.pending = 0;
        if (!save()) return false;
    }
    return routes_ok();
}

static bool healthy(void) {
    char index[16];
    snprintf(index, sizeof index, "%u", s.index);
    return ours() && strstr(out, "mtu 1400 ") && strstr(out, "UP") &&
        IP("-4", "addr", "show", "dev", TUN) && strstr(out, V4) &&
        IP("-6", "addr", "show", "dev", TUN) && strstr(out, V6) &&
        !strstr(out, "tentative") && !strstr(out, "dadfailed") &&
        routes_ok() && dns_ok(index) && guard_ok();
}

static bool setup(sd_bus_message *m) {
    if (!guard_install() || !live(m)) return false;
    struct ifreq req = {.ifr_name=TUN, .ifr_flags=IFF_TUN|IFF_NO_PI|IFF_TUN_EXCL};
    tun = open("/dev/net/tun", O_RDWR|O_CLOEXEC);
    if (tun < 0) return false;
    struct ifreq actual = {0};
    if (ioctl(tun, TUNSETIFF, &req) < 0 || ioctl(tun, TUNGETIFF, &actual) < 0 ||
        !(actual.ifr_flags & IFF_TUN) || strcmp(actual.ifr_name, TUN)) {
        close(tun);
        tun = -1;
        return false;
    }
    s.index = if_nametoindex(TUN);
    if (!s.index || fail_alias() || !IP("link", "set", "dev", TUN, "alias", s.marker) ||
        !ours() || !save()) {
        // The exclusive nonpersistent fd has never left this process.
        // Close only that fd; Release must still confirm the link is gone.
        close(tun);
        tun = -1;
        return false;
    }
    if (!IP("link", "set", "dev", TUN, "mtu", "1400", "up") ||
        !IP("-4", "addr", "add", V4, "dev", TUN) ||
        !IP("-6", "addr", "add", V6, "dev", TUN, "nodad") ||
        !configure_routes()) return false;
    char index[16], batch[256];
    snprintf(index, sizeof index, "%u", s.index);
    snprintf(batch, sizeof batch,
        "add rule inet " GUARD " %s meta oif %u accept comment \"%s\"\n",
        s.marker, s.index, s.marker);
    if (!live(m) || !dns_set(index) || !guard_ok()) return false;
    s.phase = EXTENDING;
    if (!save() || !nft_batch(batch)) return false;
    crash_at("crash-extend");
    if (!guard_read() || !expected_extension() ||
        !copy_text(s.firewall, sizeof s.firewall, out)) return false;
    s.phase = BLOCKED;
    if (!save() || !healthy()) return false;
    s.phase = READY;
    if (save()) return true;
    s.phase = BLOCKED;
    return false;
}

static bool released_rules(char *af) {
    if (!IP("-N", af, "rule", "show")) return false;
    unsigned standard = 0;
    for (char *line = strtok(out, "\n"); line; line = strtok(NULL, "\n")) {
        unsigned pref;
        char table[16], extra;
        int pos = 0;
        if (sscanf(line, "%u:%n", &pref, &pos) != 1 || !pos ||
            (pref >= 10 && pref <= 12) || lookup_table(line + pos, TABLE)) return false;
        // Preserve unrelated policy routing. Still require the two base
        // lookups, and never waive a collision at any Flow priority.
        if (sscanf(line, "%u: from all lookup %15s %c", &pref, table, &extra) != 2) continue;
        if (pref == 0 && (!strcmp(table, "255") || !strcmp(table, "local"))) standard |= 1;
        if (pref == 32766 && (!strcmp(table,"254") || !strcmp(table,"main"))) standard |= 2;
    }
    return standard == 3;
}

static const char *state(bool owner) {
    if (!s.uid) {
        if (!can_mark(AF_INET) || !can_watch() || !no_table() || !no_link() ||
            !free_routes("-4") || !free_routes("-6") || !resolver()) return "unknown";
        if (stock_rules("-4") && stock_rules("-6") && ordinary_main("-4") &&
            ordinary_main("-6")) return "idle";
        return released_rules("-4") && released_rules("-6") ? "conflict" : "unknown";
    }
    if (owner && s.phase == READY && s.version == 3 && healthy()) return "active";
    return guard_ok() ? "held" : "unknown";
}

static bool matching_rule(int i) {
    if (!read_rule(i)) return false;
    if (!*out) return true;
    if (s.rules[i][0]) return !strcmp(out, s.rules[i]);
    // An interrupted add has a durable intent but not yet a readback.
    // Also use the complete original selectors for the kernel delete.
    return s.pending == (unsigned)i+1 && tagged_rule(i);
}

static bool network_clear(void) {
    char name[IF_NAMESIZE];
    if (s.index && (if_indextoname(s.index, name) || (errno != ENXIO && errno != ENODEV))) return false;
    return no_link() && free_routes("-4") && free_routes("-6") &&
        released_rules("-4") && released_rules("-6");
}

static bool restored(void) { return network_clear() && resolver(); }

static bool release(sd_bus_message *m) {
    if (s.phase != REMOVING) {
        bool missing = no_table();
        if (missing) {
            // Once absence is proven, no subsequent table can be adopted
            // by this cleanup, including after a retry or daemon restart.
            s.firewall[0] = 0;
        } else {
            if (!guard_ok()) return false;
            if ((s.phase == PREPARE || s.phase == EXTENDING) &&
                !copy_text(s.firewall, sizeof s.firewall, out)) return false;
        }
        s.phase = RELEASING;
        if (!save()) return false;
        for (int i = 0; i < RULE_COUNT; i++)
            if (!matching_rule(i)) return false;
        if (!live(m) || (missing && !no_table())) return false;
        if (!no_link()) {
            char index[16];
            snprintf(index, sizeof index, "%u", s.index);
            if (!ours() || !dns_revert(index) || !ours()) return false;
        }
        // Never delete a link by name. Non-persistent TUNs and their routes
        // disappear on last close; a surviving recipient must first close it.
        if (tun >= 0) { close(tun); tun = -1; }
        if (!no_link()) return false;
        for (int i = RULE_COUNT-1; i >= 0; i--) {
            if (!matching_rule(i)) return false;
            if (!*out) continue;
            if (!change_rule(i, "del") || !read_rule(i) || *out) return false;
        }
        if (!restored() || !(missing ? no_table() : guard_ok())) return false;
        s.phase = REMOVING;
        if (!save()) return false;
        crash_at("crash-removing");
    }
    if (s.phase == REMOVING && !no_table()) {
        char handle[32];
        if (!restored() || !guard_ok() || !table_handle(handle, sizeof handle) ||
            !live(m) || !NFT("delete", "table", "inet", "handle", handle)) return false;
        crash_at("crash-removed");
    }
    if (!no_table() || !restored() || unlink("session")) return false;
    retire_watch();
    if (fsync(dir)) _exit(1);
    memset(&s, 0, sizeof s);
    upstream_index = 0;
    return true;
}
