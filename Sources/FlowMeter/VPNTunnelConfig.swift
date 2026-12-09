import Darwin
import Foundation

enum VPNTunnelMode: String, Codable, CaseIterable, Sendable {
    case full, split
}

enum VPNServerStack: String, Codable, CaseIterable, Sendable {
    case automatic, system, gvisor, mixed

    var title: String {
        switch self {
        case .automatic: tr("Автоматически")
        case .system: tr("Системный")
        case .gvisor: "gVisor"
        case .mixed: tr("Смешанный")
        }
    }
}

enum VPNServerDNS: String, Codable, CaseIterable, Sendable {
    case cloudflare, quad9, google

    var title: String {
        switch self {
        case .cloudflare: "Cloudflare"
        case .quad9: "Quad9"
        case .google: "Google"
        }
    }

    var endpoint: (address: String, name: String) {
        switch self {
        case .cloudflare: ("1.1.1.1", "cloudflare-dns.com")
        case .quad9: ("9.9.9.9", "dns.quad9.net")
        case .google: ("8.8.8.8", "dns.google")
        }
    }
}

struct VPNServerSettings: Codable, Equatable, Sendable {
    var name: String?
    var tunEnabled = true
    var mtu = 1400
    var stack: VPNServerStack = .automatic
    var dns: VPNServerDNS = .cloudflare
    var killSwitch: Bool?

    func normalized() throws -> Self {
        var result = self
        let text = name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard text.count <= 120, !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw VPNIssue("Введите название сервера до 120 символов.")
        }
        guard (1280...9000).contains(mtu) else {
            throw VPNIssue("Введите MTU от 1280 до 9000.")
        }
        result.name = text.isEmpty ? nil : text
        result.killSwitch = killSwitch == true ? true : nil
        return result
    }
}

struct VPNTunnelSettings: Codable, Equatable, Sendable {
    var mode: VPNTunnelMode = .split
    var includedCIDRs: [String] = []
    var excludedCIDRs: [String] = []
    var defaultDirect = false

    var supportsKillSwitch: Bool {
        switch mode {
        case .full: defaultDirect
        case .split: !defaultDirect && !includedCIDRs.isEmpty
        }
    }

    func normalized() throws -> Self {
        guard includedCIDRs.count <= 256, excludedCIDRs.count <= 256 else {
            throw VPNIssue("Для туннеля можно задать до 256 включений и 256 исключений.")
        }
        let included = try TunnelPrefix.unique(includedCIDRs)
        let excluded = try TunnelPrefix.unique(excludedCIDRs)
        if mode == .split {
            guard !included.isEmpty else { throw VPNIssue("Укажите хотя бы один IP-адрес или диапазон для выборочного туннеля.") }
            guard !included.contains(where: { $0.bits == 0 }) else {
                throw VPNIssue("Для маршрута по умолчанию выберите полный туннель. Для выборочного укажите конкретные диапазоны.")
            }
            guard included.contains(where: { candidate in !excluded.contains(where: { $0.contains(candidate) }) }) else {
                throw VPNIssue("Исключения покрывают все включённые диапазоны.")
            }
        }
        return Self(mode: mode, includedCIDRs: included.map(\.description), excludedCIDRs: excluded.map(\.description), defaultDirect: defaultDirect)
    }
}

struct TunnelConfiguration: Equatable {
    var settings: VPNTunnelSettings
    var routes: [VPNRouteRule]
    var server: VPNServerSettings
    var targets: [String: VPNNode]
    var groups: [VPNServerGroup]

    init(settings: VPNTunnelSettings, routes: [VPNRouteRule], server: VPNServerSettings, targets: [String: VPNNode] = [:], groups: [VPNServerGroup] = []) {
        self.groups = groups
        self.targets = targets
        self.settings = settings
        self.routes = routes
        self.server = server
        self.server.name = nil
        self.server.killSwitch = settings.supportsKillSwitch && server.killSwitch == true ? true : nil
        if settings.mode == .full { self.settings.includedCIDRs = [] }
        else { self.server.dns = .cloudflare } // IP ranges keep the Mac's DNS.
        if routes.contains(where: { $0.isEnabled && $0.routingApp != nil }) { self.server.stack = .gvisor }
        else if server.stack == .automatic { self.server.stack = .system }
    }

    /// The retained utun keeps the Darwin routes, interface addresses and MTU.
    /// Packet stack, scoped DNS, outbounds and matchers belong to the replaceable router.
    func canReplacePolicy(of active: Self) -> Bool {
        server.tunEnabled && active.server.tunEnabled && server.killSwitch == true && active.server.killSwitch == true &&
            server.mtu == active.server.mtu && settings.mode == active.settings.mode &&
            Set(settings.includedCIDRs) == Set(active.settings.includedCIDRs) &&
            Set(settings.excludedCIDRs) == Set(active.settings.excludedCIDRs)
    }

    static func == (left: Self, right: Self) -> Bool {
        left.groups.elementsEqual(right.groups, by: { $0.routesLike($1) }) && left.settings == right.settings && left.server == right.server && left.targets.hasSameRouteTargets(as: right.targets) &&
            VPNRouteRule.sameRouting(left.routes, right.routes)
    }
}

struct PreparedTunnel {
    let observationEndpoint: VPNObservationEndpoint
    let addresses: [String]
    let proof: TunnelProof
    let xray: XrayBridge?
    let primaryRelay: ProtectedPrimaryRelay?
    let relayProof: TunnelProof?
    let upstreamProbe: TunnelUpstreamProbe
    let payload: Data
    let reservedPorts: Set<UInt16>
    let retainsSiteAddresses: Bool
    let siteCacheSession: UUID?
    let resumesSiteCache: Bool

    init(node: VPNNode, configuration: TunnelConfiguration, addresses: [String], excluding activePorts: Set<UInt16> = [],
         preserveSiteAddresses: Bool = false, continuingSiteCache: UUID? = nil) throws {
        self.addresses = addresses
        let settings = configuration.settings
        let server = configuration.server
        var occupied = activePorts
        let proof = try TunnelProof.make(excluding: occupied)
        occupied.insert(proof.port)
        let endpoint = try VPNObservationEndpoint(excluding: occupied)
        occupied.insert(endpoint.port)
        let probe = TunnelUpstreamProbe(port: try VPNObservationEndpoint(excluding: occupied).port)
        occupied.insert(probe.port)
        let primary = server.killSwitch == true ? try ScopedVPNRelay.make(excluding: occupied) : nil
        if let primary { occupied.insert(primary.port) }
        // An explicitly named node (also in a group) keeps its own outbound,
        // even when that node happens to be the primary at connection time.
        let bridges = try XrayBridge.prepare(main: primary == nil ? node : nil, targets: configuration.targets,
                                             excluding: occupied)
        occupied = bridges.occupied
        retainsSiteAddresses = settings.mode == .full &&
            (preserveSiteAddresses || continuingSiteCache != nil ||
             !VPNTunnelConfig.scopedDomains(settings: settings, routes: configuration.routes).isEmpty)
        // A protected policy already shares its root staging directory. An ordinary
        // reconnect gets a fresh directory and needs a one-use handoff.
        resumesSiteCache = retainsSiteAddresses && continuingSiteCache != nil
        if retainsSiteAddresses, primary == nil {
            siteCacheSession = continuingSiteCache ?? UUID()
        } else {
            siteCacheSession = resumesSiteCache ? continuingSiteCache : nil
        }
        var config = try VPNTunnelConfig.configuration(node: node, settings: settings, routes: configuration.routes,
                                                       bootstrapAddresses: addresses, serverSettings: server, xray: bridges.primary,
                                                       targets: configuration.targets, bridges: bridges.extra, groups: configuration.groups,
                                                       upstreamProbe: probe, primaryRelay: primary,
                                                       retainSiteAddresses: retainsSiteAddresses)
        var readiness: TunnelProof?
        var relayConfiguration: Data?
        if let primary, !configuration.targets.isEmpty {
            let relayProof = try TunnelProof.make(excluding: occupied)
            occupied.insert(relayProof.port)
            let fixed = try VPNTunnelConfig.protect(config, relay: primary, occupied: occupied, separatePrimary: true)
            config = fixed.router
            relayConfiguration = try relayProof.attach(to: fixed.relay)
            occupied = fixed.occupied
            readiness = relayProof
        }
        primaryRelay = try primary.map {
            try ProtectedPrimaryRelay(node: node, addresses: addresses, listener: $0, dns: server.dns, occupied: occupied)
        }
        let cleanRules = try configuration.routes.map { try $0.normalized() }
        let scope = VPNTunnelConfig.scopedDNS(settings: settings, routes: cleanRules)
        let router = try proof.attach(to: config, domains: scope.suffixes, exactDomains: scope.exactHosts)
        observationEndpoint = endpoint
        payload = try TunnelPayload(configuration: endpoint.attach(to: router, rules: cleanRules),
                                    relayConfiguration: relayConfiguration, dnsPort: proof.port, domains: scope.domains,
                                    retainProtection: server.killSwitch == true, siteCacheSession: siteCacheSession,
                                    resumeSiteCache: resumesSiteCache ? true : nil).encoded()
        self.proof = proof
        reservedPorts = occupied.subtracting(activePorts)
        self.xray = bridges.process
        self.relayProof = readiness
        upstreamProbe = probe
    }
}

struct ScopedVPNRelay {
    let port: UInt16
    let key: String

    var inbound: [String: Any] {
        ["type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": key,
         "listen": "127.0.0.1", "listen_port": Int(port)]
    }

    var outbound: [String: Any] {
        ["type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": key,
         "tag": "selected", "server": "127.0.0.1", "server_port": Int(port), "bind_interface": "lo0"]
    }

    static func make(excluding occupied: Set<UInt16>) throws -> Self {
        var random = SystemRandomNumberGenerator()
        let key = Data((0..<16).map { _ in UInt8.random(in: .min ... .max, using: &random) })
        return try Self(port: LoopbackPort.availableForTCPAndUDP(excluding: occupied), key: key.base64EncodedString())
    }
}

/// Generates configuration only. No process, interface, system route or DNS setting is created here.
enum VPNTunnelConfig {
    typealias Object = [String: Any]
    static let ipv4Address = "172.31.255.253/30"
    static let ipv6Address = "fd42:706f:746f:6b::1/126"
    static let siteDNS = "potok-site-dns"
    private static let endpointDNSPrefix = "potok-endpoint-dns-"
    static let siteIPv4 = "198.18.0.0/15"
    static let siteIPv6 = "2001:2::/48"
    static let maxScopedDNSDomains = 512

    struct DNSScope {
        let exactHosts: [String]
        let suffixes: [String]
        var domains: [String] { (exactHosts + suffixes).sorted() }
    }

    static func scopedDNS(settings: VPNTunnelSettings, routes: [VPNRouteRule]) -> DNSScope {
        var suffixes = Set<String>()
        var exact = Set<String>()
        if settings.mode == .full {
            for rule in routes where rule.isEnabled {
                if let host = rule.routingDomain.flatMap(VPNDomainBatch.domain) {
                    if rule.domainIsExact == true { exact.insert(host) }
                    else { suffixes.insert(host) }
                }
                for member in rule.relatedMembers {
                    if member.includesSubdomains { suffixes.insert(member.host) }
                    else { exact.insert(member.host) }
                }
            }
        }
        return DNSScope(exactHosts: exact.subtracting(suffixes).sorted(), suffixes: suffixes.sorted())
    }

    static func scopedDomains(settings: VPNTunnelSettings, routes: [VPNRouteRule]) -> [String] {
        scopedDNS(settings: settings, routes: routes).domains
    }

    static func validateScopedDNS(settings: VPNTunnelSettings, routes: [VPNRouteRule]) throws {
        let domains = scopedDomains(settings: settings, routes: routes)
        guard !domains.isEmpty else { return }
        guard domains.count <= maxScopedDNSDomains else {
            throw VPNIssue("Для временной настройки DNS доступно до 512 доменов с учётом связанных адресов.")
        }
        let ranges = try [siteIPv4, siteIPv6].map(TunnelPrefix.init)
        let excluded = try settings.excludedCIDRs.map(TunnelPrefix.init)
        guard excluded.allSatisfy({ prefix in
            ranges.allSatisfy { !prefix.contains($0) && !$0.contains(prefix) }
        }) else { throw VPNIssue("Исключения перекрывают служебный диапазон правил по сайтам.") }
    }

    // Binding sing-box's outer socket does not bind sockets subsequently opened by a local upstream proxy.
    private static let localProxyIssue = VPNIssue("Системному туннелю нужен удалённый сервер. Для прокси на этом Mac выберите режим локального прокси.")

    static func checkEndpoint(_ host: String) throws {
        let name = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if name == "localhost" || name.hasSuffix(".localhost") { throw localProxyIssue }
        if let literal = try? TunnelPrefix(name), literal.isLoopbackOrUnspecified { throw localProxyIssue }
    }

    /// Resolve the outer connection before creating TUN so that DNS for the proxy cannot depend on the proxy.
    static func bootstrapAddresses(for node: VPNNode) async throws -> [String] {
        try checkEndpoint(node.host)
        if let literal = try? TunnelPrefix.address(node.host) { return [literal] }
        let host = try VPNOutboundParser.canonicalHost(node.host)
        let addresses = try await Task.detached(priority: .userInitiated) {
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC
            hints.ai_socktype = SOCK_STREAM
            var head: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(host, nil, &hints, &head) == 0, let head else {
                throw VPNIssue("До запуска туннеля не удалось определить IP-адрес сервера.")
            }
            defer { freeaddrinfo(head) }
            var result: [String] = []
            var next: UnsafeMutablePointer<addrinfo>? = head
            while let record = next {
                let info = record.pointee
                next = info.ai_next
                var storage = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                guard let addr = info.ai_addr,
                      getnameinfo(addr, info.ai_addrlen, &storage, socklen_t(storage.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
                let numeric = String(decoding: storage.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                if let ip = try? TunnelPrefix.address(numeric), !result.contains(ip) {
                    try checkEndpoint(ip)
                    result.append(ip)
                }
                if result.count == 64 { break }
            }
            guard !result.isEmpty else { throw VPNIssue("До запуска туннеля не удалось определить IP-адрес сервера.") }
            return result
        }.value
        try Task.checkCancellation()
        return addresses
    }

    static func configuration(node: VPNNode, settings: VPNTunnelSettings, routes: [VPNRouteRule],
                              bootstrapAddresses: [String] = [], serverSettings: VPNServerSettings = .init(),
                              xray: XrayBridge? = nil, targets: [String: VPNNode] = [:], bridges: [String: XrayBridge] = [:],
                              groups: [VPNServerGroup] = [], upstreamProbe: TunnelUpstreamProbe? = nil,
                              primaryRelay: ScopedVPNRelay? = nil, retainSiteAddresses: Bool = false) throws -> Data {
        let options = try settings.normalized()
        let serverSettings = try serverSettings.normalized()
        guard routes.count <= 256, bootstrapAddresses.count <= 64 else { throw VPNIssue("Слишком много правил или адресов сервера.") }
        try checkEndpoint(node.host)
        guard primaryRelay != nil || node.usesXray == (xray != nil) else { throw VPNIssue("Проверьте параметры сервера XHTTP.") }
        var upstream = try primaryRelay?.outbound ?? xray?.selected ?? approvedOutbound(node)
        let fixedMain = primaryRelay == nil ? node : nil
        let isFull = options.mode == .full
        let domains = scopedDomains(settings: options, routes: routes)
        let findProcess = routes.contains { $0.isEnabled && $0.routingApp != nil }
        let interceptAllDNS = isFull && !options.defaultDirect
        let xrayProtection = xray != nil && serverSettings.killSwitch == true && options.supportsKillSwitch
        try validateScopedDNS(settings: options, routes: routes)
        let networks = options.includedCIDRs
        var addresses: [String] = []
        // Darwin builds a default route for each configured family without an explicit route.
        if isFull || networks.contains(where: { !$0.contains(":") }) { addresses.append(ipv4Address) }
        if isFull || networks.contains(where: { $0.contains(":") }) { addresses.append(ipv6Address) }
        let stack = findProcess ? "gvisor" : (serverSettings.stack == .automatic ? "system" : serverSettings.stack.rawValue)
        var tun: Object = ["type": "tun", "tag": "tun-in", "address": addresses, "auto_route": true,
                           "mtu": serverSettings.mtu, "stack": stack,
                           "dns_mode": interceptAllDNS ? "hijack" : "disabled"]
        if !isFull {
            tun["route_address"] = options.includedCIDRs
        }
        if !options.excludedCIDRs.isEmpty { tun["route_exclude_address"] = options.excludedCIDRs }

        // The socket to the proxy is bound by auto_detect_interface. Pin its DNS lookup separately,
        // preserving the domain in the outbound for TLS, REALITY and WebSocket host defaults.
        let resolver = isFull ? "tunnel-dns" : "system-dns"
        var servers: [Object] = []
        if isFull {
            let dns = serverSettings.dns.endpoint
            var dnsServer: Object = ["type": "https", "tag": resolver, "server": dns.address, "path": "/dns-query",
                                     "tls": ["enabled": true, "server_name": dns.name] as Object]
            if !xrayProtection && primaryRelay == nil { dnsServer["detour"] = "selected" }
            servers.append(dnsServer)
        } else {
            servers.append(["type": "local", "tag": resolver])
        }
        if !domains.isEmpty || retainSiteAddresses {
            servers.append(["type": "fakeip", "tag": siteDNS, "inet4_range": siteIPv4, "inet6_range": siteIPv6])
        }
        var outerResolver = resolver
        if primaryRelay == nil, (try? TunnelPrefix.address(node.host)) == nil {
            let ips = try bootstrapAddresses.map(TunnelPrefix.address)
            for ip in ips { try checkEndpoint(ip) }
            guard !ips.isEmpty else { throw VPNIssue("Перед запуском туннеля определите IP-адрес сервера.") }
            // The hosts transport uses the exact question name without its terminal dot.
            let name = node.host.hasSuffix(".") ? String(node.host.dropLast()) : node.host
            servers.append(["type": "hosts", "tag": "bootstrap", "predefined": [name: ips]])
            if xray == nil { upstream["domain_resolver"] = "bootstrap" }
            outerResolver = "bootstrap"
        }

        var inbounds: [Object] = [tun]
        var direct: Object = ["type": "direct", "tag": "direct"]
        if !isFull {
            let excluded = try options.excludedCIDRs.map(TunnelPrefix.init)
            let hosts = try networks.map(TunnelPrefix.init).filter { host in
                host.isIPv6LANHostCandidate && !excluded.contains { $0.contains(host) }
            }
            if !hosts.isEmpty {
                direct["flow_onlink_ipv6"] = hosts.map { String($0.description.dropLast("/128".count)) }
            }
        }
        var outbounds: [Object] = [upstream, direct]
        var ordered: [Object] = []
        if let xray {
            inbounds.append(xray.singBoxInbound)
            outbounds.append(xray.outerOutbound(resolver: outerResolver))
            ordered.append(xray.outerRule(for: node))
        }
        if let upstreamProbe {
            inbounds.append(["type": "direct", "tag": TunnelUpstreamProbe.tag, "listen": "127.0.0.1",
                             "listen_port": Int(upstreamProbe.port), "network": "tcp",
                             "override_address": TunnelUpstreamProbe.host, "override_port": 443])
            ordered.append(["inbound": [TunnelUpstreamProbe.tag], "action": "route", "outbound": "selected"])
        }
        if interceptAllDNS { ordered.append(["inbound": ["tun-in"], "port": [53], "action": "hijack-dns"]) }
        let needsDomains = routes.contains { $0.isEnabled && $0.routingDomain != nil }
        if needsDomains {
            // sing-box restores the hostname of a FakeIP before matching rules.
            // Only inspect literal destinations: an ECH outer name or HTTP Host
            // must not replace the site the scoped resolver already identified.
            ordered.append(["inbound": ["tun-in"], "ip_cidr": ["0.0.0.0/0", "::/0"],
                            "action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "300ms"])
        }
        let compiledRules = try RoutingRuleMatcher.entries(routes)
        let dependencies = isFull ? Set(compiledRules.flatMap { $0.0.relatedMembers }) : []
        for (index, entry) in compiledRules.enumerated() {
            let (rule, matcher) = entry
            if let ambiguous = try ambiguousAddressMatch(rule, dependencies: dependencies) {
                ordered.append(guardAmbiguousAddress([ambiguous]))
            }
            var match = matcher.kernelMatch()
            if isFull, rule.action != .block, !rule.relatedMembers.isEmpty {
                let related = Set(rule.relatedMembers)
                let exceptions = try compiledRules[(index + 1)...].compactMap { later, _ -> Object? in
                    guard later.routingDomain != nil else { return nil }
                    return try ambiguousAddressMatch(later, dependencies: related)
                }
                if !exceptions.isEmpty {
                    // An explicit domain exception also overrides the parent's
                    // dependency at this position. Do not treat missing IP as
                    // proof that the exception does not apply.
                    let anyException: Object = ["type": "logical", "mode": "or", "rules": exceptions]
                    ordered.append(guardAmbiguousAddress([match, anyException]))
                }
            }
            match.merge(VPNRuleDestinations.action(rule, main: fixedMain, targets: targets, groups: groups)) { _, new in new }
            ordered.append(match)
        }
        var route: Object = ["auto_detect_interface": true, "default_domain_resolver": resolver,
                             "final": options.defaultDirect ? "direct" : "selected", "rules": ordered]
        if findProcess { route["find_process"] = true }
        if options.supportsKillSwitch && serverSettings.killSwitch == true {
            let protectedRules = routes.filter { $0.isEnabled && $0.action == .server }
            let requireProcess = protectedRules.contains { $0.routingApp != nil }
            let requireDomain = protectedRules.contains { $0.routingDomain != nil }
            if requireProcess || requireDomain {
                route["flow_fail_closed"] = ["require_process": requireProcess, "require_domain": requireDomain]
            }
        }
        var config: Object = [
            "log": ["disabled": true],
            "inbounds": inbounds, "outbounds": outbounds,
            "dns": ["servers": servers, "final": resolver, "reverse_mapping": needsDomains && isFull] as Object,
            "route": route
        ]
        // A browser may still connect to a synthetic address issued by the previous
        // router. Keep its hostname mapping across policy changes and guard recovery,
        // including deletion of the last domain rule. Only the helper can pass
        // this database to a new staging directory during an ordinary reconnect.
        if retainSiteAddresses {
            config["experimental"] = ["cache_file": ["enabled": true, "store_fakeip": true, "flow_durable_fakeip": true,
                                                     "path": "flow-fakeip.db"] as Object]
        }
        if !groups.isEmpty || targets.keys.contains(where: { $0 != fixedMain?.id }) {
            // Resolve secondary gateways directly through a numeric DNS endpoint,
            // independent of the primary tunnel and scoped fake-IP responses.
            let upstreamDNS = serverSettings.dns.endpoint
            servers.append(["type": "https", "tag": "rule-bootstrap", "server": upstreamDNS.address,
                            "tls": ["enabled": true, "server_name": upstreamDNS.name] as Object])
            var dns = config["dns"] as? Object ?? [:]
            dns["servers"] = servers
            config["dns"] = dns
            let allowGroupFallback = !(options.supportsKillSwitch && serverSettings.killSwitch == true)
            try VPNRuleDestinations.attach(targets, main: fixedMain, bridges: bridges, config: &config, resolver: "rule-bootstrap",
                                           tunnel: true, groups: groups, allowGroupFallback: allowGroupFallback)
        }
        VPNEndpointImport.placeEndpoints(in: &config)
        if !domains.isEmpty || upstreamProbe != nil {
            prepareEndpointDNS(in: &config, provider: serverSettings.dns)
        }
        return try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    static func mayBlockRelatedAddress(settings: VPNTunnelSettings, routes: [VPNRouteRule], flow: RoutingRuleInput) -> Bool {
        guard settings.mode == .full, let host = flow.domain.flatMap(VPNDomainBatch.domain),
              routes.contains(where: { $0.isEnabled && $0.action != .direct && $0.routingCIDR != nil }),
              routes.contains(where: { $0.isEnabled && $0.relatedMembers.contains(where: { $0.matches(host) }) }),
              let compiled = try? RoutingRuleMatcher.entries(routes) else { return false }
        var withoutIP = flow
        withoutIP.ip = nil
        let subject: Set<VPNServiceDomains.Member> = [.init(host: host, includesSubdomains: false)]
        func mayBlock(_ rule: VPNRouteRule) -> Bool {
            guard !ambiguousAddressScope(rule, dependencies: subject).isEmpty,
                  let requirements = try? RoutingRuleConditions(rule) else { return false }
            return requirements.missingFields(for: withoutIP, checkingAddress: false) != nil
        }
        for (index, entry) in compiled.enumerated() {
            let (rule, matcher) = entry
            if mayBlock(rule) { return true }
            guard let missing = matcher.missingFields(for: withoutIP) else { continue }
            if rule.action != .block, rule.relatedMembers.contains(where: { $0.matches(host) }),
               compiled[(index + 1)...].contains(where: { $0.0.routingDomain != nil && mayBlock($0.0) }) {
                return true
            }
            if missing.isEmpty { return false }
        }
        return false
    }

    private static func ambiguousAddressScope(_ rule: VPNRouteRule,
                                              dependencies: Set<VPNServiceDomains.Member>) -> Set<VPNServiceDomains.Member> {
        guard rule.action != .direct, rule.routingCIDR != nil else { return [] }
        guard let host = rule.routingDomain else { return dependencies }
        let required = VPNServiceDomains.Member(host: host, includesSubdomains: rule.domainIsExact != true)
        return Set(dependencies.compactMap { member in
            if member.matches(host) && (member.includesSubdomains || !required.includesSubdomains) { return required }
            return required.matches(member.host) ? member : nil
        })
    }

    private static func ambiguousAddressMatch(_ rule: VPNRouteRule,
                                              dependencies: Set<VPNServiceDomains.Member>) throws -> Object? {
        let affected = ambiguousAddressScope(rule, dependencies: dependencies)
        guard !affected.isEmpty else { return nil }
        var domains: Object = [:]
        let exact = affected.filter { !$0.includesSubdomains }.map(\.host).sorted()
        let suffixes = affected.filter(\.includesSubdomains).map(\.host).sorted()
        if !exact.isEmpty { domains["domain"] = exact }
        if !suffixes.isEmpty { domains["domain_suffix"] = suffixes }
        return try RoutingRuleConditions(rule).kernelMatch(domainMatch: domains, checkingAddress: false)
    }

    private static func guardAmbiguousAddress(_ conditions: [Object]) -> Object {
        // The core restores a FakeIP's domain before matching. Such a TUN
        // destination has no real address or IP version. Preserve the scope's
        // identity and reject before skipping a rule that could protect it.
        let missingAddress: Object = ["type": "logical", "mode": "or", "invert": true,
                                      "rules": [["ip_version": 4], ["ip_version": 6]]]
        return ["type": "logical", "mode": "and", "action": "reject",
                "rules": [["inbound": ["tun-in"]] as Object, missingAddress] + conditions]
    }

    // WireGuard, OpenVPN and OpenConnect forward IP packets. sing-box's TUN
    // pre-match rejects a synthetic address for these endpoints unless the
    // route has already resolved it. Resolve only after its conditions match,
    // through the selected endpoint (or group), before the terminal route.
    private static func prepareEndpointDNS(in config: inout Object, provider: VPNServerDNS) {
        guard let endpoints = config["endpoints"] as? [Object], !endpoints.isEmpty,
              var route = config["route"] as? Object, let rows = route["rules"] as? [Object],
              var dns = config["dns"] as? Object, var servers = dns["servers"] as? [Object] else { return }
        let endpointTags = Set(endpoints.compactMap { $0["tag"] as? String })
        let groups = (config["outbounds"] as? [Object] ?? []).filter {
            $0["type"] as? String == "flow-group" && !endpointTags.isDisjoint(with: $0["members"] as? [String] ?? [])
        }
        let destinations = endpointTags.union(groups.compactMap { $0["tag"] as? String })
        var used: Set<String> = []
        func lookup(before match: Object, via tag: String) -> Object {
            used.insert(tag)
            var lookup = match
            lookup.removeValue(forKey: "outbound")
            lookup["action"] = "resolve"
            lookup["server"] = endpointDNSPrefix + tag
            return lookup
        }
        var updated: [Object] = []
        for row in rows {
            if let tag = row["outbound"] as? String, destinations.contains(tag) {
                updated.append(lookup(before: row, via: tag))
            }
            updated.append(row)
        }
        if let tag = route["final"] as? String, destinations.contains(tag) {
            updated.append(lookup(before: ["inbound": ["tun-in"]], via: tag))
        }
        let address = provider.endpoint
        for tag in used.sorted() {
            servers.append(["type": "https", "tag": endpointDNSPrefix + tag, "server": address.address,
                            "tls": ["enabled": true, "server_name": address.name] as Object, "detour": tag])
        }
        dns["servers"] = servers
        config["dns"] = dns
        route["rules"] = updated
        config["route"] = route
    }

    static func protect(_ config: Data, relay: ScopedVPNRelay, occupied: Set<UInt16> = [],
                        separatePrimary: Bool = false) throws -> (router: Data, relay: Data, occupied: Set<UInt16>) {
        guard relay.port > 1023, Data(base64Encoded: relay.key)?.count == 16,
              var router = try JSONSerialization.jsonObject(with: config) as? Object,
              let outbounds = router["outbounds"] as? [Object],
              let selected = (outbounds + (router["endpoints"] as? [Object] ?? [])).first(where: { $0["tag"] as? String == "selected" }),
              let direct = outbounds.first(where: { $0["tag"] as? String == "direct" }),
              var dns = router["dns"] as? Object,
              let servers = dns["servers"] as? [Object],
              let resolver = dns["final"] as? String else {
            throw VPNIssue("Не удалось подготовить выборочный kill switch.")
        }

        // Each session uses a random AEAD key. A different listener on the loopback
        // port cannot decode or forward a protected destination or its payload.
        let relayInbound = relay.inbound
        let relayOutbound = relay.outbound

        var forwarder: Object = [
            "log": ["disabled": true],
            "inbounds": [relayInbound],
            "outbounds": [selected],
            "dns": ["servers": servers.filter {
                let tag = $0["tag"] as? String ?? ""
                return tag != siteDNS && !tag.hasPrefix(endpointDNSPrefix)
            }, "final": resolver] as Object,
            "route": ["auto_detect_interface": true, "default_domain_resolver": resolver, "final": "selected"] as Object
        ]
        // Scoped site DNS stays in the router even after the relay exits. The router's
        // resolver serves direct flows; selected destinations go through the relay.
        dns["servers"] = servers.filter { ($0["tag"] as? String) != "bootstrap" || (router["inbounds"] as? [Object] ?? []).contains(where: { $0["tag"] as? String == "xray-uplink" }) }.map { server in
            guard server["type"] as? String == "https",
                  (server["tag"] as? String)?.hasPrefix(endpointDNSPrefix) != true else { return server }
            var directDNS = server
            directDNS.removeValue(forKey: "detour")
            return directDNS
        }
        router["dns"] = dns
        let endpoints = router.removeValue(forKey: "endpoints") as? [Object] ?? []
        var forwardingInbounds = separatePrimary ? [] : [relayInbound]
        var forwardingOutbounds = separatePrimary ? [] : [selected]
        var forwardingRules: [Object] = []
        var routerOutbounds = [relayOutbound, direct]
        var ports = occupied.union([relay.port])
        for outbound in outbounds + endpoints {
            guard let tag = outbound["tag"] as? String, tag != "selected", tag != "direct" else { continue }
            if tag.hasSuffix("-outer") || outbound["type"] as? String == "flow-group" || tag == "flow-pause" {
                // Xray's authenticated uplink remains in the TUN router.
                routerOutbounds.append(outbound)
                continue
            }
            let hop = try ScopedVPNRelay.make(excluding: ports)
            ports.insert(hop.port)
            var listener = relayInbound, upstream = relayOutbound
            listener["tag"] = tag + "-in"
            listener["listen_port"] = Int(hop.port)
            listener["password"] = hop.key
            upstream["tag"] = tag
            upstream["server_port"] = Int(hop.port)
            upstream["password"] = hop.key
            forwardingInbounds.append(listener)
            forwardingOutbounds.append(outbound)
            forwardingRules.append(["inbound": [tag + "-in"], "action": "route", "outbound": tag])
            routerOutbounds.append(upstream)
        }
        forwarder["inbounds"] = forwardingInbounds
        forwarder["outbounds"] = forwardingOutbounds
        var forwardRoute = forwarder["route"] as? Object ?? [:]
        if separatePrimary {
            guard let first = forwardingOutbounds.first?["tag"] as? String else { throw VPNImportError.malformed }
            forwardRoute["final"] = first
        }
        forwardRoute["rules"] = forwardingRules
        forwarder["route"] = forwardRoute
        VPNEndpointImport.placeEndpoints(in: &forwarder)
        router["outbounds"] = routerOutbounds
        return try (JSONSerialization.data(withJSONObject: router), JSONSerialization.data(withJSONObject: forwarder), ports)
    }

    /// The tunnel may be run by an administrator. Copy only fields the URI importer can emit,
    /// including nested TLS and transport options; never forward filesystem paths or arbitrary dial options.
    static func approvedOutbound(_ node: VPNNode) throws -> Object {
        if VPNEndpointImport.kinds.contains(node.kind) { return try VPNEndpointImport.approved(node) }
        let invalid = VPNIssue("Параметры сервера не подходят для системного туннеля.")
        if ["snell", "hysteria", "ssh"].contains(node.kind) {
            return try VPNAdditionalOutbound.approved(node)
        }
        let allowed: Set<String> = ["type", "server", "server_port", "version", "username", "password", "uuid", "security",
                                    "flow", "alter_id", "packet_encoding", "method", "congestion_control", "udp_relay_mode", "obfs", "tls", "transport"]
        guard node.outboundJSON.count <= 65_536,
              var out = try JSONSerialization.jsonObject(with: node.outboundJSON) as? Object,
              Set(out.keys).isSubset(of: allowed),
              Set(["http", "socks", "shadowsocks", "vmess", "vless", "trojan", "tuic", "hysteria2", "anytls"]).contains(node.kind),
              out["type"] as? String == node.kind, out["server"] as? String == node.host,
              (try? VPNOutboundParser.canonicalHost(node.host)) == node.host,
              out["server_port"] as? Int == node.port, (1...65535).contains(node.port) else { throw invalid }
        if let value = out["tls"] {
            guard let tls = value as? Object,
                  Set(tls.keys).isSubset(of: ["enabled", "insecure", "server_name", "alpn", "utls", "reality"]) else { throw invalid }
            if let value = tls["utls"] {
                guard let data = value as? Object, Set(data.keys).isSubset(of: ["enabled", "fingerprint"]) else { throw invalid }
            }
            if let value = tls["reality"] {
                guard let data = value as? Object, Set(data.keys).isSubset(of: ["enabled", "public_key", "short_id"]) else { throw invalid }
            }
        }
        if let value = out["obfs"] {
            guard let data = value as? Object, data["type"] as? String == "salamander", Set(data.keys).isSubset(of: ["type", "password"]) else { throw invalid }
        }
        if let value = out["transport"] {
            guard let transport = value as? Object, let type = transport["type"] as? String else { throw invalid }
            switch type {
            case "ws":
                guard Set(transport.keys).isSubset(of: ["type", "path", "headers", "max_early_data", "early_data_header_name"]),
                      (transport["early_data_header_name"] == nil || transport["early_data_header_name"] as? String == "Sec-WebSocket-Protocol"),
                      (transport["max_early_data"] == nil || (transport["max_early_data"] as? Int).map { (1...65_535).contains($0) } == true) else { throw invalid }
                if let value = transport["headers"] {
                    guard let headers = value as? [String: String], Set(headers.keys).isSubset(of: ["Host"]) else { throw invalid }
                }
            case "grpc":
                guard Set(transport.keys).isSubset(of: ["type", "service_name"]) else { throw invalid }
            case "http", "httpupgrade":
                guard Set(transport.keys).isSubset(of: ["type", "host", "path"]) else { throw invalid }
            default: throw invalid
            }
        }
        out["tag"] = "selected"
        return out
    }
}

struct TunnelPrefix: Hashable {
    let bytes: [UInt8]
    let bits: Int
    let description: String

    // The core verifies the physical link before attempting neighbor discovery.
    // A LAN device may have a global unicast address or a unique local address.
    var isIPv6LANHostCandidate: Bool {
        bits == 128 && (bytes[0] & 0xe0 == 0x20 || bytes[0] & 0xfe == 0xfc)
    }

    var isLoopbackOrUnspecified: Bool {
        let mapped = bytes.count == 16 && bytes.prefix(10).allSatisfy { $0 == 0 } && bytes[10...11].allSatisfy { $0 == 0xff }
        if bytes.count == 4 || mapped {
            let ipv4 = bytes.suffix(4)
            return ipv4.first == 127 || ipv4.allSatisfy { $0 == 0 }
        }
        return bytes.dropLast().allSatisfy { $0 == 0 } && (bytes.last == 0 || bytes.last == 1)
    }

    init(_ text: String) throws {
        let issue = VPNIssue("Укажите IP-адрес или CIDR, например 192.0.2.0/24 или 2001:db8::/32.")
        let source = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = source.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard !source.isEmpty, source.utf8.count <= 64, !source.utf8.contains(0), let first = parts.first else { throw issue }
        let ip = String(first)
        let family = ip.contains(":") ? AF_INET6 : AF_INET
        let count = family == AF_INET6 ? 16 : 4
        var address = [UInt8](repeating: 0, count: count)
        guard inet_pton(family, ip, &address) == 1 else { throw issue }
        let width: Int
        if parts.count == 2 {
            guard let n = Int(parts[1]), String(n) == parts[1], (0...count*8).contains(n) else { throw issue }
            width = n
        } else { width = count*8 }
        for i in address.indices {
            let keep = min(8, max(0, width - i*8))
            address[i] &= 0xff << (8 - keep)
        }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(family, address, &buffer, socklen_t(buffer.count)) != nil else { throw issue }
        let numeric = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        bytes = address
        bits = width
        description = numeric + "/" + String(width)
    }

    static func address(_ string: String) throws -> String {
        guard !string.contains("/") else { throw VPNIssue("Адрес сервера должен быть отдельным IP-адресом.") }
        return String(try Self(string).description.prefix { $0 != "/" })
    }

    static func unique(_ input: [String]) throws -> [Self] {
        var seen = Set<Self>()
        return try input.map(Self.init).filter { seen.insert($0).inserted }
    }

    func contains(_ other: Self) -> Bool {
        guard bytes.count == other.bytes.count, bits <= other.bits else { return false }
        let wholeBytes = bits / 8
        guard bytes.prefix(wholeBytes) == other.bytes.prefix(wholeBytes) else { return false }
        let remaining = bits % 8
        if remaining == 0 { return true }
        return (bytes[wholeBytes] ^ other.bytes[wholeBytes]) >> (8 - remaining) == 0
    }
}
