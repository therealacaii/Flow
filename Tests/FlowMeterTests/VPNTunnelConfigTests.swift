import Darwin
import Foundation
import Testing
@testable import FlowMeter

struct VPNTunnelConfigTests {
    private typealias Object = [String: Any]
    @Test(arguments: [SOCK_STREAM, SOCK_DGRAM])
    func dualProtocolPortRejectsEitherTransportWhileItIsInUse(socketType: Int32) throws {
        let port: UInt16
        do {
            let fd = socket(AF_INET, socketType, 0)
            try #require(fd >= 0)
            defer { Darwin.close(fd) }
            var boundAddress = LoopbackPort.address(0)
            let bound = withUnsafeMutablePointer(to: &boundAddress) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { address in
                    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
                    return Darwin.bind(fd, address, length) == 0 && getsockname(fd, address, &length) == 0
                }
            }
            try #require(bound)
            port = UInt16(bigEndian: boundAddress.sin_port)
            #expect(LoopbackPort.probeTCPAndUDP(port: port) == nil)
        }
        // Both candidate sockets must be released before starting the process.
        #expect(LoopbackPort.probeTCPAndUDP(port: port) == port)
        #expect(LoopbackPort.probeTCPAndUDP(port: port) == port)
    }

    private let split = VPNTunnelSettings(mode: .split, includedCIDRs: ["192.0.2.77/24", "192.0.2.0/24", "2001:db8:0:1::12/64"],
                                          excludedCIDRs: ["192.0.2.2"])
    private let rules = [
        VPNRouteRule(field: .domainSuffix, value: "example.com", action: .block),
        VPNRouteRule(field: .processPath, value: "/usr/bin/curl", action: .server),
        VPNRouteRule(field: .ipCIDR, value: "203.0.113.23/24", action: .direct)
    ]

    private func fixture(_ text: String = "socks5://192.0.2.58:1080") throws -> VPNNode {
        try #require(VPNImport.parse(text).nodes.first)
    }

    private func build(_ options: VPNTunnelSettings, _ customRules: [VPNRouteRule] = []) throws -> Object {
        let data = try VPNTunnelConfig.configuration(node: fixture(), settings: options, routes: customRules)
        return try #require(JSONSerialization.jsonObject(with: data) as? Object)
    }

    @Test(arguments: ["localhost", "proxy.localhost", "127.0.0.2", "0.0.0.0", "[::1]", "[::]", "[::ffff:127.0.0.2]"])
    func refusesLocalAndUnspecifiedTunnelRuleTargets(host: String) throws {
        let node = try #require(VPNImport.parse("socks5://\(host):1080").nodes.first)
        #expect(throws: VPNIssue.self) { try VPNRuleDestinations.validateTunnelTarget(node) }
    }

    @Test func protectedPolicyReplacementAcceptsStackAndDNSChangesAndDisjointSessionPorts() throws {
        let node = try fixture()
        let settings = VPNTunnelSettings(mode: .full, defaultDirect: true)
        let active = TunnelConfiguration(settings: settings, routes: [], server: .init(killSwitch: true))
        let candidate = TunnelConfiguration(settings: settings, routes: rules, server: .init(dns: .quad9, killSwitch: true))
        #expect(active.server.stack == .system && candidate.server.stack == .gvisor)
        #expect(candidate.canReplacePolicy(of: active))
        #expect(active.canReplacePolicy(of: candidate))
        for incompatible in [
            TunnelConfiguration(settings: split, routes: [], server: .init(killSwitch: true)),
            TunnelConfiguration(settings: settings, routes: [], server: .init(mtu: 1_300, killSwitch: true)),
            TunnelConfiguration(settings: settings, routes: [], server: .init(killSwitch: false))
        ] {
            #expect(!incompatible.canReplacePolicy(of: active))
        }
        let first = try PreparedTunnel(node: node, configuration: active, addresses: [node.host])
        let firstPorts = first.reservedPorts.union(try #require(first.primaryRelay).ports)
        let next = try PreparedTunnel(node: node, configuration: candidate, addresses: [node.host], excluding: firstPorts)
        let nextPorts = next.reservedPorts.union(try #require(next.primaryRelay).ports)
        #expect(firstPorts.isDisjoint(with: nextPorts))
    }

    @Test func ordinaryApplyKeepsIssuedAddressesAfterRemovingTheLastSiteRule() throws {
        let node = try fixture()
        var config = TunnelConfiguration(settings: .init(mode: .full, defaultDirect: true),
                                         routes: [rules[0]], server: .init())
        func prepare(continuing session: UUID? = nil) throws -> PreparedTunnel {
            try PreparedTunnel(node: node, configuration: config, addresses: [node.host], continuingSiteCache: session)
        }
        func decode(_ prepared: PreparedTunnel) throws -> Object {
            try #require(PropertyListSerialization.propertyList(from: prepared.payload, format: nil) as? Object)
        }
        let initial = try prepare()
        let id = try #require(initial.siteCacheSession)
        let first = try decode(initial)
        #expect(first["siteCacheSession"] as? String == id.uuidString)
        #expect(first["resumeSiteCache"] == nil)
        #expect(try prepare().siteCacheSession != id)

        config.routes = []
        let replacement = try prepare(continuing: id)
        let payload = try decode(replacement)
        #expect(payload["resumeSiteCache"] as? Bool == true)
        #expect(payload["siteCacheSession"] as? String == id.uuidString)
        #expect(payload["domains"] as? [String] == [])
        let data = try #require(payload["configuration"] as? Data)
        let router = try #require(JSONSerialization.jsonObject(with: data) as? Object)
        let cache = (router["experimental"] as? Object)?["cache_file"] as? Object
        #expect(cache?["flow_durable_fakeip"] as? Bool == true)
        let servers = (router["dns"] as? Object)?["servers"] as? [Object]
        #expect(servers?.contains { $0["type"] as? String == "fakeip" } == true)
        #expect(try prepare().siteCacheSession == nil)

        config.server.killSwitch = true
        let protected = try decode(prepare(continuing: id))
        #expect(protected["retainProtection"] as? Bool == true)
        #expect(protected["resumeSiteCache"] as? Bool == true)
        config.settings = split
        #expect(try !prepare(continuing: id).resumesSiteCache)
    }

    @Test func reorderingCapturePrefixesKeepsTheProtectedPolicyCompatible() throws {
        let node = try fixture()
        let settings = VPNTunnelSettings(mode: .split, includedCIDRs: ["192.0.2.0/24", "203.0.113.0/24"],
                                        excludedCIDRs: ["192.0.2.0/26", "203.0.113.0/26"])
        var reordered = settings
        reordered.includedCIDRs.reverse()
        reordered.excludedCIDRs.reverse()
        let server = VPNServerSettings(killSwitch: true)
        let active = TunnelConfiguration(settings: settings, routes: [], server: server)
        let candidate = TunnelConfiguration(settings: reordered, routes: [], server: server)
        #expect(candidate.canReplacePolicy(of: active))
        func geometry(_ config: TunnelConfiguration) throws -> Data {
            let prepared = try PreparedTunnel(node: node, configuration: config, addresses: [node.host])
            let payload = try #require(PropertyListSerialization.propertyList(from: prepared.payload, format: nil) as? Object)
            return try #require(payload["captureGeometry"] as? Data)
        }
        #expect(try geometry(candidate) == geometry(active))
    }

    @Test func protectedPrimaryChangesOnlyItsReceiverAndKeepsGroupMembersPinned() throws {
        let first = try fixture("https://first.fixture.test:8443")
        let second = try fixture("socks5://second.fixture.test:1080")
        let group = VPNServerGroup(name: "Pinned", members: [first.id, second.id], directIfDown: true)
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, serverID: group.id)
        let prepared = try PreparedTunnel(node: first, configuration: .init(settings: .init(mode: .full, defaultDirect: true),
                                        routes: [rule], server: .init(killSwitch: true),
                                        targets: [first.id: first, second.id: second], groups: [group]), addresses: ["192.0.2.9"])
        let payload = try #require(PropertyListSerialization.propertyList(from: prepared.payload, format: nil) as? Object)
        let routerData = try #require(payload["configuration"] as? Data)
        let router = try #require(JSONSerialization.jsonObject(with: routerData) as? Object)
        let outs = try #require(router["outbounds"] as? [Object])
        let pooled = try #require(outs.first { $0["tag"] as? String == VPNRuleDestinations.tag(group.id) })
        #expect(pooled["members"] as? [String] == [first.id, second.id].map(VPNRuleDestinations.tag))
        #expect(pooled["direct_if_down"] as? Bool == false)
        let selected = try #require(outs.first { $0["tag"] as? String == "selected" })
        #expect(selected["bind_interface"] as? String == "lo0")
        let linkPort = try #require(selected["server_port"] as? Int)
        let linkKey = try #require(selected["password"] as? String)
        let relay = try #require(prepared.primaryRelay)
        let next = try relay.replacing(node: second, addresses: ["2001:db8::2"])
        #expect(relay.proof != next.proof)
        for (result, node, ip) in [(relay, first, "192.0.2.9"), (next, second, "2001:db8::2")] {
            let config = try #require(JSONSerialization.jsonObject(with: result.configuration) as? Object)
            let inputs = try #require(config["inbounds"] as? [Object])
            #expect(inputs.allSatisfy { $0["listen"] as? String == "127.0.0.1" })
            let listener = try #require(inputs.first { $0["listen_port"] as? Int == linkPort })
            #expect(listener["type"] as? String == "shadowsocks" && listener["password"] as? String == linkKey)
            let upstream = try #require((config["outbounds"] as? [Object])?.first)
            #expect(upstream["server"] as? String == node.host)
            #expect(upstream["domain_resolver"] as? String == "primary-bootstrap")
            let route = try #require(config["route"] as? Object)
            #expect(route["auto_detect_interface"] as? Bool == true)
            #expect((route["rules"] as? [Object])?.contains {
                $0["inbound"] as? [String] == ["readiness"] && $0["action"] as? String == "reject"
            } == true)
            let servers = try #require((config["dns"] as? Object)?["servers"] as? [Object])
            let bootstrap = try #require(servers.first { $0["tag"] as? String == "primary-bootstrap" })
            #expect((bootstrap["predefined"] as? [String: [String]])?[node.host] == [ip])
        }
        #expect(throws: (any Error).self) { try relay.replacing(node: second, addresses: []) }
        #expect(throws: (any Error).self) { try relay.replacing(node: second, addresses: ["127.0.0.1"]) }
    }

    @Test func splitCIDRsOnlyCaptureTheRequestedAddressFamilies() throws {
        for (input, canonical, address) in [
            ("192.0.2.35/25", "192.0.2.0/25", VPNTunnelConfig.ipv4Address),
            ("2001:db8::1234", "2001:db8::1234/128", VPNTunnelConfig.ipv6Address)
        ] {
            let config = try build(VPNTunnelSettings(mode: .split, includedCIDRs: [input]))
            let tun = try #require((config["inbounds"] as? [Object])?.first)
            #expect(tun["address"] as? [String] == [address])
            #expect(tun["route_address"] as? [String] == [canonical])
            #expect(tun["auto_route"] as? Bool == true)
            #expect(tun["dns_mode"] as? String == "disabled")
            #expect(tun["interface_name"] == nil)
            let dns = try #require(config["dns"] as? Object)
            #expect(dns["final"] as? String == "system-dns")
            let route = try #require(config["route"] as? Object)
            #expect((route["rules"] as? [Object])?.isEmpty == true)
            #expect(route["auto_detect_interface"] as? Bool == true)
        }
        let config = try build(split)
        let tun = try #require((config["inbounds"] as? [Object])?.first)
        #expect(tun["address"] as? [String] == [VPNTunnelConfig.ipv4Address, VPNTunnelConfig.ipv6Address])
        #expect(tun["route_address"] as? [String] == ["192.0.2.0/24", "2001:db8:0:1::/64"])
        #expect(tun["route_exclude_address"] as? [String] == ["192.0.2.2/32"])
    }

    @Test func onLinkIPv6CandidatesAreExactIncludedHostsOfTheDirectExitOnly() throws {
        let included = ["fd00::7", "2001:db8::8/128", "fd01::9/128", "fd10::/64", "192.0.2.1",
                        "fe80::a/128", "ff02::1", "::1", "::ffff:192.0.2.1"]
        func check(mode: VPNTunnelMode, expected: [String]?) throws {
            let config = try build(.init(mode: mode, includedCIDRs: included, excludedCIDRs: ["fd01::/64"]))
            let outs = try #require(config["outbounds"] as? [Object])
            let direct = try #require(outs.first { $0["tag"] as? String == "direct" })
            #expect(direct["flow_onlink_ipv6"] as? [String] == expected)
            #expect(outs.filter { $0["tag"] as? String != "direct" }.allSatisfy { $0["flow_onlink_ipv6"] == nil })
        }
        try check(mode: .split, expected: ["fd00::7", "2001:db8::8"])
        try check(mode: .full, expected: nil)
    }

    @Test func fullHandlesDNSBeforeRulesAndPinsOnlyTheOuterConnection() throws {
        let node = try fixture("https://proxy.example:8443#Fixture")
        let config = try VPNTunnelConfig.configuration(node: node, settings: .init(mode: .full, excludedCIDRs: ["10.0.0.0/8"]),
                                                       routes: rules, bootstrapAddresses: ["192.0.2.88", "2001:db8::42"])
        let root = try #require(JSONSerialization.jsonObject(with: config) as? Object)
        let tun = try #require((root["inbounds"] as? [Object])?.first)
        #expect(tun["route_address"] == nil)
        #expect(tun["route_exclude_address"] as? [String] == ["10.0.0.0/8"])
        #expect(tun["dns_mode"] as? String == "hijack")
        let selected = try #require((root["outbounds"] as? [Object])?.first)
        #expect(selected["server"] as? String == "proxy.example" && selected["domain_resolver"] as? String == "bootstrap")
        let dns = try #require(root["dns"] as? Object)
        let servers = try #require(dns["servers"] as? [Object])
        let bootstrap = try #require(servers.first { $0["tag"] as? String == "bootstrap" })
        #expect((bootstrap["predefined"] as? [String: [String]])?["proxy.example"] == ["192.0.2.88", "2001:db8::42"])
        #expect(dns["reverse_mapping"] as? Bool == true)
        let doh = try #require(servers.first { $0["type"] as? String == "https" })
        #expect(doh["detour"] as? String == "selected" && doh["server"] as? String == "1.1.1.1")
        #expect((doh["tls"] as? Object)?["server_name"] as? String == "cloudflare-dns.com")
        let route = try #require(root["route"] as? Object)
        let rows = try #require(route["rules"] as? [Object])
        #expect(route["auto_detect_interface"] as? Bool == true && route["find_process"] as? Bool == true)
        #expect(rows.compactMap { $0["action"] as? String } == ["hijack-dns", "sniff", "reject", "route", "route"])
        #expect(rows[0]["port"] as? [Int] == [53])
        #expect(rows[2]["domain_suffix"] as? [String] == ["example.com"])
        #expect(rows[3]["process_path"] as? [String] == ["/usr/bin/curl"])
        #expect(rows[4]["ip_cidr"] as? [String] == ["203.0.113.0/24"])
    }

    @Test func rejectsUnboundedSplitUnresolvedHostsAndUntrustedCoreOptions() throws {
        for options in [VPNTunnelSettings(), .init(includedCIDRs: ["::/0"]), .init(includedCIDRs: ["bad"]),
                        .init(includedCIDRs: ["192.0.2.5/24"], excludedCIDRs: ["192.0.2.0/24"]),
                        .init(includedCIDRs: ["::1/129"]), .init(includedCIDRs: ["127.0.0.1\u{0}junk"])] {
            #expect(throws: VPNIssue.self) { try options.normalized() }
        }
        let domain = try fixture("socks5://proxy.example:1080")
        #expect(throws: VPNIssue.self) { try VPNTunnelConfig.configuration(node: domain, settings: split, routes: []) }
        #expect(throws: VPNIssue.self) { try VPNTunnelConfig.configuration(node: domain, settings: split, routes: [], bootstrapAddresses: ["another.example"]) }
        let seed = try fixture("https://192.0.2.100:9443")
        var out = try #require(JSONSerialization.jsonObject(with: seed.outboundJSON) as? Object)
        out["tls"] = ["enabled": true, "certificate_path": "/synthetic/path"]
        let invalid = VPNNode(id: seed.id, name: seed.name, kind: seed.kind, host: seed.host, port: seed.port,
                              outboundJSON: try JSONSerialization.data(withJSONObject: out))
        #expect(throws: VPNIssue.self) { try VPNTunnelConfig.configuration(node: invalid, settings: split, routes: []) }
    }

    @Test func bootstrapAcceptsLiteralsWithoutExternalLookups() async throws {
        let addr = try await VPNTunnelConfig.bootstrapAddresses(for: fixture("socks5://[2001:db8::1234]:1080"))
        #expect(addr == ["2001:db8::1234"])
    }

    @Test func onlyMatchedAppsOrDomainsUseTheServerWhenDefaultIsDirect() throws {
        let config = try VPNTunnelConfig.configuration(node: fixture(), settings: .init(mode: .full, defaultDirect: true),
                                                       routes: [.init(field: .processPath, value: "/usr/bin/curl", action: .server)])
        let root = try #require(JSONSerialization.jsonObject(with: config) as? Object)
        let route = try #require(root["route"] as? Object)
        #expect(route["final"] as? String == "direct")
        #expect((route["rules"] as? [Object])?.last?["outbound"] as? String == "selected")
    }

    @Test func killSwitchSeparatesTheRouterFromTheUpstreamAndRetainsScope() throws {
        let selective = VPNTunnelSettings(mode: .full, defaultDirect: true)
        #expect(selective.supportsKillSwitch && split.supportsKillSwitch)
        #expect(!VPNTunnelSettings(mode: .full).supportsKillSwitch)
        #expect(!VPNTunnelSettings(mode: .split, includedCIDRs: ["192.0.2.0/24"], defaultDirect: true).supportsKillSwitch)
        #expect(!VPNTunnelSettings(mode: .split).supportsKillSwitch)
        let rules = [VPNRouteRule(field: .domainSuffix, value: "protected.example", action: .server)]
        let upstream = try fixture("socks5://proxy.example:1080")
        let key = Data(repeating: 42, count: 16).base64EncodedString()
        let configuration = try VPNTunnelConfig.configuration(node: upstream, settings: selective, routes: rules,
                                                              bootstrapAddresses: ["192.0.2.58"])
        let protected = try VPNTunnelConfig.protect(configuration, relay: .init(port: 45082, key: key))
        let router = try #require(JSONSerialization.jsonObject(with: protected.router) as? Object)
        let relay = try #require(JSONSerialization.jsonObject(with: protected.relay) as? Object)
        let routerOuts = try #require(router["outbounds"] as? [Object])
        #expect(routerOuts.compactMap { $0["tag"] as? String } == ["selected", "direct"])
        #expect(routerOuts[0]["server"] as? String == "127.0.0.1")
        #expect(routerOuts[0]["bind_interface"] as? String == "lo0")
        #expect(routerOuts[0]["password"] as? String == key)
        let routerPolicy = try #require(router["route"] as? Object)
        #expect(routerPolicy["final"] as? String == "direct")
        #expect((routerPolicy["rules"] as? [Object])?.last?["outbound"] as? String == "selected")
        let routerDNS = (router["dns"] as? Object)?["servers"] as? [Object]
        #expect(routerDNS?.contains { $0["tag"] as? String == VPNTunnelConfig.siteDNS } == true)
        #expect(routerDNS?.contains { $0["tag"] as? String == "bootstrap" } == false)
        let relayInbound = try #require((relay["inbounds"] as? [Object])?.first)
        #expect(relayInbound["listen"] as? String == "127.0.0.1")
        #expect(relayInbound["password"] as? String == key)
        let relayOuts = try #require(relay["outbounds"] as? [Object])
        #expect(relayOuts.count == 1 && relayOuts[0]["server"] as? String == "proxy.example")
        #expect((relay["route"] as? Object)?["final"] as? String == "selected")
    }

    @Test func perServerMTUStackAndResolverReachTheTunnelConfiguration() throws {
        let settings = VPNTunnelSettings(mode: .full)
        let server = VPNServerSettings(mtu: 1340, stack: .mixed, dns: .quad9)
        let data = try VPNTunnelConfig.configuration(node: fixture(), settings: settings, routes: [], serverSettings: server)
        let root = try #require(JSONSerialization.jsonObject(with: data) as? Object)
        let tun = try #require((root["inbounds"] as? [Object])?.first)
        #expect(tun["mtu"] as? Int == 1340 && tun["stack"] as? String == "mixed")
        let dns = try #require(root["dns"] as? Object)
        #expect((dns["servers"] as? [Object])?.first?["server"] as? String == "9.9.9.9")
        #expect(throws: VPNIssue.self) {
            try VPNTunnelConfig.configuration(node: fixture(), settings: settings, routes: [], serverSettings: .init(mtu: 100))
        }
    }

    @Test func packetEndpointsResolveThroughTheMatchedExitAndKeepUserRuleIDs() throws {
        let key = Data(repeating: 3, count: 32).base64EncodedString()
        let node = try fixture("""
        [Interface]
        PrivateKey = \(key)
        Address = 10.77.0.2/32
        [Peer]
        PublicKey = \(key)
        Endpoint = 192.0.2.2:51820
        AllowedIPs = 0.0.0.0/0, ::/0
        """)
        let proxy = try fixture()
        let group = VPNServerGroup(name: "Packet endpoints", members: [proxy.id, node.id])
        let rules: [VPNRouteRule] = [
            .init(field: .domainSuffix, value: "private.example", action: .block),
            .init(field: .domainSuffix, value: "proxy.example", action: .server, serverID: proxy.id),
            .init(field: .domainSuffix, value: "group.example", action: .server, serverID: group.id),
            .init(field: .domainSuffix, value: "office.example", action: .server)
        ]
        let config = try VPNTunnelConfig.configuration(node: node, settings: .init(mode: .full), routes: rules,
                                                      targets: [node.id: node, proxy.id: proxy], groups: [group])
        let obs = try VPNObservationEndpoint(excluding: [])
        let observed = try obs.attach(to: config, rules: rules)
        let root = try #require(JSONSerialization.jsonObject(with: observed) as? Object)
        let route = try #require(root["route"] as? Object)
        let rows = try #require(route["rules"] as? [Object])
        let ids = try #require((route["flow_observation"] as? Object)?["rules"] as? [String])
        #expect(ids.filter { !$0.isEmpty } == rules.map { $0.id.uuidString })
        let terminal = rows.indices.filter { !ids[$0].isEmpty }
        try #require(terminal.count == rules.count)
        #expect(terminal.map { rows[$0]["action"] as? String } == ["reject", "route", "route", "route"])
        let servers = try #require((root["dns"] as? Object)?["servers"] as? [Object])
        let resolve = rows.indices.filter { rows[$0]["action"] as? String == "resolve" }
        #expect(resolve == [terminal[2] - 1, terminal[3] - 1, rows.count - 1])
        let vias = try resolve.map { i in
            let server = try #require(rows[i]["server"] as? String)
            return try #require(servers.first { $0["tag"] as? String == server }?["detour"] as? String)
        }
        #expect(vias == [VPNRuleDestinations.tag(group.id), "selected", "selected"])
        #expect(resolve.allSatisfy { ids[$0].isEmpty })
        let protected = try VPNTunnelConfig.protect(config, relay: ScopedVPNRelay.make(excluding: []))
        let router = try #require(JSONSerialization.jsonObject(with: protected.router) as? Object)
        let protectedDNS = try #require((router["dns"] as? Object)?["servers"] as? [Object])
        for i in resolve {
            #expect(protectedDNS.first { $0["tag"] as? String == rows[i]["server"] as? String }?["detour"] != nil)
        }
    }

    @Test func applicationRuleIncludesHelpersAndPhysicalPathButNotSimilarlyNamedApps() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let app = directory.appendingPathComponent("Demo (QA)+.app")
        try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let alias = directory.appendingPathComponent("Alias.app")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: app)
        let config = try build(split, [.init(field: .processPath, value: alias.path, action: .server)])
        let route = try #require(config["route"] as? Object)
        let match = try #require((route["rules"] as? [Object])?.first?["process_path_regex"] as? [String])
        let physical = try #require(realpath(app.path, nil))
        defer { free(physical) }
        let path = String(cString: physical)
        for root in [alias.path, path] {
            #expect(match.contains { (root + "/Contents/Helpers/Downloader").range(of: $0, options: .regularExpression) != nil })
            #expect(!match.contains { (root + ".backup/Contents/MacOS/Demo").range(of: $0, options: .regularExpression) != nil })
        }
    }

    @Test func localUpstreamsAreRejectedOnlyForTheSystemTunnel() async throws {
        let examples = ["127.7.23.1", "localhost.", "nested.localhost.", "0.0.0.0", "[::1]", "[::]",
                        "[::ffff:127.7.8.9]", "[::ffff:0.0.0.0]"]
        for host in examples {
            let node = try fixture("socks5://" + host + ":1080")
            await #expect(throws: VPNIssue.self) { try await VPNTunnelConfig.bootstrapAddresses(for: node) }
            #expect(throws: VPNIssue.self) { try VPNTunnelConfig.configuration(node: node, settings: split, routes: []) }
        }
        let name = try fixture("socks5://private-dns.example:1080")
        for ip in ["127.0.0.1", "::", "::ffff:7f00:1", "::ffff:0:0"] {
            #expect(throws: VPNIssue.self) { try VPNTunnelConfig.configuration(node: name, settings: split, routes: [], bootstrapAddresses: ["192.0.2.58", ip]) }
        }
        let remote = try fixture("socks5://[::ffff:192.0.2.58]:1080")
        #expect(try !VPNTunnelConfig.configuration(node: remote, settings: split, routes: []).isEmpty)
    }

    @Test func actualCoreChecksFullAndSplitWithoutOpeningATunnel() throws {
        let project = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let core = ProcessInfo.processInfo.environment["FLOWMETER_TEST_SING_BOX"].map { URL(fileURLWithPath: $0) }
            ?? project.appendingPathComponent(".build/vpn-engine-check/sing-box")
        guard FileManager.default.isExecutableFile(atPath: core.path) else { return }
        let node = try fixture("https://proxy.example:8443")
        let sample = rules + [
            VPNRouteRule(field: .domainSuffix, value: "www.youtube.com", action: .server),
            VPNRouteRule(field: .domainSuffix, value: "test.googlevideo.com", action: .direct, domainIsExact: true),
            VPNRouteRule(field: .domainSuffix, value: "timeweb.com", action: .block, includeServiceDomains: false,
                         additionalHosts: ["ipinfo.io"]),
            VPNRouteRule(field: .domainSuffix, value: "ipinfo.io", action: .server, domainIsExact: true,
                         cidr: "192.0.2.0/24"),
        ]
        var configurations: [Data] = []
        for options in [VPNTunnelSettings(mode: .full), .init(mode: .full, defaultDirect: true),
                        split, VPNTunnelSettings(includedCIDRs: ["2001:db8::/32"])] {
            let config = try VPNTunnelConfig.configuration(node: node, settings: options, routes: sample, bootstrapAddresses: ["192.0.2.88"])
            configurations.append(config)
            if options.supportsKillSwitch {
                let settings = try ScopedVPNRelay.make(excluding: [])
                let protected = try VPNTunnelConfig.protect(config, relay: settings)
                let scope = VPNTunnelConfig.scopedDNS(settings: options, routes: sample)
                let routerProof = try TunnelProof.make(excluding: [settings.port])
                let relayProof = try TunnelProof.make(excluding: [settings.port, routerProof.port])
                configurations.append(try routerProof.attach(to: protected.router, domains: scope.suffixes, exactDomains: scope.exactHosts))
                configurations.append(try relayProof.attach(to: protected.relay))
            }
        }
        for config in configurations {
            let check = Process()
            check.executableURL = core
            check.arguments = ["check", "-c", "stdin"]
            let input = Pipe()
            check.standardInput = input
            try check.run()
            try input.fileHandleForWriting.write(contentsOf: config)
            try input.fileHandleForWriting.close()
            check.waitUntilExit()
            #expect(check.terminationStatus == 0)
        }
    }

    @Test func descendantDNSFollowsSelectiveVersusFullTunnelDefaults() throws {
        let site = VPNRouteRule(field: .domainSuffix, value: "site.example", action: .server,
                                additionalHosts: ["api.partner.example"])
        for selective in [false, true] {
            let settings = VPNTunnelSettings(mode: .full, defaultDirect: selective)
            let node = try fixture("socks5://192.0.2.58:1080")
            let base = try VPNTunnelConfig.configuration(node: node, settings: settings, routes: [site])
            let scope = VPNTunnelConfig.scopedDNS(settings: settings, routes: [site])
            let proof = try TunnelProof.make()
            let prepared = try proof.attach(to: base, domains: scope.suffixes, exactDomains: scope.exactHosts)
            let root = try #require(JSONSerialization.jsonObject(with: prepared) as? Object)
            let dns = try #require(root["dns"] as? Object)
            let servers = try #require(dns["servers"] as? [Object])
            let rules = try #require(dns["rules"] as? [Object])
            let fallback = try #require(rules.first { $0["domain_suffix"] as? [String] == ["api.partner.example"] })
            let normal = try #require(servers.first { $0["tag"] as? String == dns["final"] as? String })
            let sibling = try #require(servers.first { $0["tag"] as? String == fallback["server"] as? String })
            #expect(normal["detour"] as? String == "selected")
            #expect(sibling["detour"] as? String == (selective ? nil : "selected"))
            #expect(sibling["server"] as? String == normal["server"] as? String)
        }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["POTOK_TUNNEL_QA_CORE"] != nil))
    func fullTunnelAndMacScopedDNSAgreeOnSiteAddresses() throws {
        let core = try #require(ProcessInfo.processInfo.environment["POTOK_TUNNEL_QA_CORE"])
        let settings = VPNTunnelSettings(mode: .full)
        let endpoint = try fixture("socks5://192.0.2.34:1080#Sweden")
        let site = VPNRouteRule(field: .domainSuffix, value: "site.example", action: .server,
                                serverID: endpoint.id, additionalHosts: ["api.partner.example", "api.cidr-partner.example"])
        let ipBlock = VPNRouteRule(field: .domainSuffix, value: "api.cidr-partner.example", action: .block,
                                   domainIsExact: true, cidr: "192.0.2.0/24")
        let routes = [ipBlock, site]
        let base = try VPNTunnelConfig.configuration(node: fixture(), settings: settings, routes: routes,
                                                    targets: [endpoint.id: endpoint])
        let proof = try TunnelProof.make()
        let tunPort = try TunnelProof.make(excluding: [proof.port]).port
        let scope = VPNTunnelConfig.scopedDNS(settings: settings, routes: routes)
        let data = try proof.attach(to: base, domains: scope.suffixes, exactDomains: scope.exactHosts)
        var root = try #require(JSONSerialization.jsonObject(with: data) as? Object)

        // Simulate an app's TCP/UDP port 53 packet on loopback. Keep the actual TUN
        // DNS routing rules. A deterministic hosts resolver supplies all non-scoped answers.
        var listeners = try #require(root["inbounds"] as? [Object])
        let tun = try #require(listeners.firstIndex { $0["tag"] as? String == "tun-in" })
        listeners[tun] = ["type": "direct", "tag": "tun-in", "listen": "127.0.0.1",
                          "listen_port": Int(tunPort), "override_address": "192.0.2.53", "override_port": 53]
        root["inbounds"] = listeners
        var dns = try #require(root["dns"] as? Object)
        var servers = try #require(dns["servers"] as? [Object])
        let ordinary = try #require(servers.firstIndex { $0["tag"] as? String == "tunnel-dns" })
        servers[ordinary] = ["type": "hosts", "tag": "tunnel-dns",
                             "predefined": ["www.site.example": ["192.0.2.12", "2001:db8::12"],
                                            "sub.api.partner.example": ["192.0.2.14", "2001:db8::14"],
                                            "other.example": ["192.0.2.13"]]]
        dns["servers"] = servers
        root["dns"] = dns

        let process = Process(), input = Pipe()
        process.executableURL = URL(filePath: core)
        process.arguments = ["run", "-c", "stdin"]
        process.standardInput = input
        try process.run()
        defer { if process.isRunning { process.terminate() }; process.waitUntilExit() }
        try input.fileHandleForWriting.write(contentsOf: JSONSerialization.data(withJSONObject: root))
        try input.fileHandleForWriting.close()
        for _ in 0..<40 where process.isRunning && !proof.responds() { usleep(50_000) }
        try #require(proof.responds())

        func query(_ domain: String, _ type: String, _ port: UInt16, tcp: Bool = false) throws -> String {
            let dig = Process(), reply = Pipe()
            dig.executableURL = URL(filePath: "/usr/bin/dig")
            dig.arguments = ["@127.0.0.1", "-p", String(port), "+short", "+time=1", "+tries=1",
                             tcp ? "+tcp" : "+notcp", domain, type]
            dig.standardOutput = reply
            dig.standardError = FileHandle.nullDevice
            try dig.run()
            let data = try reply.fileHandleForReading.readToEnd() ?? Data()
            dig.waitUntilExit()
            try #require(dig.terminationStatus == 0)
            return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        }

        for (type, prefix) in [("A", "198.18."), ("AAAA", "2001:2:")] {
            let viaUDP = try query("www.site.example", type, tunPort)
            #expect(viaUDP.hasPrefix(prefix))
            #expect(try query("www.site.example", type, tunPort, tcp: true) == viaUDP)
            #expect(try query("www.site.example", type, proof.port) == viaUDP)
            let related = try query("api.partner.example", type, proof.port)
            #expect(related.hasPrefix(prefix))
            #expect(try query("api.partner.example", type, tunPort) == related)
        }
        #expect(try query("sub.api.partner.example", "A", proof.port) == "192.0.2.14")
        #expect(try query("sub.api.partner.example", "AAAA", proof.port) == "2001:db8::14")
        #expect(try query("sub.api.partner.example", "A", tunPort) == "192.0.2.14")
        #expect(try query("api.cidr-partner.example", "A", proof.port).hasPrefix("198.18."))
        #expect(try query("api.cidr-partner.example", "AAAA", proof.port).hasPrefix("2001:2:"))
        #expect(try query("www.site.example", "TYPE65", tunPort).isEmpty)
        #expect(try query("other.example", "A", tunPort) == "192.0.2.13")
        #expect(try query("other.example", "A", proof.port).isEmpty)
    }
}
