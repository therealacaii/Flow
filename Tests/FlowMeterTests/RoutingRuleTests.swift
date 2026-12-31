import Foundation
import Testing
@testable import FlowMeter

struct RoutingRuleTests {
    private let app = "/Applications/Fixture Browser.app"
    private let anotherApp = "/Applications/Another Fixture Browser.app"

    @Test func legacyVaultPreservesUUIDPriorityAndPreviousSuffixBehavior() throws {
        let first = UUID(), second = UUID()
        let old = """
        {"version":1,"profiles":[],"port":2080,"routes":[
          {"id":"\(first)","field":"domainSuffix","value":"example.test","action":"direct"},
          {"id":"\(second)","field":"processPath","value":"\(app)","action":"server","serverID":"old-node"}]}
        """
        let config = try JSONDecoder().decode(VPNConfiguration.self, from: Data(old.utf8))
        #expect(config.routes.map(\.id) == [first, second])
        let enabled = config.routes.allSatisfy(\.isEnabled)
        #expect(enabled)
        #expect(config.routes[1].serverID == "old-node")
        #expect(config.routes.allSatisfy { $0.additionalHosts == nil })
        #expect(try config.routes.map { try $0.normalized() } == config.routes)
        let flow = RoutingRuleInput(domain: "media.example.test", appPath: app)
        #expect(RoutingRulePreview.evaluate(rules: config.routes, flow: flow) == .matched(config.routes[0]))
        let restored = try JSONDecoder().decode(VPNConfiguration.self, from: JSONEncoder().encode(config))
        #expect(restored == config)
    }

    @Test func exactHostMatchesOnlyTheChosenAppIncludingItsHelpers() throws {
        let scoped = VPNRouteRule(field: .domainSuffix, value: "assets.Example.TEST", action: .server, serverID: "node",
                                  domainIsExact: true, appPath: app)
        let fallback = VPNRouteRule(field: .domainSuffix, value: "*.example.test", action: .direct)
        let rules = [scoped, fallback]
        for path in [app, app + "/Contents/Helpers/Network"] {
            #expect(RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: "assets.example.test", appPath: path)) == .matched(scoped))
        }
        for path in [anotherApp, app + " 2/Contents/Helpers/Network"] {
            #expect(RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: "assets.example.test", appPath: path)) == .matched(fallback))
        }
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: "sub.assets.example.test", appPath: app)) == .matched(fallback))
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: "otherexample.test", appPath: app)) == .defaultRoute)
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: "example.test", appPath: app)) == .matched(fallback))
        var off = scoped
        off.disabled = true
        #expect(RoutingRulePreview.evaluate(rules: [off, fallback], flow: .init(domain: "assets.example.test", appPath: app)) == .matched(fallback))
        #expect(RoutingRulePreview.evaluate(rules: rules.reversed(), flow: .init(domain: "assets.example.test", appPath: app)) == .matched(fallback))
    }

    @Test func partialConnectionReportsUncertaintyOnlyWhenAllKnownFieldsFit() throws {
        let rule = VPNRouteRule(field: .domainSuffix, value: "example.test", action: .block,
                                appPath: app, cidr: "2001:db8:0:1::/64", ports: "443–445", network: .udp)
        let input = RoutingRuleInput(domain: "example.test", appPath: app, ip: "2001:db8:0:1::a")
        let decision = RoutingRulePreview.evaluate(rules: [rule], flow: input)
        guard case let .uncertain(hit, missing) = decision else {
            Issue.record("An unknown port and network must remain uncertain")
            return
        }
        #expect(hit.id == rule.id && missing.count == 2)
        var flow = input
        flow.port = 444
        flow.network = .udp
        #expect(RoutingRulePreview.evaluate(rules: [rule], flow: flow) == .matched(rule))
        flow.ip = "2001:db8:0:2::1"
        flow.port = nil
        #expect(RoutingRulePreview.evaluate(rules: [rule], flow: flow) == .defaultRoute)
        flow.ip = nil
        flow.network = .tcp
        #expect(RoutingRulePreview.evaluate(rules: [rule], flow: flow) == .defaultRoute)
        for port in ["0", "65536", "80-79", "80-", "1:2:3"] {
            #expect(throws: VPNIssue.self) { try RoutingRulePort(port) }
        }
    }

    @Test func observationSeparatesExecutableAndResponsibleApp() {
        let exactProcess = VPNRouteRule(field: .processPath, value: app + "/Contents/MacOS/Browser", action: .server)
        let wholeApp = VPNRouteRule(field: .processPath, value: app, action: .block)
        let expected = RoutingRuleInput(executablePath: "/System/WebKit/Networking", responsiblePath: exactProcess.value)
        #expect(RoutingRulePreview.evaluate(rules: [exactProcess, wholeApp], flow: expected) == .matched(wholeApp))
        let missing = RoutingRuleInput(responsiblePath: exactProcess.value)
        guard case .uncertain(let rule, _) = RoutingRulePreview.evaluate(rules: [exactProcess, wholeApp], flow: missing) else {
            Issue.record("The executable is unknown")
            return
        }
        #expect(rule == exactProcess)
    }

    @Test func tunnelCoverageAndBatchUseTheFullConditions() {
        let net = VPNTunnelSettings(mode: .split, includedCIDRs: ["2001:db8::/32"], excludedCIDRs: ["2001:db8:1::/48"])
        #expect(RoutingRulePreview.tunnelCoverage(settings: net, ip: "2001:db8:2::1") == .captured)
        #expect(RoutingRulePreview.tunnelCoverage(settings: net, ip: "2001:db8:1::9") == .outside)
        #expect(RoutingRulePreview.tunnelCoverage(settings: net, ip: "192.0.2.1") == .outside)
        #expect(RoutingRulePreview.tunnelCoverage(settings: net, ip: nil) == .needsIP)
        let scoped = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, domainIsExact: true, appPath: app)
        let result = VPNDomainBatch("*.site.test site.test", appendingTo: [scoped])
        #expect(result.added == 1 && result.duplicates == 1 && result.rules.first == scoped)
    }

    @Test func conflictsIdentifyPriorityAndServerAvailability() throws {
        let site = VPNRouteRule(field: .domainSuffix, value: "example.test", action: .server, serverID: "missing")
        let browser = VPNRouteRule(field: .processPath, value: app, action: .direct)
        let exact = VPNRouteRule(field: .domainSuffix, value: "cdn.example.test", action: .direct, domainIsExact: true, appPath: app)
        var duplicate = site
        duplicate.id = UUID()
        var disabled = duplicate
        disabled.id = UUID()
        disabled.disabled = true
        let issues = RoutingRulePreview.conflicts(rules: [disabled, site, browser, exact, duplicate], serverExists: { _ in false })
        #expect(issues[disabled.id] == nil)
        #expect(issues[site.id] == [.missingServer])
        #expect(issues[browser.id] == [.intersection(2)])
        #expect(issues[exact.id] == [.shadowed(2)])
        #expect(issues[duplicate.id] == [.missingServer, .duplicate(2)])
    }

    @Test func youtubeGroupFollowsItsParentOrderAndKeepsExplicitMediaExceptions() {
        let youtube = VPNRouteRule(field: .domainSuffix, value: "www.youtube.com", action: .server, serverID: "youtube-exit")
        let directMedia = VPNRouteRule(field: .domainSuffix, value: "direct.googlevideo.com", action: .direct, domainIsExact: true)
        let blockedMedia = VPNRouteRule(field: .domainSuffix, value: "blocked.googlevideo.com", action: .block)
        let browser = VPNRouteRule(field: .processPath, value: app, action: .server, serverID: "browser-exit")
        let rules = [youtube, directMedia, blockedMedia, browser]
        func decide(_ domain: String) -> RoutingRuleDecision {
            RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: domain, appPath: app))
        }
        #expect(decide("www.youtube.com") == .matched(youtube))
        #expect(decide("r1---fixture.googlevideo.com") == .matched(youtube))
        #expect(decide("r2.direct.googlevideo.com") == .matched(youtube))
        #expect(decide("direct.googlevideo.com") == .matched(directMedia))
        #expect(decide("child.blocked.googlevideo.com") == .matched(blockedMedia))
        #expect(decide("youtubei.googleapis.com") == .matched(youtube))
        #expect(decide("drive.googleapis.com") == .matched(browser))
        #expect(decide("notgooglevideo.com") == .matched(browser))
        #expect(RoutingRulePreview.evaluate(rules: [browser, youtube], flow: .init(domain: "r1.googlevideo.com", appPath: app)) == .matched(browser))
    }

    @Test func aCompoundMediaExceptionKeepsItsOwnConditions() {
        let youtube = VPNRouteRule(field: .domainSuffix, value: "youtu.be", action: .server)
        let exception = VPNRouteRule(field: .domainSuffix, value: "one.googlevideo.com", action: .direct,
                                     domainIsExact: true, appPath: app)
        let rules = [youtube, exception]
        let host = exception.value
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: host, appPath: app)) == .matched(exception))
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: host, appPath: anotherApp)) == .matched(youtube))
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: "www.youtube.com")) == .matched(youtube))
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: host)) == .uncertain(youtube, [tr("Приложение")]))
        var exact = youtube
        exact.domainIsExact = true
        #expect(exact.domainMembers == ["youtu.be"])
        #expect(RoutingRulePreview.evaluate(rules: [exact], flow: .init(domain: "www.youtube.com")) == .defaultRoute)
    }

    @Test func additionalHostsAreExactAndFollowTheirSavedParentAction() throws {
        let raw = VPNRouteRule(field: .domainSuffix, value: "timeweb.com", action: .server, serverID: "poland",
                               additionalHosts: [" IPInfo.IO. ", "ipinfo.io", "www.timeweb.com"])
        let rule = try raw.normalized()
        #expect(rule.additionalHosts == ["ipinfo.io"])
        #expect(rule.domainMembers == ["timeweb.com", "ipinfo.io"])
        #expect(rule.relatedMembers.first?.includesSubdomains == false)
        #expect(try JSONDecoder().decode(VPNRouteRule.self, from: JSONEncoder().encode(rule)) == rule)
        #expect(raw.hasSameRouting(as: rule))
        for action in [VPNRouteAction.server, .direct, .block] {
            var changed = rule
            changed.action = action
            changed.serverID = action == .server ? "second-server" : nil
            #expect(RoutingRulePreview.evaluate(rules: [changed], flow: .init(domain: "ipinfo.io")) == .matched(changed))
            #expect(RoutingRulePreview.evaluate(rules: [changed], flow: .init(domain: "www.ipinfo.io")) == .defaultRoute)
            #expect(RoutingRulePreview.evaluate(rules: [changed], flow: .init(domain: "api.timeweb.com")) == .matched(changed))
        }
        var disabled = rule
        disabled.disabled = true
        #expect(RoutingRulePreview.evaluate(rules: [disabled], flow: .init(domain: "ipinfo.io")) == .defaultRoute)
        #expect(VPNTunnelConfig.scopedDomains(settings: .init(mode: .full), routes: [disabled]).isEmpty)
    }

    @Test func validatesExactAdditionalHostsAndComparesEffectiveMembership() throws {
        let initial = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server)
        for address in ["*.sample.test", "https://sample.test/path", "sample.test:8443", "192.0.2.1", "sample..test"] {
            var invalid = initial
            invalid.additionalHosts = [address]
            #expect(throws: VPNIssue.self) { try invalid.normalized() }
        }
        var many = initial
        many.additionalHosts = (0..<VPNRouteRule.additionalHostLimit).map { "host-\($0).fixture.test" }
        #expect(try many.normalized().additionalHosts?.count == 32)
        many.additionalHosts?.append("one-more.fixture.test")
        #expect(throws: VPNIssue.self) { try many.normalized() }

        var exact = initial
        exact.domainIsExact = true
        exact.additionalHosts = ["third-party.test"]
        #expect(throws: VPNIssue.self) { try exact.normalized() }
        let appOnly = VPNRouteRule(field: .processPath, value: app, action: .server, additionalHosts: ["third-party.test"])
        #expect(throws: VPNIssue.self) { try appOnly.normalized() }
        let cidr = VPNRouteRule(field: .domainSuffix, value: "youtu.be", action: .server, cidr: "192.0.2.0/24",
                                includeServiceDomains: true)
        #expect(try cidr.normalized().relatedMembers.isEmpty)
        var invalidCIDR = cidr
        invalidCIDR.additionalHosts = ["third-party.test"]
        #expect(throws: VPNIssue.self) { try invalidCIDR.normalized() }

        let compound = VPNRouteRule(field: .domainSuffix, value: "youtu.be", action: .server, appPath: app,
                                    additionalHosts: ["googlevideo.com"])
        var catalog = compound
        catalog.includeServiceDomains = true
        #expect(!compound.hasSameRouting(as: catalog))
        #expect(compound.relatedMembers.first?.includesSubdomains == false)
        #expect(catalog.relatedMembers.first(where: { $0.host == "googlevideo.com" })?.includesSubdomains == true)
    }

    @Test func compoundAdditionalHostsInheritEveryConditionAndExactExceptions() throws {
        let compound = VPNRouteRule(field: .processPath, value: app, action: .server, serverID: "separate",
                                    site: "site.test", ports: "443-446", network: .tcp,
                                    additionalHosts: ["third-party.test"])
        let exception = VPNRouteRule(field: .domainSuffix, value: "third-party.test", action: .direct, domainIsExact: true,
                                     appPath: app, ports: "444")
        let laterSibling = VPNRouteRule(field: .domainSuffix, value: "other.third-party.test", action: .block)
        let rules = [compound, exception, laterSibling]
        var flow = RoutingRuleInput(domain: "third-party.test", appPath: app, ip: "192.0.2.27", port: 443, network: .tcp)
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: flow) == .matched(compound))
        flow.port = 444
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: flow) == .matched(exception))
        flow.port = 443
        flow.domain = "other.third-party.test"
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: flow) == .matched(laterSibling))
        let exclusions: [RoutingRuleInput] = [
            .init(domain: "third-party.test", appPath: anotherApp, ip: "192.0.2.27", port: 443, network: .tcp),
            .init(domain: "third-party.test", appPath: app, ip: "192.0.2.27", port: 80, network: .tcp),
            .init(domain: "third-party.test", appPath: app, ip: "192.0.2.27", port: 443, network: .udp)
        ]
        for input in exclusions {
            #expect(RoutingRulePreview.evaluate(rules: rules, flow: input) == .defaultRoute)
        }
        let partial = RoutingRuleInput(domain: "third-party.test", appPath: app, port: 443)
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: partial) == .uncertain(compound, ["TCP/UDP"]))

        let generated = try #require(RoutingRuleMatcher.entries(rules).first?.1.kernelMatch())
        let conditions = try #require(generated["rules"] as? [[String: Any]])
        #expect(generated["mode"] as? String == "and")
        #expect(conditions.count == 4)
        let domainBranches = try #require(conditions[0]["rules"] as? [[String: Any]])
        #expect(domainBranches[0]["domain_suffix"] as? [String] == ["site.test"])
        let dependency = try #require(domainBranches[1]["rules"] as? [[String: Any]])
        #expect(dependency[0]["domain"] as? [String] == ["third-party.test"])
        #expect(dependency[0]["domain_suffix"] == nil)
        #expect(dependency[1]["invert"] as? Bool == true)
        #expect(conditions[2]["port_range"] as? [String] == ["443:446"])
    }

    @Test func scopedDNSCapsDistinctZonesAt512() throws {
        let full = VPNTunnelSettings(mode: .full)
        let rules = (0..<16).map { index in
            VPNRouteRule(field: .domainSuffix, value: "site-\(index).fixture.test", action: .server,
                         additionalHosts: (0..<(index == 15 ? 16 : 32)).map { "dep-\(index)-\($0).fixture.test" })
        }
        let scope = VPNTunnelConfig.scopedDNS(settings: full, routes: rules)
        #expect(scope.exactHosts.count == 496)
        #expect(scope.suffixes.count == 16)
        #expect(scope.domains.count == 512)
        try VPNTunnelConfig.validateScopedDNS(settings: full, routes: rules)
        let duplicate = VPNRouteRule(field: .domainSuffix, value: "site-0.fixture.test", action: .server,
                                     additionalHosts: ["dep-0-0.fixture.test"])
        try VPNTunnelConfig.validateScopedDNS(settings: full, routes: rules + [duplicate])
        let excess = VPNRouteRule(field: .domainSuffix, value: "extra.fixture.test", action: .server)
        #expect(throws: VPNIssue.self) { try VPNTunnelConfig.validateScopedDNS(settings: full, routes: rules + [excess]) }
    }

    @Test func addressGuardsStayAtThePriorityOfEnabledProtectiveCIDRRules() throws {
        typealias Object = [String: Any]
        let settings = VPNTunnelSettings(mode: .full, defaultDirect: true)
        let site = VPNRouteRule(field: .domainSuffix, value: "timeweb.com", action: .direct,
                                additionalHosts: ["ipinfo.io", "static.partner.test"])
        let youtube = VPNRouteRule(field: .domainSuffix, value: "youtube.com", action: .server)
        let exact = VPNRouteRule(field: .domainSuffix, value: "r1.googlevideo.com", action: .block, domainIsExact: true,
                                 cidr: "192.0.2.0/24", ports: "443")
        let node = try #require(VPNImport.parse("socks5://192.0.2.58:1080").nodes.first)
        func kernel(_ rules: [VPNRouteRule]) throws -> [Object] {
            let data = try VPNTunnelConfig.configuration(node: node, settings: settings, routes: rules)
            let decoded = try JSONSerialization.jsonObject(with: data)
            guard let root = decoded as? Object, let route = root["route"] as? Object,
                  let entries = route["rules"] as? [Object] else {
                throw CocoaError(.coderReadCorrupt)
            }
            return entries
        }
        let rules = try kernel([site, exact, youtube])
        #expect(rules.count == 5)
        #expect(rules[1]["outbound"] as? String == "direct")
        #expect(rules[2]["action"] as? String == "reject")
        let parts = try #require(rules[2]["rules"] as? [Object])
        #expect(parts[0]["inbound"] as? [String] == ["tun-in"])
        #expect(parts[1]["invert"] as? Bool == true)
        #expect((parts[1]["rules"] as? [[String: Int]])?.compactMap { $0["ip_version"] } == [4, 6])
        let scoped = try #require(parts[2]["rules"] as? [Object])
        #expect(scoped[0]["domain"] as? [String] == ["r1.googlevideo.com"])
        #expect(scoped[1]["port"] as? [Int] == [443])

        var wide = VPNRouteRule(field: .ipCIDR, value: "192.0.2.0/24", action: .server)
        let wideRules = try kernel([wide, site])
        let wideParts = try #require(wideRules[1]["rules"] as? [Object])
        #expect(wideParts[2]["domain"] as? [String] == ["ipinfo.io", "static.partner.test"])
        wide.disabled = true
        #expect(try kernel([wide, site]).count == 2)

        let later = VPNRouteRule(field: .domainSuffix, value: "ipinfo.io", action: .block,
                                 domainIsExact: true, cidr: "192.0.2.0/24", ports: "443")
        let withOverride = try kernel([site, later])
        #expect(withOverride.count == 5)
        #expect(withOverride[1]["action"] as? String == "reject")
        #expect(withOverride[2]["outbound"] as? String == "direct")
        let dependencyGuard = try #require(withOverride[1]["rules"] as? [Object])
        let matchingExceptions = try #require(dependencyGuard[3]["rules"] as? [Object])
        let constraints = try #require(matchingExceptions[0]["rules"] as? [Object])
        #expect(constraints[0]["domain"] as? [String] == ["ipinfo.io"])
        #expect(constraints[1]["port"] as? [Int] == [443])

        wide.disabled = nil
        let withLaterNetwork = try kernel([site, wide])
        #expect(withLaterNetwork.count == 4)
        #expect(withLaterNetwork[1]["outbound"] as? String == "direct")

        func warns(_ routes: [VPNRouteRule], host: String = "ipinfo.io", port: Int = 443,
                   settings: VPNTunnelSettings = .init(mode: .full)) -> Bool {
            VPNTunnelConfig.mayBlockRelatedAddress(settings: settings, routes: routes,
                                                  flow: .init(domain: host, ip: "203.0.113.7", port: port))
        }
        #expect(warns([wide, site]))
        #expect(!warns([wide, site], host: "www.ipinfo.io"))
        #expect(!warns([site, wide]))
        #expect(warns([site, later]))
        #expect(!warns([site, later], port: 80))
        #expect(!warns([site, later], settings: .init(mode: .split, includedCIDRs: ["192.0.2.0/24"])))
    }

    @Test func siteAddKeepsExplicitSettingsAndOrderSeparateFromDisplay() throws {
        let manual = VPNRouteRule(field: .domainSuffix, value: "www.youtube.com", action: .direct)
        let old = VPNRouteRule(field: .domainSuffix, value: "old.test", action: .server)
        let duplicate = VPNRouteRule(field: .domainSuffix, value: "https://www.youtube.com/watch?v=fixture", action: .server)
        #expect(VPNDomainBatch.adding(duplicate, to: [manual, old]) == [manual, old])
        let batch = VPNDomainBatch("https://www.youtube.com/watch?v=fixture https://youtu.be/fixture", appendingTo: [old])
        #expect(batch.rules.map(\.value) == ["old.test", "www.youtube.com", "youtu.be"])
        #expect(VPNRouteRule.newestFirst(batch.rules).map(\.value) == ["youtu.be", "www.youtube.com", "old.test"])
        var added = try #require(batch.rules.last)
        added.action = .direct
        #expect(added.relatedDomains.contains("googlevideo.com"))
        let decoded = try JSONDecoder().decode(VPNRouteRule.self, from: JSONEncoder().encode(added))
        #expect(decoded.createdAt != nil && decoded.domainMembers == added.domainMembers)
        let deleted = batch.rules.filter { $0.id == old.id }
        #expect(RoutingRulePreview.evaluate(rules: deleted, flow: .init(domain: "video.googlevideo.com")) == .defaultRoute)
    }

    @Test func youtubeDependenciesAreScopedInProtectedDNSAndKeptOutOfIPOnlyDNS() throws {
        typealias Object = [String: Any]
        let node = try #require(VPNImport.parse("socks5://192.0.2.58:1080").nodes.first)
        let group = VPNRouteRule(field: .domainSuffix, value: "youtu.be", action: .server)
        let full = VPNTunnelSettings(mode: .full, defaultDirect: true)
        let split = VPNTunnelSettings(mode: .split, includedCIDRs: ["192.0.2.0/24"])
        let expected = Set(["youtu.be", "youtube.com", "googlevideo.com", "ytimg.com", "youtube-nocookie.com",
                            "youtube.googleapis.com", "youtubei.googleapis.com"])
        #expect(Set(VPNTunnelConfig.scopedDomains(settings: full, routes: [group])) == expected)
        #expect(VPNTunnelConfig.scopedDomains(settings: split, routes: [group]).isEmpty)
        let nearLimit = (1..<VPNRouteRule.limit).map {
            VPNRouteRule(field: .domainSuffix, value: "site-\($0).fixture.test", action: .server)
        } + [.init(field: .domainSuffix, value: "www.youtube.com", action: .server)]
        #expect(VPNTunnelConfig.scopedDomains(settings: full, routes: nearLimit).count == 263)
        try VPNTunnelConfig.validateScopedDNS(settings: full, routes: nearLimit)
        for settings in [full, split] {
            let prepared = try PreparedTunnel(node: node, configuration: .init(settings: settings, routes: [group],
                                                                               server: .init(killSwitch: true)), addresses: [])
            let payload = try #require(PropertyListSerialization.propertyList(from: prepared.payload, format: nil) as? Object)
            let registered = try #require(payload["domains"] as? [String])
            #expect(Set(registered) == (settings.mode == .full ? expected : []))
            let configData = try #require(payload["configuration"] as? Data)
            let root = try #require(JSONSerialization.jsonObject(with: configData) as? Object)
            let route = try #require(root["route"] as? Object)
            #expect((route["flow_fail_closed"] as? [String: Bool])?["require_domain"] == true)
            let observation = try #require(route["flow_observation"] as? Object)
            #expect((observation["rules"] as? [String])?.filter { $0 == group.id.uuidString }.count == 1)
            let dns = try #require(root["dns"] as? Object)
            let proofRules = try #require(dns["rules"] as? [Object])
            let scoped = proofRules.first { $0["server"] as? String == VPNTunnelConfig.siteDNS }?["domain_suffix"] as? [String]
            #expect(Set(scoped ?? []) == (settings.mode == .full ? expected : []))
        }
    }

    @Test @MainActor func proxyAndTunnelEmitTheSameConjunctionInTheSamePriorityOrder() throws {
        typealias Object = [String: Any]
        let node = try #require(VPNImport.parse("socks5://192.0.2.58:1080").nodes.first)
        let compound = VPNRouteRule(field: .processPath, value: app, action: .direct, domainIsExact: true,
                                    site: "cdn.example.test", cidr: "192.0.2.33/24", ports: "443-445", network: .tcp)
        let last = VPNRouteRule(field: .domainSuffix, value: "example.test", action: .block)
        var off = last
        off.value = "unused.test"
        off.disabled = true
        let rules = [off, compound, last]
        let settings = VPNTunnelSettings(mode: .full, defaultDirect: true)
        let tunnel = try VPNTunnelConfig.configuration(node: node, settings: settings, routes: rules)
        let proxy = try VPNEngine.configuration(node: node, port: 42080, routes: rules)
        #expect(VPNTunnelConfig.scopedDomains(settings: settings, routes: rules) == ["cdn.example.test", "example.test"])
        for blob in [tunnel, proxy] {
            let config = try #require(JSONSerialization.jsonObject(with: blob) as? Object)
            let route = try #require(config["route"] as? Object)
            #expect(route["find_process"] as? Bool == true)
            let generated = try #require(route["rules"] as? [Object])
                .filter { $0["action"] as? String != "sniff" }
            #expect(generated.count == 2)
            let first = try #require(generated.first)
            #expect(first["type"] as? String == "logical" && first["mode"] as? String == "and")
            #expect(first["outbound"] as? String == "direct")
            let parts = try #require(first["rules"] as? [Object])
            #expect(parts.count == 5)
            #expect(parts[0]["domain"] as? [String] == ["cdn.example.test"])
            #expect(parts[1]["process_path_regex"] as? [String] != nil)
            #expect(parts[2]["ip_cidr"] as? [String] == ["192.0.2.0/24"])
            #expect(parts[3]["port_range"] as? [String] == ["443:445"])
            #expect(parts[4]["network"] as? [String] == ["tcp"])
            #expect(generated.last?["action"] as? String == "reject")
        }
    }
}
