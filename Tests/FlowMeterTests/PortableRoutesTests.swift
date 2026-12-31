#if FLOW_PORTABLE_POLICY
import Foundation
import Testing
@testable import FlowMeter

struct PortableRoutesTests {
    private var sample: URL {
        URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appending(path: "contracts/policy/portable-v1.json")
    }

    private func node(_ id: String, outbound: String = "fixture") -> VPNNode {
        VPNNode(id: id, name: id, kind: "socks", host: "\(id).example", port: 1080,
                outboundJSON: Data(outbound.utf8))
    }

    @Test func checksOnlyDestinationsStillBoundToImportedRows() throws {
        let scope = PortableRoutes.Scope(settings: .init(mode: .full), localProxy: false, selected: node("main"))
        let group = VPNServerGroup(id: "group-test", name: "Test", members: ["a", "b"])
        func catalog(_ current: VPNServerGroup, _ extra: [VPNNode] = []) -> [String: PortableRoutes.Destination] {
            PortableRoutes.Destination.catalog(nodes: [node("a"), node("b"), node("c")] + extra,
                                               groups: [current], label: { $0 })
        }
        let initial = catalog(group)
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, serverID: group.id)
        let check = PortableRoutes.ImportCheck(scope: scope, rules: [rule],
                                               selections: ["server-1": try #require(initial[group.id])])
        var fallback = group
        fallback.directIfDown = true
        var membership = group
        membership.members = ["a", "c"]
        var mode = group
        mode.mode = .fastest
        for changed in [catalog(fallback), catalog(membership), catalog(mode),
                        catalog(group, [node("b", outbound: "changed")]), [:]] {
            #expect(check.issue(for: [rule], scope: scope, catalog: changed) != nil)
        }
        #expect(check.issue(for: [rule], scope: scope, catalog: catalog(group, [node("c", outbound: "other")])) == nil)
        var edited = rule
        edited.serverID = "c"
        #expect(check.issue(for: [edited], scope: scope, catalog: catalog(fallback)) == nil)
        #expect(check.issue(for: [edited, rule], scope: scope, catalog: catalog(fallback)) != nil)
        edited.serverID = nil
        #expect(check.issue(for: [edited], scope: scope, catalog: [:]) == nil)
        #expect(check.issue(for: [], scope: scope, catalog: [:]) == nil)

        edited.serverID = "a"
        let single = PortableRoutes.ImportCheck(scope: scope, rules: [edited],
                                                selections: ["server-1": try #require(initial["a"])])
        let refreshed = catalog(group, [node("a", outbound: "changed")])
        #expect(single.issue(for: [edited], scope: scope, catalog: refreshed) != nil)
    }

    @Test func fallbackAndProxyScopeAreCheckedAgainAtSave() throws {
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .block)
        let main = node("main")
        let scope = PortableRoutes.Scope(settings: .init(), localProxy: true, selected: main)
        #expect(scope.issue == nil)
        // VPNModel uses full mode when the vault has no tunnel settings.
        #expect(PortableRoutes.scopeIssue(.init(mode: .full), localProxy: true) == nil)
        #expect(PortableRoutes.scopeIssue(.init()) != nil)
        let json = try PortableRoutes.export([rule], settings: .init(), localProxy: true)
        #expect(try PortableRoutes.parse(json).fallback == "proxy")
        let split = VPNTunnelSettings(mode: .split, includedCIDRs: ["192.0.2.0/24"])
        #expect(throws: VPNIssue.self) { try PortableRoutes.export([rule], settings: split, localProxy: true) }
        let check = PortableRoutes.ImportCheck(scope: scope, rules: [rule], selections: [:])
        #expect(check.issue(for: [rule], scope: scope, catalog: [:]) == nil)
        for changed in [PortableRoutes.Scope(settings: .init(mode: .full), localProxy: false, selected: main),
                        .init(settings: split, localProxy: true, selected: main),
                        .init(settings: .init(), localProxy: true, selected: node("other")),
                        .init(settings: .init(), localProxy: true, selected: node("main", outbound: "changed"))] {
            #expect(check.issue(for: [rule], scope: changed, catalog: [:]) != nil)
            #expect(check.issue(for: [], scope: changed, catalog: [:]) == nil)
        }
    }

    @Test func localBindingsKeepProcessAndCompoundConditions() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let app = root.appendingPathComponent("Fixture.app")
        let contents = app.appendingPathComponent("Contents")
        let binary = contents.appendingPathComponent("MacOS/Fixture")
        try fm.createDirectory(at: binary.deletingLastPathComponent(), withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }
        let info = ["CFBundleIdentifier": "test.flow.fixture", "CFBundleExecutable": "Fixture", "CFBundlePackageType": "APPL"]
        try PropertyListEncoder().encode(info).write(to: contents.appendingPathComponent("Info.plist"))
        try Data().write(to: binary)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: binary.path)
        let bundle = app.standardizedFileURL.path
        let process = binary.standardizedFileURL.path
        #expect(PortableRoutes.availableApp(bundle))
        #expect(PortableRoutes.availableApp(process))
        #expect(!PortableRoutes.availableApp(contents.path))
        let source = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .block, domainIsExact: true,
                                  appPath: process, cidr: "192.0.2.0/24", ports: "443-445", network: .udp)
        let file = try PortableRoutes.parse(PortableRoutes.export([source]))
        let exact = try #require(file.rules.first)
        let host = "site.test"
        #expect(exact.summary.hasPrefix(tr("Только \(host)")))
        let suffix = try PortableRoutes.read(from: sample).rules[1]
        let parent = "example.test"
        #expect(suffix.summary.hasPrefix(tr("\(parent) и его поддомены")))
        let rules = try file.resolve(apps: ["app-1": process], servers: [:])
        let resolved = try #require(rules.first)
        #expect(resolved.hasSameRouting(as: source))
        let helper = contents.appendingPathComponent("MacOS/Helper").path
        let input = RoutingRuleInput(domain: "site.test", ip: "192.0.2.1", port: 444, network: .udp, executablePath: helper)
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: input) == .defaultRoute)
        let broad = try file.resolve(apps: ["app-1": bundle], servers: [:])
        #expect(RoutingRulePreview.evaluate(rules: broad, flow: input) == .matched(broad[0]))
        let scope = PortableRoutes.Scope(settings: .init(mode: .full), localProxy: false, selected: nil)
        let check = PortableRoutes.ImportCheck(scope: scope, rules: rules, selections: [:])
        #expect(check.issue(for: rules, scope: scope, catalog: [:]) == nil)
        try fm.removeItem(at: binary)
        #expect(check.issue(for: rules, scope: scope, catalog: [:]) != nil)
        var edited = resolved
        edited.appPath = nil
        #expect(check.issue(for: [edited], scope: scope, catalog: [:]) == nil)
    }

    @Test func linuxDocumentRequiresBindingsAndPreservesOrder() throws {
        let file = try PortableRoutes.read(from: sample)
        #expect(file.apps == ["app-1"] && file.servers == ["server-1"])
        #expect(file.incompatibility == nil)
        #expect(throws: VPNIssue.self) { try file.resolve(apps: [:], servers: [:]) }
        let apps = ["app-1": "/Applications/Private.app"]
        #expect(throws: VPNIssue.self) { try file.resolve(apps: apps, servers: [:]) }
        #expect(throws: VPNIssue.self) { try file.resolve(apps: apps, servers: ["server-1": HappRelay.nodeID]) }
        let rules = try file.resolve(apps: apps, servers: ["server-1": "PrivateGateway"])
        #expect(rules.map(\.action) == [.block, .server, .direct])
        #expect(rules[0].domainIsExact == true && rules[0].routingApp == rules[1].routingApp)
        #expect(rules[1].serverID == "PrivateGateway")
        #expect(rules.allSatisfy { $0.relatedMembers.isEmpty && $0.lookupPage == nil })
        let input = RoutingRuleInput(domain: "sub.example.test", appPath: apps["app-1"], port: 444, network: .tcp)
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: input) == .matched(rules[1]))
        let output = try PortableRoutes.export(rules)
        for scope in [VPNTunnelSettings(mode: .full, defaultDirect: true),
                      VPNTunnelSettings(mode: .split, includedCIDRs: ["192.0.2.0/24"]),
                      VPNTunnelSettings(mode: .full, excludedCIDRs: ["192.0.2.0/24"])] {
            #expect(PortableRoutes.scopeIssue(scope) != nil)
            #expect(throws: VPNIssue.self) { try PortableRoutes.export(rules, settings: scope) }
        }
        #expect(!String(decoding: output, as: UTF8.self).contains("Private"))
        let actual = try JSONSerialization.jsonObject(with: output) as? NSDictionary
        let expected = try JSONSerialization.jsonObject(with: Data(contentsOf: sample)) as? NSDictionary
        #expect(actual == expected)
    }

    @Test func rejectsUntrustedFieldsAndIncompatibleScope() throws {
        let data = try String(contentsOf: sample, encoding: .utf8)
        for invalid in [data.replacingOccurrences(of: "app-1", with: "/bin/tool"),
                        data.replacingOccurrences(of: "\"version\": 1", with: "\"version\":1,\"version\":1"),
                        data.replacingOccurrences(of: "\"version\": 1", with: "\"subscription\":\"private\",\"version\":1")] {
            #expect(throws: VPNIssue.self) { try PortableRoutes.parse(Data(invalid.utf8)) }
        }
        let unsupported = data.replacingOccurrences(of: "\"app\":\"app-1\"", with: "\"launch_group\":\"group-1\"")
        let doc = try PortableRoutes.parse(Data(unsupported.utf8))
        #expect(doc.incompatibility != nil)
        #expect(throws: VPNIssue.self) { try doc.resolve(apps: [:], servers: ["server-1": "id"]) }
        let disabled = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .block, disabled: true)
        let related = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server,
                                   additionalHosts: ["cdn.example.test"])
        for rule in [disabled, related] {
            #expect(throws: VPNIssue.self) { try PortableRoutes.export([rule]) }
        }
        #expect(throws: VPNIssue.self) { try PortableRoutes.parse(Data(repeating: 32, count: 262145)) }
    }
}
#endif
