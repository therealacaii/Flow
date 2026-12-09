import CryptoKit
import Foundation
import Testing
@testable import FlowMeter

@MainActor
struct VPNServerGroupTests {
    typealias Object = [String: Any]
    private let a = "socks5://192.0.2.10:1080#Office"
    private let b = "socks5://192.0.2.11:1080#Office"

    @Test func refreshRetainsIDsForGroupsAndRulesEvenWhenIdenticallyNamedMemberDisappears() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = SymmetricKey(size: .bits256)
        let store = VPNStore(directory: directory, key: { _ in key })
        let original = try VPNImport.parse([a, b].joined(separator: "\n")).nodes
        let first = try #require(original.first), second = try #require(original.last)
        let removed = VPNRouteRule(field: .domainSuffix, value: "removed.test", action: .server, serverID: first.id)
        let group = VPNServerGroup(name: "Work", members: [first.id, second.id])
        let pooled = VPNRouteRule(field: .domainSuffix, value: "pooled.test", action: .server, serverID: group.id)
        var config = try store.read()
        let url = try #require(URL(string: "https://fixtures.invalid/test"))
        config.profiles = [VPNProfile(id: "test", name: "test", nodes: original, sourceURL: url)]
        config.selectedProfileID = "test"
        config.selectedNodeID = first.id
        config.routes = [removed, pooled]
        config.serverGroups = [group]
        try store.write(config)

        let refreshed = try VPNImport.parse(b)
        let model = VPNModel(store: store, engine: VPNEngine(), download: { _, _ in refreshed })
        model.load()
        #expect(model.routeNodeName(first.id) != model.routeNodeName(second.id))
        await model.refreshSubscription()
        #expect(model.profiles.first?.nodes.map(\.id) == [second.id])
        #expect(!model.hasRouteServer(first.id))
        #expect(model.hasRouteServer(group.id))
        #expect(model.routes == [removed, pooled] && model.serverGroups == [group])
        #expect(VPNRuleDestinations.action(removed, main: second, targets: [:], groups: [group])["action"] as? String == "reject")
        #expect(VPNRuleDestinations.action(pooled, main: second, targets: [:], groups: [group])["outbound"] as? String == VPNRuleDestinations.tag(group.id))
        #expect(await model.removeGroup(group))
        #expect(model.routes == [removed, pooled])
        #expect(VPNRuleDestinations.action(pooled, main: second, targets: [:])["action"] as? String == "reject")
        #expect(await model.updateSettings(port: model.port, routes: [pooled]))
        #expect(await model.undoLastRoutingChange())
        #expect(model.routes == [removed, pooled] && model.serverGroups.isEmpty)
    }

    @Test func removedRunningMainCannotReceiveAPinnedOrGroupRule() throws {
        let main = try #require(VPNImport.parse(a).nodes.first)
        let group = VPNServerGroup(name: "Test", members: [main.id])
        let pinned = VPNRouteRule(field: .domainSuffix, value: "private.test", action: .server, serverID: main.id)
        #expect(VPNRuleDestinations.action(pinned, main: main, targets: [:])["action"] as? String == "reject")
        let config = try VPNEngine.configuration(node: main, port: 42080, routes: [pinned], targets: [:], groups: [group])
        let object = try #require(JSONSerialization.jsonObject(with: config) as? Object)
        let outs = try #require(object["outbounds"] as? [Object])
        let grouped = try #require(outs.first { $0["type"] as? String == "flow-group" })
        #expect(grouped["members"] as? [String] == [])
    }

    @Test func groupsRemainOnTheRouterWhenKillSwitchIsEnabledAndRemovedMembersAreOmitted() throws {
        let nodes = try VPNImport.parse(["http://192.0.2.10:1080", b].joined(separator: "\n")).nodes
        let main = try #require(nodes.first), extra = try #require(nodes.last)
        let group = VPNServerGroup(name: "Test", members: ["gone", main.id, extra.id])
        let rule = VPNRouteRule(field: .domainSuffix, value: "synthetic.test", action: .server, serverID: group.id)
        let targets = [main.id: main, extra.id: extra]
        let split = VPNTunnelSettings(mode: .full, defaultDirect: true)
        let config = try VPNTunnelConfig.configuration(node: main, settings: split, routes: [rule],
                                                       targets: targets, groups: [group])
        let port = try ScopedVPNRelay.make(excluding: [])
        let protected = try VPNTunnelConfig.protect(config, relay: port, occupied: [])
        let local = try VPNEngine.configuration(node: main, port: 42080, routes: [rule], targets: targets, groups: [group])
        for data in [config, protected.router, local] {
            let object = try #require(JSONSerialization.jsonObject(with: data) as? Object)
            let outs = try #require(object["outbounds"] as? [Object])
            let groupOut = try #require(outs.first { $0["type"] as? String == "flow-group" })
            #expect(groupOut["members"] as? [String] == ["selected", VPNRuleDestinations.tag(extra.id)])
            let caps = try #require(groupOut["networks"] as? [String: [String]])
            #expect(caps["selected"] == ["tcp"] && caps[VPNRuleDestinations.tag(extra.id)] == nil)
            #expect(groupOut["direct_if_down"] as? Bool == false)
            #expect(outs.contains { $0["tag"] as? String == "flow-pause" && $0["type"] as? String == "block" })
        }
        let forwarder = try #require(JSONSerialization.jsonObject(with: protected.relay) as? Object)
        let outs = try #require(forwarder["outbounds"] as? [Object])
        #expect(!outs.contains { $0["type"] as? String == "flow-group" })
    }
}
