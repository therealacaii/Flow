import CryptoKit
import Foundation
import Testing
@testable import FlowMeter

@MainActor
struct WebsiteRuleLookupTests {
    @Test func replacementDoesNotWaitForAnUnresponsiveCancelledScan() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let key = SymmetricKey(size: .bits256)
        let store = VPNStore(directory: folder, key: { _ in key })
        let node = try #require(try VPNImport.parse("socks5://fixture.test:1080").nodes.first)
        var config = try store.read()
        config.profiles = [.init(id: "test", name: "Fixture", nodes: [node], sourceURL: nil)]
        config.selectedProfileID = "test"
        config.selectedNodeID = node.id
        try store.write(config)
        let model = VPNModel(store: store, engine: VPNEngine(executable: nil))
        model.load()
        var stalled: CheckedContinuation<[String], Never>?
        defer { stalled?.resume(returning: ["stale.test"]) }
        let lookup = WebsiteRuleLookup { page, _, _ in
            if page.path == "/old" {
                return await withCheckedContinuation { stalled = $0 }
            }
            return ["new.test"]
        }
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server)
        lookup.enqueue(rule, page: URL(string: "https://site.test/old"), model: model) { _, _ in
            Issue.record("A cancelled lookup published a stale result.")
        }
        let deadline = ContinuousClock.now + .seconds(2)
        while stalled == nil && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
        try #require(stalled != nil)
        var found: [String]?
        lookup.enqueue(rule, page: URL(string: "https://site.test/new"), model: model) { _, names in found = names }
        let replacementDeadline = ContinuousClock.now + .seconds(2)
        while lookup.isBusy && ContinuousClock.now < replacementDeadline { try await Task.sleep(for: .milliseconds(5)) }
        #expect(found == ["new.test"])
        #expect(!lookup.isBusy)
        stalled?.resume(returning: ["stale.test"])
        stalled = nil
        await Task.yield()
    }

    @Test func refreshKeepsKnownAddressesWhenAScriptIsUnavailable() throws {
        let parent = VPNRouteRule(field: .domainSuffix, value: "site.example", action: .server,
                                  additionalHosts: ["manual.test"], discoveredHosts: ["api.old.test"])
        let refreshed = parent.includingDiscoveredHosts(["cdn.new.test", "manual.test", "assets.site.example"])
        #expect(refreshed.discoveredHosts == ["api.old.test", "cdn.new.test"])
        #expect(try refreshed.normalized() == refreshed)
        #expect(parent.includingDiscoveredHosts([]) == parent)
        let atLimit = parent.includingDiscoveredHosts((1...45).map { "extra-\($0).test" })
        #expect(atLimit.discoveredHosts?.count == VPNRouteRule.additionalHostLimit - 1)
        #expect(atLimit.discoveredHosts?.contains("api.old.test") == true)
        #expect(VPNDomainBatch.adding(.init(field: .domainSuffix, value: parent.value, action: .server), to: [parent]) == [parent])
    }

    @Test func specificPageSurvivesSavingAndIsClearedWhenHostChanges() throws {
        let batch = VPNDomainBatch("https://site.test/check-ip/?token=fixture#fragment", appendingTo: [])
        let row = try #require(batch.rules.first)
        let saved = try row.normalized()
        let encoded = try JSONEncoder().encode(saved)
        #expect(!String(decoding: encoded, as: UTF8.self).contains("token"))
        var restored = try JSONDecoder().decode(VPNRouteRule.self, from: encoded)
        #expect(restored.lookupPage?.absoluteString == "https://site.test/check-ip/")
        #expect(restored.lookupPage == batch.pages[row.id])
        restored.lookupPage = nil
        #expect(restored.hasSameRouting(as: saved))
        var renamed = saved
        renamed.value = "different.test"
        #expect(try renamed.normalized().lookupPage == nil)
    }

    @Test func lookupFallsBackWithinTheAssignedGroupUsingItsResolverAndSavedPage() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let key = SymmetricKey(size: .bits256)
        let store = VPNStore(directory: folder, key: { _ in key })
        defer { try? FileManager.default.removeItem(at: folder) }
        var config = try store.read()
        let a = try VPNImport.parse("http://a.fixture.test:19090").nodes[0]
        let b = try VPNImport.parse("http://b.fixture.test:19091").nodes[0]
        let profile = VPNProfile(id: "test", name: "Fixture", nodes: [a, b], sourceURL: nil,
                                 serverSettings: [a.id: .init(dns: .quad9), b.id: .init(dns: .google)])
        let group = VPNServerGroup(name: "Group", members: [a.id, b.id], directIfDown: true)
        config.profiles = [profile]
        config.selectedProfileID = profile.id
        config.selectedNodeID = a.id
        config.serverGroups = [group]
        try store.write(config)
        let model = VPNModel(store: store, engine: VPNEngine(executable: nil))
        model.load()
        var attempted = [String](), resolvers = [VPNServerDNS]()
        let lookup = WebsiteRuleLookup { url, node, dns in
            attempted.append(node.id)
            resolvers.append(dns)
            #expect(url.path == "/specific-page")
            if node.id == a.id { throw URLError(.cannotConnectToHost) }
            return ["external-api.test"]
        }
        let row = VPNRouteRule(field: .domainSuffix, value: "example.test", action: .server, serverID: group.id,
                               lookupPage: URL(string: "https://example.test/specific-page"))
        var found: [String]?
        lookup.enqueue(row, page: nil, model: model) { _, names in found = names }
        let deadline = ContinuousClock.now + .seconds(2)
        while lookup.isBusy && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
        #expect(attempted == [a.id, b.id])
        #expect(resolvers == [.quad9, .google])
        #expect(found == ["external-api.test"] && model.selectedNodeID == a.id && model.routes.isEmpty)
    }
}
