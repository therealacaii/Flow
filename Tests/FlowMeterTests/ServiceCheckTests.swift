import Foundation
import CryptoKit
import Testing
@testable import FlowMeter

struct ServiceCheckTests {
    private let safari = "/Applications/Safari.app"
    private let chrome = "/Applications/Google Chrome.app"
    private func event(_ host: String?, _ route: String?, app: String? = nil, status: VPNObservationStatus = .closed) -> VPNObservationEvent {
        VPNObservationEvent(id: UUID().uuidString, host: host, ip: host == nil ? "192.0.2.3" : nil,
                            processPath: app.map { $0 + "/Contents/MacOS/Helper" }, network: "tcp", port: 443, outbound: route,
                            ruleID: nil, usedDefault: false, status: status)
    }
    private func report(_ events: [VPNObservationEvent], app: String? = nil) -> ServiceCheckReport {
        ServiceCheckReport(scope: .init(site: "main.flow.test", app: app), events: events, dropped: 0, timedOut: false) {
            ($0.outbound, nil, "configured")
        }
    }

    @Test @MainActor func savedEditDistinguishesCoreRestartFromReplacementProxy() async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let host = folder.appending(path: "FlowVPNHost")
        let pause = folder.appending(path: "pause")
        let fixture = #"""
        #!/bin/sh
        while [ -e "$(dirname "$0")/pause" ]; do sleep 0.02; done
        printf 'READY\n'
        exec /bin/cat >/dev/null
        """# + "\n"
        try Data(fixture.utf8).write(to: host)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: host.path)
        let key = SymmetricKey(size: .bits256)
        let store = VPNStore(directory: folder, key: { _ in key })
        let engine = VPNEngine(executable: host)
        let model = VPNModel(store: store, engine: engine)
        defer { model.disconnect() }

        func waitForProxy() async throws {
            let deadline = ContinuousClock.now + .seconds(3)
            while engine.state == .starting && ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(10))
            }
            try #require(engine.state == .connected)
        }

        model.load()
        await model.preview("socks5://192.0.2.7:1080#Proxy", name: "", subscription: false)
        try #require(await model.commitPreview())
        let node = try #require(model.selectedNode)
        model.startProxy(node)
        try await waitForProxy()
        let endpoint = try #require(model.observationEndpoint)
        let session = try #require(model.observedRoutingSession)
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, serverID: node.id)
        let edit = try ServiceCheckEdit(before: [], hosts: ["assets.site.test"], app: nil, destination: rule)
        let check = ServiceCheckModel(model: model, rule: nil, site: "site.test", applicationPath: nil)

        try Data().write(to: pause)
        try #require(await model.applyObservedRoutingEdit(edit, at: endpoint, in: session))
        #expect(model.observedRoutingSession == nil)
        #expect(check.editStatus(for: edit, in: session, recordedAt: endpoint) == .waiting)
        #expect(model.observedSessionStillOwnsRouting(session))
        try FileManager.default.removeItem(at: pause)
        try await waitForProxy()
        #expect(check.editStatus(for: edit, in: session, recordedAt: endpoint) == .confirmed)

        model.disconnect()
        #expect(model.observedRoutingSession == nil)
        #expect(check.editStatus(for: edit, in: session, recordedAt: endpoint) == .connectionChanged)
        model.startProxy(node)
        try await waitForProxy()
        #expect(check.editStatus(for: edit, in: session, recordedAt: endpoint) == .connectionChanged)
        #expect(await !model.undoObservedRoutingEdit(edit, in: session))
        #expect(model.routes == edit.after)
    }

    @Test func evidenceKeepsUnknownsAndOtherTabsSeparate() {
        let data = [event("main.flow.test", "A", app: safari), event("img.shared.test", "B", app: safari),
                    event("other.test", "B", app: chrome), event("unknown.test", nil), event(nil, nil, app: safari)]
        let result = report(data)
        #expect(result.candidates == ["main.flow.test"])
        #expect(result.otherHosts.map(\.host) == ["img.shared.test", "other.test", "unknown.test"])
        #expect(result.otherHosts.first?.evidence == .sameApplication)
        #expect(result.testedRows.map(\.host) == ["main.flow.test"])
        #expect(result.rows.filter { $0.context == .unassigned }.compactMap(\.host) == ["other.test", "unknown.test"])
        #expect(result.rows.first { $0.host == "unknown.test" }?.actual == nil)
        #expect(result.rows.first { $0.host == "unknown.test" }?.expected == "configured")
        #expect(report(data, app: safari).rows.count == 4)
        #expect(report([]).rows.isEmpty)
        let ambiguous = report(data + [event("main.flow.test", "A", app: chrome)])
        #expect(ambiguous.candidates == ["main.flow.test"])
    }

    @Test func groupsObservedServiceHostsWithoutClaimingUnseenOrUnrelatedTraffic() throws {
        let scope = ServiceCheckScope(site: "youtube.com", app: nil)
        let result = ServiceCheckReport(scope: scope, events: [
            event("YouTube.com.", "A", app: safari),
            event("www.youtube.com", "A", app: safari),
            event("video.googlevideo.com", "B", app: safari, status: .failed),
            event("video.googlevideo.com", "A", app: safari),
            event("video.googlevideo.com", "C", app: chrome),
            event("i.ytimg.com", "A"),
            event("ytimg.com", "B", app: chrome),
            event("news.example.test", "B", app: safari),
            event("outer.googleapis.com", "B", app: safari),
            event("notgooglevideo.com", "B", app: safari)
        ], dropped: 0, timedOut: false) { ($0.outbound, nil, "configured") }

        #expect(result.serviceHosts.first?.host == "youtube.com" && result.serviceHosts.first?.evidence == .requested)
        #expect(result.serviceHosts.first { $0.host == "www.youtube.com" }?.evidence == .subdomain)
        let video = try #require(result.serviceHosts.first { $0.host == "video.googlevideo.com" })
        #expect(video.evidence == .knownRelated && video.observed && video.failed)
        #expect(video.actual == ["A", "B"] && video.connectionCount == 2)
        #expect(result.singleObservedOutbound == nil)
        #expect(video.hasOtherActivity && !result.otherHosts.contains { $0.host == video.host })
        #expect(result.serviceHosts.first { $0.host == "i.ytimg.com" }?.actual == ["A"])
        #expect(result.knownRelatedDomains.contains("ytimg.com"))
        #expect(result.serviceHosts.first { $0.host == "ytimg.com" }?.observed == false)
        #expect(result.otherHosts.first { $0.host == "ytimg.com" }?.actual == ["B"])
        #expect(result.otherHosts.first { $0.host == "news.example.test" }?.evidence == .sameApplication)
        #expect(result.otherHosts.contains { $0.host == "outer.googleapis.com" })
        #expect(result.otherHosts.contains { $0.host == "notgooglevideo.com" })
        #expect(!result.candidates.contains("ytimg.com") && !result.candidates.contains("news.example.test"))
        #expect(result.rows.count == 10)
    }

    @Test func externalAPIsBelongToTheirInitiatingServiceAndKeepTheirHostBoundary() {
        let scope = ServiceCheckScope(site: "timeweb.com", app: nil)
        #expect(scope.relation(to: "ipinfo.io") == .knownRelated)
        #expect(scope.relation(to: "other.ipinfo.io") == nil)
        #expect(ServiceCheckScope(site: "ipinfo.io", app: nil).relation(to: "timeweb.com") == nil)
        var rule = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server)
        rule.additionalHosts = ["api.external.test"]
        rule.appPath = safari
        let custom = ServiceCheckScope(site: "site.test", app: safari, rules: [rule], originatingRuleID: rule.id)
        #expect(custom.knownRelatedDomains.contains("api.external.test"))
        #expect(custom.relation(to: "api.external.test", process: safari) == .knownRelated)
        #expect(custom.relation(to: "api.external.test", process: chrome) == nil)
        #expect(custom.relation(to: "billing.api.external.test", process: safari) == nil)
    }

    @Test func groupsSavedDiagnosticAddressOnlyWithItsExplicitSite() throws {
        let related = "cdn.external.test"
        let scope = ServiceCheckScope(site: "main.flow.test", app: safari, associatedDomains: [related])
        let result = ServiceCheckReport(scope: scope, events: [
            event(related, "A", app: safari), event("child.cdn.external.test", "B", app: safari),
            event("main.flow.test", "B")
        ], dropped: 0, timedOut: false) { ($0.outbound, nil, "configured") }
        #expect(result.candidates == [related])
        #expect(result.serviceHosts.first { $0.host == related }?.evidence == .knownRelated)
        #expect(result.otherHosts.contains { $0.host == "child.cdn.external.test" })
        #expect(result.serviceHosts.first { $0.host == "main.flow.test" }?.observed == false)
        #expect(result.otherHosts.first { $0.host == "main.flow.test" }?.actual == ["B"])

        let another = ServiceCheckScope(site: "other.flow.test", app: safari)
        #expect(another.relation(to: related) == nil)
    }

    @Test func probeWarningRequiresOneObservedExitForTheRequestedSiteOrApp() {
        let target = event("main.flow.test", "flow-rule-A", app: safari)
        let otherApp = event("outside.test", "flow-rule-B", app: chrome)
        #expect(report([target, otherApp]).singleObservedOutbound == "flow-rule-A")
        for other in [event("main.flow.test", "direct"), event("sub.main.flow.test", nil),
                      event("main.flow.test", "flow-rule-A", status: .rejected)] {
            #expect(report([target, other]).singleObservedOutbound == nil)
        }
        #expect(report([]).singleObservedOutbound == nil)
        let appScope = ServiceCheckScope(site: nil, app: safari)
        let appReport = ServiceCheckReport(scope: appScope, events: [target, otherApp], dropped: 0, timedOut: false) {
            ($0.outbound, nil, "configured")
        }
        #expect(appReport.singleObservedOutbound == "flow-rule-A")
    }

    @Test func savedServiceAddressesStayWithTheOriginalRuleAndApp() throws {
        var safariRule = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server)
        safariRule.appPath = safari
        var chromeRule = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server)
        chromeRule.appPath = chrome
        let host = "images.cdn.test"
        let edit = try ServiceCheckEdit(before: [chromeRule, safariRule], hosts: [host], app: safari,
                                        destination: safariRule, serviceDomain: "site.test", serviceRuleID: safariRule.id)
        let rules = try JSONDecoder().decode([VPNRouteRule].self, from: JSONEncoder().encode(edit.after))
        let safariScope = ServiceCheckScope(site: "site.test", app: safari, rules: rules, originatingRuleID: safariRule.id)
        let chromeScope = ServiceCheckScope(site: "site.test", app: chrome, rules: rules, originatingRuleID: chromeRule.id)
        #expect(safariScope.relation(to: host, process: safari) == .knownRelated)
        #expect(!chromeScope.knownRelatedDomains.contains(host))
        var globalRule = safariRule
        globalRule.appPath = nil
        let globalScope = ServiceCheckScope(site: "site.test", app: nil, rules: edit.additions + [globalRule],
                                            originatingRuleID: globalRule.id)
        #expect(globalScope.knownRelatedDomains.contains(host))
        #expect(globalScope.relation(to: host, process: chrome) == nil)
        #expect(globalScope.relation(to: host, process: safari) == .knownRelated)
    }

    @Test func fixUsesExactHostAndAppAndCanRestoreOriginalOrdering() throws {
        let broad = VPNRouteRule(field: .domainSuffix, value: "shared.test", action: .direct)
        let destination = VPNRouteRule(field: .domainSuffix, value: "main.flow.test", action: .server, serverID: "node-A")
        let change = try ServiceCheckEdit(before: [broad], hosts: ["img.shared.test"], app: safari,
                                          destination: destination, serviceDomain: "main.flow.test")
        let added = try #require(change.additions.first)
        #expect(added.domainIsExact == true && added.appPath == safari)
        #expect(added.serviceDomain == "main.flow.test" && added.createdAt != nil)
        var withoutPresentation = added
        withoutPresentation.serviceDomain = nil
        withoutPresentation.createdAt = nil
        #expect(added != withoutPresentation && VPNRouteRule.sameRouting([added], [withoutPresentation]))
        func winner(_ host: String, _ path: String, in rules: [VPNRouteRule]) -> UUID? {
            guard case .matched(let winner) = RoutingRulePreview.evaluate(rules: rules, flow: .init(domain: host, appPath: path)) else { return nil }
            return winner.id
        }
        #expect(winner("img.shared.test", safari, in: change.after) == added.id)
        #expect(winner("img.shared.test", chrome, in: change.after) == broad.id)
        #expect(winner("sub.img.shared.test", safari, in: change.after) == broad.id)
        #expect(winner("img.shared.test", safari, in: change.before) == broad.id)
        let duplicate = try ServiceCheckEdit(before: change.after, hosts: ["img.shared.test"], app: safari, destination: destination)
        #expect(duplicate.additions.isEmpty)
        let shadowed = try ServiceCheckEdit(before: [broad, added], hosts: ["img.shared.test"], app: safari, destination: destination)
        #expect(shadowed.additions.count == 1)
    }

    @MainActor @Test func undoRestoresTheRecordedRulesOnceAndProtectsLaterEdits() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = SymmetricKey(size: .bits256)
        let model = VPNModel(store: VPNStore(directory: directory, key: { _ in key }))
        model.load()
        let main = VPNRouteRule(field: .domainSuffix, value: "main.flow.test", action: .server)
        #expect(await model.updateSettings(port: model.port, routes: [main]))
        let edit = try ServiceCheckEdit(before: model.routes, hosts: ["img.flow.test"], app: safari,
                                        destination: main, serviceDomain: "main.flow.test")
        #expect(await model.updateSettings(port: model.port, routes: edit.after))
        let reopened = VPNModel(store: VPNStore(directory: directory, key: { _ in key }))
        reopened.load()
        #expect(reopened.routes.first?.serviceDomain == "main.flow.test")
        #expect(await model.restoreRoutingRules(edit.before, replacing: edit.after))
        #expect(model.routes == [main])
        #expect(model.previousRoutingRules == nil)
        #expect(await !model.undoLastRoutingChange())
        let unrelated = VPNRouteRule(field: .domainSuffix, value: "outside.flow.test", action: .direct)
        let later = edit.after + [unrelated]
        #expect(await model.updateSettings(port: model.port, routes: later))
        #expect(await !model.restoreRoutingRules(edit.before, replacing: edit.after))
        #expect(model.routes == later)
    }

    @Test func comparisonDistinguishesUnavailableNewAndPersistentlyFailedConnections() throws {
        let previous = report([event("img.flow.test", "B"), event("lost.flow.test", "B", status: .failed),
                               event("unknown.flow.test", nil), event("fail.flow.test", "B", status: .failed)])
        let current = report([event("img.flow.test", "A"), event("new.flow.test", "B"), event("unknown.flow.test", "A"),
                              event("fail.flow.test", "B", status: .failed)])
        let changes = Dictionary(uniqueKeysWithValues: current.compare(with: previous).map { ($0.key.address, $0) })
        #expect(changes["img.flow.test"]?.changed == true)
        #expect(changes["lost.flow.test"]?.observedAgain == false)
        #expect(changes["new.flow.test"]?.previouslySeen == false)
        #expect(changes["unknown.flow.test"]?.changed == nil)
        let failed = try #require(changes["fail.flow.test"])
        #expect(failed.failed && failed.previouslyFailed && failed.changed == false)
    }
}
