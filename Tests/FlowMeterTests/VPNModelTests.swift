import Foundation
import Combine
import CryptoKit
import Network
import Testing
@testable import FlowMeter

@MainActor
struct VPNModelTests {
    private let source = URL(string: "https://fixtures.invalid/sub/this-is-a-test-token")!
    private let red = "socks5://tester:synthetic-red-password@red.invalid:1080#Красный"
    private let blue = "socks5://tester:synthetic-blue-password@blue.invalid:1080#Синий"
    private let gray = "socks5://gray.invalid:1080#Серый"

    private struct Vault {
        let folder: URL
        let key = SymmetricKey(size: .bits256)
        var file: URL { folder.appending(path: "profiles.sealed") }

        init() throws {
            let parent = try FileManager.default.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                                     appropriateFor: FileManager.default.temporaryDirectory, create: true)
            folder = parent.appending(path: UUID().uuidString)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        }

        func store() -> VPNStore { VPNStore(directory: folder, key: { _ in key }) }
    }

    private actor Subscription {
        var records: String?
        init(_ text: String) { records = text }

        func update(_ text: String?) { records = text }
        func download(_ url: URL) throws -> VPNImportResult {
            guard url.host == "fixtures.invalid", let records else { throw VPNImportError.credentials }
            return try VPNImport.parse(records)
        }
    }

    private final class RecordingTunnel: TunnelEngine {
        private(set) var launches: [TunnelConfiguration] = []
        private(set) var preparations: [TunnelConfiguration] = []
        private(set) var stops = 0
        var rejectsUpdates = false
        var confirmsLaunchRouting = true
        private(set) var protectedSwitches: [VPNNode] = []
        var holdSwitch = false
        var rejectSwitch = false
        var delayOwnerCommit = false
        var confirmLater: (@MainActor () -> Bool)?

        override var canSwitchProtectedPrimary: Bool { state == .connected && protectionActive }

        override func switchProtectedPrimary(to node: VPNNode) async throws {
            #expect(canSwitchProtectedPrimary)
            protectedSwitches.append(node)
            while holdSwitch { try await Task.sleep(for: .milliseconds(5)) }
            // Mirror ProtectedPrimarySession's final check before commit.
            // A sleep may have completed just before cancellation.
            try Task.checkCancellation()
            if rejectSwitch { throw VPNIssue("Не удалось подтвердить переключение VPN-сервера.") }
        }

        private(set) var protectedUpdates: [TunnelConfiguration] = []
        private(set) var updatedNodes: [VPNNode] = []

        override func reconfigureProtected(node: VPNNode, configuration: TunnelConfiguration,
                                           acceptLateCommit: @escaping @MainActor () -> Bool) async throws {
            #expect(state == .connected && protectionActive)
            protectedUpdates.append(configuration)
            updatedNodes.append(node)
            while holdSwitch { try await Task.sleep(for: .milliseconds(5)) }
            try Task.checkCancellation()
            if delayOwnerCommit {
                markPolicyUnconfirmed()
                confirmLater = acceptLateCommit
                throw VPNIssue("Flow ожидает подтверждения новых правил VPN.")
            }
            if rejectsUpdates { throw VPNIssue("Synthetic preparation failure.") }
        }

        override func prepareUpdate(node: VPNNode, configuration: TunnelConfiguration) throws -> PreparedTunnel {
            preparations.append(configuration)
            if rejectsUpdates { throw VPNIssue("Synthetic preparation failure.") }
            return try super.prepareUpdate(node: node, configuration: configuration)
        }

        override func start(node: VPNNode, configuration: TunnelConfiguration, prepared: PreparedTunnel?) {
            launches.append(configuration)
            didConnect(protected: configuration.server.killSwitch == true, confirmsRouting: confirmsLaunchRouting)
        }

        override func stop(message: String) {
            stops += 1
            beginStopping(message: message)
        }
    }

    private func waitForTunnel(_ ready: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(3)
        while !ready() && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(15)) }
        try #require(ready())
    }

    @Test(arguments: [false, true])
    func serverChoiceSavesTogetherWithRulesAndRespectsProtection(protected: Bool) async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.1:1080#One\nsocks5://192.0.2.2:1080#Two", name: "Synthetic", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        let first = profile.nodes[0], second = profile.nodes[1]
        try #require(await model.updateProfile(name: "Synthetic", connectionSettings: .init(killSwitch: protected), profileID: profile.id))
        try #require(await model.updateTunnelSettings(.init(mode: .full, defaultDirect: true)))
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }
        try #require(tunnel.protectionActive == protected)
        let choice = VPNServerChoiceDraft(profileID: profile.id, original: .node(first.id), choice: .node(second.id))
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.invalid", action: .server, serverID: second.id)
        let draft = VPNRuleDraft(original: [], rules: [rule])
        let oldBytes = try Data(contentsOf: vault.file)
        #expect(model.canSaveServerChoice(choice))
        #expect(model.serverChoiceActionDescription(.node(second.id)) == tr("Переключит сейчас · возможна пауза"))
        #expect(model.serverChoiceActionDescription(.node(first.id)) == nil)
        #expect(model.selectedNodeID == first.id && model.observedRoutingRules.isEmpty && tunnel.stops == 0)
        let wrongRules = VPNRuleDraft(original: [rule], rules: [])
        #expect(await !model.applyServerChoice(choice, ruleChanges: wrongRules))
        #expect(try Data(contentsOf: vault.file) == oldBytes)
        #expect(await !model.applyServerChoice(choice, ruleChanges: .init(original: [], rules: [rule, rule])))
        #expect(try Data(contentsOf: vault.file) == oldBytes)
        try #require(await model.applyServerChoice(choice, ruleChanges: draft))
        let reopened = try vault.store().read()
        #expect(reopened.selectedNodeID == second.id && reopened.routes == [rule])
        #expect(await !model.applyServerChoice(choice))
        if protected {
            try await waitForTunnel { !model.switchingTunnelServer }
            #expect(tunnel.protectionActive && tunnel.stops == 0 && tunnel.launches.count == 1)
            #expect(tunnel.updatedNodes == [second] && tunnel.protectedUpdates.last?.routes == [rule])
            #expect(tunnel.protectedSwitches.isEmpty && !model.tunnelHasPendingConfiguration)
        } else {
            try await waitForTunnel { tunnel.state == .stopping }
            #expect(tunnel.stops == 1)
            tunnel.off()
            try await waitForTunnel { tunnel.launches.count == 2 }
        }
        #expect(model.tunnelNode == second && model.observedRoutingRules == [rule])
        #expect(tunnel.protectionActive == protected)
    }

    @Test(arguments: [false, true])
    func applyingAutoChoosesAConnectedTunnelsNextServer(protected: Bool) async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                             probe: { $0.host == "192.0.2.2" ? 5 : 50 }, makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.1:1080#One\nsocks5://192.0.2.2:1080#Two", name: "Synthetic", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        if protected {
            try #require(await model.updateProfile(name: "Synthetic", connectionSettings: .init(killSwitch: true), profileID: profile.id))
            let saved = await model.updateTunnelSettings(.init(mode: .full, defaultDirect: true))
            try #require(saved, Comment(rawValue: model.problem ?? "Missing save diagnostic"))
        }
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }
        try #require(await model.chooseServer(.automatic))
        if protected {
            try await waitForTunnel { !model.switchingTunnelServer }
            #expect(tunnel.protectedSwitches == [profile.nodes[1]])
            #expect(tunnel.stops == 0 && tunnel.launches.count == 1 && tunnel.protectionActive)
            #expect(!model.tunnelHasPendingConfiguration)
        } else {
            try await waitForTunnel { tunnel.state == .stopping }
            tunnel.off()
            try await waitForTunnel { tunnel.launches.count == 2 }
        }
        #expect(model.selectsServerAutomatically && model.tunnelNode == profile.nodes[1])
    }

    @Test(arguments: [false, true], [false, true])
    func automaticHandoverRechecksPhysicalNetworkAfterSelection(protected: Bool, physical: Bool) async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                             probe: { $0.host == "192.0.2.2" ? 5 : 50 }, makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.1:1080#One\nsocks5://192.0.2.2:1080#Two", name: "Synthetic", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        if protected {
            try #require(await model.updateProfile(name: "Synthetic", connectionSettings: .init(killSwitch: true), profileID: profile.id))
            try #require(await model.updateTunnelSettings(.init(mode: .full, defaultDirect: true)))
        }
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }
        tunnel.holdSwitch = true
        try #require(await model.chooseServer(.automatic))
        try await waitForTunnel { protected ? !tunnel.protectedSwitches.isEmpty : tunnel.state == .stopping }
        model.networkDidChange(affectsUplink: physical)
        if !protected { tunnel.off() }
        // A genuine uplink change must end a pending operation on its own.
        // Do not race cancellation by simulating an accepted commit too.
        if !physical { tunnel.holdSwitch = false }
        try await waitForTunnel { !model.switchingTunnelServer }
        tunnel.holdSwitch = false
        if protected {
            #expect(tunnel.protectionActive && tunnel.launches.count == 1 && tunnel.stops == 0)
            #expect(model.tunnelNode == profile.nodes[physical ? 0 : 1])
        } else {
            #expect(tunnel.launches.count == (physical ? 1 : 2))
            #expect(tunnel.state == (physical ? .off : .connected))
        }
        if physical { #expect(model.problem != nil) }
    }

    @Test func virtualInterfaceAndResolverEventsDoNotMasqueradeAsHardwareChanges() {
        #expect(!RouteChangeWatcher.affectsUplink(["State:/Network/Global/DNS", "State:/Network/Interface/utun4/IPv4"]))
        #expect(RouteChangeWatcher.affectsUplink(["State:/Network/Global/DNS", "State:/Network/Interface/en0/Link"]))
        #expect(RouteChangeWatcher.affectsUplink(["State:/Network/Interface/en1/IPv6"]))
    }

    @Test func protectedServerSwitchCanFailBeCancelledAndRetriedWithoutStopping() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.1:1080#One\nsocks5://192.0.2.2:1080#Two", name: "Synthetic", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        let first = profile.nodes[0], second = profile.nodes[1]
        try #require(await model.updateProfile(name: "Synthetic", connectionSettings: .init(killSwitch: true), profileID: profile.id))
        try #require(await model.updateTunnelSettings(.init(mode: .full, defaultDirect: true)))
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }
        // A pending MTU edit belongs to the next TUN session.
        try #require(await model.updateProfile(name: "Synthetic", connectionSettings: .init(mtu: 1280, killSwitch: true), profileID: profile.id))
        tunnel.holdSwitch = true
        let draft = VPNServerChoiceDraft(profileID: profile.id, original: .node(first.id), choice: .node(second.id))
        #expect(model.serverChoiceEffect(draft) == .switchProtectedPrimary)
        try #require(await model.chooseServer(.node(second.id)))
        try await waitForTunnel { tunnel.protectedSwitches == [second] }
        #expect(model.activeRole(of: first.id, in: profile.id) == .tunnel)
        #expect(model.activeRole(of: second.id, in: profile.id) == nil)
        #expect(model.activeTunnelServerName == model.serverLabel(for: first))
        #expect(await !model.chooseServer(.node(second.id)))
        #expect(model.selectedNode == second && model.tunnelNode == first && !model.canApplySavedProtectedServer)
        #expect(VPNTunnelControls(model: model, tunnel: tunnel).statusTitle == tr("Переключаем сервер VPN…"))
        model.toggleTunnel()
        try await waitForTunnel { model.canApplySavedProtectedServer }
        tunnel.didConnect(protected: true, confirmsRouting: false)
        #expect(!model.canApplySavedProtectedServer && model.activeTunnelServerName == nil)
        tunnel.didConnect(protected: true)
        #expect(model.canApplySavedProtectedServer)
        #expect(tunnel.stops == 0 && tunnel.protectionActive && model.tunnelNode == first)
        tunnel.holdSwitch = false
        tunnel.rejectSwitch = true
        try #require(await model.chooseServer(.node(second.id)))
        try await waitForTunnel { model.canApplySavedProtectedServer && model.problem != nil }
        #expect(tunnel.stops == 0 && tunnel.protectionActive && model.tunnelNode == first)
        tunnel.rejectSwitch = false
        try #require(await model.chooseServer(.node(second.id)))
        try await waitForTunnel { model.tunnelNode == second }
        #expect(model.activeTunnelServerName == model.serverLabel(for: second))
        #expect(!model.canApplySavedProtectedServer && model.problem == nil)
        #expect(tunnel.stops == 0 && tunnel.protectionActive && tunnel.launches.count == 1)
        #expect(model.tunnelHasPendingConfiguration && model.serverSettings(for: second.id).mtu == 1280)
    }

    @Test(arguments: ["confirm", "stop", "otherError"])
    func delayedPolicyReconcilesOnlyItsOriginalLaunchBeforeNewProof(outcome: String) async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.1:1080#One", name: "Synthetic", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        try #require(await model.updateProfile(name: profile.name, connectionSettings: .init(killSwitch: true), profileID: profile.id))
        try #require(await model.updateTunnelSettings(.init(mode: .full, defaultDirect: true)))
        try #require(model.canStartTunnel)
        var rule = VPNRouteRule(field: .domainSuffix, value: "site.invalid", action: .direct)
        try #require(await model.updateSettings(port: model.port, routes: [rule]))
        model.toggleTunnel()
        try await waitForTunnel { model.observedRoutingRules == [rule] }
        tunnel.delayOwnerCommit = true
        rule.action = .block
        try #require(await model.updateSettings(port: model.port, routes: [rule]))
        try await waitForTunnel { tunnel.confirmLater != nil && !model.applyingTunnelConfiguration }
        #expect(model.observedTunnelSettings == nil && model.activeTunnelServerName == nil)
        #expect(model.observedPrimaryNode == nil && model.observedRoutingRules.isEmpty)
        #expect(!model.canRetryProtectedConfiguration && !model.canApplySavedProtectedServer)
        #expect(model.savedRoutingFailure == nil && model.problem != nil)
        let controls = VPNTunnelControls(model: model, tunnel: tunnel)
        #expect(controls.statusTitle == tr("Правила VPN не подтверждены"))
        #expect(controls.label == tr("Отключить VPN") && !controls.canRestartProtectedRouter)
        if outcome != "confirm" {
            if outcome == "otherError" { model.problem = "Synthetic storage error" }
            model.toggleTunnel()
            #expect(tunnel.stops == 1 && tunnel.state == .stopping)
            tunnel.off()
            #expect(model.problem == (outcome == "otherError" ? "Synthetic storage error" : nil))
            return
        }
        var newer = rule
        newer.action = .server
        try #require(await model.updateSettings(port: model.port, routes: [newer]))
        let late = try #require(tunnel.confirmLater)
        tunnel.reconcilePolicy(late)
        #expect(!tunnel.policyCommitUnconfirmed && !tunnel.routingConfirmed)
        #expect(model.observedRoutingRules.isEmpty && model.problem == nil)
        #expect(model.routingApplicationNote(for: newer) ==
            tr("Текущий маршрут не подтверждён. Последняя подтверждённая настройка: \(tr("Напрямую")). Сохранённое правило: \(tr("Основной сервер"))."))
        #expect(!model.canRetryProtectedConfiguration)
        tunnel.delayOwnerCommit = false
        tunnel.didConnect(protected: true)
        #expect(model.observedRoutingRules == [rule])
        try await waitForTunnel { model.observedRoutingRules == [newer] }
        #expect(tunnel.protectedUpdates.map(\.routes) == [[rule], [newer]])
        tunnel.off()
        tunnel.didConnect(protected: true)
        tunnel.markPolicyUnconfirmed()
        tunnel.reconcilePolicy(late)
        #expect(tunnel.policyCommitUnconfirmed && model.observedRoutingRules.isEmpty)
        model.toggleTunnel()
        #expect(tunnel.stops == 1)
        #expect(controls.label == tr("Отключение…"))
    }

    @Test func savingRulesReconfiguresProtectedTunnelAndRetriesLastDeletion() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.1:1080#One", name: "Synthetic", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        try #require(await model.updateProfile(name: profile.name, connectionSettings: .init(killSwitch: true), profileID: profile.id))
        try #require(await model.updateTunnelSettings(.init(mode: .full, defaultDirect: true)))
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }

        var rule = VPNRouteRule(field: .domainSuffix, value: "site.invalid", action: .server)
        try #require(await model.updateSettings(port: model.port, routes: [rule]))
        try await waitForTunnel { model.observedRoutingRules == [rule] }
        rule.action = .block
        try #require(await model.updateSettings(port: model.port, routes: [rule]))
        try await waitForTunnel { model.observedRoutingRules == [rule] }
        #expect(tunnel.protectedUpdates.count == 2)

        tunnel.rejectsUpdates = true
        try #require(await model.updateSettings(port: model.port, routes: []))
        try await waitForTunnel { model.problem != nil && model.canRetryProtectedConfiguration }
        #expect(try vault.store().read().routes.isEmpty)
        #expect(model.savedRoutingFailure != nil && model.savedRoutingRecoveryAction == .retry)
        #expect(model.observedRoutingRules == [rule] && tunnel.protectionActive && tunnel.stops == 0)
        #expect(model.pendingRemovedRouteNotes == [
            tr("Удаление «\(rule.conditionsTitle)» ещё не применено. Прежнее правило: \(tr("Блокировать")).")
        ])
        tunnel.rejectsUpdates = false
        model.retryProtectedConfiguration()
        try await waitForTunnel { model.observedRoutingRules.isEmpty && !model.applyingTunnelConfiguration }
        #expect(model.problem == nil && !model.tunnelHasPendingConfiguration)
        #expect(model.pendingRemovedRouteNotes.isEmpty && model.savedRoutingFailure == nil)
        #expect(tunnel.protectionActive && tunnel.protectedUpdates.count == 4 && tunnel.stops == 0)
        try #require(await model.updateSettings(port: model.port, routes: []))
        try await Task.sleep(for: .milliseconds(350))
        #expect(tunnel.protectedUpdates.count == 4)

        // Edits from another form while authorization is in progress must not
        // leave its older snapshot active after the newer save.
        tunnel.holdSwitch = true
        try #require(await model.updateSettings(port: model.port, routes: [rule]))
        try await waitForTunnel { tunnel.protectedUpdates.count == 5 }
        var newer = rule
        newer.disabled = true
        try #require(await model.updateSettings(port: model.port, routes: [newer]))
        tunnel.holdSwitch = false
        try await waitForTunnel { model.observedRoutingRules == [newer] }
        #expect(tunnel.protectedUpdates.count == 6 && !model.tunnelHasPendingConfiguration)
    }

    @Test func savingAProxyOnlyChoiceWithRulesAppliesRulesToTheRunningTunnel() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let nodes = try VPNImport.parse("socks5://192.0.2.1:1080#Tunnel\nsocks5://192.0.2.2:1080#Proxy").nodes
        let store = vault.store()
        var config = try store.read()
        let profile = VPNProfile(id: "legacy", name: "Synthetic", nodes: nodes, sourceURL: nil,
                                 lastNodeID: nodes[0].id, serverSettings: [nodes[1].id: .init(tunEnabled: false)])
        config.profiles = [profile]
        config.selectedProfileID = profile.id
        config.selectedNodeID = nodes[0].id
        try store.write(config)
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }
        let choice = VPNServerChoiceDraft(profileID: profile.id, original: .node(nodes[0].id), choice: .node(nodes[1].id))
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.invalid", action: .direct)
        #expect(model.serverChoiceEffect(choice) == .nextConnection)
        try #require(await model.applyServerChoice(choice, ruleChanges: .init(original: [], rules: [rule])))
        try await waitForTunnel { tunnel.state == .stopping }
        tunnel.off()
        try await waitForTunnel { model.observedRoutingRules == [rule] }
        #expect(model.tunnelNode == nodes[0] && tunnel.stops == 1)
        #expect(model.selectedNodeID == nodes[1].id && model.routes == [rule] && model.engine.state == .off)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["FLOWMETER_TEST_SING_BOX"] != nil))
    func applyingChoiceToARunningLocalProxyRestartsItOnTheSelectedNode() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let path = try #require(ProcessInfo.processInfo.environment["FLOWMETER_TEST_SING_BOX"])
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: URL(fileURLWithPath: path)))
        model.load()
        let port = try #require(VPNProbe.ephemeralPort())
        try #require(await model.updateSettings(port: port, routes: []))
        await model.preview("socks5://192.0.2.1:1080#One\nsocks5://192.0.2.2:1080#Two", name: "Synthetic", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        try #require(await model.updateProfile(name: "Synthetic", connectionSettings: .init(tunEnabled: false), profileID: profile.id))
        model.connect()
        defer { model.disconnect() }
        try await waitForTunnel { model.engine.state == .connected }
        let choice = VPNServerChoiceDraft(profileID: profile.id, original: .node(profile.nodes[0].id), choice: .node(profile.nodes[1].id))
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.invalid", action: .direct)
        #expect(model.serverChoiceEffect(choice) == .reconnectProxy && model.activeNode == profile.nodes[0])
        try #require(await model.applyServerChoice(choice, ruleChanges: .init(original: [], rules: [rule])))
        try await waitForTunnel { model.engine.state == .connected }
        #expect(model.activeRole(of: profile.nodes[1].id, in: profile.id) == .proxy)
        #expect(model.activeNode == profile.nodes[1] && model.observedRoutingRules == [rule])
        #expect(model.engine.port == port && model.tunnel.state == .off)

        let before = try #require(model.observationEndpoint)
        try #require(await model.updateSettings(port: port, routes: []))
        try await waitForTunnel { model.engine.state == .connected && model.observationEndpoint != before }
        #expect(model.observedRoutingRules.isEmpty && model.activeNode == profile.nodes[1])
    }

    @Test func readingTheProbeCacheKeepsHTTPSMeasurementsFromEarlierVersions() throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let archive = Data("""
            {
              "success": {"milliseconds": 174, "measuredAt": 2, "speed": {}, "speedFailure": "unknown"},
              "failed": {"measuredAt": 3},
              "speedOnly": {"measuredAt": 4, "speedOnly": true, "speed": {}}
            }
            """.utf8)
        let encrypted = try #require(AES.GCM.seal(archive, using: vault.key).combined)
        let cache = vault.folder.appending(path: "latency.sealed")
        try encrypted.write(to: cache)
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        model.load()
        #expect(model.latestProbeResult(for: "success")?.milliseconds == 174)
        let failed = try #require(model.latestProbeResult(for: "failed"))
        #expect(failed.milliseconds == nil && failed.origin == .cached)
        #expect(failed.httpsSummary == tr("До запуска Flow · \(tr("Сбой HTTPS до Apple"))"))
        model.networkDidChange()
        #expect(model.latestProbeResult(for: "failed") == failed)
        #expect(model.latestProbeResult(for: "speedOnly") == nil)
    }

    @Test func appliesLatestUnprotectedSettingsAndDefersChangesOnceProtectionIsActive() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        await model.preview("vless://ba22b1db-34bd-4408-8454-fb7e1c7d2e18@192.0.2.9:443?type=splithttp",
                            name: "Synthetic", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfileID)
        let selective = VPNTunnelSettings(mode: .full, defaultDirect: true)
        try #require(await model.updateTunnelSettings(selective))
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }
        #expect(!tunnel.protectionActive && model.tunnelNode?.usesXray == true)

        let telegram = VPNRouteRule(field: .processPath, value: "/Applications/Telegram.app", action: .server)
        let domain = VPNRouteRule(field: .domainSuffix, value: "example.org", action: .server)
        try #require(await model.updateSettings(port: model.port, routes: [telegram]))
        try #require(await model.updateSettings(port: model.port, routes: [telegram, domain]))
        try await waitForTunnel { tunnel.state == .stopping }
        #expect(tunnel.stops == 1 && model.applyingTunnelConfiguration)
        #expect(tunnel.preparations.last?.routes == [telegram, domain])
        #expect(tunnel.preparations.last?.server.killSwitch != true)
        #expect(tunnel.preparations.last?.server.stack == .gvisor)

        let dnsChanged = VPNServerSettings(dns: .quad9)
        try #require(await model.updateProfile(name: "Synthetic", connectionSettings: dnsChanged, profileID: profile))
        tunnel.off()
        try await waitForTunnel { tunnel.launches.count == 2 }
        #expect(tunnel.launches.last?.routes == [telegram, domain])
        #expect(tunnel.launches.last?.server.dns == .quad9 && !tunnel.protectionActive)

        try #require(await model.updateProfile(name: "Renamed", connectionSettings: nil, profileID: profile))
        try #require(await model.updateSettings(port: 4108, routes: [
            .init(field: telegram.field, value: telegram.value, action: telegram.action), domain
        ]))
        try await Task.sleep(for: .milliseconds(350))
        #expect(tunnel.stops == 1)

        #expect(model.routes.first?.id == telegram.id)
        let forcedStack = VPNServerSettings(stack: .mixed, dns: .quad9)
        try #require(await model.updateProfile(name: "Renamed", connectionSettings: forcedStack, profileID: profile))
        try await Task.sleep(for: .milliseconds(350))
        #expect(tunnel.stops == 1)

        let newDNS = VPNServerSettings(stack: .mixed, dns: .google)
        try #require(await model.updateProfile(name: "Renamed", connectionSettings: newDNS, profileID: profile))
        try await waitForTunnel { tunnel.state == .stopping }
        #expect(tunnel.preparations.last?.server.dns == .google)
        tunnel.off()
        try await waitForTunnel { tunnel.launches.count == 3 }

        let newMTU = VPNServerSettings(mtu: 1360, stack: .mixed, dns: .google, killSwitch: true)
        try #require(await model.updateProfile(name: "Renamed", connectionSettings: newMTU, profileID: profile))
        try await waitForTunnel { tunnel.state == .stopping }
        #expect(tunnel.preparations.last?.server.mtu == 1360)
        tunnel.off()
        try await waitForTunnel { tunnel.launches.count == 4 }
        #expect(tunnel.protectionActive)

        try #require(await model.updateProfile(name: "Renamed", connectionSettings: .init(tunEnabled: false), profileID: profile))
        try await Task.sleep(for: .milliseconds(350))
        #expect(model.tunnelHasPendingConfiguration && tunnel.protectionActive && tunnel.stops == 3)
        #expect(tunnel.state == .connected)
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .stopping }
        #expect(!model.applyingTunnelConfiguration && tunnel.stops == 4)
        tunnel.off()
        try #require(await model.updateProfile(name: "Renamed", connectionSettings: dnsChanged, profileID: profile))
        try await Task.sleep(for: .milliseconds(350))
        #expect(tunnel.state == .off && tunnel.launches.count == 4)
    }

    @Test func keepsTheCurrentVPNOnPreparationFailureAndLetsTheUserCancelAReconnect() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.7:1080", name: "", subscription: false)
        try #require(await model.commitPreview())
        try #require(await model.updateTunnelSettings(.init(mode: .full, defaultDirect: true)))
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }
        #expect(model.tunnelUsesSelectedServer && !model.proxyUsesSelectedServer)
        #expect(model.savedRoutingFailure == nil)
        let rules = [VPNRouteRule(field: .domainSuffix, value: "example.org", action: .server)]
        tunnel.rejectsUpdates = true
        try #require(await model.updateSettings(port: model.port, routes: rules))
        #expect(model.savedRoutingFailure == nil && model.savedRoutingRecoveryAction == nil)
        try await waitForTunnel { model.savedRoutingFailure != nil }
        #expect(tunnel.state == .connected && tunnel.stops == 0)
        #expect(try vault.store().read().routes == rules)
        #expect(model.savedRoutingFailure?.message == model.problem)
        #expect(model.isSavedRoutingProblemPresentedSeparately && model.savedRoutingRecoveryAction == .retry)
        #expect(await !model.updateSettings(port: 10, routes: rules))
        #expect(model.savedRoutingFailure != nil && !model.isSavedRoutingProblemPresentedSeparately)
        #expect(model.routingApplicationNote(for: rules[0]) ==
            tr("Действующий маршрут: \(tr("Напрямую")). После применения: \(tr("Основной сервер"))."))

        tunnel.rejectsUpdates = false
        model.recoverSavedRouting()
        try await waitForTunnel { tunnel.state == .stopping }
        #expect(model.savedRoutingFailure == nil && model.savedRoutingRecoveryAction == nil)
        model.toggleTunnel()
        tunnel.off()
        try await waitForTunnel { !model.applyingTunnelConfiguration }
        #expect(tunnel.launches.count == 1 && tunnel.state == .off)
    }

    @Test func quitDuringApplyDoesNotLaunchTheReplacementTunnel() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.7:1080", name: "", subscription: false)
        try #require(await model.commitPreview())
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }
        let rule = VPNRouteRule(field: .domainSuffix, value: "example.org", action: .server)
        try #require(await model.updateSettings(port: model.port, routes: [rule]))
        try await waitForTunnel { tunnel.state == .stopping && model.applyingTunnelConfiguration }
        model.prepareToQuit()
        tunnel.off()
        try await waitForTunnel { !model.applyingTunnelConfiguration }
        #expect(tunnel.state == .off && tunnel.launches.count == 1)
    }

    @Test func observedProxyCorrectionAndUndoDoNotUseTheNextTunnelSelection() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let host = vault.folder.appending(path: "FlowVPNHost")
        let fixture = Data("#!/bin/sh\nprintf 'READY\\n'\nexec /bin/cat >/dev/null\n".utf8)
        try fixture.write(to: host)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: host.path)
        let tunnel = RecordingTunnel()
        let engine = VPNEngine(executable: host)
        let model = VPNModel(store: vault.store(), engine: engine, makeTunnel: { tunnel })
        defer { model.disconnect() }
        model.load()
        await model.preview("socks5://192.0.2.7:1080#Tunnel\nsocks5://127.0.0.2:1080#Local", name: "", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        let proxyNode = try #require(profile.nodes.last)
        try #require(model.selectedNode == profile.nodes.first && !model.selectedUsesLocalProxy)
        model.startProxy(proxyNode)
        try await waitForTunnel { engine.state == .connected }
        let endpoint = try #require(model.observationEndpoint)
        let session = try #require(model.observedRoutingSession)
        let destination = VPNRouteRule(field: .domainSuffix, value: "main.invalid", action: .server, serverID: proxyNode.id)
        let edit = try ServiceCheckEdit(before: [], hosts: ["assets.main.invalid"], app: nil, destination: destination)
        #expect(await !model.updateSettings(port: model.port, routes: edit.after))
        try #require(await model.applyObservedRoutingEdit(edit, at: endpoint, in: session))
        try await waitForTunnel { engine.state == .connected && model.observationEndpoint != endpoint }
        #expect(model.observedRoutingSession == session && model.routes == edit.after)

        model.toggleTunnel()
        #expect(model.problem != nil && tunnel.state == .off && tunnel.launches.isEmpty)
        #expect(await model.undoObservedRoutingEdit(edit, in: session))
        try await waitForTunnel { engine.state == .connected }
        #expect(model.routes.isEmpty)
        #expect(await !model.applyObservedRoutingEdit(edit, at: endpoint, in: session))

        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }
        #expect(await !model.applyObservedRoutingEdit(edit, at: endpoint, in: session))
        #expect(model.routes.isEmpty)
        tunnel.off()
    }

    @Test func localRuleDestinationsAreRejectedAtomicallyForTunnelButWorkAsProxyRules() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let store = vault.store()
        let model = VPNModel(store: store, engine: VPNEngine(executable: nil))
        model.load()
        await model.preview("socks5://192.0.2.7:1080#Remote\nsocks5://127.0.0.2:1080#Local", name: "", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        let remote = profile.nodes[0], local = profile.nodes[1]
        try #require(model.selectedNode == remote)
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.invalid", action: .server, serverID: local.id)
        let oldBytes = try Data(contentsOf: vault.file)
        #expect(await !model.updateSettings(port: model.port, routes: [rule]))
        #expect(model.routes.isEmpty)
        #expect(try Data(contentsOf: vault.file) == oldBytes)

        var group = VPNServerGroup(name: "Synthetic group", members: [remote.id])
        try #require(await model.saveGroup(group))
        var grouped = rule
        grouped.serverID = group.id
        try #require(await model.updateSettings(port: model.port, routes: [grouped]))
        let beforeGroupChange = try Data(contentsOf: vault.file)
        group.members.append(local.id)
        #expect(await !model.saveGroup(group))
        #expect(try Data(contentsOf: vault.file) == beforeGroupChange)

        try #require(await model.updateProfile(name: profile.name, connectionSettings: .init(tunEnabled: false), profileID: profile.id))
        try #require(await model.updateSettings(port: model.port, routes: [rule]))
        #expect(try store.read().routes == [rule])
        #expect(model.serverChoiceActionDescription(.node(local.id)) == tr("Для следующего подключения"))
        #expect(await !model.updateProfile(name: profile.name, connectionSettings: .init(tunEnabled: true), profileID: profile.id))
        #expect(model.selectedUsesLocalProxy && model.routingApplicationNote(for: rule) == nil)
    }

    @Test func retainsLegacyLoopbackRulesWhenRecordingUnrelatedChanges() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let store = vault.store()
        let first = VPNModel(store: store, engine: VPNEngine(executable: nil))
        first.load()
        await first.preview("socks5://192.0.2.7:1080#Remote\nsocks5://127.0.0.2:1080#Local", name: "", subscription: false)
        try #require(await first.commitPreview())
        let local = try #require(first.selectedProfile?.nodes.last)
        var legacy = try store.read()
        let old = VPNRouteRule(field: .domainSuffix, value: "old.invalid", action: .server, serverID: local.id)
        legacy.routes = [old]
        try store.write(legacy)

        let reopened = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        reopened.load()
        let additional = VPNRouteRule(field: .domainSuffix, value: "new.invalid", action: .direct)
        try #require(await reopened.updateSettings(port: reopened.port, routes: [old, additional]))
        #expect(reopened.routes == [old, additional])
    }

    @Test func lostOrdinaryInterfaceHidesScopeAndDefersApplyingSavedRoutesUntilProofRecovers() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        let controls = VPNTunnelControls(model: model, tunnel: tunnel)
        model.load()
        await model.preview("socks5://192.0.2.7:1080", name: "", subscription: false)
        try #require(await model.commitPreview())
        model.toggleTunnel()
        try await waitForTunnel { controls.activeScope != nil }

        tunnel.observeOrdinaryTunnelReadiness(.unverified)
        #expect(controls.statusTitle == tr("Проверяем состояние туннеля VPN"))
        #expect(controls.activeScope != nil)
        tunnel.observeOrdinaryTunnelReadiness(.interfaceMissing)
        #expect(controls.statusTitle == tr("Интерфейс VPN недоступен · проверяем снова"))
        #expect(controls.activeScope == nil)
        #expect(tunnel.state == .connected)

        let rule = VPNRouteRule(field: .domainSuffix, value: "site.invalid", action: .block)
        try #require(await model.updateSettings(port: model.port, routes: [rule]))
        tunnel.observeOrdinaryTunnelReadiness(.unverified)
        try await Task.sleep(for: .milliseconds(350))
        #expect(controls.activeScope == nil && tunnel.state == .connected)
        #expect(tunnel.preparations.isEmpty && tunnel.stops == 0)

        tunnel.observeOrdinaryTunnelReadiness(.ready)
        #expect(controls.activeScope != nil)
        try await waitForTunnel { tunnel.state == .stopping && model.applyingTunnelConfiguration }
        #expect(tunnel.preparations.count == 1)
        model.prepareToQuit()
        tunnel.off()
        try await waitForTunnel { !model.applyingTunnelConfiguration }
    }

    @Test func retainedInterfaceDoesNotDescribePreviousRulesAsCurrentDuringRecovery() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.7:1080", name: "", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        try #require(await model.updateProfile(name: profile.name, connectionSettings: .init(killSwitch: true), profileID: profile.id))
        try #require(await model.updateTunnelSettings(.init(mode: .full, defaultDirect: true)))
        let old = VPNRouteRule(field: .domainSuffix, value: "site.invalid", action: .direct)
        let removed = VPNRouteRule(field: .domainSuffix, value: "remove.invalid", action: .block)
        try #require(await model.updateSettings(port: model.port, routes: [old, removed]))
        model.toggleTunnel()
        try await waitForTunnel { model.observedRoutingRules == [old, removed] }

        var saved = old
        saved.action = .server
        try #require(await model.updateSettings(port: model.port, routes: [saved]))
        tunnel.didConnect(protected: true, confirmsRouting: false)
        #expect(model.observedTunnelSettings == nil && model.observedRoutingRules.isEmpty)
        #expect(model.connectedTrafficScope == nil)
        #expect(model.routingApplicationNote(for: saved) ==
            tr("Текущий маршрут не подтверждён. Последняя подтверждённая настройка: \(tr("Напрямую")). Сохранённое правило: \(tr("Основной сервер"))."))
        #expect(model.pendingRemovedRouteNotes == [
            tr("Текущий маршрут не подтверждён. Удаление «\(removed.conditionsTitle)» ожидает подтверждения. Прежнее правило: \(tr("Блокировать")).")
        ])
        tunnel.off()
    }

    @Test func changedRuleOrderOrConditionDoesNotAssumeThePreviousRoute() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.7:1080", name: "", subscription: false)
        try #require(await model.commitPreview())
        let broad = VPNRouteRule(field: .domainSuffix, value: "site.invalid", action: .direct)
        let narrow = VPNRouteRule(field: .domainSuffix, value: "mail.site.invalid", action: .server)
        try #require(await model.updateSettings(port: model.port, routes: [broad, narrow]))
        model.toggleTunnel()
        try await waitForTunnel { model.observedRoutingRules == [broad, narrow] }

        tunnel.rejectsUpdates = true
        try #require(await model.updateSettings(port: model.port, routes: [narrow, broad]))
        let unknownRoute = tr("Действующий маршрут зависит от прежних правил и условий. Сохранённое правило: \(tr("Основной сервер")).")
        #expect(model.routingApplicationNote(for: narrow) == unknownRoute)
        #expect(model.observedRoutingRules == [broad, narrow])
        try await waitForTunnel { model.problem != nil }

        var changed = broad
        changed.value = "other.invalid"
        changed.action = .server
        try #require(await model.updateSettings(port: model.port, routes: [changed, narrow]))
        #expect(model.routingApplicationNote(for: changed) == unknownRoute)
        #expect(model.observedRoutingRules == [broad, narrow])
    }

    @Test func retainedInterfaceDoesNotConfirmUnreadyRules() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let tunnel = RecordingTunnel()
        tunnel.confirmsLaunchRouting = false
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), makeTunnel: { tunnel })
        model.load()
        await model.preview("socks5://192.0.2.7:1080", name: "", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        try #require(await model.updateProfile(name: profile.name, connectionSettings: .init(killSwitch: true), profileID: profile.id))
        try #require(await model.updateTunnelSettings(.init(mode: .full, defaultDirect: true)))
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.invalid", action: .server)
        try #require(await model.updateSettings(port: model.port, routes: [rule]))
        model.toggleTunnel()
        try await waitForTunnel { tunnel.state == .connected }
        #expect(model.observedRoutingRules.isEmpty && model.observedTunnelSettings == nil)
        #expect(model.activeTunnelServerName == nil && model.observedPrimaryNode == nil)
        #expect(model.routingApplicationNote(for: rule) == tr("Правила сохранены. VPN ещё не подтвердил их применение."))
        tunnel.didConnect(protected: true)
        #expect(model.observedRoutingRules == [rule] && model.observedTunnelSettings?.defaultDirect == true)
        #expect(model.activeTunnelServerName != nil && model.observedPrimaryNode != nil)
        #expect(model.routingApplicationNote(for: rule) == nil)
        tunnel.off()
        #expect(model.observedRoutingRules.isEmpty && model.observedTunnelSettings == nil)
    }

    @Test func version21VaultKeepsItsProxySettingsWhenAddingTunnelRoutes() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let previous = Data(#"{"version":1,"profiles":[],"port":2688,"routes":[]}"#.utf8)
        let sealed = try #require(AES.GCM.seal(previous, using: vault.key).combined)
        try sealed.write(to: vault.file)
        let model = VPNModel(store: vault.store())
        model.load()
        #expect(model.loaded && model.port == 2688)
        #expect(model.tunnelSettings == .init(mode: .full))
        #expect(await model.updateTunnelSettings(.init(mode: .split, includedCIDRs: ["10.0.8.9/24"], defaultDirect: true)))
        let stored = try vault.store().read()
        #expect(stored.port == 2688)
        #expect(stored.tunnelSettings == .init(mode: .split, includedCIDRs: ["10.0.8.0/24"], defaultDirect: true))
    }

    @Test func selectedTrafficSavesOnlyWhenItsRulesAreValid() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        model.load()
        let selected = VPNTunnelSettings(mode: .full, defaultDirect: true)
        let invalid = VPNRouteRule(field: .domainSuffix, value: "", action: .server)
        #expect(await !model.updateSettings(port: 2080, routes: [invalid], tunnelSettings: selected))
        #expect(model.tunnelSettings == .init(mode: .full) && model.routes.isEmpty)
        let rule = VPNRouteRule(field: .domainSuffix, value: "example.org", action: .server)
        #expect(await model.updateSettings(port: 2080, routes: [rule], tunnelSettings: selected))
        let saved = try vault.store().read()
        #expect(saved.tunnelSettings == selected && saved.routes == [rule])
    }

    @Test func dismissingPendingDownloadCancelsItAndDoesNotReopenPreview() async throws {
        actor Feed {
            var cancelled = false
            func download(_ url: URL) async throws -> VPNImportResult {
                do { try await Task.sleep(for: .seconds(2)) }
                catch { cancelled = true; throw error }
                return try VPNImport.parse("socks5://example.invalid:1080")
            }
        }
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let feed = Feed()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                             download: { try await feed.download($0) })
        model.load()
        let preview = Task { await model.preview(source.absoluteString, name: "Проверка", subscription: true) }
        for _ in 0..<100 where !model.busy { try await Task.sleep(for: .milliseconds(5)) }
        try #require(model.busy)
        model.discardPreview()
        await preview.value
        #expect(await feed.cancelled)
        #expect(!model.busy && model.pending == nil && model.problem == nil)
    }

    @Test func dismissDuringClientIDWriteDoesNotStartSubscriptionDownload() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let started = DispatchSemaphore(value: 0)
        let resume = DispatchSemaphore(value: 0)
        let key = vault.key
        let store = VPNStore(directory: vault.folder) { create in
            if create {
                started.signal()
                guard resume.wait(timeout: .now() + 5) == .success else { throw CancellationError() }
            }
            return key
        }
        let model = VPNModel(store: store, engine: VPNEngine(executable: nil), download: { _ in
            Issue.record("Dismissed subscription started a download")
            throw CancellationError()
        })
        model.load()
        let preview = Task { await model.preview(source.absoluteString, name: "Fixture", subscription: true) }
        defer { resume.signal() }
        let entered = await withCheckedContinuation { continuation in
            DispatchQueue.global().async { continuation.resume(returning: started.wait(timeout: .now() + 4) == .success) }
        }
        try #require(entered)
        model.discardPreview()
        resume.signal()
        await preview.value
        #expect(model.pending == nil)
        #expect(try store.read().clientIDsByOrigin?.count == 1)
    }

    @Test func previewCommitAndRefreshKeepSelectionAndSecrets() async throws {
        let vault = try Vault()
        let feed = Subscription(red + "\n" + blue)
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), download: { try await feed.download($0) })
        model.load()
        #expect(model.loaded && model.profiles.isEmpty)
        await model.preview(source.absoluteString, name: "Подписка для теста", subscription: true)
        #expect(model.pending?.result.nodes.count == 2 && model.profiles.isEmpty)
        #expect(try vault.store().read().profiles.isEmpty)
        model.discardPreview()
        #expect(model.pending == nil)
        await model.preview(source.absoluteString, name: "Подписка для теста", subscription: true)
        #expect(await model.commitPreview())
        let profileID = try #require(model.selectedProfileID)
        let blueID = try #require(model.selectedProfile?.nodes.last?.id)
        try #require(await model.chooseServer(.node(blueID)))
        #expect(model.activeTunnelServerName == nil && model.tunnel.state == .off && model.engine.state == .off)

        // Add an independent profile; switching back must restore the previous node.
        await model.preview(gray, name: "Отдельный профиль", subscription: false)
        #expect(await model.commitPreview() && model.profiles.count == 2)
        await model.selectProfile(profileID)
        #expect(model.selectedNodeID == blueID)
        let oldBytes = try Data(contentsOf: vault.file)
        await feed.update(blue + "\n" + gray + "\n" + red)
        await model.refresh()
        #expect(model.pending?.result.nodes.count == 3)
        #expect(model.selectedProfile?.nodes.count == 2)
        #expect(try Data(contentsOf: vault.file) == oldBytes)
        #expect(await model.commitPreview())
        #expect(model.selectedProfileID == profileID && model.selectedNodeID == blueID)
        #expect(model.selectedProfile?.nodes.first?.id == blueID && model.profiles.count == 2)
        #expect(try vault.store().read().selectedNodeID == blueID)

        // Re-importing the same subscription URL updates that profile in place.
        await model.preview(source.absoluteString, name: "Новое название", subscription: true)
        #expect(await model.commitPreview() && model.profiles.count == 2)
        #expect(model.selectedProfileID == profileID && model.selectedNodeID == blueID)
        let files = try FileManager.default.contentsOfDirectory(at: vault.folder, includingPropertiesForKeys: nil)
        for file in files {
            let bytes = try Data(contentsOf: file)
            for secret in [source.absoluteString, "synthetic-red-password", "synthetic-blue-password", "tester", "blue.invalid"] {
                #expect(bytes.range(of: Data(secret.utf8)) == nil)
            }
        }
        let restored = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        restored.load()
        #expect(restored.selectedNodeID == blueID && restored.selectedProfile?.sourceURL == source)
        #expect(restored.selectedProfile?.name == "Новое название")
    }

    @Test func everySubscriptionUsesAStablePrivateIDForItsOrigin() async throws {
        actor Feed {
            var requests: [(URL, UUID?)] = []
            var failing = true
            func allow() { failing = false }
            func load(_ url: URL, id: UUID?) throws -> VPNImportResult {
                requests.append((url, id))
                if failing { throw VPNImportError.credentials }
                return try VPNImport.parse("socks5://fixture.invalid:1080")
            }
        }
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let feed = Feed()
        func model() -> VPNModel {
            let result = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                                  download: { url, id in try await feed.load(url, id: id) })
            result.load()
            return result
        }
        // A previously saved subscription receives an ID on its next refresh.
        let node = try #require(VPNImport.parse(red).nodes.first)
        let encodedNode = try JSONSerialization.jsonObject(with: JSONEncoder().encode(node))
        let oldProfile: [String: Any] = ["id": "legacy", "name": "Старый", "nodes": [encodedNode],
                                         "sourceURL": source.absoluteString, "sendClientID": false]
        let legacy: [String: Any] = ["version": 1, "profiles": [oldProfile], "port": 2080, "routes": [],
                                     "selectedProfileID": "legacy", "selectedNodeID": node.id]
        let legacyVault = try Vault()
        defer { try? FileManager.default.removeItem(at: legacyVault.folder) }
        let bytes = try JSONSerialization.data(withJSONObject: legacy)
        let sealed = try #require(AES.GCM.seal(bytes, using: legacyVault.key).combined)
        try sealed.write(to: legacyVault.file)
        let old = VPNModel(store: legacyVault.store(), engine: VPNEngine(executable: nil),
                           download: { url, id in try await feed.load(url, id: id) })
        old.load()
        #expect(old.selectedProfile?.id == "legacy")
        await old.refresh()
        let legacyRequests = await feed.requests
        let legacyID = try #require(legacyRequests.last?.1)
        #expect(legacyRequests.count == 1)
        let migrated = try legacyVault.store().read()
        #expect(migrated.clientIDsByOrigin?["https://fixtures.invalid:443"] == legacyID)
        #expect(migrated.profiles.first?.id == "legacy")

        let first = model()
        await first.preview(source.absoluteString, name: "Подписка", subscription: true)
        #expect(await feed.requests.count == 2)
        let id = try #require(await feed.requests.last?.1)
        #expect(first.pending == nil)
        let saved = try vault.store().read()
        #expect(saved.clientIDsByOrigin?["https://fixtures.invalid:443"] == id && saved.profiles.isEmpty)
        let encrypted = try Data(contentsOf: vault.file)
        #expect(encrypted.range(of: Data(id.uuidString.utf8)) == nil)
        #expect(encrypted.range(of: Data("fixtures.invalid".utf8)) == nil)

        let restored = model()
        await feed.allow()
        await restored.preview("https://FIXTURES.invalid:443/other", name: "Второй путь", subscription: true)
        #expect(await feed.requests.last?.1 == id)
        restored.discardPreview()
        await restored.preview("https://fixtures.invalid:444/other", name: "Другой порт", subscription: true)
        let separate = try #require(await feed.requests.last?.1)
        #expect(id != separate)
        restored.discardPreview()

        await restored.preview(source.absoluteString, name: "Подписка", subscription: true)
        #expect(await restored.commitPreview() && restored.selectedProfile?.sourceURL == source)
        let reopened = model()
        await reopened.refresh()
        #expect(await feed.requests.last?.1 == id)
        let count = await feed.requests.count
        await reopened.preview(gray, name: "Локальные ссылки", subscription: false)
        #expect(await feed.requests.count == count)
    }

    @Test func failedRefreshKeepsStoredAndDisplayedProfile() async throws {
        let vault = try Vault()
        let feed = Subscription(red)
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), download: { try await feed.download($0) })
        model.load()
        await model.preview(source.absoluteString, name: "", subscription: true)
        #expect(await model.commitPreview())
        let stored = try Data(contentsOf: vault.file)
        let displayed = model.profiles

        for response in [nil, "nonsupported://private-fixture-token"] as [String?] {
            await feed.update(response)
            await model.refresh()
            #expect(model.problem != nil && model.pending == nil && !model.busy)
            #expect(model.problem?.contains("fixture-token") == false)
            #expect(await !model.commitPreview())
            #expect(model.profiles == displayed)
            #expect(try Data(contentsOf: vault.file) == stored)
        }
    }

    @Test func refreshingAnActiveSubscriptionKeepsTheTunnelUntilAnExplicitReconnect() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let original = "socks5://192.0.2.7:1080#Original"
        let second = "socks5://192.0.2.8:1080#Second"
        let refreshed = "socks5://192.0.2.9:1080#Replacement"
        let feed = Subscription(original + "\n" + second)
        let tunnel = RecordingTunnel()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                             download: { url, _ in try await feed.download(url) }, makeTunnel: { tunnel })
        model.load()
        await model.preview(source.absoluteString, name: "", subscription: true)
        try #require(await model.commitPreview())
        let initial = try #require(model.selectedNode)
        let next = try #require(model.selectedProfile?.nodes.last)

        model.toggleTunnel()
        await model.selectNode(next.id)
        #expect(model.selectedNode?.id == initial.id)
        try await waitForTunnel { tunnel.state == .connected }
        await model.selectNode(next.id)
        #expect(model.selectedNode?.id == next.id && model.tunnelNode?.id == initial.id)
        #expect(model.canReconnectSelectedTunnelServer && tunnel.stops == 0)

        await feed.update(refreshed)
        await model.refreshSubscription()
        #expect(model.activeTunnelServerRemoved && model.tunnelHasPendingConfiguration)
        #expect(model.tunnelNode?.id == initial.id && model.selectedNode?.port == 1080 && tunnel.stops == 0)
        #expect(await !model.removeSelectedProfile() && model.profiles.count == 1)

        model.reconnectSelectedTunnelServer()
        try await waitForTunnel { tunnel.state == .stopping }
        tunnel.off()
        try await waitForTunnel { tunnel.launches.count == 2 }
        #expect(model.tunnelNode?.host == "192.0.2.9" && !model.activeTunnelServerRemoved)
        #expect(!model.tunnelHasPendingConfiguration && tunnel.stops == 1)
        tunnel.off()
        #expect(await model.removeSelectedProfile() && model.profiles.isEmpty)
    }

    @Test(arguments: [true, false]) func refreshingLegacyPoliciesDoesNotSilentlyWeakenProtection(mixed: Bool) async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let store = vault.store()
        let previous = try VPNImport.parse(mixed ? red + "\n" + blue : red).nodes
        let first = try #require(previous.first)
        let policy = VPNServerSettings(dns: .quad9, killSwitch: true)
        let profile = VPNProfile(id: "legacy", name: "Подписка", nodes: previous, sourceURL: source,
                                 lastNodeID: first.id, serverSettings: [first.id: policy])
        var config = try store.read()
        config.profiles = [profile]
        config.selectedProfileID = profile.id
        config.selectedNodeID = first.id
        try store.write(config)

        let feed = Subscription(gray)
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), download: { try await feed.download($0) })
        model.load()
        await model.refreshSubscription()
        if mixed {
            #expect(model.selectedProfile?.nodes == previous && model.pending == nil)
            #expect(model.problem?.contains("общие параметры") == true)
            try #require(await model.updateProfile(name: "", connectionSettings: policy, profileID: profile.id))
            await model.refreshSubscription()
        }
        let replacement = try #require(model.selectedNode)
        #expect(replacement.host == "gray.invalid")
        #expect(model.serverSettings(for: replacement.id) == policy)
        #expect(try vault.store().read().profiles.first?.connectionSettings == policy)
    }

    @Test(arguments: [true, false])
    func authenticatedPartiallyUnreadableVaultOnlyDisplaysProfileNames(canDecodeProfile: Bool) async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let initial = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        initial.load()
        await initial.preview(red, name: "Synthetic profile", subscription: false)
        try #require(await initial.commitPreview())
        let original = try Data(contentsOf: vault.file)
        let configuration = try vault.store().read()
        var raw = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(configuration)) as? [String: Any])
        if canDecodeProfile {
            raw["routes"] = [true]
        } else {
            var profiles = try #require(raw["profiles"] as? [Any])
            profiles.insert(false, at: 0)
            raw["profiles"] = profiles
        }
        let bytes = try JSONSerialization.data(withJSONObject: raw)
        let sealed = try #require(AES.GCM.seal(bytes, using: vault.key).combined)
        try sealed.write(to: vault.file)
        let store = vault.store()
        let model = VPNModel(store: store, engine: VPNEngine(executable: nil))
        model.load()

        #expect(model.readOnlyProfileNames == ["Synthetic profile"])
        #expect(!model.loaded && model.profiles.isEmpty && model.routes.isEmpty)
        #expect(!model.canStartTunnel)
        #expect(await !model.updateSettings(port: 4108, routes: []))
        #expect(throws: VPNIssue.self) { try store.read() }
        #expect(throws: VPNIssue.self) { try store.write(configuration) }
        #expect(try Data(contentsOf: vault.file) == sealed)

        try original.write(to: vault.file)
        model.load()
        #expect(model.loaded && model.readOnlyProfileNames == nil)
        #expect(model.selectedProfile?.displayName == "Synthetic profile")
    }

    @Test func backgroundVaultLoadAndImportCommitPublishTheSavedSnapshot() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let writer = vault.store()
        var saved = try writer.read()
        saved.port = 2081
        try writer.write(saved)

        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        model.loadInBackground()
        let deadline = ContinuousClock.now + .seconds(2)
        while model.loadingVault && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        try #require(model.loaded)
        #expect(model.port == 2081)
        await model.preview(red, name: "Fixture", subscription: false)
        #expect(await model.commitPreview())
        #expect(!model.savingVault && model.pending == nil)
        #expect(try vault.store().read().selectedNodeID == model.selectedNodeID)
    }

    @Test func secondProcessHoldingTheVaultLockPreventsWrites() throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let store = vault.store()
        var saved = try store.read()
        saved.port = 2081
        try store.write(saved)

        let worker = Process()
        worker.executableURL = URL(fileURLWithPath: "/usr/bin/perl")
        worker.arguments = ["-e", """
            alarm 5;
            open my $lock, "+<", $ARGV[0] or die $!;
            flock($lock, 2) or die $!;
            $| = 1;
            print "R";
            <STDIN>;
            """, vault.folder.appending(path: "writer.lock").path]
        let ready = Pipe()
        let release = Pipe()
        worker.standardOutput = ready
        worker.standardInput = release
        try worker.run()
        defer {
            if worker.isRunning { worker.terminate() }
            worker.waitUntilExit()
        }
        #expect(try ready.fileHandleForReading.read(upToCount: 1) == Data("R".utf8))
        var next = saved
        next.port = 2082
        #expect(throws: VPNIssue.self) { try store.write(next) }
        #expect(try vault.store().read() == saved)
        try release.fileHandleForWriting.close()
        worker.waitUntilExit()
        #expect(worker.terminationStatus == 0)
        try store.write(next)
        #expect(try vault.store().read() == next)
    }

    @Test func staleWriterAndDamagedOrUnopenableArchivesArePreserved() async throws {
        let vault = try Vault()
        let first = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        first.load()
        await first.preview(red, name: "", subscription: false)
        #expect(await first.commitPreview())
        let other = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        other.load()
        #expect(await other.updateSettings(port: 4108, routes: []))
        let newer = try Data(contentsOf: vault.file)
        #expect(await !first.updateSettings(port: 4109, routes: []))
        #expect(first.problem != nil && other.port == 4108 && first.port == 2080)
        #expect(try Data(contentsOf: vault.file) == newer)

        let wrongKey = SymmetricKey(size: .bits256)
        let locked = VPNStore(directory: vault.folder, key: { _ in wrongKey })
        #expect(throws: VPNIssue.self) { try locked.read() }
        #expect(throws: VPNIssue.self) { try locked.write(VPNConfiguration()) }
        #expect(try Data(contentsOf: vault.file) == newer)

        var corrupt = newer
        corrupt[0] ^= 0x80
        try corrupt.write(to: vault.file)
        let damaged = vault.store()
        #expect(throws: VPNIssue.self) { try damaged.read() }
        #expect(throws: VPNIssue.self) { try damaged.write(VPNConfiguration()) }
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        model.load()
        #expect(!model.loaded && model.problem != nil && model.readOnlyProfileNames == nil)
        await model.preview(blue, name: "", subscription: false)
        #expect(await !model.commitPreview())
        #expect(try Data(contentsOf: vault.file) == corrupt)
    }

    @Test func refreshButtonAndBothProbeModesUseTheEntireSubscription() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let first = "socks5://red.invalid:1080#Первый"
        let feed = Subscription(first)
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                             download: { try await feed.download($0) },
                             probe: { $0.port == 1240 ? 10 : 99 })
        model.load()
        await model.preview(source.absoluteString, name: "", subscription: true)
        try #require(await model.commitPreview())
        let id = model.selectedProfileID
        await model.selectAutomaticServer()
        let all = (1...40).map { "socks5://fixture.invalid:\(1200 + $0)#Узел-\($0)" }
        await feed.update(all.joined(separator: "\n"))
        await model.refreshSubscription()
        #expect(model.pending == nil && model.selectedProfileID == id)
        #expect(model.selectsServerAutomatically && model.selectedProfile?.nodes.count == all.count)
        #expect(model.subscriptionStatus != nil)
        #expect(await model.nodeForConnection()?.port == 1240)
        #expect(model.tests.count == all.count)
        await model.selectNode(try #require(model.selectedProfile?.nodes.first?.id))
        await model.checkServerLatencyOnly()
        #expect(model.tests.count == all.count && model.selectedNode?.port == 1201)
    }

    @Test func sharedSubscriptionSettingsApplyToExistingAndRefreshedServers() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let feed = Subscription(red + "\n" + blue)
        let store = vault.store()
        let nodes = try VPNImport.parse(red + "\n" + blue).nodes
        let first = try #require(nodes.first)
        let legacy = VPNServerSettings(name: "Мой сервер", tunEnabled: false)
        let profile = VPNProfile(id: "legacy", name: "Подписка", nodes: nodes, sourceURL: source,
                                 lastNodeID: first.id, serverSettings: [first.id: legacy])
        var initial = try store.read()
        initial.profiles = [profile]
        initial.selectedProfileID = profile.id
        initial.selectedNodeID = first.id
        try store.write(initial)

        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                             download: { try await feed.download($0) },
                             probe: { $0.host == "red.invalid" ? 5 : 25 })
        model.load()
        #expect(model.serverName(for: first) == "Мой сервер")
        #expect(model.selectedUsesLocalProxy && !model.canStartTunnel)
        #expect(await model.updateProfile(name: "Подписка 1", connectionSettings: nil, profileID: profile.id))
        #expect(model.serverSettings(for: first.id) == legacy)
        let settings = VPNServerSettings(tunEnabled: true, mtu: 1360, stack: .mixed, dns: .quad9, killSwitch: true)
        #expect(await !model.updateProfile(name: "https://example.invalid/private", connectionSettings: settings, profileID: profile.id))
        #expect(await model.updateProfile(name: "  Подписка 1  ", connectionSettings: settings, profileID: profile.id))
        #expect(model.selectedNodeID == first.id && model.selectedProfile?.name == "Подписка 1")
        let xhttp = "vless://ba22b1db-34bd-4408-8454-fb7e1c7d2e18@xhttp.invalid:443?type=xhttp"
        let splitHTTP = "vless://ba22b1db-34bd-4408-8454-fb7e1c7d2e18@split.invalid:443?type=splithttp"
        await feed.update([blue, gray, red, xhttp, splitHTTP].joined(separator: "\n"))
        await model.refreshSubscription()
        #expect(model.selectedProfile?.nodes.count == 5)
        #expect(model.selectedProfile?.nodes.filter(\.usesXray).count == 2)
        for node in model.selectedProfile?.nodes ?? [] {
            var effective = model.serverSettings(for: node.id)
            effective.name = nil
            #expect(effective == settings)
        }
        await model.selectAutomaticServer()
        #expect(model.canStartTunnel && !model.selectedUsesLocalProxy)
        #expect(await model.nodeForConnection(tunOnly: true)?.host == "red.invalid")
        let persisted = try #require(vault.store().read().profiles.first)
        #expect(persisted.customName == "Подписка 1")
        #expect(persisted.connectionSettings == settings)
        #expect(persisted.serverSettings?[first.id]?.name == "Мой сервер")
    }

    enum WinnerInterruption { case disconnect, quit, reject, rejectAndDisconnect, networkChange }

    @Test(arguments: [false, true], [false, true])
    func selectedServerWinsOverAConcurrentCoreExit(automatic: Bool, disconnect: Bool) async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let host = vault.folder.appending(path: "FlowVPNHost")
        let script = """
        #!/bin/sh
        echo ready >> launches
        printf 'READY\\n'
        if [ -f exitNow ]; then exec /bin/cat >/dev/null; fi
        n=0
        while [ ! -f exitNow ] && [ "$n" -lt 500 ]; do
            sleep 0.02
            n=$((n+1))
        done
        exit 1
        """
        try Data(script.utf8).write(to: host)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: host.path)
        let armed = DispatchSemaphore(value: 0), entered = DispatchSemaphore(value: 0)
        let resume = DispatchSemaphore(value: 0)
        let key = vault.key
        let store = VPNStore(directory: vault.folder) { _ in
            if !Thread.isMainThread, armed.wait(timeout: .now()) == .success {
                entered.signal()
                guard resume.wait(timeout: .now() + 8) == .success else { throw CancellationError() }
            }
            return key
        }
        var retries = 0
        let policy = ProxyRetryPolicy { _ in
            retries += 1
            try await Task.sleep(for: .seconds(2))
        }
        let engine = VPNEngine(executable: host, retryPolicy: policy)
        let probe = Probe()
        let model = VPNModel(store: store, engine: engine, probe: { await probe.measure($0) },
                             makeTunnel: { RecordingTunnel() })
        defer { resume.signal(); model.disconnect() }
        model.load()
        await model.preview([red, blue].joined(separator: "\n"), name: "", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        try #require(await model.updateProfile(name: "Fixture", connectionSettings: .init(tunEnabled: false),
                                               profileID: profile.id))
        if automatic { await model.selectAutomaticServer() }
        model.startProxy(profile.nodes[0])
        try await waitForTunnel { engine.state == .connected }
        let prior = try #require(engine.observationEndpoint)
        armed.signal()
        let change = Task { @MainActor in
            let accepted = await model.chooseServer(automatic ? .automatic : .node(profile.nodes[1].id))
            await model.proxyAction?.value
            return accepted
        }
        let writing = await withCheckedContinuation { continuation in
            DispatchQueue.global().async { continuation.resume(returning: entered.wait(timeout: .now() + 4) == .success) }
        }
        try #require(writing && model.savingVault)
        try Data().write(to: vault.folder.appending(path: "exitNow"))
        try await waitForTunnel { engine.state != .connected }
        if disconnect { model.disconnect() }
        resume.signal()
        try #require(await change.value)
        #expect(retries == 0)
        #expect(model.selectedNode == profile.nodes[1])
        if disconnect {
            #expect(engine.state == .off && model.activeNode == nil)
        } else {
            try await waitForTunnel { engine.state == .connected }
            #expect(model.activeNode == profile.nodes[1])
            #expect(engine.observationEndpoint != prior)
            model.disconnect()
            try await waitForTunnel { engine.state == .off }
        }
        let starts = try String(contentsOf: vault.folder.appending(path: "launches"), encoding: .utf8)
        #expect(starts == (disconnect ? "ready\n" : "ready\nready\n"))
    }

    @Test(arguments: [WinnerInterruption.disconnect, .quit, .reject, .rejectAndDisconnect, .networkChange])
    func interruptAutomaticProxyWinnerWrite(_ interruption: WinnerInterruption) async throws {
        try await checkWinnerWrite(interruption, executable: nil)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["FLOWMETER_TEST_SING_BOX"] != nil),
          arguments: [WinnerInterruption.disconnect, .quit, .reject, .rejectAndDisconnect, .networkChange])
    func interruptRunningProxyWinnerWrite(_ interruption: WinnerInterruption) async throws {
        let path = try #require(ProcessInfo.processInfo.environment["FLOWMETER_TEST_SING_BOX"])
        try await checkWinnerWrite(interruption, executable: URL(filePath: path))
    }

    private func checkWinnerWrite(_ interruption: WinnerInterruption, executable: URL?) async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let armed = DispatchSemaphore(value: 0)
        let entered = DispatchSemaphore(value: 0)
        let resume = DispatchSemaphore(value: 0)
        let key = vault.key
        let store = VPNStore(directory: vault.folder) { _ in
            // Probe-cache key lookup runs synchronously on the main actor.
            if !Thread.isMainThread, armed.wait(timeout: .now()) == .success {
                entered.signal()
                guard resume.wait(timeout: .now() + 5) == .success else { throw CancellationError() }
                if interruption == .reject || interruption == .rejectAndDisconnect { throw CancellationError() }
            }
            return key
        }
        let probe = Probe()
        let model = VPNModel(store: store, engine: VPNEngine(executable: executable), probe: { await probe.measure($0) },
                             makeTunnel: { RecordingTunnel() })
        model.load()
        await model.preview([red, blue].joined(separator: "\n"), name: "", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        try #require(await model.updateProfile(name: "Fixture", connectionSettings: .init(tunEnabled: false), profileID: profile.id))
        await model.selectAutomaticServer()
        defer { resume.signal(); model.disconnect() }
        if executable != nil {
            let port = try #require(VPNProbe.ephemeralPort())
            try #require(await model.updateSettings(port: port, routes: []))
            model.startProxy(profile.nodes[0])
            try await waitForTunnel { model.engine.state == .connected }
            armed.signal()
            try #require(await model.chooseServer(.automatic))
        } else {
            armed.signal()
            model.connect()
        }
        let action = try #require(model.proxyAction)
        let writing = await withCheckedContinuation { continuation in
            DispatchQueue.global().async { continuation.resume(returning: entered.wait(timeout: .now() + 4) == .success) }
        }
        try #require(writing)
        try #require(model.savingVault && !model.testing)
        switch interruption {
        case .disconnect, .rejectAndDisconnect: model.disconnect()
        case .quit:
            model.prepareToQuit()
            model.quitWasCancelled()
        case .networkChange:
            model.networkDidChange()
            #expect(model.tests.isEmpty && model.savingVault)
            #expect(model.latestProbeResult(for: profile.nodes[1].id)?.origin == .beforeNetworkChange)
        case .reject: break
        }
        let keepsListener = interruption == .reject || interruption == .networkChange
        if executable != nil && !keepsListener {
            try await waitForTunnel { model.engine.state == .off }
        }
        resume.signal()
        await action.value
        let rejected = interruption == .reject || interruption == .rejectAndDisconnect
        #expect(model.selectedNode == profile.nodes[rejected ? 0 : 1])
        #expect(try vault.store().read().selectedNodeID == model.selectedNodeID)
        if executable != nil && keepsListener {
            #expect(model.engine.state == .connected && model.activeNode == profile.nodes[0])
        } else {
            #expect(model.engine.state == .off && model.engine.port == nil)
            #expect(model.activeNode == nil)
        }
        #expect(model.proxyAction == nil && !model.savingVault)
        if interruption == .networkChange {
            #expect(probe.started == 2)
            #expect(model.testSummary == tr("Сеть изменилась. Повторите проверку или подключение."))
        }
        if rejected {
            #expect(model.problem != nil)
            model.connect()
            await model.proxyAction?.value
            #expect(model.selectedNode == profile.nodes[1])
            if executable != nil {
                try await waitForTunnel { model.engine.state == .connected }
                #expect(model.activeNode == profile.nodes[1])
            } else {
                // The unavailable executable records the explicit retry without launching a process.
                #expect(model.engine.state == .failed)
            }
        }
    }

    @Test func automaticProxyUsesOnlyLatestRequest() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let probe = Probe()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), probe: { await probe.measure($0) })
        model.load()
        await model.preview(gray, name: "Other", subscription: false)
        try #require(await model.commitPreview())
        let other = try #require(model.selectedProfileID)
        await model.preview([red, blue].joined(separator: "\n"), name: "", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        try #require(await model.updateProfile(name: "Fixture", connectionSettings: .init(tunEnabled: false), profileID: profile.id))
        await model.selectAutomaticServer()
        var preparing: [Bool] = []
        let observation = model.$proxyAction.sink { preparing.append($0 != nil) }
        defer { observation.cancel() }
        model.connect()
        let queued = try #require(model.proxyAction)
        #expect(preparing == [false, true])
        model.disconnect()
        #expect(preparing == [false, true, false])
        await queued.value
        #expect(probe.started == 0 && model.engine.state == .off)

        model.connect()
        let superseded = try #require(model.proxyAction)
        await model.selectProfile(other)
        await superseded.value
        #expect(model.selectedProfileID == other && probe.started == 0)
        await model.selectProfile(profile.id)
        probe.hold = true
        model.connect()
        let first = try #require(model.proxyAction)
        try await waitForTunnel { probe.started == 2 }
        model.disconnect()
        model.connect()
        let second = try #require(model.proxyAction)
        await first.value
        try await waitForTunnel { probe.started == 4 }
        #expect(model.proxyAction != nil && model.testing && probe.cancelled == 2)
        model.cancelTesting()
        await second.value
        #expect(model.engine.state == .off && model.activeNode == nil && probe.cancelled == 4)
        #expect(model.selectedNode == profile.nodes[0])

        try #require(await model.updateProfile(name: "Fixture", connectionSettings: .init(tunEnabled: true), profileID: profile.id))
        model.connect()
        #expect(model.proxyAction == nil && model.engine.state == .off)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_HELPERS"] != nil))
    func disconnectDuringTwoCoreProxyReplacement() async throws {
        let helpers = URL(filePath: try #require(ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_HELPERS"]))
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: helpers.appending(path: "sing-box")))
        model.load()
        let port = try #require(VPNProbe.ephemeralPort())
        try #require(await model.updateSettings(port: port, routes: []))
        let first = "vless://11111111-2222-4333-8444-555555555555@192.0.2.1:443?type=xhttp&path=%2Fvpn&security=tls&sni=fixture.invalid"
        await model.preview(first + "\nsocks5://192.0.2.2:1080", name: "Fixture", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        try #require(profile.nodes.count == 2 && profile.nodes[0].usesXray)
        try #require(await model.updateProfile(name: "Fixture", connectionSettings: .init(tunEnabled: false), profileID: profile.id))
        model.connect()
        defer { model.disconnect() }
        try #require(model.activeNode == profile.nodes[0])
        try await waitForTunnel { model.engine.state != .starting }
        try #require(model.engine.state == .connected, "\(model.engine.message)")
        try #require(await model.chooseServer(.node(profile.nodes[1].id)))
        try #require(model.engine.state == .starting)
        model.disconnect()
        try await waitForTunnel { model.engine.state == .off }
        #expect(model.engine.port == nil && model.engine.observationEndpoint == nil && model.activeNode == nil)
        let endpoint = try #require(NWEndpoint.Port(rawValue: UInt16(port)))
        let (step, _) = await RouteProbe.connect(host: "127.0.0.1", address: "127.0.0.1", tls: false, port: endpoint)
        #expect(step.status != .ok)
    }

    @Test(arguments: [100, 1_000, 4_096])
    func largeSubscriptionKeepsDistinctLabelsAcrossSelection(count: Int) async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        model.load()
        let input = (0..<count).map { "socks5://fixture.invalid:\(10000 + $0)#Node-\($0 % 40)" }
        await model.preview(input.joined(separator: "\n"), name: "Fixture", subscription: false)
        try #require(await model.commitPreview())
        let nodes = try #require(model.selectedProfile?.nodes)
        try #require(nodes.count == count)
        let labels = nodes.map { model.serverLabel(for: $0) }
        #expect(Set(labels).count == count)
        var times: [Duration] = []
        for i in 0..<11 {
            let index = i.isMultiple(of: 2) ? count - 1 : 0
            let start = ContinuousClock.now
            await model.selectNode(nodes[index].id)
            times.append(start.duration(to: .now))
            #expect(model.selectedNode == nodes[index] && model.routeNodeName(nodes[index].id) == labels[index])
        }
        #expect(nodes.map { model.serverLabel(for: $0) } == labels)
        print("VPN selection including vault write (n=\(count)): median \(times.sorted()[5]), max \(times.max()!)")
    }

    @Test func automaticChoiceRunsBeforeConnectingAndSurvivesReload() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let probe = Probe()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), probe: { await probe.measure($0) })
        model.load()
        await model.preview([red, blue, gray].joined(separator: "\n"), name: "", subscription: false)
        #expect(await model.commitPreview())
        let blueNode = try #require(model.selectedProfile?.nodes[1])
        await model.selectAutomaticServer()
        #expect(model.selectsServerAutomatically)
        #expect(await model.nodeForConnection()?.id == blueNode.id)
        #expect(probe.started == 3 && model.selectedNodeID == blueNode.id)
        let loaded = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        loaded.load()
        #expect(loaded.selectsServerAutomatically)
        await loaded.selectNode(blueNode.id)
        #expect(!loaded.selectsServerAutomatically)
        #expect(await loaded.nodeForConnection()?.id == blueNode.id)
    }

    @Test func automaticServerSelectionUsesTheBestResponseWithinItsBudget() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), probe: { node in
            if node.host == "blue.invalid" { return 28 }
            do { try await Task.sleep(for: .seconds(10)) }
            catch { return 1 }
            return nil
        }, automaticProbeBudget: .milliseconds(250))
        model.load()
        await model.preview([red, blue, gray].joined(separator: "\n"), name: "", subscription: false)
        try #require(await model.commitPreview())
        await model.selectAutomaticServer()
        #expect(await model.nodeForConnection()?.host == "blue.invalid")
        #expect(model.tests.count == 1 && model.testNodeCount == 3 && !model.testing)
    }

    @Test(arguments: [false, true])
    func tunnelServerSelectionCanBeCancelledBeforeTheFirstProbe(networkChange: Bool) async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let probe = Probe()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                             probe: { await probe.measure($0) })
        model.load()
        await model.preview([red, blue].joined(separator: "\n"), name: "", subscription: false)
        try #require(await model.commitPreview())
        try #require(model.canChooseServer, "Selection unavailable before choosing automatic mode.")
        await model.selectAutomaticServer()
        let choiceError = model.problem ?? "no reported error"
        let automatic = model.selectsServerAutomatically
        try #require(automatic, "Automatic mode was not saved: \(choiceError)")
        try #require(model.canStartTunnel, "Tunnel start unavailable after choosing automatic mode.")

        model.toggleTunnel()
        let startError = model.problem ?? "no reported error"
        let selecting = model.selectingTunnelServer
        try #require(selecting, "Tunnel did not start automatic selection: \(startError)")
        if networkChange { model.networkDidChange() } else { model.toggleTunnel() }
        for _ in 0..<100 where model.selectingTunnelServer {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(!model.selectingTunnelServer && !model.testing)
        #expect(probe.started == 0)
        #expect(model.tunnel.state == .off)
    }

    @Test func checkingLatencyKeepsTheManuallySelectedServer() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let probe = Probe()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                             probe: { await probe.measure($0) })
        model.load()
        await model.preview([red, blue].joined(separator: "\n"), name: "", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        let first = try #require(profile.nodes.first)
        let fastest = try #require(profile.nodes.last)

        await model.checkServerLatencyOnly()

        #expect(model.tests[first.id]?.milliseconds == 83)
        #expect(model.tests[fastest.id]?.milliseconds == 28)
        #expect(model.selectedNodeID == first.id)
        #expect(try vault.store().read().selectedNodeID == first.id)
    }

    @Test func automaticConnectionPicksFastestAndCancelledCheckKeepsLastResults() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let probe = Probe()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), probe: { await probe.measure($0) })
        model.load()
        await model.preview([red, blue, gray].joined(separator: "\n"), name: "", subscription: false)
        #expect(await model.commitPreview())
        let blueID = try #require(model.selectedProfile?.nodes[1].id)
        let grayID = try #require(model.selectedProfile?.nodes[2].id)
        var rule = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, serverID: grayID)
        #expect(model.failedHTTPSProbeServer(for: rule) == nil)
        await model.selectAutomaticServer()
        #expect(await model.nodeForConnection()?.id == blueID)
        #expect(!model.testing && model.tests.count == 3 && model.selectedNodeID == blueID)
        #expect(model.tests[blueID]?.milliseconds == 28 && model.tests[grayID]?.milliseconds == nil)
        #expect(model.failedHTTPSProbeServer(for: rule) == "Серый")
        rule.disabled = true
        #expect(model.failedHTTPSProbeServer(for: rule) == nil)
        rule.disabled = nil
        rule.action = .direct
        #expect(model.failedHTTPSProbeServer(for: rule) == nil)
        rule.action = .server
        for id: String? in [blueID, nil, "missing"] {
            rule.serverID = id
            #expect(model.failedHTTPSProbeServer(for: rule) == nil)
        }
        #expect(model.testSummary?.contains("28") == true)
        #expect(try vault.store().read().selectedNodeID == blueID)
        probe.hold = true
        let task = Task { await model.checkServerLatencyOnly() }
        for _ in 0..<100 {
            if probe.started > 3 { break }
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(model.testing && probe.started > 3)
        model.cancelTesting()
        await task.value
        #expect(!model.testing && model.tests.isEmpty && model.selectedNodeID == blueID)
        #expect(model.selectsServerAutomatically && model.latestProbeResult(for: blueID)?.milliseconds == 28)
        #expect(model.latestProbeResult(for: grayID) != nil && model.latestProbeResult(for: grayID)?.milliseconds == nil)
        #expect(model.testSummary?.contains("остановлена") == true)
        #expect(probe.cancelled > 0)
    }

    @Test func networkChangeStopsSelectionAndRejectsLateSuccess() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        @MainActor final class DelayedReply {
            var pending: CheckedContinuation<Int?, Never>?
            var started = 0
            var cancelled = false

            func measure(_ node: VPNNode) async -> Int? {
                started += 1
                if node.host == "blue.invalid" { return 28 }
                if pending != nil { return 83 }
                let result: Int? = await withCheckedContinuation { self.pending = $0 }
                cancelled = Task.isCancelled
                return result
            }

            func finish() {
                pending?.resume(returning: 1)
                pending = nil
            }
        }
        let probe = DelayedReply()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                             probe: { await probe.measure($0) }, makeTunnel: { RecordingTunnel() })
        model.load()
        await model.preview([red, blue].joined(separator: "\n"), name: "", subscription: false)
        try #require(await model.commitPreview())
        await model.selectAutomaticServer()
        let profile = try #require(model.selectedProfile)
        let first = profile.nodes[0].id
        let second = profile.nodes[1].id
        let original = try Data(contentsOf: vault.file)
        let choice = Task { await model.nodeForConnection() }
        defer { choice.cancel(); probe.finish() }
        try await waitForTunnel { probe.pending != nil && model.tests[second] != nil }
        model.networkDidChange()
        model.networkDidChange() // NWPathMonitor and SystemConfiguration can report the same transition.
        #expect(!model.testing && model.tests.isEmpty && model.testNodeCount == 0)
        #expect(probe.started == 2)
        #expect(model.latestProbeResult(for: first) == nil)
        #expect(model.latestProbeResult(for: second)?.origin == .beforeNetworkChange)
        #expect(model.latestProbeResult(for: second)?.milliseconds == 28)
        #expect(model.selectedNodeID == first && model.selectsServerAutomatically)
        #expect(try Data(contentsOf: vault.file) == original)
        let cache = vault.store().readProbeCache()
        #expect(cache[first] == nil && cache[second]?.origin == .cached)
        #expect(model.testSummary == tr("Сеть изменилась. Повторите проверку или подключение."))

        // Complete a new batch before the old transport acknowledges cancellation.
        await model.checkServerLatencyOnly()
        let summary = model.testSummary
        probe.finish()
        #expect(await choice.value == nil)
        #expect(probe.cancelled && probe.started == 4)
        #expect(summary != nil && model.testSummary == summary)
        #expect(model.tests[first]?.milliseconds == 83 && model.tests[second]?.milliseconds == 28)
        #expect(model.latestProbeResult(for: second)?.origin == .current)
        #expect(vault.store().readProbeCache()[first]?.milliseconds == 83)
        #expect(model.selectedNodeID == first)
    }

    @Test func previousNetworkLabelSurvivesSearchAndReachesServerRowAccessibility() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let probe = Probe()
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil),
                             probe: { await probe.measure($0) }, makeTunnel: { RecordingTunnel() })
        model.load()
        let longName = String(repeating: "Region.", count: 10) + "North"
        let others = (1...6).map { "socks5://fixture.invalid:\(1080 + $0)#Node-\($0)" }
        let input = ["socks5://red.invalid:1080#\(longName)"] + others
        await model.preview(input.joined(separator: "\n"), name: "Fixture", subscription: false)
        try #require(await model.commitPreview())
        let profile = try #require(model.selectedProfile)
        try #require(profile.nodes.count == 7)
        let rows = VPNServerRows(model: model, profile: profile) { _ in }
        let node = try #require(rows.matchingNodes("north").first)
        await model.checkServerLatencyOnly()
        let fresh = try #require(rows.rowText(for: node).test)
        #expect(fresh.origin == .current && fresh.milliseconds == 83)
        model.networkDidChange()
        #expect(rows.matchingNodes("north") == [node])
        #expect(rows.matchingNodes(node.protocolName) == profile.nodes)
        #expect(rows.matchingNodes("HTTPS").isEmpty)
        let row = rows.rowText(for: node)
        let previous = try #require(row.test)
        #expect(previous.origin == .beforeNetworkChange)
        #expect(previous.httpsSummary == tr("До смены сети · \(fresh.httpsSummary)"))
        #expect(row.name == longName && row.spoken.hasPrefix(longName))
        #expect(row.spoken.hasSuffix(previous.httpsSummary))
        #expect(row.help.hasPrefix(longName) && row.help.hasSuffix(previous.measurementHelp))
        #expect(previous.measurementHelp.hasSuffix(fresh.measurementHelp))
        #expect(probe.started == 7 && !model.testing)
        let encoded = try JSONEncoder().encode(previous)
        let fields = try #require(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        #expect(Set(fields.keys) == ["milliseconds", "measuredAt"])
    }

    @Test func latencyResultsSurviveProfileChangesAndRelaunchWithoutRewritingProfiles() async throws {
        let vault = try Vault()
        defer { try? FileManager.default.removeItem(at: vault.folder) }
        let model = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil), probe: { node in
            switch node.host {
            case "red.invalid": 83
            case "blue.invalid": 28
            default: nil
            }
        })
        model.load()
        await model.preview(red + "\n" + gray, name: "Первая подписка", subscription: false)
        try #require(await model.commitPreview())
        let first = try #require(model.selectedProfile)
        let redID = first.nodes[0].id
        let grayID = first.nodes[1].id
        await model.preview(blue, name: "Вторая подписка", subscription: false)
        try #require(await model.commitPreview())
        let second = try #require(model.selectedProfile)
        let blueID = second.nodes[0].id

        let savedProfiles = try Data(contentsOf: vault.file)
        await model.checkServerLatencyOnly()
        #expect(try Data(contentsOf: vault.file) == savedProfiles)
        let blue = try #require(model.latestProbeResult(for: blueID))
        #expect(blue.milliseconds == 28)

        await model.selectProfile(first.id)
        #expect(model.tests.isEmpty && model.latestProbeResult(for: blueID) == blue)
        await model.checkServerLatencyOnly()
        let red = try #require(model.latestProbeResult(for: redID))
        let gray = try #require(model.latestProbeResult(for: grayID))
        #expect(red.milliseconds == 83 && gray.milliseconds == nil)
        #expect(model.latestProbeResult(for: blueID) == blue)

        let reopened = VPNModel(store: vault.store(), engine: VPNEngine(executable: nil))
        reopened.load()
        #expect(reopened.loaded && reopened.selectedNodeID == redID && reopened.selectedProfileID == first.id)
        #expect(reopened.tests.isEmpty)
        for (id, original) in [(blueID, blue), (redID, red), (grayID, gray)] {
            let cached = try #require(reopened.latestProbeResult(for: id))
            #expect(original.origin == .current && cached.origin == .cached)
            #expect(cached.milliseconds == original.milliseconds && cached.measuredAt == original.measuredAt)
            #expect(cached.httpsSummary == tr("До запуска Flow · \(original.httpsSummary)"))
            #expect(cached.measurementHelp.hasSuffix(original.measurementHelp))
        }
        #expect(reopened.failedHTTPSProbeServer(id: grayID) == nil)
        model.networkDidChange()
        #expect(model.latestProbeResult(for: blueID)?.origin == .beforeNetworkChange)
        #expect(model.latestProbeResult(for: grayID)?.origin == .beforeNetworkChange)
        #expect(model.failedHTTPSProbeServer(id: grayID) == nil)
        #expect(model.testSummary == nil && model.tests.isEmpty)
        await model.checkServerLatencyOnly()
        #expect(model.latestProbeResult(for: blueID)?.origin == .beforeNetworkChange)
        #expect(model.latestProbeResult(for: grayID)?.origin == .current)
        #expect(model.failedHTTPSProbeServer(id: grayID) != nil)
    }

    @MainActor
    private final class Probe {
        var hold = false
        var started = 0
        var cancelled = 0

        func measure(_ node: VPNNode) async -> Int? {
            started += 1
            if hold {
                do { try await Task.sleep(for: .seconds(2)) }
                catch { cancelled += 1; return 1 } // Simulates a late successful answer after cancellation.
            }
            switch node.host {
            case "red.invalid": return 83
            case "blue.invalid": return 28
            default: return nil
            }
        }
    }
}
