import Combine
import Foundation

struct VPNPreview {
    let name: String
    fileprivate let hasCustomName: Bool
    let result: VPNImportResult
    fileprivate let source: URL?
    fileprivate let replacingID: String?
    let nodeLabels: [String: String]
    var isSubscription: Bool { source != nil }
    var displayName: String {
        let defaultName = tr(verbatim: VPNProfile.defaultName(subscription: isSubscription))
        return hasCustomName ? vpnDisplayName(name, fallback: defaultName) : defaultName
    }
}

struct VPNTestResult: Codable, Equatable, Sendable {
    enum Origin: Equatable, Sendable { case current, beforeNetworkChange, cached }
    // Never persist freshness. A decoded measurement predates this process;
    // we have no way to establish that it came from the current network.
    private enum CodingKeys: String, CodingKey { case milliseconds, measuredAt, speedOnly }
    fileprivate(set) var origin: Origin = .cached
    let milliseconds: Int?
    let measuredAt: Date
    // A previous version also stored speed-only records in this cache.
    private let speedOnly: Bool?
    var hasHTTPSProbe: Bool { speedOnly != true }

    init(milliseconds: Int?, measuredAt: Date = .now) {
        self.origin = .current
        self.milliseconds = milliseconds
        self.measuredAt = measuredAt
        self.speedOnly = nil
    }

    var displayValue: String {
        return milliseconds.map { tr("\($0) мс") } ?? tr("Сбой HTTPS")
    }
}

enum VPNServerChoice: Hashable {
    case automatic
    case node(String)

    fileprivate func candidate(in profile: VPNProfile, preferredID: String?) -> VPNNode? {
        switch self {
        case .node(let id):
            return profile.nodes.first { $0.id == id }
        case .automatic:
            if let current = profile.nodes.first(where: { $0.id == preferredID && !$0.usesHapp }) { return current }
            return profile.nodes.first { !$0.usesHapp }
        }
    }
}

struct VPNServerChoiceDraft: Equatable {
    let profileID: String
    let original: VPNServerChoice
    let choice: VPNServerChoice
}

enum VPNActiveServerRole {
    case tunnel, proxy, tunnelAndProxy

    var label: String {
        switch self {
        case .tunnel: tr("Основной сейчас")
        case .proxy: tr("Сервер локального прокси")
        case .tunnelAndProxy: tr("Основной сервер VPN и локального прокси")
        }
    }
}

enum VPNServerChoiceEffect {
    case switchProtectedPrimary, reconnectTunnel, reconnectProxy, nextConnection
}

enum ObservedRoutingSession: Equatable {
    case tunnel(UUID), proxy(UUID, interruption: UUID)
}

struct SavedRoutingFailure: Equatable {
    let message: String
}

enum SavedRoutingRecoveryAction: Equatable {
    case retry, connect
}

@MainActor
final class VPNModel: ObservableObject {
    @Published private var config = VPNConfiguration()
    @Published private(set) var pending: VPNPreview?
    @Published private(set) var busy = false
    @Published private(set) var loaded = false
    @Published private(set) var loadingVault = false
    @Published private(set) var savingVault = false
    @Published private(set) var readOnlyProfileNames: [String]?
    @Published private(set) var activeNode: VPNNode?
    @Published private(set) var testing = false
    @Published private(set) var testNodeCount = 0
    @Published private(set) var tests: [String: VPNTestResult] = [:]
    @Published private var latestProbeResults: [String: VPNTestResult] = [:]
    @Published private var previousProbeResults: [String: VPNTestResult] = [:]
    private var networkRevision: UInt64 = 0
    private var uplinkRevision: UInt64 = 0
    private var switchingAutomaticPrimary = false
    private var savingAutomaticChoice = false
    @Published private var testResultMessage: FlowPhrase?
    @Published private var subscriptionMessage: FlowPhrase?
    @Published private(set) var tunnelNode: VPNNode?
    @Published private(set) var selectingTunnelServer = false
    @Published private(set) var switchingTunnelServer = false
    @Published private(set) var applyingTunnelConfiguration = false
    private(set) var tunnelProfileID: String?
    @Published private var activeTunnelConfiguration: TunnelConfiguration?
    private var pendingTunnelConfiguration: TunnelConfiguration?
    private var pendingRoutingConfirmation: TunnelConfiguration?
    private var unconfirmedPolicyProblem: String?
    @Published private var routingRejection: (configuration: TunnelConfiguration, failure: SavedRoutingFailure)?
    private var tunnelLaunchID = UUID()
    private var tunnelRoutingSessionID = UUID()
    private var proxyRoutingSessionID = UUID()
    private var retryAutomaticProtectedProfile: String?
    @Published private(set) var previousRoutingRules: [VPNRouteRule]?
    @Published var requestedImport = false
    @Published var requestedRoutingEditor = false
    @Published var requestedProblemDetails = false
    @Published var problem: String?

    let engine: VPNEngine
    lazy var tunnel: TunnelEngine = {
        let engine = makeTunnel()
        tunnelStateObservation = engine.$state.sink { [weak self, weak engine] state in
            guard let self, state == .off || state == .failed else { return }
            let request = pendingRoutingConfirmation
            clearPolicyProblem()
            tunnelLaunchID = UUID()
            let endedLaunch = tunnelLaunchID
            pendingRoutingConfirmation = nil
            pendingTunnelConfiguration = nil
            activeTunnelConfiguration = nil
            if state == .failed, let request {
                // TunnelEngine publishes its state before assigning the message.
                Task { @MainActor [weak self, weak engine] in
                    guard let self, let engine, tunnelLaunchID == endedLaunch, engine.state == .failed else { return }
                    recordRoutingRejection(request, message: tr(verbatim: engine.message))
                }
            }
        }
        tunnelRoutingObservation = engine.$routingConfirmed.sink { [weak self, weak engine] confirmed in
            guard let self, confirmed else { return }
            if let configuration = pendingTunnelConfiguration {
                activeTunnelConfiguration = configuration
                pendingTunnelConfiguration = nil
                pendingRoutingConfirmation = nil
                if let rejection = routingRejection, configuration.hasSameRulePolicy(as: rejection.configuration) {
                    if problem == rejection.failure.message { problem = nil }
                    routingRejection = nil
                }
            } else if engine?.protectionActive != false {
                return
            }
            Task { @MainActor in self.scheduleTunnelConfigurationUpdate() }
        }
        return engine
    }()
    private let makeTunnel: @MainActor () -> TunnelEngine
    private let store: VPNStore
    private let download: @Sendable (URL, UUID?) async throws -> VPNImportResult
    private let automaticProbeBudget: Duration
    let probe: @MainActor @Sendable (VPNNode) async -> Int?
    let ownsHappPort: @Sendable (VPNNode) async -> Bool
    let happPorts: @Sendable () async throws -> [Int]
    private var proxyLaunchID = UUID()
    @Published private(set) var proxyAction: Task<Void, Never>?
    var happValidation: Task<Void, Never>? { selectedNode?.usesHapp == true ? proxyAction : nil }
    var happWatch: Task<Void, Never>?
    private var tunnelAction: Task<Void, Never>?
    private var tunnelConfigurationUpdate: Task<Void, Never>?
    private var preparingToQuit = false
    private var tunnelStateObservation: AnyCancellable?
    private var tunnelRoutingObservation: AnyCancellable?
    private var runningProfileID: String?
    private var runningRules: [VPNRouteRule] = []
    private var runningTargets: [String: VPNNode] = [:]
    private var runningGroups: [VPNServerGroup] = []
    private var runningPort: Int?
    private var savedTunnelSettingsAreValid = true
    private var importID: UUID?
    private var importTask: Task<VPNImportResult, Error>?
    private var testID: UUID?
    private var testTask: Task<Void, Never>?
    private var defersTunnelProfileChanges = false
    private var defersProxyProfileChanges = false

    var profiles: [VPNProfile] { config.profiles }
    var selectedProfileID: String? { config.selectedProfileID }
    var selectedNodeID: String? { config.selectedNodeID }
    var port: Int { config.port }
    var routes: [VPNRouteRule] { config.routes }

    private var statusRequest: (endpoint: VPNObservationEndpoint, at: ContinuousClock.Instant,
                                task: Task<[String: VPNObservedGroupStatus], Never>)?

    func currentGroupStatus(_ id: String) async -> VPNObservedGroupStatus? {
        guard let endpoint = observationEndpoint else {
            statusRequest?.task.cancel()
            statusRequest = nil
            return nil
        }
        if statusRequest?.endpoint != endpoint || statusRequest.map({ $0.at.duration(to: .now) >= .seconds(3) }) != false {
            statusRequest?.task.cancel()
            statusRequest = (endpoint, .now, Task { (try? await endpoint.groups()) ?? [:] })
        }
        let status = await statusRequest?.task.value
        guard observationEndpoint == endpoint else { return nil }
        return status?[VPNRuleDestinations.tag(id)]
    }

    var serverGroups: [VPNServerGroup] { config.serverGroups ?? [] }

    private var activeGroups: [VPNServerGroup] { Self.activeGroups(in: config) }

    private static func activeGroups(in configuration: VPNConfiguration) -> [VPNServerGroup] {
        let ids = Set(configuration.routes.filter(\.isEnabled).compactMap(\.serverID))
        return (configuration.serverGroups ?? []).filter { ids.contains($0.id) }
    }

    func hasRouteServer(_ id: String) -> Bool {
        serverGroups.contains { $0.id == id } || profiles.contains { $0.nodes.contains { $0.id == id && !$0.usesHapp } }
    }

    private var nodesByProfileID: [String: [String: VPNNode]] = [:]
    private var namesByNodeID: [String: String] = [:]
    private var namesByProfileID: [String: [String: String]] = [:]
    private var namesLanguage: FlowLanguage?

    private func rebuildNodeNames() {
        var all: [(VPNNode, String)] = []
        var seen: Set<String> = []
        var byProfile: [String: [String: String]] = [:]
        var nodeIndex: [String: [String: VPNNode]] = [:]
        for profile in profiles {
            let entries = profile.nodes.map { node in (node, profile.serverSettings?[node.id]?.name ?? node.name) }
            byProfile[profile.id] = vpnDistinctNodeLabels(entries)
            nodeIndex[profile.id] = Dictionary(profile.nodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            if profiles.count > 1 {
                all.append(contentsOf: entries.filter { seen.insert($0.0.id).inserted })
            }
        }
        nodesByProfileID = nodeIndex
        namesByNodeID = profiles.count == 1 ? byProfile.values.first ?? [:] : vpnDistinctNodeLabels(all)
        namesByProfileID = byProfile
        namesLanguage = FlowLocalization.shared.language
    }

    func routeNodeName(_ id: String) -> String? {
        if namesLanguage != FlowLocalization.shared.language { rebuildNodeNames() }
        return namesByNodeID[id]
    }

    func serverLabel(for node: VPNNode, in profileID: String? = nil) -> String {
        if namesLanguage != FlowLocalization.shared.language { rebuildNodeNames() }
        if let id = profileID ?? selectedProfileID, let name = namesByProfileID[id]?[node.id] { return name }
        return vpnDisplayName(serverName(for: node, in: profileID), fallback: tr("Сервер"))
    }

    func routeDestinationName(_ rule: VPNRouteRule) -> String {
        switch rule.action {
        case .direct: return tr("Напрямую")
        case .block: return tr("Блокировать")
        case .server:
            guard let id = rule.serverID else { return tr("Основной сервер") }
            return serverGroups.first { $0.id == id }?.name ?? routeNodeName(id) ?? tr("Сервер удалён · заблокировано")
        }
    }

    private var routingDescriptionNeedsConfirmation: Bool {
        tunnel.policyCommitUnconfirmed || !tunnel.routingConfirmed || tunnel.routerUnavailable || tunnel.relayUnavailable ||
            tunnel.strictGuardNeedsRecovery || tunnel.retainedGuardWithoutPeer || tunnel.strictGuardBackupLost
    }

    func routingApplicationNote(for rule: VPNRouteRule) -> String? {
        guard tunnel.state == .connected, let saved = routes.first(where: { $0.id == rule.id }) else { return nil }
        guard let active = activeTunnelConfiguration else {
            return saved.isEnabled ? tr("Правила сохранены. VPN ещё не подтвердил их применение.") : nil
        }
        let currentRules = active.routes.filter(\.isEnabled)
        let savedRules = routes.filter(\.isEnabled)
        let activeIndex = currentRules.firstIndex { $0.id == rule.id }
        let savedIndex = savedRules.firstIndex { $0.id == rule.id }
        guard activeIndex != nil || savedIndex != nil else { return nil }
        let old = activeIndex.map { currentRules[$0] }

        let planned = saved.isEnabled ? routeDestinationName(saved) : tr("Правило выключено")
        if routingDescriptionNeedsConfirmation {
            if let old {
                return tr("Текущий маршрут не подтверждён. Последняя подтверждённая настройка: \(routingDestinationName(old, in: active)). Сохранённое правило: \(planned).")
            }
            return tr("Текущий маршрут не подтверждён. Сохранённое правило: \(planned).")
        }

        var savedSettings = tunnelSettings
        if savedSettings.mode == .full { savedSettings.includedCIDRs = [] }
        let settingsChanged = active.settings != savedSettings
        if let old, let activeIndex, let savedIndex, !settingsChanged,
           old.hasSameRouting(as: saved),
           VPNRouteRule.sameRouting(Array(currentRules[..<activeIndex]), Array(savedRules[..<savedIndex])),
           (saved.relatedMembers.isEmpty || VPNRouteRule.sameRouting(currentRules, savedRules)),
           !routingDestinationChanged(for: saved, from: active) { return nil }

        // A row describes a policy. It cannot identify the route of an
        // arbitrary packet when prior rules or the captured network differ.
        if !settingsChanged, active.settings.mode == .full, active.settings.excludedCIDRs.isEmpty,
           savedIndex == 0 || !saved.isEnabled {
            if let old, activeIndex == 0, old.relatedMembers.isEmpty, sameConditions(old, saved) {
                return tr("Действующий маршрут: \(routingDestinationName(old, in: active)). После применения: \(planned).")
            } else if currentRules.isEmpty {
                let current = active.settings.defaultDirect ? tr("Напрямую") : tr("Основной сервер")
                return tr("Действующий маршрут: \(current). После применения: \(planned).")
            }
        }
        return tr("Действующий маршрут зависит от прежних правил и условий. Сохранённое правило: \(planned).")
    }

    var pendingRemovedRouteNotes: [String] {
        guard tunnel.state == .connected, let active = activeTunnelConfiguration else { return [] }
        let ids = Set(routes.map(\.id))
        let unavailable = routingDescriptionNeedsConfirmation
        return active.routes.filter { $0.isEnabled && !ids.contains($0.id) }.map { rule in
            let last = routingDestinationName(rule, in: active)
            if unavailable {
                return tr("Текущий маршрут не подтверждён. Удаление «\(rule.conditionsTitle)» ожидает подтверждения. Прежнее правило: \(last).")
            }
            return tr("Удаление «\(rule.conditionsTitle)» ещё не применено. Прежнее правило: \(last).")
        }
    }

    var observedTunnelSettings: VPNTunnelSettings? {
        guard tunnel.state == .connected, !routingDescriptionNeedsConfirmation else { return nil }
        return activeTunnelConfiguration?.settings
    }


    private func sameConditions(_ old: VPNRouteRule, _ saved: VPNRouteRule) -> Bool {
        old.routingDomain == saved.routingDomain && old.domainIsExact == saved.domainIsExact &&
            old.routingApp == saved.routingApp && old.routingCIDR == saved.routingCIDR &&
            old.ports == saved.ports && old.network == saved.network &&
            old.relatedMembers.elementsEqual(saved.relatedMembers) {
                $0.host == $1.host && $0.includesSubdomains == $1.includesSubdomains
            }
    }

    private func routingDestinationName(_ rule: VPNRouteRule, in active: TunnelConfiguration) -> String {
        guard rule.action == .server, let id = rule.serverID else { return routeDestinationName(rule) }
        return active.groups.first { $0.id == id }?.name ??
            active.targets[id].map { vpnDisplayName($0.name, fallback: tr("Сервер")) } ??
            tr("Сервер удалён · заблокировано")
    }

    private func routingDestinationChanged(for rule: VPNRouteRule, from active: TunnelConfiguration) -> Bool {
        guard rule.action == .server, let id = rule.serverID else { return false }
        let oldGroup = active.groups.first { $0.id == id }
        let newGroup = serverGroups.first { $0.id == id }
        if let oldGroup, let newGroup {
            if !oldGroup.routesLike(newGroup) { return true }
        } else if oldGroup != nil || newGroup != nil {
            return true
        }
        let ids = Set([id] + (newGroup?.members ?? []))
        var saved: [String: VPNNode] = [:]
        for profile in profiles {
            for id in ids {
                if let node = nodesByProfileID[profile.id]?[id], !node.usesHapp { saved[id] = node }
            }
        }
        return !active.targets.filter { ids.contains($0.key) }.hasSameRouteTargets(as: saved)
    }

    func failedHTTPSProbeServer(for rule: VPNRouteRule) -> String? {
        guard rule.isEnabled, rule.action == .server else { return nil }
        return failedHTTPSProbeServer(id: rule.serverID)
    }

    func failedHTTPSProbeServer(id: String?) -> String? {
        guard let id, let result = latestProbeResult(for: id),
              result.origin == .current, result.milliseconds == nil else { return nil }
        return routeNodeName(id)
    }

    func latestProbeResult(for id: String?) -> VPNTestResult? {
        guard let id else { return nil }
        return tests[id] ?? latestProbeResults[id] ?? previousProbeResults[id]
    }

    var observedPrimaryNode: VPNNode? {
        if tunnel.state == .connected { return observedTunnelSettings == nil ? nil : tunnelNode }
        return engine.state == .connected ? activeNode : nil
    }

    func outboundName(_ tag: String) -> String? {
        switch tag {
        case "direct": return tr("Напрямую")
        case "flow-pause": return tr("Трафик приостановлен")
        case "selected":
            guard let node = observedPrimaryNode else { return nil }
            return routeNodeName(node.id) ?? vpnDisplayName(node.name, fallback: tr("Основной сервер"))
        default:
            guard tag.hasPrefix("flow-rule-") else { return nil }
            let id = String(tag.dropFirst("flow-rule-".count))
            return serverGroups.first { $0.id == id }?.name ?? routeNodeName(id)
        }
    }

    func saveGroup(_ group: VPNServerGroup) async -> Bool {
        do {
            let checked = try group.validated()
            let available = Set(profiles.flatMap(\.nodes).filter { !$0.usesHapp }.map(\.id))
            guard checked.members.allSatisfy(available.contains) else {
                throw VPNIssue("Некоторые серверы группы больше недоступны. Выберите серверы заново.")
            }
            var groups = serverGroups
            if let index = groups.firstIndex(where: { $0.id == group.id }) { groups[index] = checked }
            else {
                guard groups.count < 64 else { throw VPNIssue("Можно создать до 64 групп.") }
                groups.append(checked)
            }
            return await save(policy: .applyRouting) { $0.serverGroups = groups }
        } catch { report(error); return false }
    }

    func removeGroup(_ group: VPNServerGroup) async -> Bool {
        await save(policy: .applyRouting) { $0.serverGroups?.removeAll { $0.id == group.id } }
    }

    @discardableResult
    func undoLastRoutingChange() async -> Bool {
        guard let before = previousRoutingRules else { return false }
        return await restoreRoutingRules(before, replacing: routes)
    }

    @discardableResult
    func restoreRoutingRules(_ before: [VPNRouteRule], replacing after: [VPNRouteRule]) async -> Bool {
        guard routes == after else {
            problem = tr("Правила изменились. Проверьте текущий список перед отменой.")
            return false
        }
        guard await updateSettings(port: port, routes: before) else { return false }
        previousRoutingRules = nil
        return true
    }

    var observedRoutingSession: ObservedRoutingSession? {
        guard observationEndpoint != nil else { return nil }
        if tunnel.state == .connected {
            return routingDescriptionNeedsConfirmation || switchingTunnelServer ? nil : .tunnel(tunnelRoutingSessionID)
        }
        guard engine.state == .connected, !tunnelUsesRoutingSettings else { return nil }
        return .proxy(proxyRoutingSessionID, interruption: engine.interruptionID)
    }

    private var tunnelUsesRoutingSettings: Bool {
        tunnelAction != nil || tunnel.state == .preparing || tunnel.state == .authorizing ||
            tunnel.state == .connected || tunnel.state == .stopping
    }

    func applyObservedRoutingEdit(_ edit: ServiceCheckEdit, at endpoint: VPNObservationEndpoint,
                                  in session: ObservedRoutingSession) async -> Bool {
        guard routes == edit.before, VPNRouteRule.sameRouting(observedRoutingRules, edit.before),
              observationEndpoint == endpoint, observedRoutingSession == session else {
            problem = tr("Правила или подключение изменились. Проверьте сервис ещё раз.")
            return false
        }
        return await updateSettings(port: port, routes: edit.after, tunnelSettings: nil, observation: session)
    }

    func undoObservedRoutingEdit(_ edit: ServiceCheckEdit, in session: ObservedRoutingSession) async -> Bool {
        guard observedSessionStillOwnsRouting(session), routes == edit.after else {
            problem = tr("Правила или подключение изменились. Проверьте сервис ещё раз.")
            return false
        }
        guard await updateSettings(port: port, routes: edit.before, tunnelSettings: nil, observation: session) else { return false }
        previousRoutingRules = nil
        return true
    }

    func observedSessionStillOwnsRouting(_ session: ObservedRoutingSession) -> Bool {
        switch session {
        case .proxy(let id, let interruption):
            // A rule-driven restart preserves this identity. A fresh proxy start,
            // disconnect or any competing TUN invalidates the authorization.
            return id == proxyRoutingSessionID && interruption == engine.interruptionID &&
                runningPort != nil && !tunnelUsesRoutingSettings
        case .tunnel(let id):
            return id == tunnelRoutingSessionID && !switchingTunnelServer &&
                !tunnel.ordinaryRoutingNeedsReconfirmation &&
                (tunnelUsesRoutingSettings || engine.state != .connected)
        }
    }

    private var ruleTargets: [String: VPNNode] { Self.ruleTargets(in: config) }

    private static func ruleTargets(in configuration: VPNConfiguration) -> [String: VPNNode] {
        let ids = Set(configuration.routes.filter(\.isEnabled).compactMap(\.serverID) + activeGroups(in: configuration).flatMap(\.members))
        guard !ids.isEmpty else { return [:] }
        var result: [String: VPNNode] = [:]
        for profile in configuration.profiles {
            for node in profile.nodes where ids.contains(node.id) && !node.usesHapp { result[node.id] = node }
        }
        return result
    }
    var tunnelSettings: VPNTunnelSettings { config.tunnelSettings ?? VPNTunnelSettings(mode: .full) }

    @discardableResult
    func updateTunnelSettings(_ settings: VPNTunnelSettings) async -> Bool {
        do {
            let checked = try settings.normalized()
            return await save(policy: .applyRouting) { $0.tunnelSettings = checked }
        } catch { report(error); return false }
    }
    var selectedProfile: VPNProfile? { profiles.first { $0.id == selectedProfileID } }
    var selectedNode: VPNNode? {
        guard let profile = selectedProfileID, let node = selectedNodeID else { return nil }
        return nodesByProfileID[profile]?[node]
    }
    var testSummary: String? { testResultMessage.map(tr) }
    var subscriptionStatus: String? { subscriptionMessage.map(tr) }
    var selectsServerAutomatically: Bool { selectedProfile?.autoSelect == true && selectedNode?.usesHapp != true }
    var canRefreshSubscription: Bool {
        loaded && canChooseServer && selectedProfile?.canRefresh == true
    }

    var canChooseServer: Bool {
        !busy && !savingVault && !testing && pending == nil && tunnelAction == nil && !tunnel.policyCommitUnconfirmed &&
            (!tunnel.protectionActive || pendingTunnelConfiguration == nil) &&
            (engine.state != .starting || engine.interruptedServerChange) &&
            tunnel.state != .preparing && tunnel.state != .authorizing && tunnel.state != .stopping
    }

    var selectedProfileInUse: Bool {
        guard let id = selectedProfileID else { return false }
        let tunnelUsesProfile = tunnelProfileID == id && tunnel.state != .off && tunnel.state != .failed
        let proxyUsesProfile = runningProfileID == id && (engine.state == .connected || engine.state == .starting)
        return tunnelUsesProfile || proxyUsesProfile
    }

    var activeTunnelServerRemoved: Bool {
        guard tunnel.state == .connected, let node = tunnelNode, let id = tunnelProfileID else { return false }
        return profiles.first(where: { $0.id == id })?.nodes.contains(where: { $0.id == node.id }) != true
    }

    var activeProxyServerRemoved: Bool {
        guard engine.state == .connected, let node = activeNode, let id = runningProfileID else { return false }
        return profiles.first(where: { $0.id == id })?.nodes.contains(where: { $0.id == node.id }) != true
    }
    var savedServerChoice: VPNServerChoice? {
        if selectsServerAutomatically { return .automatic }
        return selectedNodeID.map(VPNServerChoice.node)
    }

    private static func usesLocalProxy(_ choice: VPNServerChoice, in profile: VPNProfile, node: VPNNode?) -> Bool {
        switch choice {
        case .automatic:
            return !profile.nodes.contains { !$0.usesHapp && serverSettings(for: $0.id, in: profile).tunEnabled }
        case .node(let id):
            return node?.usesHapp == true || !serverSettings(for: id, in: profile).tunEnabled
        }
    }

    private func usesLocalProxy(_ choice: VPNServerChoice, in profile: VPNProfile) -> Bool {
        let node: VPNNode?
        if case .node(let id) = choice { node = nodesByProfileID[profile.id]?[id] }
        else { node = nil }
        return Self.usesLocalProxy(choice, in: profile, node: node)
    }

    var selectedUsesLocalProxy: Bool {
        guard let profile = selectedProfile, let choice = savedServerChoice else { return false }
        return usesLocalProxy(choice, in: profile)
    }
    var selectedServerWaitsForConnection: Bool {
        guard let profile = selectedProfile, let choice = savedServerChoice,
              case .nextConnection = serverChoiceEffect(choice, in: profile) else { return false }
        if selectedUsesLocalProxy { return tunnel.state == .connected && engine.state != .connected }
        if tunnel.state == .connected {
            return tunnelProfileID != selectedProfileID || tunnelNode?.id != selectedNodeID
        }
        return engine.state == .connected
    }

    var previewsLocalProxy: Bool {
        if tunnel.state == .connected { return false }
        if engine.state == .connected { return true }
        return selectedUsesLocalProxy
    }

    var canStartTunnel: Bool {
        loaded && !busy && !savingVault && !testing && pending == nil && selectedNode != nil
            && !selectedUsesLocalProxy && savedTunnelSettingsAreValid
    }

    func serverSettings(for id: String, in profileID: String? = nil) -> VPNServerSettings {
        guard let profile = profiles.first(where: { $0.id == (profileID ?? selectedProfileID) }) else { return .init() }
        return Self.serverSettings(for: id, in: profile)
    }

    private static func serverSettings(for id: String, in profile: VPNProfile) -> VPNServerSettings {
        let previous = profile.serverSettings?[id]
        guard var shared = profile.connectionSettings else { return previous ?? .init() }
        shared.name = previous?.name
        return shared
    }

    func serverName(for node: VPNNode, in profileID: String? = nil) -> String {
        serverSettings(for: node.id, in: profileID).name ?? node.name
    }

    func updateProfile(name: String, connectionSettings: VPNServerSettings?, profileID: String) async -> Bool {
        guard !busy, pending == nil, let index = profiles.firstIndex(where: { $0.id == profileID }) else {
            problem = tr("Список серверов сейчас недоступен.")
            return false
        }
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard name.isEmpty || (name.count <= 100 && !vpnDisplayName(name, fallback: "").isEmpty &&
                               !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)) else {
            problem = tr("Введите название до 100 символов без ссылок и данных подключения.")
            return false
        }
        do {
            var connectionSettings = connectionSettings
            connectionSettings?.name = nil
            let checked = try connectionSettings?.normalized()
            return await save { next in
                next.profiles[index].name = name.isEmpty ? next.profiles[index].defaultName : name
                next.profiles[index].hasCustomName = !name.isEmpty
                if let checked { next.profiles[index].connectionSettings = checked }
            }
        } catch { report(error); return false }
    }
    private var savedTunnelConfiguration: TunnelConfiguration? {
        guard let node = tunnelNode, let activeTunnelConfiguration else { return nil }
        return savedTunnelConfiguration(for: node, profileID: tunnelProfileID, fallback: activeTunnelConfiguration.server)
    }

    private func savedTunnelConfiguration(for node: VPNNode, profileID: String?, fallback: VPNServerSettings) -> TunnelConfiguration {
        let server = profiles.first { $0.id == profileID }.map { Self.serverSettings(for: node.id, in: $0) } ?? fallback
        return TunnelConfiguration(settings: tunnelSettings, routes: routes, server: server, targets: ruleTargets, groups: activeGroups)
    }

    private func applicableConfiguration(_ saved: TunnelConfiguration) -> TunnelConfiguration {
        guard tunnel.protectionActive, let active = activeTunnelConfiguration,
              !saved.canReplacePolicy(of: active) else { return saved }
        // Keep the retained interface and its routes. New application/site rules,
        // group membership and resolver choices can still take effect immediately.
        var server = saved.server.tunEnabled && saved.server.killSwitch == true ? saved.server : active.server
        server.mtu = active.server.mtu
        return TunnelConfiguration(settings: active.settings, routes: saved.routes, server: server,
                                   targets: saved.targets, groups: saved.groups)
    }

    private var hasPendingPolicyUpdate: Bool {
        guard let saved = savedTunnelConfiguration else { return false }
        return applicableConfiguration(saved) != activeTunnelConfiguration
    }

    var savedRoutingFailure: SavedRoutingFailure? {
        guard !tunnel.policyCommitUnconfirmed, !applyingTunnelConfiguration, !switchingTunnelServer, !selectingTunnelServer,
              tunnel.state != .preparing, tunnel.state != .authorizing, tunnel.state != .stopping,
              let rejection = routingRejection, matchesSavedRulePolicy(rejection.configuration),
              activeTunnelConfiguration?.hasSameRulePolicy(as: rejection.configuration) != true else { return nil }
        return rejection.failure
    }

    var isSavedRoutingProblemPresentedSeparately: Bool {
        guard let failure = savedRoutingFailure else { return false }
        return failure.message == problem
    }

    var savedRoutingRecoveryAction: SavedRoutingRecoveryAction? {
        guard savedRoutingFailure != nil, canChooseServer else { return nil }
        if tunnel.state == .connected {
            return !routingDescriptionNeedsConfirmation && tunnelConfigurationUpdate == nil && hasPendingPolicyUpdate ? .retry : nil
        }
        if tunnel.state == .off || tunnel.state == .failed { return canStartTunnel ? .connect : nil }
        return nil
    }

    func recoverSavedRouting() {
        switch savedRoutingRecoveryAction {
        case .retry:
            defersTunnelProfileChanges = false
            applyTunnelConfiguration()
        case .connect:
            connectTunnel()
        case nil:
            break
        }
    }

    var tunnelUsesSelectedServer: Bool {
        observedTunnelSettings != nil && selectedNodeID != nil &&
            tunnelProfileID == selectedProfileID && tunnelNode?.id == selectedNodeID
    }

    var proxyUsesSelectedServer: Bool {
        engine.state == .connected && selectedNodeID != nil &&
            runningProfileID == selectedProfileID && activeNode?.id == selectedNodeID
    }

    private func matchesSavedRulePolicy(_ configuration: TunnelConfiguration) -> Bool {
        VPNRouteRule.sameRouting(routes, configuration.routes) &&
            ruleTargets.hasSameRouteTargets(as: configuration.targets) &&
            activeGroups.elementsEqual(configuration.groups) { $0.routesLike($1) }
    }

    private func recordRoutingRejection(_ configuration: TunnelConfiguration, message: String?) {
        guard matchesSavedRulePolicy(configuration), let message else { return }
        routingRejection = (configuration, SavedRoutingFailure(message: message))
    }

    var canRetryProtectedConfiguration: Bool {
        tunnel.state == .connected && tunnel.protectionActive && canChooseServer &&
            tunnelConfigurationUpdate == nil && hasPendingPolicyUpdate
    }

    var protectedConfigurationStatus: String {
        if tunnel.policyCommitUnconfirmed { return tr(verbatim: tunnel.message) }
        return hasPendingPolicyUpdate ? tr("Правила сохранены. VPN ещё не подтвердил их применение.") : protectedTunnelChangesNote
    }

    var tunnelHasPendingConfiguration: Bool {
        tunnel.state == .connected &&
            (savedTunnelConfiguration != activeTunnelConfiguration ||
             tunnelProfileID != selectedProfileID || tunnelNode?.id != selectedNodeID)
    }
    var canReconnectSelectedTunnelServer: Bool {
        tunnelHasPendingConfiguration && !tunnel.protectionActive && canChooseServer && canStartTunnel
    }

    var canApplySavedProtectedServer: Bool {
        guard observedTunnelSettings != nil, tunnel.protectionActive, tunnel.canSwitchProtectedPrimary,
              canChooseServer, selectedNode != nil, !selectedUsesLocalProxy else { return false }
        return selectedNodeID != tunnelNode?.id || selectedProfileID != tunnelProfileID ||
            (selectsServerAutomatically && retryAutomaticProtectedProfile == selectedProfileID)
    }
    var observedRoutingRules: [VPNRouteRule] {
        if tunnel.state == .connected {
            return routingDescriptionNeedsConfirmation ? [] : (activeTunnelConfiguration?.routes ?? [])
        }
        return engine.state == .connected ? runningRules : []
    }

    var observedDefaultDirect: Bool {
        observedTunnelSettings?.defaultDirect == true
    }

    var connectedTrafficScope: String? {
        guard let settings = observedTunnelSettings else { return nil }
        if settings.mode == .split { return tr("Выбранные IP-сети") }
        return settings.defaultDirect ? tr("Отдельные сайты и приложения") : tr("Весь интернет с учётом правил")
    }
    func activeRole(of nodeID: String, in profileID: String) -> VPNActiveServerRole? {
        let inTunnel = observedTunnelSettings != nil &&
            profileID == tunnelProfileID && tunnelNode?.id == nodeID
        let inProxy = engine.state == .connected && profileID == runningProfileID && activeNode?.id == nodeID
        switch (inTunnel, inProxy) {
        case (true, true): return .tunnelAndProxy
        case (true, false): return .tunnel
        case (false, true): return .proxy
        case (false, false): return nil
        }
    }

    var activeTunnelServerName: String? {
        guard observedTunnelSettings != nil, let tunnelNode else { return nil }
        return serverLabel(for: tunnelNode, in: tunnelProfileID)
    }

    var activeProxyName: String? { activeNode.map { serverLabel(for: $0, in: runningProfileID) } }
    var activeSettingsChanged: Bool {
        !VPNRouteRule.sameRouting(runningRules, routes) || runningPort != port ||
            !runningTargets.hasSameRouteTargets(as: ruleTargets) ||
            !runningGroups.elementsEqual(activeGroups, by: { $0.routesLike($1) })
    }

    init(store: VPNStore = VPNStore(), engine: VPNEngine = VPNEngine(),
         download: @escaping @Sendable (URL, UUID?) async throws -> VPNImportResult = { try await VPNImport.fetch($0, clientID: $1) },
         probe: @escaping @MainActor @Sendable (VPNNode) async -> Int? = VPNProbe.measure,
         ownsHappPort: @escaping @Sendable (VPNNode) async -> Bool = HappRelay.owns,
         happPorts: @escaping @Sendable () async throws -> [Int] = HappRelay.ports,
         automaticProbeBudget: Duration = .seconds(12),
         makeTunnel: @escaping @MainActor () -> TunnelEngine = { TunnelEngine() }) {
        self.store = store
        self.engine = engine
        self.download = download
        self.automaticProbeBudget = automaticProbeBudget
        self.probe = probe
        self.ownsHappPort = ownsHappPort
        self.happPorts = happPorts
        self.makeTunnel = makeTunnel
    }

    convenience init(store: VPNStore, engine: VPNEngine,
                     download: @escaping @Sendable (URL) async throws -> VPNImportResult,
                     probe: @escaping @MainActor @Sendable (VPNNode) async -> Int? = VPNProbe.measure,
                     ownsHappPort: @escaping @Sendable (VPNNode) async -> Bool = HappRelay.owns) {
        self.init(store: store, engine: engine, download: { url, _ in try await download(url) },
                  probe: probe, ownsHappPort: ownsHappPort)
    }

    private func report(_ error: Error) {
        if case .encrypted = error as? VPNImportError {
            problem = tr("Эта ссылка зашифрована для Happ. Для подключения прямо в Flow запросите у провайдера обычную HTTPS-подписку или ссылки серверов.")
        } else if let message = (error as? VPNIssue)?.errorDescription ?? (error as? VPNImportError)?.errorDescription {
            problem = message
        } else {
            problem = tr("Не удалось выполнить операцию. Проверьте доступ к хранилищу и повторите попытку.")
        }
    }

    var profileVaultFile: URL { store.recoveryFile }

    func load() {
        guard !loaded, !loadingVault else { return }
        readOnlyProfileNames = nil
        do {
            installVaultSnapshot(try store.readSnapshot(), probeResults: store.readProbeCache())
        } catch { report(error) }
    }

    func loadInBackground() {
        guard !loaded, !loadingVault else { return }
        loadingVault = true
        readOnlyProfileNames = nil
        let reader = Task.detached(priority: .userInitiated) { [store] in
            let snapshot = try store.readSnapshot()
            let probes: [String: VPNTestResult] = if case .editable = snapshot { store.readProbeCache() } else { [:] }
            return (snapshot, probes)
        }
        Task { [weak self] in
            guard let self else { return }
            defer { loadingVault = false }
            do {
                let (snapshot, probes) = try await reader.value
                installVaultSnapshot(snapshot, probeResults: probes)
            } catch { report(error) }
        }
    }

    private func installVaultSnapshot(_ snapshot: VPNVaultSnapshot, probeResults: [String: VPNTestResult]) {
        switch snapshot {
        case .readOnly(let names):
            readOnlyProfileNames = names
            problem = tr("Часть данных VPN не прочитана. Flow сохранил оригинал и открыл доступные названия только для чтения.")
        case .editable(let configuration):
            config = configuration
            savedTunnelSettingsAreValid = (try? tunnelSettings.normalized()) != nil
            previousProbeResults = probeResults
            rebuildNodeNames()
            loaded = true
            problem = nil
        }
    }

    private enum SavePolicy {
        case applySettings, applyRouting, deferProfileChanges, explicitServerChoice
    }

    private static func intendsSystemTunnel(_ configuration: VPNConfiguration) -> Bool {
        guard let profile = configuration.profiles.first(where: { $0.id == configuration.selectedProfileID }),
              let id = configuration.selectedNodeID, let node = profile.nodes.first(where: { $0.id == id }) else { return false }
        let choice: VPNServerChoice = profile.autoSelect == true && !node.usesHapp ? .automatic : .node(id)
        return !usesLocalProxy(choice, in: profile, node: node)
    }

    private func validateTunnelRuleDestinations(in next: VPNConfiguration) throws {
        let intended = Self.intendsSystemTunnel(next)
        guard tunnelUsesRoutingSettings || intended else { return }
        let newTargets = Self.ruleTargets(in: next)
        guard !newTargets.isEmpty else { return }

        let oldTargets = ruleTargets
        let changedRoutes = next.routes.filter { candidate in
            candidate.isEnabled && candidate.action == .server &&
                !routes.contains { $0.id == candidate.id && $0.hasSameRouting(as: candidate) }
        }
        let previousGroups = activeGroups
        let groups = Self.activeGroups(in: next)
        let changedGroups = groups.filter { newGroup in
            !previousGroups.contains { $0.routesLike(newGroup) }
        }
        let referencedIDs = Set(changedRoutes.compactMap(\.serverID) + changedGroups.map(\.id))
        let affectedIDs = referencedIDs.union(groups.filter { referencedIDs.contains($0.id) }.flatMap(\.members))
        let enablingTunnel = intended && !Self.intendsSystemTunnel(config)
        for (id, node) in newTargets where enablingTunnel || affectedIDs.contains(id) ||
            ![id: node].hasSameRouteTargets(as: oldTargets[id].map { [id: $0] } ?? [:]) {
            try VPNRuleDestinations.validateTunnelTarget(node)
        }
    }

    private func save(policy: SavePolicy = .applySettings, observation: ObservedRoutingSession? = nil,
                      _ change: (inout VPNConfiguration) -> Void) async -> Bool {
        guard loaded, !savingVault, !preparingToQuit, !Task.isCancelled else { return false }
        savingVault = true
        defer { savingVault = false }
        do {
            var durable = true
            if let next = try configurationToSave(observation: observation, change) {
                // A committed write must be installed even if the submitting view closes.
                durable = try await Task.detached(priority: .userInitiated) { [store] in try store.write(next) }.value
                if let observation, !observedSessionStillOwnsRouting(observation) {
                    defersTunnelProfileChanges = true
                    defersProxyProfileChanges = true
                    installSavedConfiguration(next, policy: .deferProfileChanges)
                    problem = tr("Правила сохранены. Подключение изменилось во время записи. Проверьте текущий маршрут.")
                    if !durable { reportVaultDurability() }
                    return true
                }
                installSavedConfiguration(next, policy: policy)
            }
            problem = nil
            if !durable { reportVaultDurability() }
            scheduleTunnelConfigurationUpdate()
            return true
        } catch { report(error); return false }
    }

    private func reportVaultDurability() {
        let warning = tr("Профили сохранены. macOS не подтвердила запись на диск.")
        problem = problem.map { $0 + "\n" + warning } ?? warning
    }

    private func configurationToSave(observation: ObservedRoutingSession?,
                                     _ change: (inout VPNConfiguration) -> Void) throws -> VPNConfiguration? {
        if let observation, !observedSessionStillOwnsRouting(observation) {
            throw VPNIssue("Правила или подключение изменились. Проверьте сервис ещё раз.")
        }
        var next = config
        change(&next)
        guard next != config else { return nil }
        if case .proxy? = observation { return next }
        if next.tunnelSettings != config.tunnelSettings || !VPNRouteRule.sameRouting(next.routes, config.routes) {
            try VPNTunnelConfig.validateScopedDNS(settings: next.tunnelSettings ?? .init(mode: .full), routes: next.routes)
        }
        try validateTunnelRuleDestinations(in: next)
        return next
    }

    private func installSavedConfiguration(_ next: VPNConfiguration, policy: SavePolicy) {
        let scopeChanged = next.tunnelSettings != config.tunnelSettings
        let nextSettings = next.tunnelSettings ?? .init(mode: .full)
        let previousTargets = ruleTargets
        let previousGroups = activeGroups
        let oldRules = routes
        // Selection and shared connection preferences do not change node identities or labels.
        let indexChanged = !next.profiles.elementsEqual(profiles) {
            $0.id == $1.id && $0.nodes == $1.nodes && $0.serverSettings == $1.serverSettings
        }
        if scopeChanged { savedTunnelSettingsAreValid = (try? nextSettings.normalized()) != nil }
        config = next
        if indexChanged { rebuildNodeNames() }
        if let rejection = routingRejection, !matchesSavedRulePolicy(rejection.configuration) { routingRejection = nil }
        if oldRules != routes { previousRoutingRules = oldRules }
        let targets = ruleTargets
        let groups = activeGroups
        let destinationsChanged = !previousTargets.hasSameRouteTargets(as: targets) ||
            !previousGroups.elementsEqual(groups, by: { $0.routesLike($1) })
        if policy == .applyRouting {
            defersTunnelProfileChanges = false
            defersProxyProfileChanges = false
        }
        if policy == .explicitServerChoice && !VPNRouteRule.sameRouting(oldRules, routes) {
            // applyServerChoice starts the chosen transport with both changes.
            // A concurrently active transport still needs its new rules.
            defersTunnelProfileChanges = !selectedUsesLocalProxy
            defersProxyProfileChanges = selectedUsesLocalProxy
        }
        if policy == .deferProfileChanges {
            if tunnel.state == .connected && (destinationsChanged || activeTunnelServerRemoved) {
                defersTunnelProfileChanges = true
            }
            if engine.state == .connected && (destinationsChanged || activeProxyServerRemoved) {
                defersProxyProfileChanges = true
            }
        }
        if !preparingToQuit, !defersProxyProfileChanges, let node = activeNode, runningPort != nil,
           engine.state == .connected || engine.state == .starting,
           activeSettingsChanged {
            runningPort = port
            runningRules = routes
            runningTargets = targets
            runningGroups = groups
            engine.start(node: node, port: port, routes: routes, targets: targets, groups: groups, observe: true)
        }
    }

    func preview(_ input: String, name: String, subscription: Bool) async {
        guard loaded, canChooseServer else { return }
        let source: URL?
        if subscription {
            let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
            if text.lowercased().hasPrefix("happ://") { report(VPNImportError.encrypted); return }
            guard let url = URL(string: text), VPNImport.acceptsSubscriptionURL(url) else {
                report(VPNImportError.https); return
            }
            source = url
        } else { source = nil }
        let existing = source.flatMap { url in profiles.first { $0.sourceURL == url } }
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let customName = trimmedName.isEmpty ? existing?.customName : String(trimmedName.prefix(100))
        let displayName = customName ?? VPNProfile.defaultName(subscription: subscription)
        if let source {
            await prepareSubscription(source, name: displayName, replacingID: existing?.id,
                                      hasCustomName: customName != nil)
        } else {
            await prepare(source: nil, name: displayName, replacingID: nil,
                          hasCustomName: customName != nil) { try VPNImport.parse(input) }
        }
    }

    func refresh() async {
        guard canRefreshSubscription, let profile = selectedProfile, let source = profile.sourceURL else { return }
        await prepareSubscription(source, name: profile.name, replacingID: profile.id,
                                  hasCustomName: profile.customName != nil)
    }

    func refreshSubscription() async {
        guard canRefreshSubscription, let profile = selectedProfile else { return }
        subscriptionMessage = nil
        await refresh()
        guard let preview = pending, preview.replacingID == profile.id else { return }
        let oldIDs = Set(profile.nodes.map(\.id))
        let unseen = preview.result.nodes.filter { !oldIDs.contains($0.id) }
        // Keep the import review if the provider added an unverified TLS option.
        if vpnUnverifiedCertificateCount(unseen) > 0 { return }
        let count = preview.result.nodes.count
        let received = preview.result.summary?.received
        if await commitPreview() {
            subscriptionMessage = received.map { "Подписка обновлена · серверов: \(count) из \($0)" }
                ?? "Подписка обновлена · серверов: \(count)"
        }
    }

    private func prepareSubscription(_ source: URL, name: String, replacingID: String?,
                                     hasCustomName: Bool) async {
        guard let origin = VPNImport.subscriptionOrigin(source) else { report(VPNImportError.https); return }
        let id: UUID
        if let existing = config.clientIDsByOrigin?[origin] {
            id = existing
        } else {
            let generated = UUID()
            let preparationID = UUID()
            importID = preparationID
            defer { if importID == preparationID { importID = nil } }
            // Commit before sending: the provider may register even a request that later fails.
            guard await save({ settings in
                var ids = settings.clientIDsByOrigin ?? [:]
                ids[origin] = generated
                settings.clientIDsByOrigin = ids
            }), importID == preparationID else { return }
            id = generated
        }
        guard !Task.isCancelled, !preparingToQuit else { return }
        await prepare(source: source, name: name, replacingID: replacingID, hasCustomName: hasCustomName) { [download] in
            try await download(source, id)
        }
    }

    func prepare(source: URL?, name: String, replacingID: String?, hasCustomName: Bool = true,
                 loadNodes: @escaping @Sendable () async throws -> VPNImportResult) async {
        cancelTesting()
        let id = UUID()
        importID = id
        pending = nil
        busy = true
        problem = nil
        let task = Task.detached(priority: .userInitiated) { try await loadNodes() }
        importTask = task
        defer { if importID == id { busy = false; importID = nil; importTask = nil } }
        do {
            let result = try await withTaskCancellationHandler { try await task.value } onCancel: { task.cancel() }
            guard !Task.isCancelled, importID == id else { return }
            guard !result.nodes.isEmpty else { throw source == nil ? VPNImportError.emptyList : VPNImportError.emptySubscription }
            let labels = vpnDistinctNodeLabels(result.nodes.map { ($0, $0.name) })
            pending = VPNPreview(name: name, hasCustomName: hasCustomName, result: result, source: source,
                                 replacingID: replacingID, nodeLabels: labels)
        } catch {
            guard !Task.isCancelled, importID == id else { return }
            if replacingID != nil, (error as? VPNImportError) == .emptySubscription {
                problem = tr("Провайдер вернул пустой список серверов. Сохранённая подписка не изменилась.")
            } else {
                report(error)
            }
        }
    }

    func discardPreview() {
        importTask?.cancel()
        importTask = nil
        importID = nil
        busy = false
        pending = nil
    }

    @discardableResult
    func commitPreview() async -> Bool {
        guard !savingVault, let (profile, policy) = importedProfile() else { return false }
        guard await save(policy: policy, { Self.replaceImportedProfile(profile, in: &$0) }) else { return false }
        finishImport()
        return true
    }

    private func importedProfile() -> (VPNProfile, SavePolicy)? {
        guard let preview = pending, !preview.result.nodes.isEmpty else { return nil }
        var profile = VPNProfile(id: preview.replacingID ?? UUID().uuidString, name: preview.name,
                                 hasCustomName: preview.hasCustomName, nodes: preview.result.nodes, sourceURL: preview.source)
        let existing = profiles.first { $0.id == profile.id }
        let previous = existing?.lastNodeID
        profile.autoSelect = existing?.autoSelect
        profile.serverSettings = existing?.serverSettings
        if let existing {
            do {
                profile.connectionSettings = try refreshedConnectionSettings(from: existing, nodes: profile.nodes)
            } catch {
                discardPreview()
                report(error)
                return nil
            }
        }
        profile.importSummary = preview.result.summary
        profile.lastNodeID = profile.nodes.first { $0.id == previous }?.id ?? profile.nodes.first?.id
        if let replace = preview.replacingID, !profiles.contains(where: { $0.id == replace }) { return nil }
        return (profile, existing != nil ? .deferProfileChanges : .applySettings)
    }

    private static func replaceImportedProfile(_ profile: VPNProfile, in next: inout VPNConfiguration) {
        if let index = next.profiles.firstIndex(where: { $0.id == profile.id }) { next.profiles[index] = profile }
        else { next.profiles.append(profile) }
        next.selectedProfileID = profile.id
        next.selectedNodeID = profile.lastNodeID
    }

    private func finishImport() {
        clearTests()
        subscriptionMessage = nil
        discardPreview()
    }

    private func refreshedConnectionSettings(from profile: VPNProfile, nodes: [VPNNode]) throws -> VPNServerSettings? {
        if let shared = profile.connectionSettings { return shared }
        guard let legacy = profile.serverSettings, !legacy.isEmpty else { return nil }
        let previous = profile.nodes.filter { !$0.usesHapp }
        let previousIDs = Set(previous.map(\.id))
        guard nodes.contains(where: { !$0.usesHapp && !previousIDs.contains($0.id) }) else { return nil }
        let policies = try previous.map { node in
            var policy = legacy[node.id] ?? .init()
            policy.name = nil
            return try policy.normalized()
        }
        guard let first = policies.first else { return nil }
        guard policies.allSatisfy({ $0 == first }) else {
            throw VPNIssue("В списке разные параметры подключения. Установите общие параметры в редакторе подписки и повторите обновление.")
        }
        return first == .init() ? nil : first
    }

    func selectProfile(_ id: String) async {
        guard canChooseServer, selectedProfileID != id,
              let profile = profiles.first(where: { $0.id == id }) else { return }
        cancelProxyLaunch()
        clearTests()
        subscriptionMessage = nil
        _ = await save { $0.selectedProfileID = id; $0.selectedNodeID = profile.lastNodeID ?? profile.nodes.first?.id }
    }

    func selectNode(_ id: String) async {
        _ = await saveServerChoice(.node(id))
    }

    func selectAutomaticServer() async {
        _ = await saveServerChoice(.automatic)
    }

    /// A click applies the choice to the running transport, including a retry of a previously saved choice.
    @discardableResult
    func chooseServer(_ choice: VPNServerChoice) async -> Bool {
        guard loaded, canChooseServer, let profile = selectedProfile, let saved = savedServerChoice,
              choice.candidate(in: profile, preferredID: selectedNodeID) != nil else { return false }
        let draft = VPNServerChoiceDraft(profileID: profile.id, original: saved, choice: choice)
        if choice != saved { return await applyServerChoice(draft) }
        cancelProxyLaunch()
        switch serverChoiceEffect(draft) {
        case .switchProtectedPrimary:
            if canApplySavedProtectedServer { beginProtectedServerSwitch() }
        case .reconnectTunnel:
            if selectedProfileID != tunnelProfileID || selectedNodeID != tunnelNode?.id || choice == .automatic {
                beginSelectedTunnelReconnect()
            }
        case .reconnectProxy:
            if runningProfileID != profile.id || activeNode?.id != selectedNodeID || choice == .automatic { connect() }
        case .nextConnection:
            break
        }
        return true
    }

    func canSaveServerChoice(_ draft: VPNServerChoiceDraft) -> Bool {
        guard loaded, canChooseServer, let profile = selectedProfile, profile.id == draft.profileID,
              draft.original == savedServerChoice, draft.original != draft.choice else { return false }
        return draft.choice.candidate(in: profile, preferredID: selectedNodeID) != nil
    }

    func serverChoiceEffect(_ draft: VPNServerChoiceDraft) -> VPNServerChoiceEffect {
        guard let profile = selectedProfile, profile.id == draft.profileID else {
            return .nextConnection
        }
        return serverChoiceEffect(draft.choice, in: profile)
    }

    private func serverChoiceEffect(_ choice: VPNServerChoice, in profile: VPNProfile) -> VPNServerChoiceEffect {
        let local = usesLocalProxy(choice, in: profile)
        if local { return engine.state == .connected ? .reconnectProxy : .nextConnection }
        guard tunnel.state == .connected else { return .nextConnection }
        if tunnel.protectionActive {
            return tunnel.canSwitchProtectedPrimary && activeTunnelConfiguration != nil ? .switchProtectedPrimary : .nextConnection
        }
        return savedTunnelSettingsAreValid ? .reconnectTunnel : .nextConnection
    }

    func serverChoiceActionDescription(_ choice: VPNServerChoice) -> String? {
        guard let profile = selectedProfile, canChooseServer else { return nil }
        if case .node(let id) = choice, nodesByProfileID[profile.id]?[id] == nil { return nil }
        if choice == .automatic, !profile.nodes.contains(where: { !$0.usesHapp }) { return nil }
        let sameChoice = choice == savedServerChoice
        switch serverChoiceEffect(choice, in: profile) {
        case .switchProtectedPrimary:
            if sameChoice && profile.id == tunnelProfileID && choice == .node(tunnelNode?.id ?? "") { return nil }
            if sameChoice && choice == .automatic && !canApplySavedProtectedServer { return nil }
        case .reconnectTunnel:
            if sameChoice && profile.id == tunnelProfileID && choice == .node(tunnelNode?.id ?? "") { return nil }
        case .reconnectProxy:
            if sameChoice && profile.id == runningProfileID && choice == .node(activeNode?.id ?? "") { return nil }
        case .nextConnection:
            return sameChoice ? nil : tr("Для следующего подключения")
        }
        return tr("Переключит сейчас · возможна пауза")
    }

    @discardableResult
    func applyServerChoice(_ draft: VPNServerChoiceDraft, ruleChanges: VPNRuleDraft? = nil) async -> Bool {
        guard canSaveServerChoice(draft) else { return false }
        if let ruleChanges, ruleChanges.original != routes {
            problem = tr("Сохранённые правила изменились. Отмените черновик и внесите правки заново.")
            return false
        }
        let effect = serverChoiceEffect(draft)
        let currentTunnel = tunnelLaunchID
        let currentProxy = proxyRoutingSessionID
        let change = effect == .reconnectProxy ? engine.beginServerChange() : nil
        defer { engine.endServerChange(change) }
        guard await saveServerChoice(draft.choice, rules: ruleChanges?.rules, policy: .explicitServerChoice) else {
            return false
        }
        guard !preparingToQuit, !Task.isCancelled else { return true }
        switch effect {
        case .switchProtectedPrimary:
            if tunnelLaunchID == currentTunnel { beginProtectedServerSwitch() }
        case .reconnectTunnel:
            if tunnelLaunchID == currentTunnel, tunnel.state == .connected,
               canStartTunnel && (tunnelHasPendingConfiguration || draft.choice == .automatic) {
                beginSelectedTunnelReconnect()
            }
        case .reconnectProxy:
            if proxyRoutingSessionID == currentProxy, engine.state == .connected || engine.interruptedServerChange {
                connect()
            }
        case .nextConnection:
            break
        }
        return true
    }

    private func saveServerChoice(_ choice: VPNServerChoice, rules: [VPNRouteRule]? = nil, policy: SavePolicy = .applySettings) async -> Bool {
        guard canChooseServer, let index = profiles.firstIndex(where: { $0.id == selectedProfileID }),
              let candidate = choice.candidate(in: profiles[index], preferredID: selectedNodeID) else { return false }
        if policy == .explicitServerChoice && candidate.usesHapp && candidate.port == port {
            problem = tr("Выберите для Flow локальный порт, отличный от порта Happ.")
            return false
        }
        do {
            let clean = try rules.map(normalizedRules)
            cancelProxyLaunch()
            return await save(policy: policy) {
                $0.profiles[index].autoSelect = choice == .automatic ? true : nil
                $0.selectedNodeID = candidate.id
                $0.profiles[index].lastNodeID = candidate.id
                if let clean { $0.routes = clean }
            }
        } catch { report(error); return false }
    }

    @discardableResult
    func removeSelectedProfile() async -> Bool {
        guard canChooseServer, let id = selectedProfileID else { return false }
        guard !selectedProfileInUse else {
            problem = tr("Список используется. Сначала отключите его в Flow.")
            return false
        }
        cancelProxyLaunch()
        guard await save(policy: .deferProfileChanges, { next in
            next.profiles.removeAll { $0.id == id }
            next.selectedProfileID = next.profiles.first?.id
            next.selectedNodeID = next.profiles.first?.lastNodeID ?? next.profiles.first?.nodes.first?.id
        }) else { return false }
        clearTests()
        subscriptionMessage = nil
        return true
    }

    @discardableResult
    func updateSettings(port: Int, routes: [VPNRouteRule], tunnelSettings: VPNTunnelSettings? = nil) async -> Bool {
        await updateSettings(port: port, routes: routes, tunnelSettings: tunnelSettings, observation: nil)
    }

    private func updateSettings(port: Int, routes: [VPNRouteRule], tunnelSettings: VPNTunnelSettings?,
                                observation: ObservedRoutingSession?) async -> Bool {
        guard (1024...65535).contains(port) else { problem = tr("Выберите локальный порт от 1024 до 65535."); return false }
        if let node = selectedNode, node.usesHapp && node.port == port {
            problem = tr("Выберите для Flow локальный порт, отличный от порта Happ.")
            return false
        }
        do {
            let clean = try normalizedRules(routes)
            let tunnelSettings = try tunnelSettings?.normalized()
            return await save(policy: .applyRouting, observation: observation) {
                $0.port = port
                $0.routes = clean
                if let tunnelSettings { $0.tunnelSettings = tunnelSettings }
            }
        } catch { report(error); return false }
    }

    private func normalizedRules(_ routes: [VPNRouteRule]) throws -> [VPNRouteRule] {
        guard routes.count <= VPNRouteRule.limit else { throw VPNIssue("В одном списке может быть до 256 правил.") }
        var clean = try routes.map { try $0.normalized() }
        let incomingIDs = Set(clean.map(\.id))
        let savedIDs = Set(config.routes.map(\.id))
        guard incomingIDs.count == clean.count else { throw VPNIssue("Список содержит повторяющийся идентификатор правила.") }
        // Rebuilding an unchanged row in a form must preserve the identity
        // reported by the running core without forcing a tunnel reconnect.
        let unmatchedSaved = config.routes.filter { !incomingIDs.contains($0.id) }
        let unmatchedIncoming = clean.filter { !savedIDs.contains($0.id) }
        for index in clean.indices where !savedIDs.contains(clean[index].id) {
            let row = clean[index]
            let matches = unmatchedSaved.filter { $0.hasSameRouting(as: row) }
            guard matches.count == 1, let saved = matches.first,
                  unmatchedIncoming.filter({ $0.hasSameRouting(as: row) }).count == 1 else { continue }
            clean[index].id = saved.id
            clean[index].createdAt = saved.createdAt
            clean[index].serviceDomain = saved.serviceDomain
            clean[index].serviceRuleID = saved.serviceRuleID
        }
        return clean
    }

    private func cancelProxyLaunch() {
        proxyLaunchID = UUID()
        guard let action = proxyAction else { return }
        action.cancel()
        proxyAction = nil
    }

    func runProxyLaunch(_ launch: @escaping @MainActor (UUID) async -> Void) {
        cancelProxyLaunch()
        let id = proxyLaunchID
        let change = engine.beginServerChange()
        proxyAction = Task { [weak self, weak engine] in
            defer {
                engine?.endServerChange(change)
                if self?.proxyLaunchID == id { self?.proxyAction = nil }
            }
            guard !Task.isCancelled, self?.proxyLaunchID == id else { return }
            await launch(id)
        }
    }

    func connect() {
        guard loaded, !preparingToQuit, canChooseServer, selectedUsesLocalProxy,
              let selectedNode, let profileID = selectedProfileID else { return }
        if selectedNode.usesHapp { startThroughHapp(selectedNode) }
        else if selectsServerAutomatically {
            let initialState = engine.state
            let session = proxyRoutingSessionID
            let revision = networkRevision
            runProxyLaunch { [weak self] id in
                guard let self else { return }
                @MainActor func current(_ node: VPNNode) -> Bool {
                    !Task.isCancelled && proxyLaunchID == id && !preparingToQuit && canChooseServer &&
                        selectedProfileID == profileID && self.selectedNode == node && selectsServerAutomatically &&
                        selectedUsesLocalProxy && (engine.state == initialState || engine.interruptedServerChange) &&
                        proxyRoutingSessionID == session && networkRevision == revision
                }
                guard current(selectedNode), let node = await nodeForConnection(), current(node) else { return }
                startProxy(node)
            }
        } else {
            cancelProxyLaunch()
            startProxy(selectedNode)
        }
    }

    func nodeForConnection(tunOnly: Bool = false) async -> VPNNode? {
        guard !Task.isCancelled, !preparingToQuit, !busy, !savingVault, !testing else { return nil }
        guard selectsServerAutomatically else { return selectedNode }
        guard let profile = selectedProfile else { return nil }
        let nodes = profile.nodes.filter { !$0.usesHapp && (!tunOnly || serverSettings(for: $0.id).tunEnabled) }
        let preferred = selectedNodeID
        let ordered = nodes.filter { $0.id == preferred } + nodes.filter { $0.id != preferred }
        let revision = networkRevision
        guard let best = await probeServers(ordered, budget: automaticProbeBudget),
              networkRevision == revision, !Task.isCancelled, !preparingToQuit,
              selectedProfile == profile, selectsServerAutomatically else { return nil }
        // A committed vault write still has to be installed. It cannot authorize
        // a launch on a different network, even if the new choice was saved.
        savingAutomaticChoice = true
        defer { savingAutomaticChoice = false }
        guard let index = profiles.firstIndex(where: { $0.id == profile.id }),
              await save({ $0.selectedNodeID = best.id; $0.profiles[index].lastNodeID = best.id }),
              networkRevision == revision, !Task.isCancelled, !preparingToQuit, selectedProfileID == profile.id,
              selectsServerAutomatically, selectedNode == best else { return nil }
        return best
    }

    func toggleTunnel() {
        if tunnel.policyCommitUnconfirmed && tunnel.state == .connected {
            tunnelAction?.cancel()
            tunnel.stop()
            return
        }
        if switchingTunnelServer {
            if tunnel.state != .stopping {
                tunnelAction?.cancel()
                cancelTesting()
            }
            return
        }
        tunnelConfigurationUpdate?.cancel()
        tunnelConfigurationUpdate = nil
        if applyingTunnelConfiguration {
            tunnelAction?.cancel()
            return
        }
        switch tunnel.state {
        case .authorizing, .preparing, .connected:
            tunnel.stop()
        case .off, .failed:
            if selectingTunnelServer {
                tunnelAction?.cancel()
                cancelTesting()
            } else if tunnelAction == nil {
                connectTunnel()
            }
        case .stopping: break
        }
    }

    private func scheduleTunnelConfigurationUpdate() {
        guard !preparingToQuit, tunnel.state == .connected, !tunnel.ordinaryRoutingNeedsReconfirmation,
              !tunnel.policyCommitUnconfirmed, pendingTunnelConfiguration == nil,
              !defersTunnelProfileChanges, hasPendingPolicyUpdate,
              tunnelAction == nil else { return }
        tunnelConfigurationUpdate?.cancel()
        tunnelConfigurationUpdate = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(250)) } catch { return }
            guard let self else { return }
            tunnelConfigurationUpdate = nil
            applyTunnelConfiguration()
        }
    }

    private func stageProtectedConfiguration(_ configuration: TunnelConfiguration) {
        // The owner revision proves which policy was committed. Until the
        // router responds, "last confirmed" still means the earlier snapshot.
        if tunnel.routingConfirmed && !tunnel.policyCommitUnconfirmed {
            activeTunnelConfiguration = configuration
        } else {
            pendingTunnelConfiguration = configuration
        }
    }

    private func clearPolicyProblem() {
        if let unconfirmedPolicyProblem, problem == unconfirmedPolicyProblem { problem = nil }
        unconfirmedPolicyProblem = nil
    }

    private func reportPolicyProblem(_ error: Error) {
        report(error)
        if tunnel.policyCommitUnconfirmed { unconfirmedPolicyProblem = problem }
    }

    private func replaceProtectedPolicy(_ configuration: TunnelConfiguration, node: VPNNode,
                                        profileID: String?, switching: Bool) async throws {
        let launch = tunnelLaunchID
        try await tunnel.reconfigureProtected(node: node, configuration: configuration) { [weak self] in
            guard let self, launch == tunnelLaunchID, tunnel.state == .connected,
                  tunnel.policyCommitUnconfirmed, !preparingToQuit else { return false }
            // Adopt the snapshot that was actually sent. The saved policy may
            // have changed while the privileged owner was committing it.
            stageProtectedConfiguration(configuration)
            tunnelRoutingSessionID = UUID()
            if switching {
                tunnelNode = node
                tunnelProfileID = profileID
                defersTunnelProfileChanges = false
                retryAutomaticProtectedProfile = nil
            }
            if routingRejection?.configuration.hasSameRulePolicy(as: configuration) == true {
                routingRejection = nil
            }
            clearPolicyProblem()
            return true
        }
    }

    private func applyTunnelConfiguration() {
        guard tunnel.state == .connected, !tunnel.ordinaryRoutingNeedsReconfirmation, !tunnel.policyCommitUnconfirmed,
              pendingTunnelConfiguration == nil, !defersTunnelProfileChanges, tunnelAction == nil,
              let node = tunnelNode, let saved = savedTunnelConfiguration, let active = activeTunnelConfiguration else { return }
        let requested = applicableConfiguration(saved)
        guard requested != active else { return }
        let changesRules = !requested.hasSameRulePolicy(as: active)
        if tunnel.protectionActive {
            let launchID = tunnelLaunchID
            applyingTunnelConfiguration = true
            problem = nil
            tunnelAction = Task {
                do {
                    try await replaceProtectedPolicy(requested, node: node, profileID: tunnelProfileID, switching: false)
                    if tunnelLaunchID == launchID && tunnel.state == .connected {
                        stageProtectedConfiguration(requested)
                        if changesRules { routingRejection = nil }
                    }
                } catch {
                    if !Task.isCancelled, tunnelLaunchID == launchID {
                        reportPolicyProblem(error)
                        if changesRules && !tunnel.policyCommitUnconfirmed { recordRoutingRejection(requested, message: problem) }
                    }
                }
                applyingTunnelConfiguration = false
                tunnelAction = nil
                // A form may have saved a newer revision during authorization.
                if !Task.isCancelled, tunnelLaunchID == launchID,
                   let latest = savedTunnelConfiguration, applicableConfiguration(latest) != requested {
                    scheduleTunnelConfigurationUpdate()
                }
            }
            return
        }
        guard requested.server.tunEnabled else { tunnel.stop(); return }
        let profileID = tunnelProfileID
        let fallback = active.server
        let prepared: PreparedTunnel
        applyingTunnelConfiguration = true
        do {
            prepared = try tunnel.prepareUpdate(node: node, configuration: requested)
            try tunnel.stopForUpdate(prepared, message: "Обновляем настройки VPN…")
        } catch {
            applyingTunnelConfiguration = false
            report(error)
            if changesRules { recordRoutingRejection(requested, message: problem) }
            return
        }
        tunnelAction = Task { [weak self] in
            guard let self else { return }
            defer {
                applyingTunnelConfiguration = false
                tunnelAction = nil
            }
            while tunnel.state == .stopping {
                do { try await Task.sleep(for: .milliseconds(120)) } catch { return }
            }
            guard !Task.isCancelled, tunnel.state == .off else { return }
            let latest = savedTunnelConfiguration(for: node, profileID: profileID, fallback: fallback)
            guard latest.server.tunEnabled else { return }
            do {
                // Edits saved while TUN stopped belong to this reconnect. Its
                // server and bootstrap addresses stay the same.
                let next = try latest == requested ? prepared :
                    PreparedTunnel(node: node, configuration: latest, addresses: prepared.addresses,
                                   continuingSiteCache: prepared.resumesSiteCache ? prepared.siteCacheSession : nil)
                launchTunnel(node, configuration: latest, profileID: profileID, prepared: next, keepsRoutingSession: true,
                             confirmsSavedRules: !latest.hasSameRulePolicy(as: active))
            } catch {
                report(error)
                if !latest.hasSameRulePolicy(as: active) { recordRoutingRejection(latest, message: problem) }
            }
        }
    }

    func reconnectSelectedTunnelServer() {
        guard canReconnectSelectedTunnelServer else { return }
        beginSelectedTunnelReconnect()
    }

    func retryProtectedConfiguration() {
        guard canRetryProtectedConfiguration else { return }
        if canApplySavedProtectedServer {
            beginProtectedServerSwitch()
        } else {
            defersTunnelProfileChanges = false
            applyTunnelConfiguration()
        }
    }

    func applySavedProtectedServer() {
        guard canApplySavedProtectedServer else { return }
        beginProtectedServerSwitch()
    }

    private func beginProtectedServerSwitch() {
        guard tunnelAction == nil, tunnel.state == .connected, tunnel.protectionActive,
              let profileID = selectedProfileID else { return }
        let launchID = tunnelLaunchID
        let revision = automaticSelectionRevision
        retryAutomaticProtectedProfile = selectsServerAutomatically ? profileID : nil
        problem = nil
        switchingTunnelServer = true
        tunnelAction = Task { [weak self] in
            guard let self else { return }
            var committed = false
            defer {
                switchingTunnelServer = false
                tunnelAction = nil
                if committed { scheduleTunnelConfigurationUpdate() }
            }
            guard !Task.isCancelled, revision == automaticSelectionRevision else { return }
            guard let node = await nodeForConnection(tunOnly: true) else {
                if !Task.isCancelled, revision == automaticSelectionRevision {
                    problem = tr("Не удалось выбрать доступный сервер. Выберите другой или повторите переключение.")
                }
                return
            }
            guard !Task.isCancelled, revision == automaticSelectionRevision,
                  tunnel.state == .connected, tunnel.protectionActive,
                  selectedProfileID == profileID, selectedNode == node, !selectedUsesLocalProxy else { return }
            do {
                let saved = TunnelConfiguration(settings: tunnelSettings, routes: routes, server: serverSettings(for: node.id),
                                                targets: ruleTargets, groups: activeGroups)
                let requested = applicableConfiguration(saved)
                let changesPolicy = requested != activeTunnelConfiguration
                switchingAutomaticPrimary = revision != nil
                defer { switchingAutomaticPrimary = false }
                if changesPolicy {
                    try await replaceProtectedPolicy(requested, node: node, profileID: profileID, switching: true)
                } else {
                    try await tunnel.switchProtectedPrimary(to: node)
                }
                // Policy replacement reconciles a commit already sent to the
                // privileged owner even if the request was cancelled meanwhile.
                guard tunnelLaunchID == launchID, tunnel.state == .connected else { return }
                if changesPolicy { stageProtectedConfiguration(requested) }
                tunnelRoutingSessionID = UUID()
                defersTunnelProfileChanges = false
                tunnelProfileID = profileID
                tunnelNode = node
                retryAutomaticProtectedProfile = nil
                committed = true
            } catch {
                if !Task.isCancelled && tunnelLaunchID == launchID { reportPolicyProblem(error) }
            }
        }
    }

    private func beginSelectedTunnelReconnect() {
        tunnelConfigurationUpdate?.cancel()
        tunnelConfigurationUpdate = nil
        let revision = automaticSelectionRevision
        let uplink = uplinkRevision
        switchingTunnelServer = true
        tunnelAction = Task { [weak self] in
            guard let self else { return }
            defer {
                switchingTunnelServer = false
                tunnelAction = nil
                scheduleTunnelConfigurationUpdate()
            }
            guard !Task.isCancelled, revision == automaticSelectionRevision else { return }
            guard let node = await nodeForConnection(tunOnly: true) else {
                if !Task.isCancelled, revision == automaticSelectionRevision, tunnel.state == .connected {
                    problem = tr("Не удалось выбрать доступный сервер. Текущий VPN остаётся подключён.")
                }
                return
            }
            guard !Task.isCancelled, revision == automaticSelectionRevision,
                  tunnel.state == .connected, canStartTunnel else { return }
            let profileID = selectedProfileID
            let switchingNode = node.id != tunnelNode?.id
            let configuration: TunnelConfiguration
            let prepared: PreparedTunnel
            do {
                let addresses: [String]?
                if switchingNode {
                    addresses = try await VPNTunnelConfig.bootstrapAddresses(for: node)
                } else {
                    addresses = nil
                }
                guard !Task.isCancelled, revision == automaticSelectionRevision,
                      tunnel.state == .connected, !tunnel.protectionActive, canStartTunnel,
                      selectedProfileID == profileID, selectedNodeID == node.id else { return }
                configuration = TunnelConfiguration(settings: tunnelSettings, routes: routes,
                    server: serverSettings(for: node.id), targets: ruleTargets, groups: activeGroups)
                if let addresses {
                    prepared = try tunnel.prepareUpdate(node: node, configuration: configuration, addresses: addresses)
                } else {
                    if configuration == activeTunnelConfiguration && profileID == tunnelProfileID { return }
                    prepared = try tunnel.prepareUpdate(node: node, configuration: configuration)
                }
                try tunnel.stopForUpdate(prepared, message: "Переключаем сервер VPN…")
            } catch {
                if !Task.isCancelled { report(error) }
                return
            }
            while tunnel.state == .stopping {
                do { try await Task.sleep(for: .milliseconds(120)) } catch { return }
            }
            guard !Task.isCancelled, tunnel.state == .off else { return }
            // Stopping our own TUN changes virtual routes and DNS. Only reuse
            // the selected candidate if its underlying network stayed put.
            guard revision == nil || (uplinkRevision == uplink && selectsServerAutomatically) else {
                problem = tr("Сеть изменилась. Повторите проверку или подключение.")
                return
            }
            guard selectedProfileID == profileID, selectedNodeID == node.id else { return }
            let latest = TunnelConfiguration(settings: tunnelSettings, routes: routes,
                server: serverSettings(for: node.id), targets: ruleTargets, groups: activeGroups)
            guard latest.server.tunEnabled else { return }
            do {
                let next = try latest == configuration ? prepared :
                    PreparedTunnel(node: node, configuration: latest, addresses: prepared.addresses,
                                   continuingSiteCache: prepared.resumesSiteCache ? prepared.siteCacheSession : nil)
                launchTunnel(node, configuration: latest, profileID: profileID, prepared: next)
            } catch { report(error) }
        }
    }

    private func connectTunnel() {
        guard canStartTunnel, tunnelAction == nil else { return }
        do {
            try VPNTunnelConfig.validateScopedDNS(settings: tunnelSettings, routes: routes)
            for node in ruleTargets.values { try VPNRuleDestinations.validateTunnelTarget(node) }
        } catch { report(error); return }
        problem = nil
        let revision = automaticSelectionRevision
        selectingTunnelServer = selectsServerAutomatically
        tunnelAction = Task { [weak self] in
            guard let self else { return }
            defer {
                selectingTunnelServer = false
                tunnelAction = nil
            }
            guard !Task.isCancelled, revision == automaticSelectionRevision,
                  let node = await nodeForConnection(tunOnly: true),
                  !Task.isCancelled, revision == automaticSelectionRevision, canStartTunnel,
                  tunnel.state == .off || tunnel.state == .failed else { return }
            launchTunnel(node, settings: tunnelSettings, routes: routes,
                         serverSettings: serverSettings(for: node.id), profileID: selectedProfileID)
        }
    }

    private func launchTunnel(_ node: VPNNode, settings: VPNTunnelSettings, routes: [VPNRouteRule],
                              serverSettings: VPNServerSettings, profileID: String?) {
        let configuration = TunnelConfiguration(settings: settings, routes: routes, server: serverSettings, targets: ruleTargets, groups: activeGroups)
        launchTunnel(node, configuration: configuration, profileID: profileID)
    }

    private func launchTunnel(_ node: VPNNode, configuration: TunnelConfiguration, profileID: String?,
                              prepared: PreparedTunnel? = nil, keepsRoutingSession: Bool = false,
                              confirmsSavedRules: Bool = false) {
        guard !preparingToQuit, tunnel.state == .off || tunnel.state == .failed else { return }
        if !keepsRoutingSession { tunnelRoutingSessionID = UUID() }
        defersTunnelProfileChanges = false
        retryAutomaticProtectedProfile = nil
        tunnelLaunchID = UUID()
        tunnelNode = node
        tunnelProfileID = profileID
        pendingTunnelConfiguration = configuration
        if confirmsSavedRules || savedRoutingFailure != nil { pendingRoutingConfirmation = configuration }
        tunnel.start(node: node, configuration: configuration, prepared: prepared)
    }

    func startProxy(_ selectedNode: VPNNode) {
        guard !preparingToQuit, !savingVault else { return }
        proxyRoutingSessionID = UUID()
        happWatch?.cancel()
        defersProxyProfileChanges = false
        runningRules = routes
        runningTargets = ruleTargets
        runningGroups = activeGroups
        runningPort = port
        runningProfileID = selectedProfileID
        activeNode = selectedNode
        problem = nil
        engine.start(node: selectedNode, port: port, routes: routes, targets: runningTargets, groups: runningGroups, observe: true)
    }

    func replaceHappPort(_ previous: VPNNode, with verified: VPNNode) async -> Bool {
        guard let profile = profiles.firstIndex(where: { $0.id == selectedProfileID }),
              let index = profiles[profile].nodes.firstIndex(of: previous) else { return false }
        return await save { $0.profiles[profile].nodes[index] = verified }
    }

    func disconnect() {
        cancelTesting()
        stopRunningProxy()
    }

    func prepareToQuit() {
        preparingToQuit = true
        tunnelConfigurationUpdate?.cancel()
        tunnelConfigurationUpdate = nil
        tunnelAction?.cancel()
        disconnect()
        tunnel.stopForQuit()
    }

    func quitWasCancelled() {
        preparingToQuit = false
        tunnel.cancelQuitStop()
    }

    func stopRunningProxy() {
        proxyRoutingSessionID = UUID()
        happWatch?.cancel()
        happWatch = nil
        engine.stop()
        activeNode = nil
        runningProfileID = nil
        runningPort = nil
        runningRules = []
        runningTargets = [:]
        runningGroups = []
        defersProxyProfileChanges = false
    }

    private var automaticSelectionRevision: UInt64? {
        selectsServerAutomatically ? networkRevision : nil
    }

    func networkDidChange(affectsUplink: Bool = true) {
        networkRevision &+= 1
        if affectsUplink {
            uplinkRevision &+= 1
            if switchingAutomaticPrimary {
                tunnelAction?.cancel()
                tunnel.cancelUncommittedPrimarySwitch()
                problem = tr("Сеть изменилась. Повторите проверку или подключение.")
            }
        }
        guard testing || !latestProbeResults.isEmpty || testNodeCount > 0 else { return }
        let interrupted = testing || savingAutomaticChoice
        // Invalidate the task ID before accepting any more replies. Keep only
        // completed measurements, including a partial batch, for reference.
        clearTests()
        if !latestProbeResults.isEmpty {
            let previous = latestProbeResults.mapValues { result in
                var copy = result
                copy.origin = .beforeNetworkChange
                return copy
            }
            previousProbeResults.merge(previous) { _, latest in latest }
            latestProbeResults.removeAll()
        }
        if interrupted {
            testResultMessage = "Сеть изменилась. Повторите проверку или подключение."
        }
    }

    private func clearTests() {
        stopProbes()
        tests = [:]
        testNodeCount = 0
        testResultMessage = nil
    }

    func cancelTesting() {
        cancelProxyLaunch()
        stopProbes()
    }

    private func stopProbes() {
        testTask?.cancel()
        testTask = nil
        testID = nil
        if testing {
            rememberProbeResults()
            testResultMessage = "Проверка остановлена."
        }
        testing = false
    }

    func checkServerLatencyOnly() async {
        guard !preparingToQuit, !Task.isCancelled, canChooseServer, let profile = selectedProfile else { return }
        _ = await probeServers(profile.nodes)
    }

    private enum ProbeEvent: Sendable { case result(String, Int?), deadline }

    private func probeServers(_ nodes: [VPNNode], budget: Duration? = nil) async -> VPNNode? {
        guard !preparingToQuit, !Task.isCancelled else { return nil }
        clearTests()
        guard !nodes.isEmpty else { return nil }
        let id = UUID()
        testID = id
        testNodeCount = nodes.count
        testing = true
        let task = Task {
            guard !Task.isCancelled, !preparingToQuit, testID == id else { return }
            await withTaskGroup(of: ProbeEvent.self) { group in
                if let budget {
                    group.addTask {
                        try? await Task.sleep(for: budget)
                        return .deadline
                    }
                }
                var next = nodes.makeIterator()
                func enqueue(_ node: VPNNode) {
                    _ = group.addTaskUnlessCancelled { [probe, ownsHappPort] in
                        guard !Task.isCancelled else { return .result(node.id, nil) }
                        if node.usesHapp, !(await ownsHappPort(node)) { return .result(node.id, nil) }
                        guard !Task.isCancelled else { return .result(node.id, nil) }
                        return .result(node.id, await probe(node))
                    }
                }
                for _ in 0..<6 { if let node = next.next() { enqueue(node) } }
                while let event = await group.next() {
                    guard !Task.isCancelled, testID == id else { group.cancelAll(); return }
                    switch event {
                    case .deadline:
                        group.cancelAll()
                        return
                    case .result(let nodeID, let elapsed):
                        tests[nodeID] = VPNTestResult(milliseconds: elapsed)
                        if tests.count == nodes.count {
                            group.cancelAll()
                            return
                        }
                        if let node = next.next() { enqueue(node) }
                    }
                }
            }
        }
        testTask = task
        await withTaskCancellationHandler { await task.value } onCancel: { task.cancel() }
        guard testID == id else { return nil }
        guard !Task.isCancelled else { stopProbes(); return nil }
        testing = false
        testID = nil
        testTask = nil
        rememberProbeResults()
        let best = nodes.compactMap { node in tests[node.id]?.milliseconds.map { (node, $0) } }.min { $0.1 < $1.1 }
        if tests.count < nodes.count {
            if let best {
                testResultMessage = "Проверено \(tests.count) из \(nodes.count). Выбран лучший результат — \(best.1) мс."
            } else {
                testResultMessage = "Проверено \(tests.count) из \(nodes.count). За отведённое время ни один сервер не ответил. Проверьте серверы вручную."
            }
        } else if let best {
            testResultMessage = "Проверено \(nodes.count). Лучшее время — \(best.1) мс."
        } else { testResultMessage = "Проверено \(nodes.count). Ни один сервер не открыл тестовую страницу по HTTPS." }
        return best?.0
    }

    private func rememberProbeResults() {
        guard !tests.isEmpty else { return }
        latestProbeResults.merge(tests) { _, latest in latest }
        store.saveProbeCache(tests)
    }
}


private extension TunnelConfiguration {
    func hasSameRulePolicy(as other: TunnelConfiguration) -> Bool {
        VPNRouteRule.sameRouting(routes, other.routes) &&
            targets.hasSameRouteTargets(as: other.targets) &&
            groups.elementsEqual(other.groups) { $0.routesLike($1) }
    }
}
