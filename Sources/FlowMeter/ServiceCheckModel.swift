import Combine
import Foundation

@MainActor
final class ServiceCheckModel: ObservableObject {
    enum Phase { case setup, starting, recording, finishing, result }
    @Published private(set) var phase: Phase = .setup
    @Published var site: String
    @Published var app: String?
    @Published var destination: VPNRouteRule
    @Published private(set) var report: ServiceCheckReport?
    @Published private(set) var previous: ServiceCheckReport?
    @Published var selectedHosts = Set<String>()
    @Published var allApps = false
    @Published private(set) var preview: ServiceCheckEdit?
    @Published private(set) var applied: ServiceCheckEdit?
    @Published private(set) var savingEdit = false
    @Published private(set) var issue: String?
    @Published private(set) var began: Date?
    @Published private(set) var observedScope: String?
    private(set) var reportedFailedProbeServer: String?

    private let vpn: VPNModel
    private let originatingRuleID: UUID?
    private var scope: ServiceCheckScope?
    private var session: VPNObservationSession?
    private var attemptedEndpoint: VPNObservationEndpoint?
    private var attemptedRoutingSession: ObservedRoutingSession?
    private var reportEndpoint: VPNObservationEndpoint?
    private var reportRoutingSession: ObservedRoutingSession?
    private var reportRules: [VPNRouteRule]?
    private var reportScopeDescription: String?
    private var captureRules: [VPNRouteRule] = []
    private var captureNames: [String: String] = [:]
    private var captureFailedProbes: [String: String] = [:]
    private var destinationNames: [UUID: String] = [:]
    private var defaultName: String?
    private var generation = UUID()
    private var operation: Task<Void, Never>?
    private var editEndpoint: VPNObservationEndpoint?
    private var editSession: ObservedRoutingSession?

    init(model: VPNModel, rule: VPNRouteRule?, site: String, applicationPath: String?) {
        self.vpn = model
        let parent = rule.flatMap { child -> VPNRouteRule? in
            guard let site = child.serviceDomain else { return nil }
            if let id = child.serviceRuleID {
                return model.routes.first { $0.id == id && $0.routingDomain == site }
            }
            let candidates = model.routes.filter {
                $0.serviceDomain == nil && $0.routingDomain == site && ($0.routingApp == nil || $0.routingApp == child.routingApp)
            }
            return candidates.count == 1 ? candidates.first : nil
        }
        originatingRuleID = parent?.id ?? rule?.id
        self.site = site.isEmpty ? (parent?.routingDomain ?? rule?.routingDomain ?? "") : site
        app = applicationPath ?? rule?.routingApp
        destination = rule ?? VPNRouteRule(field: .domainSuffix, value: "", action: .server)
    }

    var hasScope: Bool {
        !site.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || app != nil
    }

    func begin() {
        guard !savingEdit, phase == .setup || phase == .result else { return }
        let text = site.trimmingCharacters(in: .whitespacesAndNewlines)
        let host = VPNDomainBatch.domain(text)
        guard text.isEmpty || host != nil, host != nil || app != nil else {
            issue = tr("Введите сайт или выберите приложение.")
            return
        }
        guard !vpn.applyingTunnelConfiguration, let endpoint = vpn.observationEndpoint,
              let routingSession = vpn.observedRoutingSession else {
            issue = tr("Для записи нужно работающее подключение Flow. Подключитесь и начните запись ещё раз.")
            return
        }
        let initialPhase = phase
        phase = .starting
        issue = nil
        let request = UUID()
        generation = request
        captureRules = vpn.observedRoutingRules
        let scope = ServiceCheckScope(site: host, app: app, rules: captureRules, originatingRuleID: originatingRuleID)
        self.scope = scope
        site = host ?? ""
        attemptedEndpoint = endpoint
        attemptedRoutingSession = routingSession
        observedScope = vpn.observationScopeDescription
        captureNames = [:]
        captureFailedProbes = [:]
        captureFailedProbes["selected"] = vpn.failedHTTPSProbeServer(id: vpn.observedPrimaryNode?.id)
        for tag in ["selected", "direct", "flow-pause"] {
            captureNames[tag] = vpn.outboundName(tag)
        }
        let targetIDs = Set(captureRules.filter(\.isEnabled).compactMap(\.serverID))
        let memberIDs = vpn.serverGroups.filter { targetIDs.contains($0.id) }.flatMap(\.members)
        for id in targetIDs.union(memberIDs) {
            let tag = VPNRuleDestinations.tag(id)
            captureNames[tag] = vpn.outboundName(tag)
            captureFailedProbes[tag] = vpn.failedHTTPSProbeServer(id: id)
        }
        destinationNames = Dictionary(captureRules.map { rule in
            let name = rule.action == .server && rule.serverID == nil ? captureNames["selected"] : nil
            return (rule.id, name ?? vpn.routeDestinationName(rule))
        }, uniquingKeysWith: { first, _ in first })
        defaultName = vpn.observedDefaultDirect ? tr("Напрямую") : captureNames["selected"]
        if initialPhase == .setup, destination.value.isEmpty,
           case .matched(let winner) = RoutingRulePreview.evaluate(rules: captureRules, flow: .init(domain: host, appPath: app)),
           winner.action == .server { destination = winner }
        operation = Task { [weak self] in
            do {
                let active = try await endpoint.start()
                guard let self, self.generation == request, !Task.isCancelled else {
                    await active.cancel()
                    return
                }
                self.session = active
                self.began = .now
                self.phase = .recording
                self.operation = nil
            } catch {
                guard let self, self.generation == request else { return }
                self.phase = initialPhase
                self.observedScope = self.reportScopeDescription
                self.issue = tr("Запись не началась. Проверьте подключение Flow и попробуйте снова.")
                self.operation = nil
            }
        }
    }

    func finish() {
        guard phase == .recording, let session, let scope else { return }
        phase = .finishing
        let request = generation
        operation = Task { [weak self] in
            do {
                let capture = try await session.finish()
                guard let self, self.generation == request else { return }
                let result = ServiceCheckReport(scope: scope, events: capture.events, dropped: capture.dropped, timedOut: capture.timedOut) { event in
                    var actual = event.outbound.flatMap { self.captureNames[$0] }
                    if event.status == .rejected { actual = tr("Блокировать") }
                    let matched = event.ruleID.flatMap { id in
                        self.captureRules.firstIndex(where: { $0.id == id }).map { index in
                            let rule = self.captureRules[index]
                            let label = rule.field == .processPath ? URL(filePath: rule.value).lastPathComponent : rule.value
                            return "#\(index + 1) · \(label)"
                        }
                    } ?? (event.usedDefault ? tr("Маршрут по умолчанию") : nil)
                    let input = RoutingRuleInput(domain: event.host, appPath: event.processPath, ip: event.ip,
                                                 port: event.port > 0 ? event.port : nil, network: RoutingNetwork(rawValue: event.network),
                                                 executablePath: event.executablePath, responsiblePath: event.responsiblePath)
                    let expected: String
                    switch RoutingRulePreview.evaluate(rules: self.captureRules, flow: input) {
                    case .matched(let rule): expected = self.destinationNames[rule.id] ?? tr("Не удалось определить")
                    case .defaultRoute: expected = self.defaultName ?? tr("Не удалось определить")
                    case .uncertain(_, let fields): expected = tr("Недостаточно данных") + " · " + fields.joined(separator: ", ")
                    }
                    return (actual, matched, expected)
                }
                self.reportEndpoint = self.attemptedEndpoint
                self.reportRoutingSession = self.attemptedRoutingSession
                self.reportRules = self.captureRules
                self.reportScopeDescription = self.observedScope
                self.previous = self.report
                self.reportedFailedProbeServer = result.singleObservedOutbound.flatMap { self.captureFailedProbes[$0] }
                self.report = result
                self.selectedHosts.removeAll()
                self.allApps = false
                self.preview = nil
                self.session = nil
                self.began = nil
                self.phase = .result
                self.operation = nil
            } catch {
                guard let self, self.generation == request else { return }
                self.session = nil
                self.began = nil
                self.phase = self.report == nil ? .setup : .result
                self.observedScope = self.reportScopeDescription
                self.issue = tr("Ядро прервало запись. Полный результат получить не удалось.")
                self.operation = nil
            }
        }
    }

    var inferredFixApp: String? {
        if let app = report?.scope.app { return app }
        guard let report else { return nil }
        let related = report.rows.filter { ($0.host.map(selectedHosts.contains) ?? false) && $0.context != .unassigned }
        let apps = Set(related.compactMap(\.app))
        guard apps.count == 1, related.allSatisfy({ $0.app != nil }),
              selectedHosts.isSubset(of: Set(related.compactMap(\.host))) else { return nil }
        return apps.first
    }

    func prepareEdit() {
        guard !selectedHosts.isEmpty, let report else { return }
        guard let reportRules, let reportRoutingSession, VPNRouteRule.sameRouting(vpn.routes, reportRules),
              VPNRouteRule.sameRouting(vpn.observedRoutingRules, reportRules), vpn.observationEndpoint == reportEndpoint,
              vpn.observedRoutingSession == reportRoutingSession else {
            issue = tr("Правила или подключение изменились. Запишите соединения ещё раз.")
            return
        }
        let observed = Set(report.rows.compactMap(\.host))
        guard selectedHosts.isSubset(of: observed) else { return }
        guard allApps || inferredFixApp != nil else {
            issue = tr("Для этих доменов приложение не определено. Чтобы создать правило для всех приложений, явно выберите эту область.")
            return
        }
        do {
            let change = try ServiceCheckEdit(before: vpn.routes, hosts: selectedHosts, app: allApps ? nil : inferredFixApp,
                                              destination: destination, serviceDomain: report.scope.site,
                                              serviceRuleID: report.scope.serviceRuleID)
            guard !change.additions.isEmpty else { issue = tr("Эти правила уже применяются."); return }
            preview = change
            issue = nil
        } catch { issue = (error as? VPNIssue)?.errorDescription ?? tr("Проверьте параметры правила.") }
    }

    func discardPreview() { preview = nil; issue = nil }

    func reportAppOpenFailure() {
        issue = tr("Flow не смог открыть приложение. Откройте его вручную и повторите действие.")
    }

    func apply() async {
        guard !savingEdit, !vpn.savingVault, let edit = preview else { return }
        guard let reportEndpoint, let reportRoutingSession, vpn.observationEndpoint == reportEndpoint,
              vpn.observedRoutingSession == reportRoutingSession else {
            preview = nil
            issue = tr("Правила или подключение изменились. Запишите соединения ещё раз.")
            return
        }
        savingEdit = true
        defer { savingEdit = false }
        let currentGeneration = generation
        let saved = await vpn.applyObservedRoutingEdit(edit, at: reportEndpoint, in: reportRoutingSession)
        guard generation == currentGeneration else { return }
        guard saved else { issue = vpn.problem; return }
        editEndpoint = reportEndpoint
        editSession = reportRoutingSession
        applied = edit
        preview = nil
        selectedHosts.removeAll()
        issue = nil
    }

    enum EditStatus { case waiting, confirmed, unconfirmed, connectionChanged, replaced }

    var editStatus: EditStatus {
        guard let applied, let editSession else { return .replaced }
        return editStatus(for: applied, in: editSession, recordedAt: editEndpoint)
    }

    func editStatus(for edit: ServiceCheckEdit, in session: ObservedRoutingSession,
                    recordedAt endpoint: VPNObservationEndpoint?) -> EditStatus {
        guard vpn.routes == edit.after else { return .replaced }
        // During a rule-driven restart the observation endpoint is temporarily
        // absent, but the same session still owns the edit and can undo it.
        guard vpn.observedSessionStillOwnsRouting(session) else { return .connectionChanged }
        if vpn.observedRoutingSession == session, let currentEndpoint = vpn.observationEndpoint,
           currentEndpoint != endpoint, VPNRouteRule.sameRouting(vpn.observedRoutingRules, edit.after) {
            return .confirmed
        }
        let failed: Bool
        switch session {
        case .tunnel:
            if vpn.tunnel.state == .off && !vpn.applyingTunnelConfiguration { return .connectionChanged }
            failed = vpn.tunnel.state == .failed || vpn.problem != nil || vpn.canRetryProtectedConfiguration
        case .proxy:
            failed = vpn.engine.state == .failed
        }
        return failed ? .unconfirmed : .waiting
    }

    var canUndo: Bool {
        guard !savingEdit, let applied, let editSession else { return false }
        let status = editStatus(for: applied, in: editSession, recordedAt: editEndpoint)
        return status != .replaced && status != .connectionChanged
    }

    func undo() async {
        guard canUndo, !vpn.savingVault, let applied, let editSession else { return }
        savingEdit = true
        defer { savingEdit = false }
        let currentGeneration = generation
        let saved = await vpn.undoObservedRoutingEdit(applied, in: editSession)
        guard generation == currentGeneration else { return }
        guard saved else { issue = vpn.problem; return }
        self.applied = nil
        self.editSession = nil
        editEndpoint = nil
        issue = nil
    }

    func close() {
        generation = UUID()
        operation?.cancel()
        operation = nil
        if let session { Task { await session.cancel() } }
        session = nil
        report = nil
        previous = nil
        captureRules.removeAll()
        destinationNames.removeAll()
        captureNames.removeAll()
        captureFailedProbes.removeAll()
        reportedFailedProbeServer = nil
        selectedHosts.removeAll()
        preview = nil
        applied = nil
        editEndpoint = nil
        site = ""
        app = nil
        scope = nil
        observedScope = nil
        attemptedEndpoint = nil
        attemptedRoutingSession = nil
        reportEndpoint = nil
        reportRoutingSession = nil
        reportRules = nil
        reportScopeDescription = nil
        destination = VPNRouteRule(field: .domainSuffix, value: "", action: .server)
        issue = nil
        began = nil
        phase = .setup
    }
}
