import Foundation

struct ServiceCheckScope: Equatable {
    let site: String?
    let app: String?
    let serviceRuleID: UUID?
    let knownRelatedDomains: [String]
    private let associatedDomains: Set<String>
    private let associatedApps: [String: Set<String>]

    init(site: String?, app: String?, associatedDomains: Set<String> = [],
         associatedApps: [String: Set<String>] = [:], serviceRuleID: UUID? = nil) {
        self.site = site
        self.app = app
        self.serviceRuleID = serviceRuleID
        let associatedDomains = Set(associatedDomains.compactMap(RouteProbe.domain))
        self.associatedDomains = associatedDomains
        self.associatedApps = associatedApps
        knownRelatedDomains = site.map { site in
            Set(VPNServiceDomains.related(to: site)).union(associatedDomains).union(associatedApps.keys).subtracting([site]).sorted()
        } ?? []
    }

    init(site: String?, app: String?, rules: [VPNRouteRule], originatingRuleID: UUID?) {
        guard let site else { self.init(site: nil, app: app); return }
        func applicable(_ rule: VPNRouteRule) -> Bool {
            guard let owner = rule.routingApp else { return true }
            return Self.owns(app, app: owner)
        }
        let parents = rules.filter { $0.serviceDomain == nil && $0.routingDomain == site && applicable($0) }
        let parent = parents.first { $0.id == originatingRuleID } ?? (parents.count == 1 ? parents.first : nil)
        var related = Set<String>()
        var owners: [String: Set<String>] = [:]
        if let parent {
            for host in (parent.additionalHosts ?? []) + (parent.discoveredHosts ?? []) {
                if let owner = parent.routingApp { owners[host, default: []].insert(owner) }
                else { related.insert(host) }
            }
        }
        for rule in rules where rule.serviceDomain == site {
            guard let domain = rule.routingDomain, app == nil || applicable(rule) else { continue }
            if let id = rule.serviceRuleID {
                guard parent?.id == id else { continue }
            } else if parents.count > 1 {
                continue
            }
            if let owner = rule.routingApp { owners[domain, default: []].insert(owner) }
            else { related.insert(domain) }
        }
        self.init(site: site, app: app, associatedDomains: related, associatedApps: owners, serviceRuleID: parent?.id)
    }

    func includes(_ host: String) -> Bool {
        guard let site else { return false }
        return host == site || host.hasSuffix("." + site)
    }

    func relation(to host: String, process: String? = nil) -> ServiceCheckHost.Evidence? {
        guard let site else { return nil }
        if host == site { return .requested }
        if includes(host) { return .subdomain }
        if associatedDomains.contains(host) || VPNServiceDomains.contains(host, inServiceOf: site) { return .knownRelated }
        if associatedApps[host]?.contains(where: { Self.owns(process, app: $0) }) == true { return .knownRelated }
        return nil
    }

    static func application(_ path: String?) -> String? {
        guard let path, path.hasPrefix("/") else { return nil }
        let components = URL(filePath: path).pathComponents
        if let end = components.firstIndex(where: { $0.lowercased().hasSuffix(".app") }) {
            return NSString.path(withComponents: Array(components[...end]))
        }
        return path
    }

    static func owns(_ process: String?, app: String) -> Bool {
        guard let process else { return false }
        return process == app || (app.lowercased().hasSuffix(".app") && process.hasPrefix(app + "/"))
    }
}

struct ServiceCheckRow: Identifiable {
    let id: String
    let host: String?
    let ip: String?
    let app: String?
    let port: Int
    let network: String
    let outbound: String?
    let actual: String?
    let ruleName: String?
    let expected: String
    let status: VPNObservationStatus
    let context: Context

    enum Context: Int, Hashable { case requested, knownService, sameApplication, unassigned }

    struct Key: Hashable {
        let address: String
        let app: String?
        let network: String
        let port: Int
    }
    var key: Key? {
        guard let address = host ?? ip else { return nil }
        return Key(address: address, app: app, network: network, port: port)
    }
}

struct ServiceCheckHost: Identifiable {
    enum Evidence: Int { case requested, subdomain, knownRelated, sameApplication, unconfirmed }

    let host: String
    let actual: [String]
    let evidence: Evidence
    let connectionCount: Int
    let failed: Bool
    var hasOtherActivity = false
    var id: String { host }
    var observed: Bool { connectionCount > 0 }
}

struct ServiceCheckReport {
    let scope: ServiceCheckScope
    let rows: [ServiceCheckRow]
    let dropped: Int
    let timedOut: Bool
    let serviceHosts: [ServiceCheckHost]
    let otherHosts: [ServiceCheckHost]
    var knownRelatedDomains: [String] { scope.knownRelatedDomains }
    var candidates: [String] {
        serviceHosts.filter(\.observed).map(\.host)
    }

    var testedRows: [ServiceCheckRow] {
        rows.filter { scope.site == nil ? $0.context == .sameApplication : $0.context == .requested || $0.context == .knownService }
    }

    var singleObservedOutbound: String? {
        let focused = testedRows
        guard let tag = focused.first?.outbound,
              focused.allSatisfy({ $0.outbound == tag && $0.status != .rejected }) else { return nil }
        return tag
    }

    // Hostname families and saved associations establish the service group.
    // Simultaneous connections from the same process only establish app ownership.
    init(scope: ServiceCheckScope, events: [VPNObservationEvent], dropped: Int, timedOut: Bool,
         explain: (VPNObservationEvent) -> (String?, String?, String)) {
        self.scope = scope
        self.dropped = dropped
        self.timedOut = timedOut
        let seedApps = Set(events.compactMap { event -> String? in
            guard let host = event.host.flatMap(RouteProbe.domain), scope.includes(host) else { return nil }
            return ServiceCheckScope.application(event.processPath)
        })
        let inferred = seedApps.count == 1 ? seedApps.first : nil
        let focus = scope.app ?? inferred
        var rows: [ServiceCheckRow] = []
        for event in events {
            let app = ServiceCheckScope.application(event.processPath)
            if let wanted = scope.app, app != nil, !ServiceCheckScope.owns(event.processPath, app: wanted) { continue }
            let host = event.host.flatMap(RouteProbe.domain)
            let context: ServiceCheckRow.Context
            let relation = host.flatMap { scope.relation(to: $0, process: event.processPath) }
            let matchesScope = scope.app == nil || app != nil
            let matchesSeed = scope.app != nil || seedApps.isEmpty || app.map(seedApps.contains) != false
            if (relation == .requested || relation == .subdomain) && matchesScope {
                context = .requested
            } else if relation == .knownRelated && matchesScope && matchesSeed {
                context = .knownService
            } else if let focus, ServiceCheckScope.owns(event.processPath, app: focus) {
                context = .sameApplication
            } else {
                context = .unassigned
            }
            let (actual, ruleName, expected) = explain(event)
            rows.append(ServiceCheckRow(id: event.id, host: host, ip: event.ip, app: app, port: event.port,
                                        network: event.network, outbound: event.outbound, actual: actual,
                                        ruleName: ruleName, expected: expected, status: event.status, context: context))
        }
        self.rows = rows.sorted {
            if $0.context != $1.context { return $0.context.rawValue < $1.context.rawValue }
            return ($0.host ?? $0.ip ?? "") < ($1.host ?? $1.ip ?? "")
        }
        var byServiceHost: [String: [ServiceCheckRow]] = [:]
        var byOtherHost: [String: [ServiceCheckRow]] = [:]
        for row in rows {
            guard let host = row.host else { continue }
            let tested = scope.site == nil ? row.context == .sameApplication : row.context == .requested || row.context == .knownService
            if tested { byServiceHost[host, default: []].append(row) }
            else { byOtherHost[host, default: []].append(row) }
        }
        var hosts = Set(byServiceHost.keys).union(scope.knownRelatedDomains)
        if let site = scope.site { hosts.insert(site) }
        serviceHosts = hosts.map { host in
            let evidence = scope.relation(to: host) ?? (scope.site == nil ? .sameApplication : .knownRelated)
            var entry = Self.summarize(host, rows: byServiceHost[host] ?? [], evidence: evidence)
            entry.hasOtherActivity = entry.observed && byOtherHost[host] != nil
            return entry
        }.sorted {
            if $0.evidence != $1.evidence { return $0.evidence.rawValue < $1.evidence.rawValue }
            if $0.observed != $1.observed { return $0.observed }
            return $0.host < $1.host
        }
        otherHosts = byOtherHost.compactMap { host, rows -> ServiceCheckHost? in
            guard byServiceHost[host] == nil else { return nil }
            return Self.summarize(host, rows: rows, evidence: rows.contains { $0.context == .sameApplication } ? .sameApplication : .unconfirmed)
        }.sorted { ($0.evidence.rawValue, $0.host) < ($1.evidence.rawValue, $1.host) }
    }

    private static func summarize(_ host: String, rows: [ServiceCheckRow], evidence: ServiceCheckHost.Evidence) -> ServiceCheckHost {
        ServiceCheckHost(host: host, actual: Set(rows.compactMap(\.actual)).sorted(), evidence: evidence,
                         connectionCount: rows.count, failed: rows.contains { $0.status == .failed || $0.status == .rejected })
    }

    struct Comparison: Identifiable {
        let key: ServiceCheckRow.Key
        var id: ServiceCheckRow.Key { key }
        let previous: Set<String>
        let current: Set<String>
        let previouslySeen: Bool
        let observedAgain: Bool
        let previouslyFailed: Bool
        let failed: Bool
        let changed: Bool?
    }

    func compare(with previous: Self) -> [Comparison] {
        func grouped(_ report: Self) -> [ServiceCheckRow.Key: [ServiceCheckRow]] {
            let rows = report.rows.compactMap { row in row.key.map { ($0, row) } }
            return Dictionary(grouping: rows, by: \.0).mapValues { $0.map(\.1) }
        }
        let old = grouped(previous), new = grouped(self)
        return Set(old.keys).union(new.keys).sorted {
            if $0.address != $1.address { return $0.address < $1.address }
            if $0.app != $1.app { return ($0.app ?? "") < ($1.app ?? "") }
            return ($0.network, $0.port) < ($1.network, $1.port)
        }.map { key in
            let a = old[key] ?? [], b = new[key] ?? []
            func decision(_ row: ServiceCheckRow) -> String? {
                row.status == .rejected ? "reject" : row.outbound
            }
            let left = Set(a.compactMap(decision)), right = Set(b.compactMap(decision))
            let completeRoutes = !left.isEmpty && !right.isEmpty && a.allSatisfy { decision($0) != nil } && b.allSatisfy { decision($0) != nil }
            return Comparison(key: key, previous: Set(a.compactMap(\.actual)), current: Set(b.compactMap(\.actual)),
                              previouslySeen: !a.isEmpty, observedAgain: !b.isEmpty,
                              previouslyFailed: a.contains { $0.status == .failed || $0.status == .rejected },
                              failed: b.contains { $0.status == .failed || $0.status == .rejected },
                              changed: completeRoutes ? left != right : nil)
        }
    }
}

struct ServiceCheckEdit {
    let before: [VPNRouteRule]
    let additions: [VPNRouteRule]
    var after: [VPNRouteRule] { additions + before }

    init(before: [VPNRouteRule], hosts: Set<String>, app: String?, destination: VPNRouteRule,
         serviceDomain: String? = nil, serviceRuleID: UUID? = nil) throws {
        self.before = before
        let createdAt = Date.now
        var additions: [VPNRouteRule] = []
        for host in hosts.sorted() {
            guard let valid = RouteProbe.domain(host), valid == host else { throw VPNIssue("Проверьте домен сайта.") }
            var rule = VPNRouteRule(field: .domainSuffix, value: valid, action: destination.action, serverID: destination.serverID)
            rule.domainIsExact = true
            rule.appPath = app
            rule.serviceDomain = serviceDomain == valid ? nil : serviceDomain
            rule.serviceRuleID = rule.serviceDomain == nil ? nil : serviceRuleID
            rule.createdAt = createdAt
            let fixed = try rule.normalized()
            // An identical rule farther down may be shadowed. Only the first
            // applicable rule can make this proposed change redundant.
            let flow = RoutingRuleInput(domain: host, appPath: app)
            if case .matched(let first) = RoutingRulePreview.evaluate(rules: before, flow: flow),
               first.hasSameRouting(as: fixed) { continue }
            additions.append(fixed)
        }
        guard additions.count + before.count <= VPNRouteRule.limit else { throw VPNIssue("В одном списке может быть до 256 правил.") }
        self.additions = additions
    }
}
