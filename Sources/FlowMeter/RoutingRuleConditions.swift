import Foundation

enum RoutingNetwork: String, Codable, CaseIterable, Sendable {
    case tcp, udp
}

struct RoutingRulePort: Equatable, CustomStringConvertible {
    let range: ClosedRange<Int>
    var description: String {
        range.lowerBound == range.upperBound ? String(range.lowerBound) : "\(range.lowerBound)-\(range.upperBound)"
    }

    init(_ raw: String) throws {
        let issue = VPNIssue("Укажите порт от 1 до 65535 или диапазон, например 8000–8100.")
        let parts = raw.split(omittingEmptySubsequences: false) { $0 == "-" || $0 == "–" || $0 == ":" }
        guard (1...2).contains(parts.count),
              let low = Int(parts[0].trimmingCharacters(in: .whitespaces)),
              let high = Int(parts[parts.count-1].trimmingCharacters(in: .whitespaces)),
              (1...65535).contains(low), (low...65535).contains(high) else { throw issue }
        range = low...high
    }
}

struct RoutingRuleInput {
    var domain: String? = nil
    var appPath: String? = nil
    var ip: String? = nil
    var port: Int? = nil
    var network: RoutingNetwork? = nil
    var executablePath: String? = nil
    var responsiblePath: String? = nil
}

enum RoutingRuleDecision: Equatable {
    case matched(VPNRouteRule), defaultRoute, uncertain(VPNRouteRule, [String])
}

extension TunnelPrefix {
    /// sing-box unmaps the destination before evaluating an IPv4 rule.
    /// Normalize only route predicates, never the address of a tunnel server.
    static func routing(_ text: String) throws -> Self {
        let prefix = try Self(text)
        guard text.contains(":"), let literal = text.split(separator: "/").first else { return prefix }
        let address = try Self(String(literal))
        guard address.bytes.count == 16, address.bytes.prefix(10).allSatisfy({ $0 == 0 }),
              address.bytes[10...11].allSatisfy({ $0 == 0xff }) else { return prefix }
        guard prefix.bits >= 96 else { throw VPNIssue("Проверьте IP-адрес и длину префикса.") }
        let ipv4 = address.bytes.suffix(4).map(String.init).joined(separator: ".")
        return try Self(ipv4 + "/" + String(prefix.bits - 96))
    }
}

/// Build the predicates once for the simulator, conflict detector and both runtime modes.
struct RoutingRuleConditions {
    let domain: String?
    let exact: Bool
    private let appSource: String?
    let app: String?
    let bundle: Bool
    let prefix: TunnelPrefix?
    let port: RoutingRulePort?
    let network: RoutingNetwork?

    init(_ raw: VPNRouteRule) throws {
        let rule = try raw.normalized()
        domain = rule.routingDomain
        exact = rule.domainIsExact == true
        appSource = rule.routingApp
        app = rule.routingApp.map(Self.physicalPath)
        bundle = rule.routingApp?.lowercased().hasSuffix(".app") == true
        prefix = try rule.routingCIDR.map(TunnelPrefix.routing)
        port = try rule.ports.map(RoutingRulePort.init)
        network = rule.network
    }

    func kernelMatch(domainMatch: [String: Any]? = nil, checkingAddress: Bool = true) -> [String: Any] {
        var clauses: [[String: Any]] = []
        if let domainMatch { clauses.append(domainMatch) }
        else if let domain { clauses.append([exact ? "domain" : "domain_suffix": [domain]]) }
        if let appSource {
            let rule = VPNRouteRule(field: .processPath, value: appSource, action: .server)
            clauses.append(rule.processMatch)
        }
        if checkingAddress, let prefix { clauses.append(["ip_cidr": [prefix.description]]) }
        if let port {
            if port.range.lowerBound == port.range.upperBound {
                clauses.append(["port": [port.range.lowerBound]])
            } else {
                clauses.append(["port_range": ["\(port.range.lowerBound):\(port.range.upperBound)"]])
            }
        }
        if let network { clauses.append(["network": [network.rawValue]]) }
        if clauses.count == 1 { return clauses[0] }
        // In a default sing-box rule, domain and ip_cidr are OR'ed. Explicit AND
        // matches what the user sees, including rules with both a host and CIDR.
        return ["type": "logical", "mode": "and", "rules": clauses]
    }

    fileprivate func accepts(domain host: String) -> Bool {
        guard let domain else { return true }
        return host == domain || (!exact && host.hasSuffix("." + domain))
    }

    static func physicalPath(_ raw: String) -> String {
        URL(fileURLWithPath: raw).resolvingSymlinksInPath().standardizedFileURL.path
    }

    private func accepts(path: String) -> Bool {
        guard let app else { return true }
        return app == path || (bundle && path.hasPrefix(app + "/"))
    }

    /// nil means a known mismatch; an empty list means a confirmed match.
    func missingFields(for input: RoutingRuleInput, checkingDomain: Bool = true, checkingAddress: Bool = true) -> [String]? {
        var missing: [String] = []
        if checkingDomain, domain != nil {
            if let d = input.domain.flatMap(VPNDomainBatch.domain) { if !accepts(domain: d) { return nil } }
            else { missing.append(tr("Домен")) }
        }
        if let app {
            if input.executablePath != nil || input.responsiblePath != nil {
                let paths = [input.executablePath, bundle ? input.responsiblePath : nil].compactMap { $0 }.map(Self.physicalPath)
                if paths.isEmpty { missing.append(tr("Процесс приложения")) }
                else if !paths.contains(where: accepts(path:)) {
                    // For a shared system helper the executable does not identify its client.
                    if bundle, input.responsiblePath == nil, input.executablePath?.contains(".app/Contents/") != true {
                        missing.append(tr("Приложение"))
                    } else { return nil }
                }
            } else if let selected = input.appPath, !selected.isEmpty {
                let path = Self.physicalPath(selected)
                if !accepts(path: path) {
                    // A bundle selection cannot identify one specific helper.
                    if selected.lowercased().hasSuffix(".app") && app.hasPrefix(path + "/") { missing.append(tr("Процесс приложения")) }
                    else { return nil }
                }
            } else { missing.append(tr("Приложение")) }
        }
        if checkingAddress, let prefix {
            if let ip = input.ip, !ip.contains("/"), let address = try? TunnelPrefix.routing(ip) {
                if !prefix.contains(address) { return nil }
            } else { missing.append(tr("IP-адрес")) }
        }
        if let port {
            if let number = input.port { if !port.range.contains(number) { return nil } }
            else { missing.append(tr("Порт")) }
        }
        if let network {
            if let provided = input.network { if provided != network { return nil } }
            else { missing.append("TCP/UDP") }
        }
        return missing
    }

    fileprivate func coversNonDomainConditions(of other: Self) -> Bool {
        if app != nil, other.app.map(accepts(path:)) != true { return false }
        if let prefix, other.prefix.map(prefix.contains) != true { return false }
        if let port {
            guard let r = other.port?.range, port.range.contains(r.lowerBound), port.range.contains(r.upperBound) else { return false }
        }
        return network == nil || network == other.network
    }

    fileprivate func overlapsNonDomainConditions(with other: Self) -> Bool {
        if let app, let b = other.app, !accepts(path: b), !other.accepts(path: app) { return false }
        if let prefix, let b = other.prefix, !prefix.contains(b), !b.contains(prefix) { return false }
        if let port, let b = other.port, !port.range.overlaps(b.range) { return false }
        if let network, let b = other.network, network != b { return false }
        return true
    }

    fileprivate func coversNonDomainIntersection(of first: Self, and second: Self) -> Bool {
        if app != nil {
            let commonApp = second.app.flatMap { first.accepts(path: $0) ? $0 : nil } ?? first.app
            guard commonApp.map(accepts(path:)) == true else { return false }
        }
        if let prefix {
            let commonPrefix = second.prefix.flatMap { first.prefix?.contains($0) != false ? $0 : nil } ?? first.prefix
            guard commonPrefix.map(prefix.contains) == true else { return false }
        }
        if let port {
            let lower = max(first.port?.range.lowerBound ?? 1, second.port?.range.lowerBound ?? 1)
            let upper = min(first.port?.range.upperBound ?? 65535, second.port?.range.upperBound ?? 65535)
            guard port.range.contains(lower), port.range.contains(upper) else { return false }
        }
        return network == nil || network == (first.network ?? second.network)
    }
}

/// Explicit matching and known dependencies share one position in the user's priority order.
struct RoutingRuleMatcher {
    private let primary: RoutingRuleConditions
    private let related: [VPNServiceDomains.Member]
    private let exceptions: [RoutingRuleConditions]

    init(_ rule: VPNRouteRule, laterRules: ArraySlice<VPNRouteRule>) throws {
        primary = try RoutingRuleConditions(rule)
        let dependencies = rule.relatedMembers
        related = dependencies
        exceptions = dependencies.isEmpty ? [] : laterRules.compactMap { later in
            guard let host = later.routingDomain.flatMap(VPNDomainBatch.domain),
                  dependencies.contains(where: { member in
                      member.matches(host) || (later.domainIsExact != true && VPNServiceDomains.covers(host, member.host))
                  }) else { return nil }
            return try? RoutingRuleConditions(later)
        }
    }

    func kernelMatch() -> [String: Any] {
        guard !related.isEmpty, let domain = primary.domain else { return primary.kernelMatch() }
        let exact = related.filter { !$0.includesSubdomains }.map(\.host)
        let suffixes = related.filter(\.includesSubdomains).map(\.host)
        var hosts: [String: Any] = [:]
        if !exact.isEmpty { hosts["domain"] = exact }
        if exceptions.isEmpty {
            hosts["domain_suffix"] = [domain] + suffixes
            return primary.kernelMatch(domainMatch: hosts)
        }
        if !suffixes.isEmpty { hosts["domain_suffix"] = suffixes }
        let except: [String: Any] = ["type": "logical", "mode": "or", "invert": true,
                                     "rules": exceptions.map { $0.kernelMatch() }]
        let dependency: [String: Any] = ["type": "logical", "mode": "and", "rules": [
            hosts, except
        ]]
        let paths: [String: Any] = ["type": "logical", "mode": "or", "rules": [
            ["domain_suffix": [domain]], dependency
        ]]
        return primary.kernelMatch(domainMatch: paths)
    }

    func missingFields(for input: RoutingRuleInput) -> [String]? {
        guard let host = input.domain.flatMap(VPNDomainBatch.domain),
              !primary.accepts(domain: host), related.contains(where: { $0.matches(host) }) else {
            return primary.missingFields(for: input)
        }
        guard var missing = primary.missingFields(for: input, checkingDomain: false) else { return nil }
        for exception in exceptions {
            if let fields = exception.missingFields(for: input) {
                if fields.isEmpty { return nil }
                missing.append(contentsOf: fields.filter { !missing.contains($0) })
            }
        }
        return missing
    }

    static func entries(_ rules: [VPNRouteRule]) throws -> [(VPNRouteRule, RoutingRuleMatcher)] {
        let enabled = try rules.filter(\.isEnabled).map { try $0.normalized() }
        return try enabled.enumerated().map { index, rule in
            (rule, try Self(rule, laterRules: enabled[(index + 1)...]))
        }
    }
}

enum RoutingRulePreview {
    enum TunnelCoverage { case captured, outside, needsIP }

    static func tunnelCoverage(settings: VPNTunnelSettings, ip: String?) -> TunnelCoverage {
        if settings.mode == .full && settings.excludedCIDRs.isEmpty { return .captured }
        guard let ip, !ip.contains("/"), let address = try? TunnelPrefix(ip) else { return .needsIP }
        func contains(_ cidr: String) -> Bool { (try? TunnelPrefix(cidr).contains(address)) == true }
        if settings.excludedCIDRs.contains(where: contains) { return .outside }
        return settings.mode == .full || settings.includedCIDRs.contains(where: contains) ? .captured : .outside
    }

    static func evaluate(rules: [VPNRouteRule], flow: RoutingRuleInput) -> RoutingRuleDecision {
        let enabled = rules.filter(\.isEnabled)
        #if FLOW_PORTABLE_POLICY
        if let result = PortablePolicy.preview(enabled, input: flow) { return result }
        #endif
        return nativePreview(enabled, flow: flow)
    }

    static func nativePreview(_ enabled: [VPNRouteRule], flow: RoutingRuleInput) -> RoutingRuleDecision {
        for (index, rule) in enabled.enumerated() {
            guard let conditions = try? RoutingRuleMatcher(rule, laterRules: enabled[(index + 1)...]) else {
                return .uncertain(rule, [tr("Условия правила")])
            }
            guard let missing = conditions.missingFields(for: flow) else { continue }
            if missing.isEmpty { return .matched(rule) }
            return .uncertain(rule, missing)
        }
        return .defaultRoute
    }

    enum Conflict: Equatable {
        case duplicate(Int), shadowed(Int), intersection(Int), missingServer
    }

    private struct ExplicitDomain {
        let position: Int
        let host: VPNServiceDomains.Member
        let conditions: RoutingRuleConditions
    }

    private struct DomainBranch {
        let host: VPNServiceDomains.Member?
        let exceptions: [ExplicitDomain]

        static func covers(_ broader: VPNServiceDomains.Member?, _ narrower: VPNServiceDomains.Member?) -> Bool {
            guard let broader else { return true }
            guard let narrower else { return false }
            return broader.matches(narrower.host) && (broader.includesSubdomains || !narrower.includesSubdomains)
        }
    }

    private struct ConflictPredicate {
        let conditions: RoutingRuleConditions
        let branches: [DomainBranch]

        init(_ conditions: RoutingRuleConditions, related: [VPNServiceDomains.Member], later: ArraySlice<ExplicitDomain?>) {
            self.conditions = conditions
            let primary = conditions.domain.map { VPNServiceDomains.Member(host: $0, includesSubdomains: !conditions.exact) }
            var branches = [DomainBranch(host: primary, exceptions: [])]
            for host in related {
                // Runtime exempts later explicit domain rules from earlier related-address matches.
                let exceptions = later.compactMap { $0 }.filter {
                    (DomainBranch.covers($0.host, host) || DomainBranch.covers(host, $0.host))
                        && $0.conditions.overlapsNonDomainConditions(with: conditions)
                }
                guard !exceptions.contains(where: {
                    DomainBranch.covers($0.host, host) && $0.conditions.coversNonDomainConditions(of: conditions)
                }) else { continue }
                branches.append(DomainBranch(host: host, exceptions: exceptions))
            }
            self.branches = branches
        }

        func covers(_ other: Self) -> Bool {
            guard conditions.coversNonDomainConditions(of: other.conditions) else { return false }
            return other.branches.allSatisfy { target in
                branches.contains { branch in
                    guard DomainBranch.covers(branch.host, target.host) else { return false }
                    return branch.exceptions.allSatisfy { exception in
                        target.exceptions.contains { $0.position == exception.position }
                            || !(DomainBranch.covers(exception.host, target.host) || DomainBranch.covers(target.host, exception.host))
                            || !exception.conditions.overlapsNonDomainConditions(with: other.conditions)
                    }
                }
            }
        }

        func overlaps(_ other: Self) -> Bool {
            guard conditions.overlapsNonDomainConditions(with: other.conditions) else { return false }
            return branches.contains { branch in
                other.branches.contains { target in
                    let commonHost: VPNServiceDomains.Member?
                    if DomainBranch.covers(branch.host, target.host) { commonHost = target.host }
                    else if DomainBranch.covers(target.host, branch.host) { commonHost = branch.host }
                    else { return false }
                    return !(branch.exceptions + target.exceptions).contains {
                        DomainBranch.covers($0.host, commonHost)
                            && $0.conditions.coversNonDomainIntersection(of: conditions, and: other.conditions)
                    }
                }
            }
        }
    }

    static func conflicts(rules: [VPNRouteRule], serverExists: (String) -> Bool) -> [UUID: [Conflict]] {
        var result: [UUID: [Conflict]] = [:]
        let conditions = rules.map { $0.isEnabled ? try? RoutingRuleConditions($0) : nil }
        let explicit: [ExplicitDomain?] = conditions.enumerated().map { position, scope in
            guard let scope, let host = scope.domain else { return nil }
            let member = VPNServiceDomains.Member(host: host, includesSubdomains: !scope.exact)
            return ExplicitDomain(position: position, host: member, conditions: scope)
        }
        let predicates = conditions.enumerated().map { position, scope in
            scope.map { ConflictPredicate($0, related: rules[position].relatedMembers, later: explicit[(position + 1)...]) }
        }
        for (index, rule) in rules.enumerated() where rule.isEnabled {
            if rule.action == .server, let id = rule.serverID, !serverExists(id) {
                result[rule.id, default: []].append(.missingServer)
            }
            guard let current = predicates[index] else { continue }
            for prior in 0..<index where rules[prior].isEnabled {
                guard let earlier = predicates[prior] else { continue }
                let sameDestination = rules[prior].action == rule.action && rules[prior].serverID == rule.serverID
                if earlier.covers(current) {
                    result[rule.id, default: []].append(sameDestination && current.covers(earlier) ? .duplicate(prior + 1) : .shadowed(prior + 1))
                    break
                }
                if !sameDestination && earlier.overlaps(current) {
                    result[rule.id, default: []].append(.intersection(prior + 1))
                }
            }
        }
        return result
    }
}
