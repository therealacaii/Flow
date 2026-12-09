import Foundation

struct VPNDomainBatch {
    let rules: [VPNRouteRule]
    let added: Int
    let duplicates: Int
    let invalid: Int
    let pages: [UUID: URL]

    // Only the normalized HTTPS origin and path may be stored for a repeat lookup.
    static func page(for input: String) -> URL? {
        let entry = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let host = domain(entry) else { return nil }
        var target = URLComponents()
        target.scheme = "https"
        target.host = host
        if let source = URLComponents(string: entry), source.host != nil {
            guard source.port == nil || source.port == 443 else { return nil }
            target.percentEncodedPath = source.percentEncodedPath
        }
        return target.url
    }

    static func domain(_ entry: String) -> String? {
        if let url = URLComponents(string: entry), let scheme = url.scheme?.lowercased(),
           scheme == "http" || scheme == "https" {
            guard let host = url.host, url.user == nil, url.password == nil else { return nil }
            return suffix(host)
        }
        return suffix(entry)
    }

    private static func suffix(_ text: String) -> String? {
        let domain = text.hasPrefix("*.") ? String(text.dropFirst(2)) : text
        guard !domain.contains("*"), !text.hasPrefix("*.") || domain.contains(".") else { return nil }
        return RouteProbe.domain(domain)
    }

    static func adding(_ rule: VPNRouteRule, to existing: [VPNRouteRule]) -> [VPNRouteRule] {
        guard let rule = try? rule.normalized() else { return existing }
        var condition = rule
        condition.action = .server
        condition.serverID = nil
        guard !existing.contains(where: { item in
            var candidate = item
            candidate.action = .server
            candidate.serverID = nil
            candidate.includeServiceDomains = condition.includeServiceDomains
            candidate.additionalHosts = condition.additionalHosts
            candidate.discoveredHosts = condition.discoveredHosts
            return candidate.hasSameRouting(as: condition)
        }) else { return existing }
        return existing + [stamped(rule, at: .now)]
    }

    private static func stamped(_ input: VPNRouteRule, at date: Date) -> VPNRouteRule {
        var rule = input
        if rule.createdAt == nil { rule.createdAt = date }
        if rule.isPlainDomainSuffix, !VPNServiceDomains.automaticDependencies(for: rule.value).isEmpty {
            if rule.includeServiceDomains == nil { rule.includeServiceDomains = true }
        }
        return rule
    }

    init(_ text: String, appendingTo existing: [VPNRouteRule]) {
        var seen = Set(existing.compactMap { rule -> String? in
            guard rule.isEnabled, rule.field == .domainSuffix, rule.domainIsExact != true, rule.routingApp == nil,
                  rule.routingCIDR == nil, rule.ports == nil, rule.network == nil else { return nil }
            return Self.domain(rule.value)
        })
        var incoming: [VPNRouteRule] = []
        var pages = [UUID: URL]()
        var duplicates = 0
        var invalid = 0
        let date = Date.now
        for word in text.split(whereSeparator: \.isWhitespace) {
            // Commas and semicolons inside URLs can be part of an address or query.
            let entries = word.contains("://") ? [word] : word.split { $0 == "," || $0 == ";" }
            for entry in entries {
                guard let domain = Self.domain(String(entry)) else { invalid += 1; continue }
                guard seen.insert(domain).inserted else { duplicates += 1; continue }
                let page = Self.page(for: String(entry))
                let rule = Self.stamped(.init(field: .domainSuffix, value: domain, action: .server,
                                              lookupPage: page.flatMap { $0.path.count > 1 ? $0 : nil }), at: date)
                incoming.append(rule)
                pages[rule.id] = page
            }
        }
        self.rules = existing + incoming
        self.added = incoming.count
        self.duplicates = duplicates
        self.invalid = invalid
        self.pages = pages
    }
}
