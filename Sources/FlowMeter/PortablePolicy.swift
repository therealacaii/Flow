#if FLOW_PORTABLE_POLICY
import CFlowPolicy
import Foundation

/// Only normalized routing conditions enter the shared evaluator. Server
/// identities, credentials, dependency catalogs and the vault stay in Swift.
enum PortablePolicy {
    private struct Rule: Encodable {
        let domain: String?
        let exact: Bool
        let app, cidr, ports, network: String?
        let action: String
    }

    private struct Policy: Encodable {
        let rules: [Rule]
        let fallback = "proxy"
    }

    private struct Query: Encodable {
        let domain, app, ip: String?
        let port: Int?
        let network: String?
    }

    private struct Request: Encodable {
        let policy: Policy
        let query: Query
    }

    private struct Decision: Decodable {
        let kind: String
        let index: Int?
        let action: String?
        let missing: [String]
    }

    private static func label(_ name: String) -> String? {
        switch name {
        case "domain": tr("Домен")
        case "app": tr("Приложение")
        case "process": tr("Процесс приложения")
        case "ip": tr("IP-адрес")
        case "port": tr("Порт")
        case "network": "TCP/UDP"
        default: nil
        }
    }

    static func preview(_ rules: [VPNRouteRule], input: RoutingRuleInput) -> RoutingRuleDecision? {
        // The responsible application of a macOS helper and related domains
        // have additional semantics outside the portable v1 contract.
        guard input.executablePath == nil, input.responsiblePath == nil,
              rules.count <= VPNRouteRule.limit, !Task.isCancelled else { return nil }
        var conditions = [Rule]()
        for rule in rules {
            guard rule.isEnabled, let normalized = try? rule.normalized(),
                  normalized.relatedMembers.isEmpty, let fields = try? RoutingRuleConditions(normalized)
            else { return nil }
            // A symlink can change the suffix after resolution. Swift uses
            // the selected bundle's kind; v1 infers it from the resolved path.
            if let app = fields.app, app.lowercased().hasSuffix(".app") != fields.bundle { return nil }
            conditions.append(Rule(domain: fields.domain, exact: fields.exact,
                                   app: fields.app?.precomposedStringWithCanonicalMapping,
                                   cidr: fields.prefix?.description, ports: fields.port?.description,
                                   network: fields.network?.rawValue,
                                   action: normalized.action == .server ? "proxy" : normalized.action.rawValue))
        }
        let host = input.domain.flatMap(VPNDomainBatch.domain)
        let path = input.appPath.flatMap { $0.isEmpty ? nil : RoutingRuleConditions.physicalPath($0) }?
            .precomposedStringWithCanonicalMapping
        let ip = input.ip.flatMap { try? TunnelPrefix.address($0) }
        let query = Query(domain: host, app: path, ip: ip, port: input.port, network: input.network?.rawValue)
        let request = Request(policy: Policy(rules: conditions), query: query)
        guard let data = try? JSONEncoder().encode(request),
              data.count <= Int(FLOW_POLICY_MAX_INPUT), !Task.isCancelled else { return nil }
        var output = [UInt8](repeating: 0, count: Int(FLOW_POLICY_OUTPUT_CAPACITY))
        let length = data.withUnsafeBytes { bytes in
            output.withUnsafeMutableBufferPointer { result in
                flow_policy_preview_v1(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count,
                                       result.baseAddress, result.count)
            }
        }
        guard length > 0, length <= output.count, !Task.isCancelled,
              let decision = try? JSONDecoder().decode(Decision.self, from: Data(output.prefix(Int(length))))
        else { return nil }
        if decision.kind == "default", decision.index == nil, decision.action == "proxy",
           decision.missing.isEmpty { return .defaultRoute }
        guard let i = decision.index, rules.indices.contains(i) else { return nil }
        if decision.kind == "matched", decision.action == conditions[i].action, decision.missing.isEmpty {
            return .matched(rules[i])
        }
        let labels = decision.missing.compactMap(label)
        guard decision.kind == "uncertain", decision.action == nil,
              !labels.isEmpty, labels.count == decision.missing.count else { return nil }
        return .uncertain(rules[i], labels)
    }
}
#endif
