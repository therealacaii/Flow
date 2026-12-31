import Foundation
import Testing
@testable import FlowMeter
#if FLOW_PORTABLE_POLICY
import CFlowPolicy
#endif

struct PortablePolicyTests {
    private struct Contract: Decodable {
        let vectors: [Vector]
        let matrix: Matrix

        static func load() throws -> Self {
            let root = URL(fileURLWithPath: #filePath)
                .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            let data = try Data(contentsOf: root.appendingPathComponent("contracts/policy/v1.json"))
            return try JSONDecoder().decode(Self.self, from: data)
        }
    }

    private enum Action: String, Decodable {
        case proxy, block, direct

        var route: VPNRouteAction {
            switch self {
            case .proxy: .server
            case .block: .block
            case .direct: .direct
            }
        }
    }

    private struct Rule: Decodable {
        let domain, app, cidr, ports: String?
        let exact: Bool?
        let network: RoutingNetwork?
        let action: Action

        func route() throws -> VPNRouteRule {
            let field: VPNRouteField = domain != nil ? .domainSuffix : app != nil ? .processPath : .ipCIDR
            let value = try #require(domain ?? app ?? cidr)
            return VPNRouteRule(field: field, value: value, action: action.route,
                                domainIsExact: exact, appPath: field == .processPath ? nil : app,
                                cidr: field == .ipCIDR ? nil : cidr, ports: ports, network: network,
                                includeServiceDomains: false)
        }
    }

    private struct Policy: Decodable {
        let rules: [Rule]
        let fallback: Action
    }

    private struct Query: Decodable {
        let domain, app, ip: String?
        let port: Int?
        let network: RoutingNetwork?

        var flow: RoutingRuleInput {
            .init(domain: domain, appPath: app, ip: ip, port: port, network: network)
        }
    }

    private struct Decision: Decodable, Equatable {
        let kind: String
        let index: Int?
        let action: Action?
        let missing: [String]
    }

    private struct Vector: Decodable {
        let policy: Policy
        let query: Query
        let expected: Decision
    }

    private struct Matrix: Decodable {
        let policy: Policy
        let domain, app, ip: [String?]
        let port: [Int?]
        let network: [RoutingNetwork?]
        let firstMismatch: [Int]
    }

    private func preview(_ rules: [VPNRouteRule], _ fallback: Action, _ flow: RoutingRuleInput) -> Decision {
        let native = RoutingRulePreview.nativePreview(rules, flow: flow)
        #if FLOW_PORTABLE_POLICY
        let portable = PortablePolicy.preview(rules, input: flow)
        #expect(portable == native)
        #endif
        switch native {
        case .defaultRoute:
            return Decision(kind: "default", index: nil, action: fallback, missing: [])
        case .matched(let rule):
            let action: Action = switch rule.action {
            case .server: .proxy
            case .block: .block
            case .direct: .direct
            }
            return Decision(kind: "matched", index: rules.firstIndex(of: rule), action: action, missing: [])
        case .uncertain(let rule, let fields):
            let labels = [
                tr("Домен"): "domain", tr("Приложение"): "app", tr("Процесс приложения"): "process",
                tr("IP-адрес"): "ip", tr("Порт"): "port", "TCP/UDP": "network"
            ]
            return Decision(kind: "uncertain", index: rules.firstIndex(of: rule), action: nil,
                            missing: fields.map { labels[$0] ?? "unknown" })
        }
    }

    @Test func sharedDecisions() throws {
        let contract = try Contract.load()
        for (i, vector) in contract.vectors.enumerated() {
            let rules = try vector.policy.rules.map { try $0.route() }
            let result = preview(rules, vector.policy.fallback, vector.query.flow)
            #expect(result == vector.expected, "Vector \(i)")
        }
    }

    #if FLOW_PORTABLE_POLICY
    @Test func rawContractChecksEveryFallbackAcrossTheABI() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let file = try Data(contentsOf: root.appendingPathComponent("contracts/policy/v1.json"))
        let body = try #require(JSONSerialization.jsonObject(with: file) as? [String: Any])
        let vectors = try #require(body["vectors"] as? [[String: Any]])
        let expected = try Contract.load().vectors
        for (i, vector) in vectors.enumerated() {
            let data = try JSONSerialization.data(withJSONObject: vector.filter { $0.key != "expected" })
            var bytes = [UInt8](repeating: 0, count: Int(FLOW_POLICY_OUTPUT_CAPACITY))
            let count = data.withUnsafeBytes { input in
                bytes.withUnsafeMutableBufferPointer { output in
                    flow_policy_preview_v1(input.bindMemory(to: UInt8.self).baseAddress, input.count,
                                           output.baseAddress, output.count)
                }
            }
            try #require(count > 0 && count <= bytes.count)
            let value = try JSONDecoder().decode(Decision.self, from: Data(bytes.prefix(Int(count))))
            #expect(value == expected[i].expected)
        }
    }

    @Test func nativeBundleKindAndEquivalentUnicodePaths() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let destination = root.appending(path: "Actual")
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let alias = root.appending(path: "Alias.app")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: destination)
        let rule = VPNRouteRule(field: .processPath, value: alias.path, action: .block)
        let helper = RoutingRuleInput(appPath: destination.appending(path: "Helper").path)
        #expect(PortablePolicy.preview([rule], input: helper) == nil)
        #expect(RoutingRulePreview.evaluate(rules: [rule], flow: helper) == .matched(rule))
        let app = "/Applications/Café.app"
        let composed = VPNRouteRule(field: .processPath, value: app, action: .block)
        let decomposed = RoutingRuleInput(appPath: app.decomposedStringWithCanonicalMapping + "/Contents/Helper")
        #expect(PortablePolicy.preview([composed], input: decomposed) == .matched(composed))
        #expect(RoutingRulePreview.nativePreview([composed], flow: decomposed) == .matched(composed))
    }

    @Test func orderedPolicyAtCapacityDoesNotExposeServers() throws {
        var rules = (0..<VPNRouteRule.limit).map {
            VPNRouteRule(field: .domainSuffix, value: "site\($0).example", action: .server,
                         serverID: "private-profile-\($0)", includeServiceDomains: false)
        }
        let last = RoutingRuleInput(domain: "site255.example")
        #expect(PortablePolicy.preview(rules, input: last) == .matched(rules[255]))
        rules[17].value = rules[255].value
        rules[17].action = .block
        #expect(PortablePolicy.preview(rules, input: last) == .matched(rules[17]))
        let observed = RoutingRuleInput(domain: "site255.example", responsiblePath: "/Apps/Browser.app")
        #expect(PortablePolicy.preview(rules, input: observed) == nil)
        #expect(RoutingRulePreview.evaluate(rules: rules, flow: observed) == .matched(rules[17]))
    }
    #endif

    @Test func partialMetadataMatrix() throws {
        let m = try Contract.load().matrix
        let rules = try m.policy.rules.map { try $0.route() }
        let fields = ["domain", "app", "ip", "port", "network"]
        let sizes = [m.domain.count, m.app.count, m.ip.count, m.port.count, m.network.count]
        try #require(sizes.reduce(1, *) == 1152)
        try #require(m.firstMismatch.count == fields.count)
        for row in 0..<1152 {
            var n = row
            let indices = sizes.map { size in
                defer { n /= size }
                return n % size
            }
            let flow = RoutingRuleInput(domain: m.domain[indices[0]], appPath: m.app[indices[1]],
                                        ip: m.ip[indices[2]], port: m.port[indices[3]], network: m.network[indices[4]])
            let mismatch = fields.indices.contains { indices[$0] >= m.firstMismatch[$0] }
            let missing = fields.indices.filter { indices[$0] == 0 }.map { fields[$0] }
            let expected: Decision
            if mismatch {
                expected = Decision(kind: "default", index: nil, action: .proxy, missing: [])
            } else if missing.isEmpty {
                expected = Decision(kind: "matched", index: 0, action: .block, missing: [])
            } else {
                expected = Decision(kind: "uncertain", index: 0, action: nil, missing: missing)
            }
            let result = preview(rules, m.policy.fallback, flow)
            #expect(result == expected, "Matrix \(indices)")
        }
    }
}
