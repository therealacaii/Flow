#if FLOW_PORTABLE_POLICY
import CFlowPolicy
import Darwin
import Foundation

/// File-only v1 contract. Nothing here opens the profile vault, sends a
/// request or changes a live route. Local identities are bound after preview.
struct PortableRoutes: Identifiable, Codable, Sendable {
    let id = UUID()
    let format: String
    let version: Int
    let fallback: String
    let rules: [Row]

    private enum CodingKeys: String, CodingKey { case format, version, fallback, rules }

    struct Row: Identifiable, Codable, Sendable {
        let id, action: String
        let domain: String?
        let exact: Bool?
        let app, cidr, ports, network, server, launch_group: String?

        var summary: String {
            var parts: [String] = []
            if let domain { parts.append(exact == true ? tr("Только \(domain)") : tr("\(domain) и его поддомены")) }
            if let app { parts.append(app) }
            if let launch_group { parts.append(launch_group) }
            if let cidr { parts.append(cidr) }
            if let ports { parts.append(tr("порт \(ports)")) }
            if let network { parts.append(network.uppercased()) }
            return parts.joined(separator: " · ")
        }
    }

    private static let invalid = VPNIssue("Проверьте файл правил. Нужен JSON Flow версии 1 размером до 256 КиБ.")
    private static let unbound = VPNIssue("Выберите местное приложение и сервер для каждой привязки в файле.")

    private func references(_ key: KeyPath<Row, String?>) -> [String] {
        var seen = Set<String>()
        return rules.compactMap { $0[keyPath: key] }.filter { seen.insert($0).inserted }
    }

    var apps: [String] { references(\.app) }
    var servers: [String] { references(\.server) }

    static func scopeIssue(_ settings: VPNTunnelSettings, localProxy: Bool = false) -> String? {
        // A fresh proxy has no tunnel ranges. Never treat a configured split
        // tunnel or an explicit bypass as an empty proxy configuration.
        if localProxy && settings == VPNTunnelSettings() { return nil }
        guard settings.mode == .full, settings.excludedCIDRs.isEmpty, !settings.defaultDirect else {
            return tr("Файл не передаёт границы туннеля. Для переноса нужен полный туннель без исключений с основным сервером по умолчанию.")
        }
        return nil
    }

    var incompatibility: String? {
        if fallback != "proxy" {
            return tr("На Mac для переноса правил нужен прокси как маршрут по умолчанию. Проверьте исходный список.")
        }
        if rules.contains(where: { $0.launch_group != nil }) {
            return tr("Файл содержит группы запуска Linux. На Mac нельзя применить такое условие.")
        }
        if rules.contains(where: { $0.domain == nil && $0.app == nil && $0.cidr == nil }) {
            return tr("На Mac у каждого правила должен быть домен, приложение или IP-сеть.")
        }
        return nil
    }

    static func read(from url: URL) throws -> Self {
        guard url.isFileURL, !Task.isCancelled else { throw invalid }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { throw invalid }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        let maximum = Int(FLOW_ROUTES_MAX_INPUT)
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_size > 0, info.st_size <= maximum,
              let data = try? handle.read(upToCount: maximum + 1), data.count == info.st_size else { throw invalid }
        return try parse(data)
    }

    static func parse(_ data: Data) throws -> Self {
        // The shared decoder rejects duplicate keys, unknown fields, invalid
        // references and oversized documents before Foundation sees them.
        guard !data.isEmpty, data.count <= Int(FLOW_ROUTES_MAX_INPUT), !Task.isCancelled,
              data.withUnsafeBytes({ bytes in
                  flow_routes_validate_v1(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
              }) == 0,
              let doc = try? JSONDecoder().decode(Self.self, from: data),
              doc.format == "flow-routes", doc.version == 1, !Task.isCancelled else { throw invalid }
        return doc
    }

    static func export(_ rules: [VPNRouteRule], settings: VPNTunnelSettings = .init(mode: .full),
                       localProxy: Bool = false) throws -> Data {
        if Self.scopeIssue(settings, localProxy: localProxy) != nil {
            throw VPNIssue("Файл не передаёт границы туннеля. Для переноса нужен полный туннель без исключений с основным сервером по умолчанию.")
        }
        guard (1...VPNRouteRule.limit).contains(rules.count) else { throw invalid }
        var apps: [String: String] = [:], servers: [String: String] = [:]
        func reference(_ key: String?, _ prefix: String, in map: inout [String: String]) -> String? {
            guard let key else { return nil }
            if let existing = map[key] { return existing }
            let value = "\(prefix)-\(map.count + 1)"
            map[key] = value
            return value
        }
        let rows = try rules.enumerated().map { i, source -> Row in
            let rule = try source.normalized()
            guard rule.isEnabled, rule.relatedMembers.isEmpty else {
                throw VPNIssue("Файл версии 1 не поддерживает выключенные правила и связанные адреса. Исходный список сохранён.")
            }
            let fields = try RoutingRuleConditions(rule)
            return Row(id: "rule-\(i + 1)", action: rule.action == .server ? "proxy" : rule.action.rawValue,
                       domain: fields.domain, exact: fields.exact,
                       app: reference(rule.routingApp, "app", in: &apps),
                       cidr: fields.prefix?.description, ports: fields.port?.description,
                       network: fields.network?.rawValue,
                       server: reference(rule.serverID, "server", in: &servers), launch_group: nil)
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(Self(format: "flow-routes", version: 1, fallback: "proxy", rules: rows))
        _ = try parse(data)
        return data
    }

    func resolve(apps: [String: String], servers: [String: String]) throws -> [VPNRouteRule] {
        guard incompatibility == nil, !Task.isCancelled else { throw Self.invalid }
        guard Set(apps.keys) == Set(self.apps), Set(servers.keys) == Set(self.servers),
              apps.values.allSatisfy({ $0.hasPrefix("/") && !$0.hasSuffix("/") }),
              servers.values.allSatisfy({ !$0.isEmpty && $0 != HappRelay.nodeID && $0 != "local.potok.happ-relay" })
        else { throw Self.unbound }
        return try rules.map { row in
            let app = row.app.flatMap { apps[$0] }
            let server = row.server.flatMap { servers[$0] }
            let action: VPNRouteAction
            switch row.action {
            case "proxy": action = .server
            case "direct": action = .direct
            case "block": action = .block
            default: throw Self.invalid
            }
            let field: VPNRouteField = row.domain != nil ? .domainSuffix : app != nil ? .processPath : .ipCIDR
            guard let value = row.domain ?? app ?? row.cidr else { throw Self.invalid }
            let rule = try VPNRouteRule(field: field, value: value, action: action, serverID: server,
                                    domainIsExact: row.exact, appPath: field == .processPath ? nil : app,
                                    cidr: field == .ipCIDR ? nil : row.cidr, ports: row.ports,
                                    network: row.network.flatMap(RoutingNetwork.init(rawValue:)),
                                    includeServiceDomains: false).normalized()
            guard rule.network?.rawValue == row.network, rule.routingApp == app,
                  rule.serverID == server, (rule.domainIsExact == true) == (row.exact == true),
                  rule.routingCIDR == row.cidr, rule.routingDomain == row.domain?.lowercased(),
                  (rule.ports != nil) == (row.ports != nil) else { throw Self.invalid }
            return rule
        }
    }

    struct Destination: Equatable {
        let id: String
        let name: String
        let group: VPNServerGroup?
        let nodes: [VPNNode]

        static func == (lhs: Self, rhs: Self) -> Bool {
            guard lhs.id == rhs.id, lhs.nodes == rhs.nodes else { return false }
            if let group = lhs.group, let other = rhs.group { return group.routesLike(other) }
            return lhs.group == nil && rhs.group == nil
        }

        static func catalog(nodes: [VPNNode], groups: [VPNServerGroup], label: (String) -> String?) -> [String: Self] {
            // Match VPNModel.ruleTargets(in:) when multiple profiles share an ID.
            let byID = Dictionary(nodes.filter { !$0.usesHapp }.map { ($0.id, $0) },
                                  uniquingKeysWith: { _, last in last })
            var choices = byID.mapValues { node in
                Self(id: node.id, name: label(node.id) ?? tr("Сервер"), group: nil, nodes: [node])
            }
            for group in groups {
                let members = group.members.compactMap { byID[$0] }
                guard !members.isEmpty, members.count == group.members.count else { continue }
                choices[group.id] = Self(id: group.id, name: group.name, group: group, nodes: members)
            }
            return choices
        }
    }

    struct Scope: Equatable {
        let settings: VPNTunnelSettings
        let localProxy: Bool
        let selected: VPNNode?
        var automatic = false
        var tunnel: VPNNode?
        var proxy: VPNNode?
        var activeTunnelSettings: VPNTunnelSettings?
        var selectedProxy = false

        var issue: String? { PortableRoutes.scopeIssue(settings, localProxy: localProxy) }
    }

    static func availableApp(_ path: String) -> Bool {
        guard path.hasPrefix("/"), !path.utf8.contains(0) else { return false }
        let executable: String
        if path.lowercased().hasSuffix(".app") {
            guard let url = Bundle(path: path)?.executableURL else { return false }
            executable = url.path
        } else {
            executable = path
        }
        var directory: ObjCBool = false
        return FileManager.default.fileExists(atPath: executable, isDirectory: &directory)
            && !directory.boolValue && FileManager.default.isExecutableFile(atPath: executable)
    }

    /// Ephemeral, scoped to this editor. Never retain the whole profile catalog.
    struct ImportCheck {
        private let scope: Scope
        private struct Binding {
            let serverID: String?
            let app: String?
            let physicalPath: String?
        }
        private let imported: [UUID: Binding]
        private let destinations: [String: Destination]

        init(scope: Scope, rules: [VPNRouteRule], selections: [String: Destination]) {
            self.scope = scope
            imported = Dictionary(uniqueKeysWithValues: rules.map { rule in
                (rule.id, Binding(serverID: rule.serverID, app: rule.routingApp,
                                  physicalPath: rule.routingApp.map(RoutingRuleConditions.physicalPath)))
            })
            let ids = Set(rules.compactMap(\.serverID))
            destinations = Dictionary(selections.values.filter { ids.contains($0.id) }.map { ($0.id, $0) },
                                      uniquingKeysWith: { first, _ in first })
        }

        func issue(for rules: [VPNRouteRule], scope current: Scope, catalog: @autoclosure () -> [String: Destination]) -> String? {
            let choices = destinations.isEmpty ? [:] : catalog()
            for rule in rules {
                guard let original = imported[rule.id] else { continue }
                // The fallback still uses the main server even for block/direct rows.
                guard current == scope, current.issue == nil else {
                    return tr("Режим подключения или основной сервер изменился. Черновик остался в редакторе. Выберите «Перенос правил» → «Импортировать правила из JSON…».")
                }
                if rule.action == .server, let id = rule.serverID, id == original.serverID,
                   destinations[id] == nil || destinations[id] != choices[id] {
                    return tr("Сервер или группа изменились. Черновик остался в редакторе. Выберите «Перенос правил» → «Импортировать правила из JSON…».")
                }
                if let path = rule.routingApp, path == original.app,
                   !PortableRoutes.availableApp(path) || RoutingRuleConditions.physicalPath(path) != original.physicalPath {
                    return tr("Приложение или процесс недоступны. Выберите их заново в черновике или повторите импорт через «Перенос правил».")
                }
            }
            return nil
        }
    }
}
#endif
