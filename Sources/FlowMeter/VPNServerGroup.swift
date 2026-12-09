import Foundation

struct VPNServerGroup: Identifiable, Codable, Equatable, Sendable {
    enum Mode: String, Codable, CaseIterable { case ordered, fastest }
    var id = "group-" + UUID().uuidString.lowercased()
    var name = ""
    var members: [String] = []
    var mode: Mode = .ordered
    var directIfDown = false

    func routesLike(_ other: Self) -> Bool {
        id == other.id && members == other.members && mode == other.mode && directIfDown == other.directIfDown
    }

    func validated() throws -> Self {
        var result = self
        result.name = vpnDisplayName(name, fallback: "")
        guard !result.name.isEmpty, result.name.count <= 100 else {
            throw VPNIssue("Введите название группы до 100 символов.")
        }
        guard !members.isEmpty, members.count <= 32, Set(members).count == members.count else {
            throw VPNIssue("Выберите от одного до 32 разных серверов.")
        }
        return result
    }
}

extension Dictionary where Key == String, Value == VPNNode {
    func hasSameRouteTargets(as other: Self) -> Bool {
        count == other.count && allSatisfy { id, node in
            guard let next = other[id] else { return false }
            return node.kind == next.kind && node.host == next.host && node.port == next.port &&
                node.outboundJSON == next.outboundJSON && node.transport == next.transport
        }
    }
}
