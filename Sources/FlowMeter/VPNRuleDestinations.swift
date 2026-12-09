import Foundation

/// A removed subscription entry makes only its own matches reject traffic.
enum VPNRuleDestinations {
    typealias Object = [String: Any]
    static func tag(_ id: String) -> String { "flow-rule-" + id }

    static func action(_ rule: VPNRouteRule, main: VPNNode?, targets: [String: VPNNode], groups: [VPNServerGroup] = []) -> Object {
        switch rule.action {
        case .direct: return ["action": "route", "outbound": "direct"]
        case .block: return ["action": "reject"]
        case .server:
            guard let id = rule.serverID else { return ["action": "route", "outbound": "selected"] }
            guard targets[id] != nil || groups.contains(where: { $0.id == id }) else { return ["action": "reject"] }
            return ["action": "route", "outbound": id == main?.id ? "selected" : tag(id)]
        }
    }

    static func validateTunnelTarget(_ node: VPNNode) throws {
        try VPNTunnelConfig.checkEndpoint(node.host)
        if node.usesXray {
            // Validate the same outbound fields without allocating sockets or keys.
            let placeholder = ScopedVPNRelay(port: 1, key: "")
            _ = try XrayBridge.configuration(node: node, downlink: placeholder, uplink: placeholder)
        } else {
            _ = try VPNTunnelConfig.approvedOutbound(node)
        }
    }

    static func attach(_ targets: [String: VPNNode], main: VPNNode?, bridges: [String: XrayBridge],
                       config: inout Object, resolver: String, tunnel: Bool, groups: [VPNServerGroup] = [],
                       allowGroupFallback: Bool = true) throws {
        guard !targets.isEmpty || !groups.isEmpty else { return }
        var outs = config["outbounds"] as? [Object] ?? []
        var ins = config["inbounds"] as? [Object] ?? []
        var route = config["route"] as? Object ?? [:]
        var rules = route["rules"] as? [Object] ?? []
        for (id, node) in targets.sorted(by: { $0.key < $1.key }) where id != main?.id {
            if tunnel { try VPNTunnelConfig.checkEndpoint(node.host) }
            let name = tag(id)
            var out: Object
            if let bridge = bridges[id] {
                out = bridge.selected
                var inbound = bridge.singBoxInbound
                inbound["tag"] = name + "-uplink"
                ins.append(inbound)
                var outer = bridge.outerOutbound(resolver: resolver)
                outer["tag"] = name + "-outer"
                outs.append(outer)
                var match = bridge.outerRule(for: node)
                match["inbound"] = [name + "-uplink"]
                match["outbound"] = name + "-outer"
                rules.insert(match, at: 0)
            } else {
                out = try VPNTunnelConfig.approvedOutbound(node)
                out["domain_resolver"] = resolver
            }
            out["tag"] = name
            outs.append(out)
        }
        if !groups.isEmpty {
            outs.append(["type": "block", "tag": "flow-pause"])
            for group in groups {
                let checked = try group.validated()
                let members = checked.members.compactMap { id -> String? in
                    guard targets[id] != nil else { return nil }
                    return id == main?.id ? "selected" : tag(id)
                }
                // A local Shadowsocks relay can carry both transports even when its
                // upstream (HTTP, SSH or SOCKS4, for example) only accepts TCP.
                let supported = Dictionary(uniqueKeysWithValues: outs.compactMap { item -> (String, [String])? in
                    guard let tag = item["tag"] as? String, members.contains(tag) else { return nil }
                    switch item["type"] as? String {
                    case "http", "ssh": return (tag, ["tcp"])
                    case "socks" where ["4", "4a"].contains(item["version"] as? String ?? ""): return (tag, ["tcp"])
                    case "snell", "hysteria", "hysteria2", "vless", "vmess", "trojan", "shadowsocks", "tuic":
                        if let value = item["network"] as? String { return (tag, [value]) }
                        if let values = item["network"] as? [String] { return (tag, values) }
                        return nil
                    default: return nil
                    }
                })
                outs.append(["type": "flow-group", "tag": tag(checked.id), "members": members,
                             "networks": supported, "mode": checked.mode.rawValue,
                             "direct_if_down": allowGroupFallback && checked.directIfDown])
            }
        }
        route["rules"] = rules
        config["route"] = route
        config["outbounds"] = outs
        config["inbounds"] = ins
    }
}
