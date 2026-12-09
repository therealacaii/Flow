import Foundation

enum VPNAdditionalOutbound {
    static func approved(_ node: VPNNode) throws -> [String: Any] {
        guard node.outboundJSON.count <= 65_536,
              var obj = try JSONSerialization.jsonObject(with: node.outboundJSON) as? [String: Any],
              obj["type"] as? String == node.kind, obj["server"] as? String == node.host,
              try VPNOutboundParser.canonicalHost(node.host) == node.host,
              VPNEndpointImport.int(obj["server_port"], in: 1...65535) == node.port else { throw VPNImportError.malformed }
        let base: Set<String> = ["type", "server", "server_port"]
        switch node.kind {
        case "snell":
            try VPNEndpointImport.keys(obj, base.union(["version", "psk", "userkey", "obfs_mode", "obfs_host", "reuse", "mode", "network"]))
            guard let psk = obj["psk"] as? String, !psk.isEmpty else { throw VPNImportError.malformed }
        case "ssh":
            try VPNEndpointImport.keys(obj, base.union(["user", "password", "host_key"]))
            guard let user = obj["user"] as? String, !user.isEmpty, let password = obj["password"] as? String, !password.isEmpty,
                  let keys = (obj["host_key"] as? [String]) ?? (obj["host_key"] as? String).map({ [$0] }),
                  !keys.isEmpty, keys.allSatisfy({ !$0.isEmpty }) else { throw VPNImportError.malformed }
        case "hysteria":
            try VPNEndpointImport.keys(obj, base.union(["up_mbps", "down_mbps", "auth_str", "auth", "obfs", "tls", "network"]))
            guard VPNEndpointImport.int(obj["up_mbps"], in: 1...1_000_000) != nil,
                  VPNEndpointImport.int(obj["down_mbps"], in: 1...1_000_000) != nil,
                  let tls = obj["tls"] as? [String: Any], tls["enabled"] as? Bool == true else { throw VPNImportError.malformed }
            try VPNEndpointImport.keys(tls, ["enabled", "insecure", "server_name", "alpn"])
        default: throw VPNImportError.unsupported
        }
        obj["tag"] = "selected"
        return obj
    }
}
