import Foundation
import Darwin

/// Only client endpoints with in-memory credentials enter the tunnel configuration.
enum VPNEndpointImport {
    typealias Object = [String: Any]
    static let kinds: Set<String> = ["wireguard", "openvpn-client", "openconnect"]

    static func parse(_ raw: Object, name: String?) throws -> VPNNode {
        var config = raw
        guard let kind = config["type"] as? String else { throw VPNImportError.malformed }
        config.removeValue(forKey: "tag")
        if let system = config.removeValue(forKey: "system") {
            guard isFalse(system) else { throw VPNImportError.unsupported }
        }
        let host: String
        let port: Int
        switch kind {
        case "wireguard":
            try keys(config, ["type", "private_key", "address", "peers", "mtu"])
            guard key(config["private_key"]), let addresses = strings(config["address"]),
                  !addresses.isEmpty, addresses.allSatisfy(cidr),
                  let peers = config["peers"] as? [Object], peers.count == 1, var peer = peers.first,
                  let address = peer["address"] as? String, let number = int(peer["port"], in: 1...65535),
                  key(peer["public_key"]), peer["pre_shared_key"] == nil || key(peer["pre_shared_key"]),
                  let allowed = strings(peer["allowed_ips"]), !allowed.isEmpty, allowed.allSatisfy(cidr)
            else { throw VPNImportError.malformed }
            try keys(peer, ["address", "port", "public_key", "pre_shared_key", "allowed_ips", "persistent_keepalive_interval", "reserved"])
            if let value = peer["persistent_keepalive_interval"], int(value, in: 0...65535) == nil { throw VPNImportError.malformed }
            if let value = peer["reserved"] {
                guard let bytes = value as? [Any], bytes.count == 3, bytes.allSatisfy({ int($0, in: 0...255) != nil }) else { throw VPNImportError.malformed }
            }
            host = try VPNOutboundParser.canonicalHost(address)
            port = number
            peer["address"] = host
            config["peers"] = [peer]
        case "openvpn-client":
            try keys(config, ["type", "server", "server_port", "network", "tls", "auth", "username", "password", "cipher", "data_ciphers", "data_ciphers_fallback", "mtu", "mss_fix", "renegotiate_interval", "explicit_exit_notify"])
            guard let address = config["server"] as? String,
                  let number = int(config["server_port"] ?? 1194, in: 1...65535),
                  var tls = config["tls"] as? Object,
                  tls["certificate"] != nil || tls["peer_fingerprint"] != nil,
                  ["udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"].contains(config["network"] as? String ?? "udp") else { throw VPNImportError.malformed }
            try keys(tls, ["server_name", "server_name_type", "certificate", "client_certificate", "client_key", "peer_fingerprint", "remote_certificate_tls", "version_min", "version_max", "control_wrap"])
            if let wrap = tls["control_wrap"] {
                guard let obj = wrap as? Object, ["tls_auth", "tls_crypt", "tls_crypt_v2"].contains(obj["type"] as? String ?? ""),
                      strings(obj["key"]) != nil else { throw VPNImportError.malformed }
                try keys(obj, ["type", "key", "direction"])
            }
            for field in ["certificate", "client_certificate", "client_key", "peer_fingerprint"] where tls[field] != nil {
                guard let items = strings(tls[field]), !items.isEmpty else { throw VPNImportError.malformed }
                if field != "peer_fingerprint", !items.joined(separator: "\n").contains("-----BEGIN ") { throw VPNImportError.malformed }
            }
            if let pins = strings(tls["peer_fingerprint"]) {
                tls["peer_fingerprint"] = try pins.map { pin in
                    let hex = pin.replacingOccurrences(of: ":", with: "").lowercased()
                    guard hex.utf8.count == 64, hex.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw VPNImportError.malformed }
                    return hex
                }
            }
            config["tls"] = tls
            host = try VPNOutboundParser.canonicalHost(address)
            port = number
            config["server"] = host
            config["server_port"] = port
        case "openconnect":
            try keys(config, ["type", "server", "flavor", "username", "password", "cookie", "auth_group", "mtu", "tls"])
            guard let address = config["server"] as? String,
                  let url = URLComponents(string: address.contains("://") ? address : "https://" + address),
                  let destination = url.url, VPNImport.acceptsSubscriptionURL(destination), url.query == nil, url.fragment == nil,
                  let server = url.encodedHost,
                  ["anyconnect", "gp", "fortinet", "f5", "pulse", "nc"].contains(config["flavor"] as? String ?? "anyconnect")
            else { throw VPNImportError.malformed }
            if let tls = config["tls"] {
                guard let obj = tls as? Object else { throw VPNImportError.malformed }
                try keys(obj, ["server_name", "peer_fingerprint", "certificate_authority", "client_certificate", "client_key"])
            }
            host = try VPNOutboundParser.canonicalHost(server)
            port = url.port ?? 443
        default: throw VPNImportError.unsupported
        }
        if let mtu = config["mtu"], int(mtu, in: 576...9000) == nil { throw VPNImportError.malformed }
        let node = try VPNImport.node(name: name, outbound: config, address: (host, port))
        guard node.outboundJSON.count <= 256 * 1024 else { throw VPNImportError.tooLarge }
        return node
    }

    static func placeEndpoints(in config: inout Object) {
        guard let outbounds = config["outbounds"] as? [Object] else { return }
        let endpoints = outbounds.filter { kinds.contains($0["type"] as? String ?? "") }
        if !endpoints.isEmpty {
            config["endpoints"] = (config["endpoints"] as? [Object] ?? []) + endpoints
            config["outbounds"] = outbounds.filter { !kinds.contains($0["type"] as? String ?? "") }
        }
    }

    static func approved(_ node: VPNNode) throws -> Object {
        guard node.outboundJSON.count <= 256 * 1024,
              let obj = try JSONSerialization.jsonObject(with: node.outboundJSON) as? Object else { throw VPNImportError.malformed }
        let clean = try parse(obj, name: nil)
        guard clean.kind == node.kind, clean.host == node.host, clean.port == node.port,
              var out = try JSONSerialization.jsonObject(with: clean.outboundJSON) as? Object else { throw VPNImportError.malformed }
        out["tag"] = "selected"
        return out
    }

    static func keys(_ obj: Object, _ allowed: Set<String>) throws {
        guard Set(obj.keys).isSubset(of: allowed) else { throw VPNImportError.unsupported }
    }

    private static func isFalse(_ value: Any) -> Bool {
        guard let n = value as? NSNumber else { return false }
        return CFGetTypeID(n) == CFBooleanGetTypeID() && !n.boolValue
    }

    static func int(_ value: Any?, in range: ClosedRange<Int>) -> Int? {
        guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(),
              let i = Int(n.stringValue), range.contains(i) else { return nil }
        return i
    }

    private static func key(_ value: Any?) -> Bool {
        guard let string = value as? String, let data = Data(base64Encoded: string) else { return false }
        return data.count == 32 && data.contains(where: { $0 != 0 })
    }

    private static func strings(_ value: Any?) -> [String]? {
        if let s = value as? String { return [s] }
        return value as? [String]
    }

    private static func cidr(_ input: String) -> Bool {
        let parts = input.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let bits = Int(parts[1]) else { return false }
        var storage = in6_addr()
        let family = parts[0].contains(":") ? AF_INET6 : AF_INET
        return (0...(family == AF_INET6 ? 128 : 32)).contains(bits) && inet_pton(family, String(parts[0]), &storage) == 1
    }
}
