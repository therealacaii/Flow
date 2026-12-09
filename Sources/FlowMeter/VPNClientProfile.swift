import Foundation

enum VPNClientProfile {
    typealias Object = [String: Any]

    static func wireguard(_ lines: [String]) throws -> VPNNode {
        var section = ""
        var interface: Object = ["type": "wireguard"]
        var peer: Object = [:]
        var sections = Set<String>()
        for line in lines {
            let item = String(line.prefix { $0 != "#" }).trimmingCharacters(in: .whitespaces)
            if item.isEmpty { continue }
            if item.hasPrefix("[") {
                section = item.lowercased()
                guard ["[interface]", "[peer]"].contains(section), sections.insert(section).inserted else { throw VPNImportError.unsupported }
                continue
            }
            let parts = item.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2, !parts[1].isEmpty else { throw VPNImportError.malformed }
            let value = parts[1]
            switch (section, parts[0].lowercased()) {
            case ("[interface]", "privatekey"): interface["private_key"] = value
            case ("[interface]", "address"): interface["address"] = (interface["address"] as? [String] ?? []) + list(value)
            case ("[interface]", "mtu"): interface["mtu"] = try number(value)
            case ("[interface]", "dns"): break // Flow owns the DNS policy in both routing modes.
            case ("[peer]", "publickey"): peer["public_key"] = value
            case ("[peer]", "presharedkey"): peer["pre_shared_key"] = value
            case ("[peer]", "allowedips"): peer["allowed_ips"] = (peer["allowed_ips"] as? [String] ?? []) + list(value)
            case ("[peer]", "persistentkeepalive"): peer["persistent_keepalive_interval"] = try number(value)
            case ("[peer]", "endpoint"):
                guard let url = URLComponents(string: "https://" + value), let host = url.encodedHost,
                      url.user == nil, url.password == nil, url.path.isEmpty, url.query == nil, url.fragment == nil,
                      let port = url.port else { throw VPNImportError.malformed }
                peer["address"] = host
                peer["port"] = port
            default: throw VPNImportError.unsupported
            }
        }
        interface["peers"] = [peer]
        return try VPNEndpointImport.parse(interface, name: nil)
    }

    static func openvpn(_ lines: [String]) throws -> [VPNNode] {
        var config: Object = ["type": "openvpn-client"]
        var tls: Object = [:]
        var wrap: Object = [:]
        var remotes: [(String, Int?, String?)] = []
        var port = 1194
        var proto = "udp"
        var index = 0
        while index < lines.count {
            let line = lines[index]
            index += 1
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
            if line.hasPrefix("<"), line.hasSuffix(">") {
                let key = String(line.dropFirst().dropLast())
                let start = index
                while index < lines.count, lines[index] != "</" + key + ">" { index += 1 }
                guard index < lines.count, index > start else { throw VPNImportError.malformed }
                let block = lines[start..<index].joined(separator: "\n")
                index += 1
                switch key {
                case "ca": tls["certificate"] = block
                case "cert": tls["client_certificate"] = block
                case "key": tls["client_key"] = block
                case "tls-auth", "tls-crypt", "tls-crypt-v2":
                    wrap["type"] = key.replacingOccurrences(of: "-", with: "_")
                    wrap["key"] = block
                case "auth-user-pass":
                    let pair = Array(lines[start..<(index-1)])
                    guard pair.count == 2 else { throw VPNImportError.malformed }
                    config["username"] = pair[0]
                    config["password"] = pair[1]
                default: throw VPNImportError.unsupported
                }
                continue
            }
            let words = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard let key = words.first else { continue }
            let arg = words.count == 2 ? words[1] : ""
            switch key {
            case "client", "tls-client", "pull", "nobind", "persist-key", "persist-tun", "remote-random", "auth-nocache":
                guard words.count == 1 else { throw VPNImportError.malformed }
            case "dev": guard arg == "tun" else { throw VPNImportError.unsupported }
            case "verb", "resolv-retry": guard !arg.isEmpty else { throw VPNImportError.malformed }
            case "remote":
                guard (2...4).contains(words.count) else { throw VPNImportError.malformed }
                remotes.append((words[1], words.count >= 3 ? try number(words[2]) : nil, words.count == 4 ? words[3] : nil))
            case "auth-user-pass": guard words.count == 1 && (config["username"] != nil || lines.contains("<auth-user-pass>")) else { throw VPNImportError.unsupported }
            case "port", "rport": port = try number(arg)
            case "proto": proto = arg
            case "peer-fingerprint":
                guard !arg.isEmpty else { throw VPNImportError.malformed }
                tls["peer_fingerprint"] = (tls["peer_fingerprint"] as? [String] ?? []) + [arg]
            case "remote-cert-tls": tls["remote_certificate_tls"] = arg
            case "verify-x509-name":
                guard (2...3).contains(words.count) else { throw VPNImportError.malformed }
                tls["server_name"] = words[1]
                tls["server_name_type"] = words.count == 3 ? words[2] : "subject"
            case "tls-version-min", "tls-version-max": tls[key == "tls-version-min" ? "version_min" : "version_max"] = arg
            case "key-direction":
                guard ["0", "1"].contains(arg) else { throw VPNImportError.malformed }
                wrap["direction"] = arg == "1" ? "client" : "server"
            case "cipher", "auth": config[key] = arg
            case "data-ciphers": config["data_ciphers"] = arg.components(separatedBy: ":")
            case "data-ciphers-fallback": config["data_ciphers_fallback"] = arg
            case "tun-mtu", "mssfix": config[key == "mssfix" ? "mss_fix" : "mtu"] = try number(arg)
            case "explicit-exit-notify": config["explicit_exit_notify"] = words.count == 1 ? 1 : try number(arg)
            default: throw VPNImportError.unsupported
            }
        }
        guard !remotes.isEmpty, remotes.count <= 256 else { throw VPNImportError.malformed }
        if !wrap.isEmpty { tls["control_wrap"] = wrap }
        config["tls"] = tls
        return try remotes.map { host, remotePort, remoteProto in
            var object = config
            object["server"] = host
            object["server_port"] = remotePort ?? port
            let network = remoteProto ?? proto
            object["network"] = ["tcp-client": "tcp", "tcp4-client": "tcp4", "tcp6-client": "tcp6"][network] ?? network
            return try VPNEndpointImport.parse(object, name: nil)
        }
    }

    private static func list(_ value: String) -> [String] {
        value.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
    }
    private static func number(_ string: String) throws -> Int {
        guard let n = Int(string) else { throw VPNImportError.malformed }
        return n
    }
}
