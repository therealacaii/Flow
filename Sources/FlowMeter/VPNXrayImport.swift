import Foundation

/// Extract one standalone Xray outbound using the same validators as share links.
enum VPNXrayImport {
    typealias Object = [String: Any]

    private static func removeAccountMetadata(_ fields: inout Object) throws {
        if let level = fields.removeValue(forKey: "level"),
           VPNEndpointImport.int(level, in: 0...Int(UInt32.max)) == nil { throw VPNImportError.malformed }
        if let email = fields.removeValue(forKey: "email") {
            guard let text = email as? String, text.utf8.count <= 1024 else { throw VPNImportError.malformed }
        }
    }

    static func parse(_ raw: Object) throws -> VPNNode {
        try VPNEndpointImport.keys(raw, ["tag", "protocol", "settings", "streamSettings"])
        guard let kind = raw["protocol"] as? String,
              ["vless", "vmess", "trojan", "socks", "http", "shadowsocks"].contains(kind),
              let settings = raw["settings"] as? Object else { throw VPNImportError.unsupported }
        let vnext = ["vless", "vmess"].contains(kind)
        let key = vnext ? "vnext" : "servers"
        var server: Object
        if let legacy = settings[key] {
            try VPNEndpointImport.keys(settings, [key])
            guard let list = legacy as? [Object], list.count == 1, let endpoint = list.first else { throw VPNImportError.malformed }
            server = endpoint
        } else {
            // Both input formats must pass the same single-user validation.
            guard settings["users"] == nil else { throw VPNImportError.unsupported }
            server = settings
            try removeAccountMetadata(&server)
            let fields: [String]
            switch kind {
            case "vless": fields = ["id", "flow", "encryption"]
            case "vmess": fields = ["id", "security"]
            case "socks", "http": fields = ["user", "pass"]
            default: fields = []
            }
            var user: Object = [:]
            for field in fields where server[field] != nil {
                guard let text = server.removeValue(forKey: field) as? String else { throw VPNImportError.malformed }
                user[field] = text
            }
            if !user.isEmpty {
                guard user[vnext ? "id" : "user"] != nil else { throw VPNImportError.malformed }
                server["users"] = [user]
            }
        }
        guard let address = server.removeValue(forKey: "address") as? String,
              let port = VPNEndpointImport.int(server.removeValue(forKey: "port"), in: 1...65535) else { throw VPNImportError.malformed }
        var link = URLComponents()
        let host = try VPNOutboundParser.canonicalHost(address)
        link.host = host.contains(":") ? "[" + host + "]" : host
        link.port = port
        link.scheme = ["shadowsocks":"ss", "socks":"socks5"][kind] ?? kind
        link.fragment = raw["tag"] as? String
        var q: [String: String] = [:]
        if let users = server.removeValue(forKey: "users") {
            guard let list = users as? [Object], list.count == 1, var user = list.first else { throw VPNImportError.unsupported }
            try removeAccountMetadata(&user)
            if vnext {
                link.user = user.removeValue(forKey: "id") as? String
                q["encryption"] = user.removeValue(forKey: kind == "vmess" ? "security" : "encryption") as? String
                q["flow"] = user.removeValue(forKey: "flow") as? String
                if let aid = user.removeValue(forKey: "alterId"), VPNEndpointImport.int(aid, in: 0...0) == nil { throw VPNImportError.unsupported }
            } else {
                link.user = user.removeValue(forKey: "user") as? String
                link.password = user.removeValue(forKey: "pass") as? String
            }
            guard user.isEmpty else { throw VPNImportError.unsupported }
        }
        if kind == "shadowsocks" {
            link.user = server.removeValue(forKey: "method") as? String
            link.password = server.removeValue(forKey: "password") as? String
        } else if kind == "trojan" { link.user = server.removeValue(forKey: "password") as? String }
        guard server.isEmpty else { throw VPNImportError.unsupported }
        if let value = raw["streamSettings"] {
            guard var stream = value as? Object else { throw VPNImportError.malformed }
            let network = stream.removeValue(forKey: "network") as? String ?? "tcp"
            let security = stream.removeValue(forKey: "security") as? String ?? "none"
            if vnext || kind == "trojan" {
                q["type"] = network
                q["security"] = security
            } else {
                guard network == "tcp", security == "none" || (kind == "http" && security == "tls") else { throw VPNImportError.unsupported }
                if security == "tls" { link.scheme = "https" }
            }
            if let value = stream.removeValue(forKey: security + "Settings") {
                guard var tls = value as? Object else { throw VPNImportError.malformed }
                for (key, dest) in [("serverName","sni"), ("fingerprint","fp"), ("publicKey","pbk"), ("password","pbk"), ("shortId","sid"), ("spiderX","spx")] {
                    if let s = tls.removeValue(forKey: key) as? String { q[dest] = s }
                }
                if let val = tls.removeValue(forKey: "alpn") as? [String] { q["alpn"] = val.joined(separator: ",") }
                if let val = tls.removeValue(forKey: "allowInsecure") as? Bool { q["insecure"] = String(val) }
                guard tls.isEmpty else { throw VPNImportError.unsupported }
            }
            if let value = stream.removeValue(forKey: network + "Settings") {
                guard var transport = value as? Object else { throw VPNImportError.malformed }
                for key in ["path", "host", "mode", "serviceName"] {
                    if let val = transport.removeValue(forKey: key) as? String { q[key] = val }
                }
                if let headers = transport.removeValue(forKey: "headers") {
                    guard let map = headers as? [String:String], map.count == 1, let host = map["Host"] else { throw VPNImportError.unsupported }
                    q["host"] = host
                }
                if let extra = transport.removeValue(forKey: "extra") {
                    guard network == "xhttp", let map = extra as? Object else { throw VPNImportError.unsupported }
                    q["extra"] = String(decoding: try JSONSerialization.data(withJSONObject: map), as: UTF8.self)
                }
                guard transport.isEmpty else { throw VPNImportError.unsupported }
            }
            guard stream.isEmpty else { throw VPNImportError.unsupported }
        }
        link.queryItems = q.isEmpty ? nil : q.map { URLQueryItem(name: $0.key, value: $0.value) }
        guard let text = link.string else { throw VPNImportError.malformed }
        return try VPNOutboundParser.parse(text)
    }
}
