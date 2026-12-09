import Foundation
import Darwin

/// Builds a fresh outbound from recognized fields. Unconsumed URI options reject the whole record.
enum VPNOutboundParser {
    typealias Object = [String: Any]
    private static let bad = VPNImportError.malformed
    private static let unsupported = VPNImportError.unsupported

    static func parse(_ line: String) throws -> VPNNode {
        guard let separator = line.range(of: "://") else { throw unsupported }
        let scheme = line[..<separator.lowerBound].lowercased()
        if scheme == "happ" { throw VPNImportError.encrypted }
        let parts = line[separator.upperBound...].split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        guard let raw = parts.first, !raw.isEmpty else { throw bad }
        let name = parts.count == 2 ? String(parts[1]).removingPercentEncoding : nil
        if scheme == "vmess", !raw.contains("@") { return try vmessJSON(String(raw), name: name) }
        let kind: String
        switch scheme {
        case "socks", "socks5", "socks4", "socks4a": kind = "socks"
        case "http", "https": kind = "http"
        case "ss": kind = "shadowsocks"
        case "hy2", "hysteria2": kind = "hysteria2"
        case "vless", "vmess", "trojan", "tuic", "anytls": kind = scheme
        default: throw unsupported
        }
        var link = String(raw)
        if ["shadowsocks", "socks"].contains(kind), !link.contains("@"),
           let packed = VPNImport.decodedBase64(link), let decoded = String(data: packed, encoding: .utf8),
           let at = decoded.lastIndex(of: "@") {
            let pair = try credentials(String(decoded[..<at]))
            let server = decoded[decoded.index(after: at)...]
            guard !server.contains(where: { "/?#@".contains($0) }) else { throw bad }
            let escaped = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
            guard let user = pair.0.addingPercentEncoding(withAllowedCharacters: escaped),
                  let pass = pair.1.addingPercentEncoding(withAllowedCharacters: escaped) else { throw bad }
            link = user + ":" + pass + "@" + server
        }
        guard let url = URLComponents(string: scheme + "://" + link, encodingInvalidCharacters: false),
              url.path.isEmpty || url.path == "/" else { throw bad }
        let authority = link.prefix { !"/?".contains($0) }
        let endpoint = authority.split(separator: "@", omittingEmptySubsequences: false)
        guard endpoint.count <= 2, let server = endpoint.last, let rawHost = url.encodedHost else { throw bad }
        let host = try canonicalHost(rawHost)
        let port: Int
        if let n = url.port {
            guard (1...65535).contains(n) else { throw bad }
            port = n
        } else {
            // Foundation also reports nil for an explicitly empty or overflowing port.
            let hasPort = server.hasPrefix("[") ? !server.hasSuffix("]") : server.contains(":")
            guard !hasPort else { throw bad }
            switch scheme {
            case "http": port = 80
            case "https", "hysteria2", "hy2", "anytls": port = 443
            default: throw bad
            }
        }
        var q: [String: String] = [:]
        for param in url.queryItems ?? [] {
            guard !param.name.isEmpty, let value = param.value, clean(value), q[param.name] == nil else { throw bad }
            q[param.name] = value
        }
        let user = url.user
        let password = url.password
        guard clean(user ?? ""), clean(password ?? ""),
              url.percentEncodedUser == nil || user != nil,
              url.percentEncodedPassword == nil || password != nil else { throw bad }
        var out: Object = ["type": kind, "server": host, "server_port": port]
        switch kind {
        case "socks", "http":
            if kind == "socks" {
                let version = scheme.hasPrefix("socks4") ? String(scheme.dropFirst(5)) : "5"
                guard version == "5" || password == nil else { throw unsupported }
                out["version"] = version
            }
            if let user {
                var auth = (user, password ?? "")
                if kind == "socks", scheme == "socks", password == nil {
                    guard let packed = VPNImport.decodedBase64(user), let text = String(data: packed, encoding: .utf8) else { throw bad }
                    auth = try credentials(text)
                }
                if !auth.0.isEmpty || !auth.1.isEmpty {
                    guard !auth.0.isEmpty, clean(auth.0), clean(auth.1) else { throw bad }
                    out["username"] = auth.0
                    out["password"] = auth.1
                }
            }
            if scheme == "https" { out["tls"] = try tls(&q, security: "tls") }
        case "shadowsocks":
            guard let user, !user.isEmpty else { throw bad }
            let auth: (String, String)
            if let password { auth = (user, password) }
            else {
                guard let packed = VPNImport.decodedBase64(user), let info = String(data: packed, encoding: .utf8) else { throw bad }
                auth = try credentials(info)
            }
            try shadowsocks(auth, into: &out)
            if let outline = q.removeValue(forKey: "outline"), outline != "1" { throw unsupported }
        case "vless", "vmess", "trojan":
            guard let user, !user.isEmpty, password == nil else { throw bad }
            try v2ray(kind, credential: user, query: &q, outbound: &out)
        case "hysteria2":
            if let user { out["password"] = password.map { user + ":" + $0 } ?? user }
            if let obfs = q.removeValue(forKey: "obfs") {
                guard obfs == "salamander", let key = q.removeValue(forKey: "obfs-password"), !key.isEmpty else { throw unsupported }
                out["obfs"] = ["type": obfs, "password": key]
            }
            out["tls"] = try tls(&q, security: "tls", acceptsUTLS: false)
        case "tuic":
            guard let user, let id = UUID(uuidString: user), let password, !password.isEmpty else { throw bad }
            out["uuid"] = id.uuidString.lowercased()
            out["password"] = password
            if let cc = q.removeValue(forKey: "congestion_control") {
                guard ["bbr", "cubic", "new_reno"].contains(cc) else { throw unsupported }
                out["congestion_control"] = cc
            }
            if let mode = q.removeValue(forKey: "udp_relay_mode") {
                guard ["native", "quic"].contains(mode) else { throw unsupported }
                out["udp_relay_mode"] = mode
            }
            out["tls"] = try tls(&q, security: "tls", acceptsUTLS: false)
        case "anytls":
            guard let user, !user.isEmpty, password == nil else { throw bad }
            out["password"] = user
            out["tls"] = try tls(&q, security: "tls")
        default: throw unsupported
        }
        guard q.isEmpty else { throw unsupported }
        return try VPNImport.node(name: name, outbound: out)
    }

    private static func clean(_ text: String) -> Bool {
        !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
    }

    static func canonicalHost(_ source: String) throws -> String {
        guard !source.isEmpty, clean(source) else { throw bad }
        var host = source.lowercased()
        if host.hasPrefix("["), host.hasSuffix("]") { host.removeFirst(); host.removeLast() }
        if host.contains(":") {
            var addr = in6_addr()
            guard inet_pton(AF_INET6, host, &addr) == 1 else { throw bad }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr, &buffer, socklen_t(buffer.count)) != nil else { throw bad }
            return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
        let domain = host.hasSuffix(".") ? host.dropLast() : Substring(host)
        guard !domain.isEmpty, host.utf8.count <= 254,
              domain.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-"
                      && label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
              }) else { throw bad }
        return host
    }

    private static func credentials(_ text: String) throws -> (String, String) {
        guard let marker = text.firstIndex(of: ":"), clean(text) else { throw bad }
        return (String(text[..<marker]), String(text[text.index(after: marker)...]))
    }

    private static func shadowsocks(_ auth: (String, String), into out: inout Object) throws {
        let ciphers = ["aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                       "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
                       "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"]
        guard ciphers.contains(auth.0) else { throw unsupported }
        guard !auth.1.isEmpty, clean(auth.1) else { throw bad }
        if auth.0.hasPrefix("2022-") {
            let length = auth.0.contains("128") ? 16 : 32
            let keys = auth.1.split(separator: ":", omittingEmptySubsequences: false)
            guard keys.allSatisfy({ Data(base64Encoded: String($0))?.count == length }) else { throw bad }
        }
        out["method"] = auth.0
        out["password"] = auth.1
    }

    private static func v2ray(_ kind: String, credential: String, query q: inout [String: String], outbound out: inout Object) throws {
        if kind == "trojan" {
            out["password"] = credential
        } else {
            guard let id = UUID(uuidString: credential) else { throw bad }
            out["uuid"] = id.uuidString.lowercased()
            if kind == "vmess" {
                let cipher = q.removeValue(forKey: "encryption") ?? "auto"
                guard ["auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr"].contains(cipher) else { throw unsupported }
                out["security"] = cipher
            } else if let encryption = q.removeValue(forKey: "encryption"), encryption != "none" {
                throw unsupported
            }
        }
        let network = (q.removeValue(forKey: "type") ?? "tcp").lowercased()
        let xhttp = ["xhttp", "splithttp"].contains(network)
        if let packetEncoding = q.removeValue(forKey: "packetEncoding") {
            guard kind != "trojan", ["xudp", "packetaddr"].contains(packetEncoding) else { throw unsupported }
            if xhttp {
                guard packetEncoding == "xudp" else { throw VPNImportError.unsupportedXHTTP }
            } else {
                out["packet_encoding"] = packetEncoding
            }
        }
        let security = q.removeValue(forKey: "security") ?? (kind == "trojan" ? "tls" : "none")
        if let flow = q.removeValue(forKey: "flow"), !flow.isEmpty {
            guard kind == "vless", flow == "xtls-rprx-vision", ["tcp", "raw"].contains(network), security != "none" else { throw unsupported }
            out["flow"] = flow
        }
        if security != "none" {
            guard ["tls", "reality"].contains(security) else { throw unsupported }
            out["tls"] = try tls(&q, security: security, defaultFingerprint: kind == "trojan" ? nil : "chrome",
                                 xhttp: xhttp)
        } else if kind == "trojan" { throw unsupported }
        switch network {
        case "tcp", "raw":
            if let header = q.removeValue(forKey: "headerType"), header != "none" { throw unsupported }
        case "ws":
            var transport: Object = ["type": "ws"]
            let rawPath = q.removeValue(forKey: "path") ?? ""
            var earlyData = q.removeValue(forKey: "ed")
            if !rawPath.isEmpty {
                guard rawPath.hasPrefix("/") else { throw bad }
                if let mark = rawPath.firstIndex(of: "?") {
                    let parts = rawPath[rawPath.index(after: mark)...].split(separator: "&", omittingEmptySubsequences: false)
                    var preserved: [Substring] = []
                    for part in parts {
                        let field = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                        if field.first?.removingPercentEncoding == "ed" {
                            guard earlyData == nil, field.count == 2 else { throw bad }
                            earlyData = String(field[1])
                        } else {
                            preserved.append(part)
                        }
                    }
                    let query = preserved.isEmpty ? "" : "?" + preserved.joined(separator: "&")
                    transport["path"] = String(rawPath[..<mark]) + query
                } else {
                    transport["path"] = rawPath
                }
            }
            if let earlyData {
                guard let count = Int(earlyData), (0...65_535).contains(count) else { throw bad }
                if count > 0 {
                    transport["max_early_data"] = count
                    transport["early_data_header_name"] = "Sec-WebSocket-Protocol"
                }
            }
            if let host = q.removeValue(forKey: "host"), !host.isEmpty {
                guard host.utf8.allSatisfy({ $0 > 32 && $0 < 127 && $0 != 44 }) else { throw bad }
                transport["headers"] = ["Host": host]
            }
            out["transport"] = transport
        case "httpupgrade", "http", "h2":
            let isUpgrade = network == "httpupgrade"
            var transport: Object = ["type": isUpgrade ? "httpupgrade" : "http"]
            if let path = q.removeValue(forKey: "path"), !path.isEmpty {
                guard path.hasPrefix("/") else { throw bad }
                transport["path"] = path
            }
            if let rawHost = q.removeValue(forKey: "host"), !rawHost.isEmpty {
                let hosts = try rawHost.split(separator: ",", omittingEmptySubsequences: false).map {
                    try canonicalHost(String($0))
                }
                if isUpgrade && hosts.count != 1 { throw unsupported }
                transport["host"] = isUpgrade ? hosts[0] as Any : hosts
            }
            out["transport"] = transport
        case "grpc":
            if let mode = q.removeValue(forKey: "mode"), mode != "gun" { throw unsupported }
            var transport: Object = ["type": "grpc"]
            if let service = q.removeValue(forKey: "serviceName") { transport["service_name"] = service }
            out["transport"] = transport
        case "xhttp", "splithttp":
            let path = q.removeValue(forKey: "path") ?? ""
            let host = q.removeValue(forKey: "host") ?? ""
            let mode = q.removeValue(forKey: "mode") ?? ""
            if let header = q.removeValue(forKey: "headerType"), !["", "none"].contains(header) {
                throw VPNImportError.unsupportedXHTTP
            }
            guard (out["tls"] as? Object)?["insecure"] as? Bool != true,
                  (out["tls"] as? Object)?["alpn"] as? [String] != ["h3"],
                  out["alter_id"] == nil, out["security"] as? String != "aes-128-ctr" else {
                throw VPNImportError.unsupportedXHTTP
            }
            var transport: Object = ["type": "xhttp", "path": path.isEmpty ? "/" : path,
                                     "host": host.lowercased(), "mode": mode.isEmpty ? "auto" : mode]
            if let extra = q.removeValue(forKey: "extra"), !extra.isEmpty {
                guard extra.utf8.count <= 4096,
                      let fields = (try? JSONSerialization.jsonObject(with: Data(extra.utf8))) as? Object else {
                    throw VPNImportError.unsupportedXHTTP
                }
                if !fields.isEmpty { transport["extra"] = fields }
            }
            _ = try XrayBridge.xhttpSettings(transport)
            guard q.isEmpty else { throw VPNImportError.unsupportedXHTTP }
            out["transport"] = transport
        default: throw unsupported
        }
    }

    private static func tls(_ q: inout [String: String], security: String, acceptsUTLS: Bool = true,
                            defaultFingerprint: String? = nil, xhttp: Bool = false) throws -> Object {
        var tls: Object = ["enabled": true]
        if let sni = q.removeValue(forKey: "sni") { tls["server_name"] = try canonicalHost(sni) }
        if let alpn = q.removeValue(forKey: "alpn") {
            let protocols = alpn.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
            guard protocols.allSatisfy({ (1...255).contains($0.utf8.count) && $0.utf8.allSatisfy { (33...126).contains($0) } }) else { throw bad }
            tls["alpn"] = protocols
        }
        let flags = ["allowInsecure", "insecure", "allow_insecure"].compactMap { q.removeValue(forKey: $0) }
        if let flag = flags.first {
            guard flags.count == 1, ["0", "1", "false", "true"].contains(flag) else { throw bad }
            if flag == "1" || flag == "true" { tls["insecure"] = true }
        }
        let requested = q.removeValue(forKey: "fp")
        if security == "reality" && requested == nil && !xhttp { throw bad }
        if let fingerprint = requested ?? (security == "reality" && xhttp ? "chrome" : defaultFingerprint) {
            guard acceptsUTLS, ["chrome", "firefox", "edge", "safari", "ios", "android", "360", "qq", "random", "randomized"].contains(fingerprint) else { throw unsupported }
            tls["utls"] = ["enabled": true, "fingerprint": fingerprint] as Object
        }
        if security == "reality" {
            guard let key = q.removeValue(forKey: "pbk"), key.utf8.count == 43,
                  key.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 }),
                  VPNImport.decodedBase64(key)?.count == 32 else { throw bad }
            let short = q.removeValue(forKey: "sid") ?? ""
            guard short.utf8.count <= 16, short.utf8.count.isMultiple(of: 2), short.utf8.allSatisfy({ $0.isASCIIHex }) else { throw bad }
            var reality: Object = ["enabled": true, "public_key": key, "short_id": short.lowercased()]
            if let spider = q.removeValue(forKey: "spx"), !spider.isEmpty {
                guard xhttp, spider.hasPrefix("/"), spider.utf8.count <= 1024,
                      URLComponents(string: "https://example.invalid" + spider, encodingInvalidCharacters: false) != nil else {
                    throw unsupported
                }
                reality["spider_x"] = spider
            }
            if let verification = q.removeValue(forKey: "pqv"), !verification.isEmpty { throw unsupported }
            tls["reality"] = reality
        }
        return tls
    }

    private static func vmessJSON(_ encoded: String, name: String?) throws -> VPNNode {
        guard let data = VPNImport.decodedBase64(encoded),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? Object else { throw bad }
        let keys: Set<String> = ["v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni", "alpn", "fp", "allowInsecure", "mode", "extra"]
        guard Set(obj.keys).isSubset(of: keys) else { throw unsupported }
        var fields: [String: String] = [:]
        for (k, value) in obj {
            if let s = value as? String, clean(s) { fields[k] = s }
            else if ["port", "aid", "v"].contains(k), let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() { fields[k] = n.stringValue }
            else { throw bad }
        }
        guard ["2", nil].contains(fields["v"]),
              let address = fields["add"], let port = fields["port"].flatMap(Int.init),
              (1...65535).contains(port), let id = fields["id"] else { throw bad }
        let host = try canonicalHost(address)
        let net = fields["net"].flatMap { $0.isEmpty ? nil : $0 } ?? "tcp"
        var q: [String: String] = ["type": net]
        for (source, target) in [("scy", "encryption"), ("tls", "security"), ("sni", "sni"), ("alpn", "alpn"),
                                 ("fp", "fp"), ("allowInsecure", "allowInsecure"), ("host", "host"), ("path", "path"),
                                 ("mode", "mode"), ("extra", "extra")] {
            if let value = fields[source], !value.isEmpty { q[target] = value }
        }
        if let type = fields["type"], !["", "none"].contains(type) { throw unsupported }
        if net == "grpc", let path = q.removeValue(forKey: "path") { q["serviceName"] = path }
        var out: Object = ["type": "vmess", "server": host, "server_port": port]
        if let aid = fields["aid"], !aid.isEmpty {
            guard let number = Int(aid), (0...65_535).contains(number) else { throw bad }
            if number != 0 { out["alter_id"] = number }
        }
        try v2ray("vmess", credential: id, query: &q, outbound: &out)
        guard q.isEmpty else { throw unsupported }
        return try VPNImport.node(name: name ?? fields["ps"], outbound: out)
    }
}

private extension UInt8 {
    var isASCIIHex: Bool { (48...57).contains(self) || (65...70).contains(self) || (97...102).contains(self) }
}
