import Foundation

/// Protect both loopback hops with independent, per-session AEAD keys. The
/// uplink returns to sing-box so the outer socket follows its physical-interface
/// binding in TUN mode, including after the default route changes.
struct XrayBridge {
    typealias Object = [String: Any]

    private static let method = "2022-blake3-aes-128-gcm"
    private static let outerTag = "xray-outer"
    private static let uplinkTag = "xray-uplink"
    private static let loopback = "127.0.0.1"
    private let downlink: ScopedVPNRelay
    private let uplink: ScopedVPNRelay
    private(set) var configuration: Data
    var port: UInt16 { downlink.port }
    var ports: Set<UInt16> { [downlink.port, uplink.port] }

    init(node: VPNNode, excluding occupied: Set<UInt16>) throws {
        let downlink = try ScopedVPNRelay.make(excluding: occupied)
        let uplink = try ScopedVPNRelay.make(excluding: occupied.union([downlink.port]))
        configuration = try Self.configuration(node: node, downlink: downlink, uplink: uplink)
        self.downlink = downlink
        self.uplink = uplink
    }

    static func prepare(main: VPNNode?, targets: [String: VPNNode], excluding ports: Set<UInt16>) throws
        -> (primary: XrayBridge?, extra: [String: XrayBridge], process: XrayBridge?, occupied: Set<UInt16>) {
        var occupied = ports
        var bridges: [String: XrayBridge] = [:]
        var combined: XrayBridge?
        var ins: [Object] = [], outs: [Object] = [], rules: [Object] = []
        let nodes = [main].compactMap { $0 } + targets.values.filter { $0.id != main?.id }.sorted { $0.id < $1.id }
        for node in nodes where node.usesXray {
            let bridge = try XrayBridge(node: node, excluding: occupied)
            occupied.formUnion([bridge.downlink.port, bridge.uplink.port])
            bridges[node.id] = bridge
            if combined == nil { combined = bridge }
            guard let obj = try JSONSerialization.jsonObject(with: bridge.configuration) as? Object,
                  var inbound = (obj["inbounds"] as? [Object])?.first,
                  let outbounds = obj["outbounds"] as? [Object], outbounds.count == 2,
                  var stream = outbounds[0]["streamSettings"] as? Object else { throw VPNImportError.malformed }
            let suffix = String(ins.count)
            let uplink = "uplink-" + suffix
            inbound["tag"] = "in-" + suffix
            var remote = outbounds[0], local = outbounds[1]
            stream["sockopt"] = ["dialerProxy": uplink]
            remote["streamSettings"] = stream
            remote["tag"] = "remote-" + suffix
            local["tag"] = uplink
            ins.append(inbound)
            outs += [remote, local]
            rules.append(["type": "field", "inboundTag": ["in-" + suffix], "outboundTag": "remote-" + suffix])
        }
        if ins.count > 1 {
            combined?.configuration = try JSONSerialization.data(withJSONObject: [
                "log": ["loglevel": "none"], "inbounds": ins, "outbounds": outs, "routing": ["rules": rules]
            ] as Object)
        }
        let primary = main.flatMap { bridges.removeValue(forKey: $0.id) }
        return (primary, bridges, combined, occupied)
    }

    var selected: Object {
        ["type": "shadowsocks", "tag": "selected", "server": Self.loopback,
         "server_port": Int(downlink.port), "method": Self.method, "password": downlink.key, "bind_interface": "lo0"]
    }

    var singBoxInbound: Object {
        ["type": "shadowsocks", "tag": Self.uplinkTag, "listen": Self.loopback,
         "listen_port": Int(uplink.port), "method": Self.method, "password": uplink.key]
    }

    func outerOutbound(resolver: String) -> Object {
        ["type": "direct", "tag": Self.outerTag, "domain_resolver": resolver]
    }

    func outerRule(for node: VPNNode) -> Object {
        ["inbound": [Self.uplinkTag], "action": "route", "outbound": Self.outerTag,
         "override_address": node.host, "override_port": node.port]
    }

    static func configuration(node: VPNNode, downlink: ScopedVPNRelay, uplink: ScopedVPNRelay) throws -> Data {
        let invalid = VPNIssue("Проверьте параметры сервера XHTTP.")
        guard node.usesXray, node.outboundJSON.count <= 65_536,
              let out = try JSONSerialization.jsonObject(with: node.outboundJSON) as? Object,
              out["type"] as? String == node.kind, out["server"] as? String == node.host,
              out["server_port"] as? Int == node.port, (1...65535).contains(node.port),
              (try? VPNOutboundParser.canonicalHost(node.host)) == node.host,
              let transport = out["transport"] as? Object else { throw invalid }
        var endpoint: Object = ["address": node.host, "port": node.port]
        let protocolSettings: Object
        switch node.kind {
        case "vless", "vmess":
            guard let id = (out["uuid"] as? String).flatMap(UUID.init(uuidString:)) else { throw invalid }
            var user: Object = ["id": id.uuidString.lowercased()]
            if node.kind == "vless" {
                user["encryption"] = "none"
            } else {
                guard let cipher = out["security"] as? String,
                      ["auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"].contains(cipher) else { throw invalid }
                user["security"] = cipher
                user["alterId"] = 0
            }
            endpoint["users"] = [user]
            protocolSettings = ["vnext": [endpoint]]
        case "trojan":
            guard let password = out["password"] as? String, !password.isEmpty else { throw invalid }
            endpoint["password"] = password
            protocolSettings = ["servers": [endpoint]]
        default:
            throw invalid
        }

        let tls = out["tls"] as? Object
        var http = try xhttpSettings(transport)
        let usesHTTP1 = tls == nil || (tls?["reality"] == nil && (tls?["alpn"] as? [String]) == ["http/1.1"])
        if usesHTTP1 && (http["mode"] as? String == "packet-up" || http["mode"] as? String == "auto") {
            // Xray's HTTP/1.1 packet uploads pool raw sockets. A recycled socket can
            // accept a write after its sing-box uplink has closed, losing the first
            // POST of a new connection. Keep that pool local to each XHTTP session.
            http["xmux"] = ["cMaxReuseTimes": 1]
        }
        var stream: Object = ["network": "xhttp", "xhttpSettings": http,
                              "sockopt": ["dialerProxy": uplinkTag], "security": "none"]
        if let tls {
            guard tls["insecure"] as? Bool != true else { throw VPNImportError.unsupportedXHTTP }
            let name = tls["server_name"] as? String ?? node.host
            let fingerprint = (tls["utls"] as? Object)?["fingerprint"] as? String
            if let reality = tls["reality"] as? Object {
                guard let key = reality["public_key"] as? String, let shortID = reality["short_id"] as? String,
                      let fingerprint else { throw invalid }
                var settings = ["serverName": name, "fingerprint": fingerprint, "password": key, "shortId": shortID]
                settings["spiderX"] = reality["spider_x"] as? String
                stream["security"] = "reality"
                stream["realitySettings"] = settings
            } else {
                var settings: Object = ["serverName": name]
                settings["fingerprint"] = fingerprint
                settings["alpn"] = tls["alpn"]
                stream["security"] = "tls"
                stream["tlsSettings"] = settings
            }
        }

        let local: Object = ["listen": loopback, "port": Int(downlink.port), "protocol": "shadowsocks",
                             "settings": ["network": "tcp,udp", "method": method, "password": downlink.key]]
        let uplinkTarget: Object = ["address": loopback, "port": Int(uplink.port), "method": method, "password": uplink.key]
        return try JSONSerialization.data(withJSONObject: [
            "log": ["loglevel": "none"],
            "inbounds": [local],
            "outbounds": [
                ["protocol": node.kind, "settings": protocolSettings, "streamSettings": stream],
                ["protocol": "shadowsocks", "tag": uplinkTag, "settings": ["servers": [uplinkTarget]]]
            ] as [Object]
        ])
    }

    static func xhttpSettings(_ transport: Object) throws -> Object {
        let unsupported = VPNImportError.unsupportedXHTTP
        guard transport["type"] as? String == "xhttp",
              let path = transport["path"] as? String, path.hasPrefix("/"), path.utf8.count <= 4096,
              !path.contains("#"), !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              let host = transport["host"] as? String,
              let mode = transport["mode"] as? String, ["auto", "packet-up", "stream-up", "stream-one"].contains(mode),
              Set(transport.keys).isSubset(of: ["type", "path", "host", "mode", "extra"]) else { throw unsupported }
        if !host.isEmpty {
            guard let authority = URLComponents(string: "https://" + host, encodingInvalidCharacters: false),
                  let name = authority.encodedHost, (try? VPNOutboundParser.canonicalHost(name)) != nil,
                  authority.user == nil, authority.password == nil, authority.path.isEmpty,
                  authority.query == nil, authority.fragment == nil,
                  authority.port.map({ (1...65535).contains($0) }) ?? (host == name) else { throw unsupported }
        }
        var settings: Object = ["path": path, "host": host, "mode": mode]
        if let value = transport["extra"] {
            // Only scalar transport tuning is accepted from a subscription.
            // In particular, downloadSettings can introduce a second dial endpoint.
            guard let extra = value as? Object else { throw unsupported }
            for (key, value) in extra {
                switch key {
                case "noGRPCHeader", "noSSEHeader", "xPaddingObfsMode":
                    guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { throw unsupported }
                case "xPaddingBytes", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scStreamUpServerSecs":
                    guard validRange(value, minimum: key == "xPaddingBytes" ? 1 : 0) else { throw unsupported }
                default:
                    throw unsupported
                }
                settings[key] = value
            }
        }
        return settings
    }

    private static func validRange(_ value: Any, minimum: Int) -> Bool {
        let bounds: [Substring]
        if let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() {
            bounds = [Substring(number.stringValue)]
        } else if let text = value as? String {
            bounds = text.split(separator: "-", omittingEmptySubsequences: false)
        } else {
            return false
        }
        let numbers = bounds.compactMap { Int($0) }
        return (1...2).contains(bounds.count) && numbers.count == bounds.count &&
            numbers.allSatisfy { (minimum...10_000_000).contains($0) } && numbers == numbers.sorted()
    }
}
