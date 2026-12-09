import Foundation
import CYaml

/// Read ordinary YAML mappings, sequences and scalars. Keep numeric-looking
/// passwords as written. Bound nesting and allocations before building the tree.
enum VPNClashImport {
    typealias Object = [String: Any]
    static func document(_ text: String) throws -> Object {
        var parser = yaml_parser_t()
        guard yaml_parser_initialize(&parser) != 0 else { throw VPNImportError.malformed }
        defer { yaml_parser_delete(&parser) }
        return try Data(text.utf8).withUnsafeBytes { bytes in
            let input = bytes.bindMemory(to: UInt8.self)
            yaml_parser_set_input_string(&parser, input.baseAddress, input.count)
            var remaining = 120_000
            func read(_ depth: Int) throws -> (yaml_event_type_t, Any?) {
                remaining -= 1
                guard depth <= 48, remaining > 0 else { throw VPNImportError.tooLarge }
                var e = yaml_event_t()
                guard yaml_parser_parse(&parser, &e) != 0 else { throw VPNImportError.malformed }
                defer { yaml_event_delete(&e) }
                switch e.type {
                case YAML_SCALAR_EVENT:
                    let scalar = e.data.scalar
                    guard scalar.length <= 262144 else { throw VPNImportError.tooLarge }
                    return (e.type, String(decoding: UnsafeBufferPointer(start: scalar.value, count: scalar.length), as: UTF8.self))
                case YAML_MAPPING_START_EVENT:
                    var map: Object = [:]
                    while true {
                        let (event, name) = try read(depth + 1)
                        if event == YAML_MAPPING_END_EVENT { break }
                        guard let key = name as? String, map[key] == nil,
                              let value = try read(depth + 1).1 else { throw VPNImportError.malformed }
                        map[key] = value
                    }
                    return (e.type, map)
                case YAML_SEQUENCE_START_EVENT:
                    var list: [Any] = []
                    while true {
                        let (event, value) = try read(depth + 1)
                        if event == YAML_SEQUENCE_END_EVENT { break }
                        guard let value else { throw VPNImportError.malformed }
                        list.append(value)
                    }
                    return (e.type, list)
                case YAML_ALIAS_EVENT: throw VPNImportError.unsupported
                default: return (e.type, nil)
                }
            }
            guard try read(0).0 == YAML_STREAM_START_EVENT, try read(0).0 == YAML_DOCUMENT_START_EVENT,
                  let root = try read(0).1 as? Object, try read(0).0 == YAML_DOCUMENT_END_EVENT,
                  try read(0).0 == YAML_STREAM_END_EVENT else { throw VPNImportError.unsupported }
            return root
        }
    }

    static func node(_ object: Object) throws -> VPNNode {
        var fields = object
        func take(_ key: String) throws -> String? {
            guard let val = fields.removeValue(forKey: key) else { return nil }
            if let s = val as? String { return s }
            if let n = val as? NSNumber {
                if CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue ? "true" : "false" }
                return n.stringValue
            }
            throw VPNImportError.malformed
        }
        let name = try take("name")
        guard let kind = try take("type"), let server = try take("server"), let port = try take("port").flatMap(Int.init),
              (1...65535).contains(port) else { throw VPNImportError.malformed }
        let host = try VPNOutboundParser.canonicalHost(server)
        var url = URLComponents()
        url.host = host.contains(":") ? "[" + host + "]" : host
        url.port = port
        var query: [String: String] = [:]
        let tls = try take("tls")
        guard [nil, "true", "false"].contains(tls) else { throw VPNImportError.malformed }
        if let udp = try take("udp"), udp != "true" { throw VPNImportError.unsupported }
        switch kind {
        case "socks5", "http":
            guard kind == "http" || tls != "true" else { throw VPNImportError.unsupported }
            url.scheme = kind == "http" && tls == "true" ? "https" : kind
            url.user = try take("username")
            url.password = try take("password")
        case "ss":
            guard tls != "true" else { throw VPNImportError.unsupported }
            url.scheme = "ss"
            url.user = try take("cipher")
            url.password = try take("password")
        case "vless", "vmess", "trojan", "anytls", "hysteria2", "tuic":
            url.scheme = kind
            url.user = try take(["vmess", "vless", "tuic"].contains(kind) ? "uuid" : "password")
            if kind == "tuic" { url.password = try take("password") }
            if kind == "vmess" {
                if let aid = try take("alterId"), aid != "0" { throw VPNImportError.unsupported }
                query["encryption"] = try take("cipher")
            }
            if ["vless", "vmess", "trojan"].contains(kind) {
                if let tls { query["security"] = tls == "true" ? "tls" : "none" }
                query["type"] = try take("network")
                query["flow"] = try take("flow")
                if let options = fields.removeValue(forKey: "reality-opts") {
                    guard let map = options as? Object, let key = map["public-key"] as? String else { throw VPNImportError.malformed }
                    try VPNEndpointImport.keys(map, ["public-key", "short-id"])
                    query["security"] = "reality"
                    query["pbk"] = key
                    query["sid"] = map["short-id"] as? String
                }
                if let ws = fields.removeValue(forKey: "ws-opts") {
                    guard query["type"] == "ws", let map = ws as? Object else { throw VPNImportError.unsupported }
                    try VPNEndpointImport.keys(map, ["path", "headers"])
                    query["path"] = map["path"] as? String
                    if let h = map["headers"] {
                        guard let headers = h as? [String:String], headers.count == 1, let host = headers["Host"] else { throw VPNImportError.unsupported }
                        query["host"] = host
                    }
                }
                if let grpc = fields.removeValue(forKey: "grpc-opts") {
                    guard query["type"] == "grpc", let map = grpc as? [String:String], map.count == 1,
                          let service = map["grpc-service-name"] else { throw VPNImportError.unsupported }
                    query["serviceName"] = service
                }
            } else if tls == "false" { throw VPNImportError.unsupported }
        default: throw VPNImportError.unsupported
        }
        for (src, dst) in [("sni","sni"), ("servername","sni"), ("client-fingerprint","fp"), ("skip-cert-verify","insecure"), ("obfs","obfs"), ("obfs-password","obfs-password"), ("congestion-controller","congestion_control"), ("udp-relay-mode","udp_relay_mode")] {
            if let value = try take(src) {
                if src == "skip-cert-verify", value == "false" { continue }
                query[dst] = value
            }
        }
        if let value = fields.removeValue(forKey: "alpn") {
            guard let alpn = value as? [String] else { throw VPNImportError.malformed }
            query["alpn"] = alpn.joined(separator: ",")
        }
        guard fields.isEmpty else { throw VPNImportError.unsupported }
        url.queryItems = query.isEmpty ? nil : query.map { URLQueryItem(name: $0.key, value: $0.value) }
        url.fragment = name
        guard let link = url.string else { throw VPNImportError.malformed }
        return try VPNOutboundParser.parse(link)
    }
}
