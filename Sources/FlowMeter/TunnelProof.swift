import Darwin
import Foundation

/// A read-only local DNS answer identifies the exact running configuration.
/// It exposes no controller, passwords, user DNS cache or remote resolvers.
struct TunnelProof: Codable, Equatable, Sendable {
    let port: UInt16
    let address: Data
    private static let name = "session.potok.invalid"
    private static let tag = "potok-proof"

    static func make(excluding occupied: Set<UInt16> = []) throws -> Self {
        let port = try LoopbackPort.availableForTCPAndUDP(excluding: occupied)
        var random = SystemRandomNumberGenerator()
        return Self(port: port, address: Data([0xfd] + (0..<15).map { _ in UInt8.random(in: 0...255, using: &random) }))
    }

    func attach(to config: Data, domains: [String] = [], exactDomains: [String] = []) throws -> Data {
        typealias Object = [String: Any]
        guard port > 1023, address.count == 16, var root = try JSONSerialization.jsonObject(with: config) as? Object,
              var inbounds = root["inbounds"] as? [Object], var route = root["route"] as? Object,
              var dns = root["dns"] as? Object, var servers = dns["servers"] as? [Object] else {
            throw VPNIssue("Не удалось добавить проверку состояния туннеля.")
        }
        let ip = stride(from: 0, to: 16, by: 2).map {
            String(UInt16(address[$0]) << 8 | UInt16(address[$0 + 1]), radix: 16)
        }.joined(separator: ":")
        inbounds.append(["type": "direct", "tag": Self.tag, "listen": "127.0.0.1", "listen_port": Int(port)])
        servers.append(["type": "hosts", "tag": Self.tag, "predefined": [Self.name: [ip]]])
        route["rules"] = [["inbound": [Self.tag], "action": "hijack-dns"] as Object] + (route["rules"] as? [Object] ?? [])
        var rules: [Object] = [
            ["inbound": [Self.tag], "domain": [Self.name], "action": "route", "server": Self.tag]
        ]
        if !domains.isEmpty || !exactDomains.isEmpty {
            // A full tunnel also accepts ordinary DNS from apps on port 53.
            // Both paths must agree on the synthetic address for a site.
            let siteInbounds = [Self.tag] + inbounds.compactMap { inbound -> String? in
                guard inbound["type"] as? String == "tun", inbound["dns_mode"] as? String == "hijack" else { return nil }
                return inbound["tag"] as? String
            }
            var scope: Object = [:]
            if !domains.isEmpty { scope["domain_suffix"] = domains }
            if !exactDomains.isEmpty { scope["domain"] = exactDomains }
            func scopedRule(_ parameters: Object) -> Object { scope.merging(parameters) { _, value in value } }
            // Give the router the original domain even when TLS hides the hostname.
            rules.append(scopedRule(["inbound": siteInbounds, "query_type": ["A", "AAAA"],
                                     "action": "route", "server": VPNTunnelConfig.siteDNS, "rewrite_ttl": 5]))
            // HTTPS/SVCB address hints would bypass the synthetic address.
            rules.append(scopedRule(["inbound": siteInbounds, "query_type": ["HTTPS", "SVCB"],
                                     "action": "predefined", "rcode": "NOERROR"]))
            rules.append(scopedRule(["inbound": [Self.tag], "action": "predefined", "rcode": "NOERROR"]))
            // macOS supplemental DNS also sends descendants of exact hosts.
            // Forward those queries through Flow's configured resolver without
            // consulting the macOS resolver that just sent them.
            if !exactDomains.isEmpty, let normalDNS = dns["final"] as? String {
                var fallback = normalDNS
                if route["final"] as? String == "direct",
                   var directResolver = servers.first(where: { $0["tag"] as? String == normalDNS }),
                   directResolver.removeValue(forKey: "detour") != nil {
                    fallback = "potok-scope-fallback"
                    directResolver["tag"] = fallback
                    servers.append(directResolver)
                }
                rules.append(["inbound": [Self.tag], "domain_suffix": exactDomains,
                              "action": "route", "server": fallback])
            }
        }
        rules.append(["inbound": [Self.tag], "action": "reject"])
        dns["servers"] = servers
        dns["rules"] = rules + (dns["rules"] as? [Object] ?? [])
        root["inbounds"] = inbounds
        root["dns"] = dns
        root["route"] = route
        return try JSONSerialization.data(withJSONObject: root)
    }

    /// Reports success only for an AAAA answer to our transaction on a connected loopback socket.
    func responds() -> Bool {
        guard port > 1023, address.count == 16 else { return false }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var endpoint = LoopbackPort.address(port)
        let connected = withUnsafePointer(to: &endpoint) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard connected == 0 else { return false }
        let id = UInt16.random(in: 0...UInt16.max)
        var query: [UInt8] = [UInt8(id >> 8), UInt8(id & 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in Self.name.split(separator: ".") { query.append(UInt8(label.utf8.count)); query += label.utf8 }
        query += [0, 0, 28, 0, 1]
        guard query.withUnsafeBytes({ send(fd, $0.baseAddress, $0.count, 0) }) == query.count else { return false }
        var wait = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&wait, 1, 450) == 1, wait.revents & Int16(POLLIN) != 0 else { return false }
        var bytes = [UInt8](repeating: 0, count: 512)
        let n = recv(fd, &bytes, bytes.count, 0)
        guard n >= query.count + 28, bytes[0...1].elementsEqual(query[0...1]), bytes[2] & 0x80 != 0,
              bytes[3] & 15 == 0, bytes[4...7].elementsEqual([0,1,0,1]),
              bytes[12..<query.count].elementsEqual(query[12...]) else { return false }
        var end = query.count
        if bytes[end] == 0xc0 && bytes[end+1] == 12 { end += 2 }
        else {
            let nameLength = query.count - 16
            guard n >= end + nameLength, bytes[end..<(end + nameLength)].elementsEqual(query[12..<(query.count - 4)]) else { return false }
            end += nameLength
        }
        guard n >= end + 26, bytes[end..<(end+4)].elementsEqual([0,28,0,1]),
              bytes[(end+8)..<(end+10)].elementsEqual([0,16]) else { return false }
        return bytes[(end+10)..<(end+26)].elementsEqual(address)
    }

}

enum LoopbackPort {
    static func availableForTCPAndUDP(excluding occupied: Set<UInt16>) throws -> UInt16 {
        for _ in 0..<(occupied.count + 8) {
            if let port = probeTCPAndUDP(), port > 1023, !occupied.contains(port) { return port }
        }
        throw VPNIssue("Нет локального порта для проверки туннеля.")
    }

    /// Hold the TCP bind while checking UDP on the same numeric port.
    /// The kernels bind their own sockets later; no probe descriptor survives preparation.
    static func probeTCPAndUDP(port: UInt16 = 0) -> UInt16? {
        let tcp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard tcp >= 0 else { return nil }
        defer { close(tcp) }
        let udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard udp >= 0 else { return nil }
        defer { close(udp) }
        var endpoint = address(port)
        let available = withUnsafeMutablePointer(to: &endpoint) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { address in
                var length = socklen_t(MemoryLayout<sockaddr_in>.size)
                return Darwin.bind(tcp, address, length) == 0 &&
                    getsockname(tcp, address, &length) == 0 &&
                    Darwin.bind(udp, address, length) == 0
            }
        }
        return available ? UInt16(bigEndian: endpoint.sin_port) : nil
    }

    static func address(_ port: UInt16) -> sockaddr_in {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: UInt32(0x7f000001).bigEndian)
        return address
    }
}
