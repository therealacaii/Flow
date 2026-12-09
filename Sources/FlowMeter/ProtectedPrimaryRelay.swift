import Foundation

/// The TUN owns the outbound half of this per-session encrypted loopback link.
/// Replacing the receiver never edits the router's policy or gives a new process root access.
struct ProtectedPrimaryRelay {
    let configuration: Data
    let readinessPort: UInt16
    let proof: TunnelProof
    let xray: XrayBridge?

    var ports: Set<UInt16> {
        (xray?.ports ?? []).union([listener.port, readinessPort, proof.port])
    }

    private let listener: ScopedVPNRelay
    private let dns: VPNServerDNS
    private let occupied: Set<UInt16>

    func replacing(node: VPNNode, addresses: [String]) throws -> Self {
        try Self(node: node, addresses: addresses, listener: listener, dns: dns, occupied: occupied)
    }

    init(node: VPNNode, addresses: [String], listener: ScopedVPNRelay, dns: VPNServerDNS, occupied: Set<UInt16>) throws {
        typealias Object = [String: Any]
        try VPNTunnelConfig.checkEndpoint(node.host)
        guard addresses.count <= 64, !node.usesHapp else { throw VPNImportError.unsupported }
        self.listener = listener
        self.dns = dns
        self.occupied = occupied.union([listener.port])
        readinessPort = try LoopbackPort.availableForTCPAndUDP(excluding: self.occupied)
        proof = try TunnelProof.make(excluding: self.occupied.union([readinessPort]))
        let reserved = self.occupied.union([readinessPort, proof.port])
        xray = node.usesXray ? try XrayBridge(node: node, excluding: reserved) : nil

        let bootstrap = "primary-bootstrap"
        let remoteDNS = "primary-dns"
        var hosts: [String: [String]] = [:]
        if (try? TunnelPrefix.address(node.host)) == nil {
            guard !addresses.isEmpty else { throw VPNIssue("Перед запуском туннеля определите IP-адрес сервера.") }
            let name = node.host.hasSuffix(".") ? String(node.host.dropLast()) : node.host
            hosts[name] = try addresses.map {
                let ip = try TunnelPrefix.address($0)
                try VPNTunnelConfig.checkEndpoint(ip)
                return ip
            }
        }
        let servers: [Object] = [
            ["type": "hosts", "tag": bootstrap, "predefined": hosts],
            ["type": "https", "tag": remoteDNS, "server": dns.endpoint.address,
             "tls": ["enabled": true, "server_name": dns.endpoint.name], "detour": "selected"]
        ]
        var selected = try xray?.selected ?? VPNTunnelConfig.approvedOutbound(node)
        if xray == nil { selected["domain_resolver"] = bootstrap }
        var outs = [selected]
        var inbound = listener.inbound
        inbound["tag"] = "primary-in"
        var ins: [Object] = [
            inbound,
            ["type": "mixed", "tag": "readiness", "listen": "127.0.0.1", "listen_port": Int(readinessPort)]
        ]
        var rules: [Object] = [["inbound": ["readiness"], "action": "reject"]]
        if let xray {
            ins.append(xray.singBoxInbound)
            outs.append(xray.outerOutbound(resolver: bootstrap))
            rules.append(xray.outerRule(for: node))
        }
        if VPNEndpointImport.kinds.contains(node.kind) {
            // Packet endpoints need real destination addresses. Resolve names
            // received over the link inside this VPN, including after a switch.
            rules.append(["inbound": ["primary-in"], "action": "resolve", "server": remoteDNS])
        }
        var config: Object = [
            "log": ["disabled": true], "inbounds": ins, "outbounds": outs,
            "dns": ["servers": servers, "final": remoteDNS] as Object,
            "route": ["auto_detect_interface": true, "default_domain_resolver": bootstrap,
                      "rules": rules, "final": "selected"] as Object
        ]
        VPNEndpointImport.placeEndpoints(in: &config)
        configuration = try proof.attach(to: JSONSerialization.data(withJSONObject: config))
    }
}
