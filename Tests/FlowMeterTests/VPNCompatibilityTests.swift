import Foundation
import Testing
@testable import FlowMeter

struct VPNCompatibilityTests {
    typealias Object = [String: Any]
    private let id = "11f1f827-a06b-4ccd-af24-00dc9c932222"

    @Test @MainActor func formatsRoundTripIntoProxyTunnelAndProtectedRelay() throws {
        let key = Data(repeating: 7, count: 32).base64EncodedString()
        let fingerprint = Array(repeating: "AB", count: 32).joined(separator: ":")
        let sources = [
            """
            # exported client
            [Interface]
            PrivateKey = \(key)
            Address = 10.77.0.2/32
            DNS = 1.1.1.1
            [Peer]
            PublicKey = \(key)
            Endpoint = 192.0.2.2:51820
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 25
            """,
            "client\ndev tun\nproto udp\nremote 192.0.2.3 1194\nremote-cert-tls server\npeer-fingerprint \(fingerprint)",
            #"{"endpoints":[{"type":"openconnect","tag":"office","server":"https://192.0.2.4:443/vpn","flavor":"anyconnect","cookie":"test"}]}"#,
            "socks4a://test@192.0.2.5:1080", "socks4://192.0.2.6:1080",
            "ss://YWVzLTI1Ni1nY206ZXhhbXBsZQ@192.0.2.7:9443/?outline=1#Outline",
            #"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"192.0.2.8","port":443,"users":[{"id":"\#(id)","encryption":"none"}]}]},"streamSettings":{"network":"ws","security":"tls","wsSettings":{"path":"/request"}}}]}"#,
            """
            proxies:
              - {name: Secret, type: http, server: 192.0.2.9, port: 3128, username: test, password: '001'}
              - name: Example
                type: ss
                server: 192.0.2.10
                port: 8443
                cipher: aes-256-gcm
                password: password
            """,
            #"{"outbounds":[{"type":"snell","server":"192.0.2.22","server_port":4443,"version":4,"psk":"example"}]}"#,
            #"{"outbounds":[{"type":"hysteria","server":"192.0.2.22","server_port":4443,"up_mbps":10,"down_mbps":20,"tls":{"enabled":true}}]}"#
        ]
        let nodes = try sources.flatMap { try VPNImport.parse($0).nodes }
        #expect(nodes.count == sources.count + 1)
        let main = try #require(nodes.first)
        let targets = Dictionary(uniqueKeysWithValues: nodes.map { ($0.id, $0) })
        let rules = nodes.enumerated().map { VPNRouteRule(field: .domainSuffix, value: "site\($0.offset).example", action: .server, serverID: $0.element.id) }
        let proxy = try VPNEngine.configuration(node: main, port: 2080, routes: rules, targets: targets)
        let tun = try VPNTunnelConfig.configuration(node: main, settings: .init(mode: .full, defaultDirect: true), routes: rules, targets: targets)
        let protected = try VPNTunnelConfig.protect(tun, relay: ScopedVPNRelay.make(excluding: []))
        let router = try #require(JSONSerialization.jsonObject(with: protected.router) as? Object)
        #expect(router["endpoints"] == nil)
        for config in [proxy, tun, protected.router, protected.relay] { try check(config) }
        let prepared = try PreparedTunnel(node: main, configuration: .init(settings: .init(mode: .full, defaultDirect: true),
                                        routes: rules, server: .init(killSwitch: true), targets: targets), addresses: [])
        let primary = try #require(prepared.primaryRelay)
        for node in nodes { try check(primary.replacing(node: node, addresses: []).configuration) }

    }

    @Test func mixedSourcesRejectUnsafeEntriesAndKeepValidSiblings() throws {
        let text = """
        proxies:
        - {type: ss, name: one, server: example.org, port: 443, cipher: aes-256-gcm, password: '0001'}
        - {type: socks5, server: host.invalid, port: 1080, dialer-proxy: other}
        - {type: ftp, server: host.invalid, port: 21}
        """
        let parsed = try VPNImport.parse(Data(text.utf8).base64EncodedString())
        #expect(parsed.summary?.received == 3 && parsed.skipped == 2)
        let out = try #require(JSONSerialization.jsonObject(with: parsed.nodes[0].outboundJSON) as? Object)
        #expect(out["password"] as? String == "0001")
        for bad in [
            #"{"endpoints":[{"type":"openconnect","server":"example.org","csd":{"wrapper_path":"/tmp/disallowed"}}]}"#,
            #"{"outbounds":[{"type":"ssh","server":"example.org","server_port":22,"private_key_path":"/tmp/private"}]}"#,
            "client\ndev tun\nremote example.org\nup /tmp/script",
            "[Interface]\nPrivateKey = test\nPostUp = bad"
        ] { #expect(throws: VPNImportError.self) { try VPNImport.parse(bad) } }
    }

    @Test func siteRuleOverridesAppAndMissingNodeIsRejected() throws {
        let batch = VPNDomainBatch("*.example.org example.org https://www.example.org/page *.*.org", appendingTo: [])
        #expect(batch.added == 2 && batch.invalid == 1 && batch.duplicates == 1)
        #expect(batch.rules.map(\.value) == ["example.org", "www.example.org"])
        let main = try VPNOutboundParser.parse("socks5://192.0.2.1:1080")
        let alternate = try VPNOutboundParser.parse("https://192.0.2.5:443")
        let rules = [
            VPNRouteRule(field: .domainSuffix, value: "missing.example.org", action: .server, serverID: "missing"),
            VPNRouteRule(field: .domainSuffix, value: "*.example.org", action: .server, serverID: alternate.id),
            VPNRouteRule(field: .processPath, value: "/Applications/Fixture.app", action: .server, serverID: main.id)
        ]
        let config = try VPNTunnelConfig.configuration(node: main, settings: .init(mode: .full, defaultDirect: true),
                                                       routes: rules, targets: [main.id: main, alternate.id: alternate])
        let root = try #require(JSONSerialization.jsonObject(with: config) as? Object)
        let routing = try #require(root["route"] as? Object)
        let generated = try #require(routing["rules"] as? [Object])
        #expect(generated.suffix(3).compactMap { $0["action"] as? String } == ["reject", "route", "route"])
        #expect(generated.suffix(2).first?["outbound"] as? String == VPNRuleDestinations.tag(alternate.id))
        #expect(generated.last?["outbound"] as? String == "selected")
        try check(config)
    }

    private func check(_ data: Data) throws {
        guard let path = ProcessInfo.processInfo.environment["FLOWMETER_TEST_SING_BOX"] else { return }
        let task = Process(), pipe = Pipe()
        task.executableURL = URL(filePath: path)
        task.arguments = ["check", "-c", "stdin"]
        task.standardInput = pipe
        try task.run()
        try pipe.fileHandleForWriting.write(contentsOf: data)
        try pipe.fileHandleForWriting.close()
        task.waitUntilExit()
        try #require(task.terminationStatus == 0)
    }
}
