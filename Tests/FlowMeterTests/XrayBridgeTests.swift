import Foundation
import CryptoKit
import Network
import Testing
@testable import FlowMeter

struct XrayBridgeTests {
    private typealias Object = [String: Any]
    private let user = "ba22b1db-34bd-4408-8454-fb7e1c7d2e18"
    private let realityKey = Data(repeating: 7, count: 32).base64EncodedString()
        .replacingOccurrences(of: "=", with: "")

    @Test func importsAliasesAndRestrictsSubscriptionTransportOptions() throws {
        let base = "vless://\(user)@proxy.example:443?mode=stream-up&path=%2Fvpn&host=front.example"
        let first = try VPNOutboundParser.parse(base + "&type=xhttp#Первый")
        let second = try VPNOutboundParser.parse(base + "&type=splithttp#Второй")
        #expect(first.id == second.id && second.protocolName == "VLESS · XHTTP")
        #expect(try JSONDecoder().decode(VPNNode.self, from: JSONEncoder().encode(first)) == first)
        let old = try VPNOutboundParser.parse("socks5://example.test:1080")
        #expect(try JSONDecoder().decode(VPNNode.self, from: JSONEncoder().encode(old)).usesXray == false)
        #expect(throws: VPNImportError.unsupportedXHTTP) {
            try VPNOutboundParser.parse(base + "&type=xhttp&extra=%7B%22downloadSettings%22%3A%7B%7D%7D")
        }
        #expect(throws: VPNImportError.unsupportedXHTTP) {
            try VPNOutboundParser.parse(base + "&type=xhttp&security=tls&allowInsecure=1")
        }
    }

    @Test(arguments: [
        ("mode=packet-up", true),
        ("mode=auto", true),
        ("mode=packet-up&security=tls&alpn=http%2F1.1", true),
        ("mode=packet-up&security=tls&alpn=h2", false),
        ("mode=stream-up", false)
    ])
    func isolatesHTTP1PacketUploadPoolsBySession(options: String, isolated: Bool) throws {
        let node = try VPNOutboundParser.parse("vless://\(user)@proxy.example:443?type=xhttp&\(options)")
        let bridge = try XrayBridge(node: node, excluding: [])
        let config = try #require(JSONSerialization.jsonObject(with: bridge.configuration) as? Object)
        let outbound = try #require((config["outbounds"] as? [Object])?.first)
        let stream = try #require(outbound["streamSettings"] as? Object)
        let transport = try #require(stream["xhttpSettings"] as? Object)
        #expect((transport["xmux"] as? [String: Int]) == (isolated ? ["cMaxReuseTimes": 1] : nil))
    }

    @Test func legacyAndFlatXraySettingsBuildTheSameSingleDestination() throws {
        let account: Object = ["id": user, "encryption": "none", "level": 1, "email": "test@example.invalid"]
        var endpoint: Object = ["address": "edge.example", "port": 443]
        var input: Object = ["protocol": "vless", "streamSettings": ["network": "xhttp"]]
        input["settings"] = endpoint.merging(account) { _, value in value }
        let flat = try VPNXrayImport.parse(input)
        endpoint["users"] = [account]
        input["settings"] = ["vnext": [endpoint]]
        let old = try VPNXrayImport.parse(input)
        #expect(flat.id == old.id)
        let bridge = try XrayBridge(node: old, excluding: [])
        let config = try #require(JSONSerialization.jsonObject(with: bridge.configuration) as? Object)
        let outbounds = try #require(config["outbounds"] as? [Object])
        let remote = try #require(outbounds[0]["settings"] as? Object)
        let local = try #require(outbounds[1]["settings"] as? Object)
        #expect(remote["id"] as? String == user && remote["address"] as? String == "edge.example")
        #expect(remote["level"] == nil && remote["email"] == nil)
        #expect(remote["vnext"] == nil && local["servers"] == nil && local["address"] as? String == "127.0.0.1")
        input["settings"] = ["vnext": [endpoint], "address": "extra.example"] as Object
        #expect(throws: VPNImportError.self) { try VPNXrayImport.parse(input) }
        input["settings"] = endpoint
        #expect(throws: VPNImportError.self) { try VPNXrayImport.parse(input) }
        input["settings"] = ["address": "edge.example", "port": 443, "id": user, "level": true] as Object
        #expect(throws: VPNImportError.self) { try VPNXrayImport.parse(input) }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_HELPERS"] != nil))
    func acceptsXrayAndSingBoxConfigurations() throws {
        let helpers = try helpersURL()
        let configs = [
            "vless://\(user)@proxy.example:443?type=xhttp&security=reality&sni=front.example&pbk=\(realityKey)&sid=abcd&spx=%2Fprobe&mode=stream-up",
            "vmess://\(user)@proxy.example:443?type=splithttp&security=tls&alpn=h2&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-300%22%7D",
            "trojan://synthetic-password@proxy.example:443?type=xhttp&mode=stream-one"
        ]
        for link in configs {
            let node = try VPNOutboundParser.parse(link)
            let proof = try TunnelProof.make()
            let bridge = try XrayBridge(node: node, excluding: [proof.port])
            try check(helpers.appendingPathComponent("xray"), ["run", "-test", "-c", "stdin:"], bridge.configuration)
            let options = VPNTunnelSettings(mode: .full, defaultDirect: true)
            let routes = [VPNRouteRule(field: .domainSuffix, value: "protected.example", action: .server)]
            let tun = try VPNTunnelConfig.configuration(node: node, settings: options, routes: routes,
                                                        bootstrapAddresses: ["192.0.2.10"],
                                                        serverSettings: .init(killSwitch: true), xray: bridge)
            let config = try proof.attach(to: tun, domains: ["protected.example"])
            try check(helpers.appendingPathComponent("sing-box"), ["check", "-c", "stdin"], config)
        }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_HELPERS"] != nil))
    @MainActor func connectsAndKeepsTheSelectedTrafficClosedUntilXrayReturns() async throws {
        let helpers = try helpersURL()
        let selectedHTTP = try await origin()
        let directHTTP = try await origin()
        defer { selectedHTTP.cancel(); directHTTP.cancel() }
        let selectedPort = try #require(selectedHTTP.port?.rawValue)
        let directPort = try #require(directHTTP.port?.rawValue)
        let occupied: Set<UInt16> = [selectedPort, directPort]
        let remotePort = try TunnelProof.make(excluding: occupied).port
        let proxyPort = try TunnelProof.make(excluding: occupied.union([remotePort])).port
        let diagnostics = ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_DIAGNOSTICS"] != nil
        let remoteConfig = try JSONSerialization.data(withJSONObject: [
            "log": ["loglevel": diagnostics ? "debug" : "none"],
            "inbounds": [[
                "listen": "127.0.0.1", "port": Int(remotePort), "protocol": "vless",
                "settings": ["clients": [["id": user]], "decryption": "none"],
                "streamSettings": ["network": "xhttp", "xhttpSettings": ["path": "/vpn", "mode": "packet-up"]]
            ] as Object],
            "outbounds": [["protocol": "freedom", "settings": [
                "finalRules": [["action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": Int(selectedPort)]]
            ]] as Object]
        ])
        let xrayExecutable = helpers.appendingPathComponent("xray")
        func startRemote() throws -> Process {
            try run(xrayExecutable, ["run", "-c", "stdin:"], remoteConfig, diagnostics: diagnostics)
        }
        var remote = try startRemote()
        defer { if remote.isRunning { remote.terminate() }; remote.waitUntilExit() }
        let remoteEndpoint = try #require(NWEndpoint.Port(rawValue: remotePort))
        func remoteIsReady() async -> Bool {
            let (step, _) = await RouteProbe.connect(host: "127.0.0.1", address: "127.0.0.1", tls: false,
                                                     port: remoteEndpoint)
            return step.status == .ok
        }
        try await waitUntil(remoteIsReady)

        let engine = VPNEngine(executable: helpers.appendingPathComponent("sing-box"))
        let localNode = try VPNOutboundParser.parse(
            "vless://\(user)@127.0.0.1:\(remotePort)?type=xhttp&path=%2Fvpn&mode=packet-up"
        )
        engine.start(node: localNode, port: Int(proxyPort), observe: true)
        defer { engine.stop() }
        try await waitUntil { engine.state != .starting }
        try #require(engine.state == .connected, "\(engine.message)")
        let endpoint = try #require(engine.observationEndpoint)
        let session = try await endpoint.start()
        #expect(try await request(proxy: proxyPort, destination: selectedPort) == "flow")
        let capture = try await session.finish()
        let event = try #require(capture.events.first)
        #expect(capture.events.count == 1 && event.port == Int(selectedPort))
        #expect(event.outbound == "selected" && event.usedDefault)
        #expect(event.host == nil && event.ip == "127.0.0.1")
        #expect(event.status == .closed || event.status == .routed)
        engine.stop()
        try await waitUntil { engine.state == .off }

        let node = try VPNOutboundParser.parse(
            "vless://\(user)@proxy.invalid:\(remotePort)?type=splithttp&path=%2Fvpn&mode=packet-up"
        )
        let bridge = try XrayBridge(node: node, excluding: occupied.union([remotePort, proxyPort]))
        let routes = [VPNRouteRule(field: .ipCIDR, value: "127.0.0.1/32", action: .server)]
        let tun = try VPNTunnelConfig.configuration(node: node, settings: .init(mode: .full, defaultDirect: true),
                                                    routes: routes, bootstrapAddresses: ["192.0.2.10"],
                                                    serverSettings: .init(killSwitch: true), xray: bridge)
        // Retain the generated routing and replace the system TUN and remote
        // address with loopback fixtures for an unprivileged test.
        var router = try #require(JSONSerialization.jsonObject(with: tun) as? Object)
        if diagnostics { router["log"] = ["level": "debug"] }
        var inbounds = try #require(router["inbounds"] as? [Object])
        inbounds[0] = ["type": "mixed", "tag": "tun-in", "listen": "127.0.0.1", "listen_port": Int(proxyPort)]
        router["inbounds"] = inbounds
        var route = try #require(router["route"] as? Object)
        route.removeValue(forKey: "auto_detect_interface")
        var rules = try #require(route["rules"] as? [Object])
        rules[0]["override_address"] = "127.0.0.1"
        rules[1]["port"] = [Int(selectedPort)]
        route["rules"] = rules
        router["route"] = route
        let singBox = helpers.appendingPathComponent("sing-box")
        let routerProcess = try run(singBox, ["run", "-c", "stdin"], JSONSerialization.data(withJSONObject: router),
                                    diagnostics: diagnostics)
        defer { if routerProcess.isRunning { routerProcess.terminate() }; routerProcess.waitUntilExit() }
        let initial = try XrayProcess(bridge, helpers: helpers)
        defer { initial.stop() }
        try await waitUntil { initial.isReady || !initial.isRunning }
        try #require(initial.isReady)
        try #require(try await request(proxy: proxyPort, destination: selectedPort) == "flow")
        initial.stop()
        try await waitUntil { !initial.isRunning }
        #expect(try await request(proxy: proxyPort, destination: selectedPort) == nil)
        #expect(try await request(proxy: proxyPort, destination: directPort) == "flow")

        let resumed = try XrayProcess(bridge, helpers: helpers)
        defer { resumed.stop() }
        try await waitUntil { resumed.isReady || !resumed.isRunning }
        try #require(resumed.isReady)
        #expect(try await request(proxy: proxyPort, destination: selectedPort) == "flow")

        remote.terminate()
        try await waitUntil { !remote.isRunning }
        #expect(try await request(proxy: proxyPort, destination: selectedPort) == nil)
        #expect(try await request(proxy: proxyPort, destination: directPort) == "flow")
        remote = try startRemote()
        try await waitUntil(remoteIsReady)
        #expect(resumed.isReady)
        #expect(try await request(proxy: proxyPort, destination: selectedPort) == "flow")
    }

    @Test(.serialized, .enabled(if: ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_HELPERS"] != nil),
          arguments: [false, true])
    @MainActor func pinnedSiteUsesItsOwnGatewayThroughTheProtectedTunnelRelay(pinnedXHTTP: Bool) async throws {
        let helpers = try helpersURL()
        let diagnostics = ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_DIAGNOSTICS"] != nil
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                               attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let script = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "Fixtures/loopback_http_origins.py")
        let origins = Process(), lifetime = Pipe()
        let runtime = helpers.deletingLastPathComponent().appending(path: "Resources/Backend/runtime/bin/python3")
        origins.executableURL = FileManager.default.isExecutableFile(atPath: runtime.path)
            ? runtime : URL(filePath: "/usr/bin/python3")
        origins.arguments = ["-I", "-B", script.path, directory.path]
        origins.standardInput = lifetime
        try origins.run()
        defer {
            try? lifetime.fileHandleForWriting.close()
            if origins.isRunning { origins.terminate() }
            origins.waitUntilExit()
        }
        let ready = directory.appending(path: "ports.json")
        try await waitUntil { FileManager.default.fileExists(atPath: ready.path) || !origins.isRunning }
        try #require(origins.isRunning)
        let ports = try JSONDecoder().decode([UInt16].self, from: Data(contentsOf: ready))
        try #require(ports.count == 2)
        let primaryHTTP = ports[0], pinnedHTTP = ports[1]
        let certificate = directory.appending(path: "cert.pem")
        let directOrigin = try await origin("direct")
        defer { directOrigin.cancel() }
        let directHTTP = try #require(directOrigin.port).rawValue
        var occupied: Set<UInt16> = [primaryHTTP, pinnedHTTP, directHTTP]
        func nextPort() throws -> UInt16 {
            let port = try LoopbackPort.availableForTCPAndUDP(excluding: occupied)
            occupied.insert(port)
            return port
        }
        let primaryPort = try nextPort(), pinnedPort = try nextPort(), proxyPort = try nextPort()
        let xray = helpers.appendingPathComponent("xray")
        let core = helpers.appendingPathComponent("sing-box")
        func gateway(port: UInt16, originPort: UInt16, xhttp: Bool) throws -> Process {
            var inbound: Object = ["listen": "127.0.0.1", "port": Int(port), "protocol": "vless",
                                   "settings": ["clients": [["id": user]], "decryption": "none"] as Object]
            if xhttp {
                inbound["streamSettings"] = ["network": "xhttp", "xhttpSettings": ["path": "/test", "mode": "packet-up"]] as Object
            }
            let config: Object = [
                "log": ["loglevel": diagnostics ? "debug" : "none"],
                "inbounds": [inbound],
                "outbounds": [["protocol": "freedom", "settings": ["redirect": "127.0.0.1:\(originPort)",
                             "finalRules": [["action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": Int(originPort)] as Object]] as Object]]
            ]
            return try run(xray, ["run", "-c", "stdin:"], JSONSerialization.data(withJSONObject: config),
                           diagnostics: diagnostics)
        }
        func waitForGateway(_ gateway: Process, port: UInt16,
                            sourceLocation: SourceLocation = #_sourceLocation) async throws {
            let peer = try #require(NWEndpoint.Port(rawValue: port), sourceLocation: sourceLocation)
            try await waitUntil(sourceLocation: sourceLocation) {
                guard gateway.isRunning else { return true }
                let (step, _) = await RouteProbe.connect(host: "127.0.0.1", address: "127.0.0.1", tls: false, port: peer)
                return step.status == .ok
            }
            try #require(gateway.isRunning, "The fixture gateway exited before accepting TCP.",
                         sourceLocation: sourceLocation)
        }
        let primaryGateway = try gateway(port: primaryPort, originPort: primaryHTTP, xhttp: true)
        defer { if primaryGateway.isRunning { primaryGateway.terminate() }; primaryGateway.waitUntilExit() }
        var pinnedGateway = try gateway(port: pinnedPort, originPort: pinnedHTTP, xhttp: pinnedXHTTP)
        defer { if pinnedGateway.isRunning { pinnedGateway.terminate() }; pinnedGateway.waitUntilExit() }
        try await waitForGateway(primaryGateway, port: primaryPort)
        try await waitForGateway(pinnedGateway, port: pinnedPort)

        func node(_ host: String, _ port: UInt16, xhttp: Bool) throws -> VPNNode {
            let transport = xhttp ? "?type=xhttp&path=%2Ftest&mode=packet-up" : ""
            return try VPNOutboundParser.parse("vless://\(user)@\(host):\(port)\(transport)")
        }
        let main = try node("10.77.1.11", primaryPort, xhttp: true)
        let pinned = try node("10.77.1.22", pinnedPort, xhttp: pinnedXHTTP)
        let rule = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, serverID: pinned.id)
        let primaryRule = VPNRouteRule(field: .domainSuffix, value: "control.test", action: .server)
        let fixedMain = VPNRouteRule(field: .domainSuffix, value: "fixed.test", action: .server, serverID: main.id)
        let configuration = TunnelConfiguration(settings: .init(mode: .full, defaultDirect: true),
                                               routes: [rule, primaryRule, fixedMain], server: .init(killSwitch: true),
                                               targets: [pinned.id: pinned, main.id: main])
        let prepared = try PreparedTunnel(node: main, configuration: configuration, addresses: [], excluding: occupied)
        let payload = try #require(PropertyListSerialization.propertyList(from: prepared.payload, format: nil) as? Object)
        let rawRouter = try #require(payload["configuration"] as? Data)
        let rawRelay = try #require(payload["relayConfiguration"] as? Data)
        func localConfiguration(_ raw: Data) throws -> Data {
            var object = try #require(JSONSerialization.jsonObject(with: raw) as? Object)
            var route = try #require(object["route"] as? Object)
            route.removeValue(forKey: "auto_detect_interface")
            // Keep the protected relay, site DNS, user rules and Xray uplink tags.
            // Pin external transports and every fixture gateway to loopback.
            var rules = route["rules"] as? [Object] ?? []
            for index in rules.indices where [main.host, pinned.host].contains(rules[index]["override_address"] as? String ?? "") {
                rules[index]["override_address"] = "127.0.0.1"
            }
            route["rules"] = rules
            object["route"] = route
            var inputs = try #require(object["inbounds"] as? [Object])
            if let index = inputs.firstIndex(where: { $0["type"] as? String == "tun" }) {
                inputs[index] = ["type": "mixed", "tag": "tun-in", "listen": "127.0.0.1", "listen_port": Int(proxyPort)]
            }
            object["inbounds"] = inputs
            var outputs = object["outbounds"] as? [Object] ?? []
            for index in outputs.indices where [main.host, pinned.host].contains(outputs[index]["server"] as? String ?? "") {
                outputs[index]["server"] = "127.0.0.1"
            }
            object["outbounds"] = outputs
            if var dns = object["dns"] as? Object, var servers = dns["servers"] as? [Object] {
                for index in servers.indices where servers[index]["type"] as? String == "https" {
                    servers[index] = ["type": "hosts", "tag": try #require(servers[index]["tag"]),
                                      "predefined": ["public-ech-cover.example": ["127.0.0.1"]]]
                }
                dns["servers"] = servers
                object["dns"] = dns
            }
            if diagnostics { object["log"] = ["level": "debug", "timestamp": true] }
            return try JSONSerialization.data(withJSONObject: object)
        }
        let relay = try run(core, ["run", "-c", "stdin"], localConfiguration(rawRelay), diagnostics: diagnostics)
        defer { if relay.isRunning { relay.terminate() }; relay.waitUntilExit() }
        let routerData = try localConfiguration(rawRouter)
        func launchRouter() throws -> Process {
            try run(core, ["run", "-c", "stdin"], routerData, diagnostics: diagnostics, directory: directory)
        }
        var router = try launchRouter()
        defer { if router.isRunning { router.terminate() }; router.waitUntilExit() }
        let primary = try #require(prepared.primaryRelay)
        var primaryCore = try run(core, ["run", "-c", "stdin"], localConfiguration(primary.configuration), diagnostics: diagnostics)
        defer { if primaryCore.isRunning { primaryCore.terminate() }; primaryCore.waitUntilExit() }
        var primaryXray = try primary.xray.map { try XrayProcess($0, helpers: helpers) }
        defer { primaryXray?.stop() }
        try await waitUntil {
            !primaryCore.isRunning || primaryXray?.isRunning == false ||
                (primaryXray?.isReady == true && primary.proof.responds())
        }
        try #require(primaryCore.isRunning)
        try #require(primaryXray?.isReady == true)
        let clientConfiguration = try #require(prepared.xray)
        let bridge = try XrayProcess(clientConfiguration, helpers: helpers)
        defer { bridge.stop() }
        try await waitUntil { bridge.isReady || !bridge.isRunning }
        try #require(bridge.isReady)
        let relayProof = try #require(prepared.relayProof)
        try await waitUntil { relayProof.responds() || !relay.isRunning }
        try #require(relay.isRunning)
        try await waitUntil { prepared.proof.responds() || !router.isRunning }
        try #require(router.isRunning)
        #expect(try await request(proxy: proxyPort, destination: 80, host: "control.test") == "primary gateway")
        #expect(try await request(proxy: proxyPort, destination: 443, host: "control.test",
                                  https: (certificate, "control.test")) == "primary gateway")
        #expect(try await request(proxy: proxyPort, destination: 80, host: "site.test") == "pinned gateway")
        #expect(try await request(proxy: proxyPort, destination: 80, host: "www.site.test") == "pinned gateway")
        func query(_ domain: String, _ type: String) throws -> String {
            let dig = Process(), output = Pipe()
            dig.executableURL = URL(filePath: "/usr/bin/dig")
            dig.arguments = ["@127.0.0.1", "-p", String(prepared.proof.port), "+short", "+tries=1", "+time=1", domain, type]
            dig.standardOutput = output
            try dig.run()
            dig.waitUntilExit()
            try #require(dig.terminationStatus == 0)
            return String(decoding: try output.fileHandleForReading.readToEnd() ?? Data(), as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        for type in ["A", "AAAA"] {
            let answer = try query("site.test", type)
            let prefix = try TunnelPrefix(type == "A" ? VPNTunnelConfig.siteIPv4 : VPNTunnelConfig.siteIPv6)
            try #require(try prefix.contains(TunnelPrefix(answer)))
            if type == "A" {
                // A browser can reuse this address after Save. Force the next
                // router to allocate another domain before the cached IP is used.
                router.terminate()
                router.waitUntilExit()
                router = try launchRouter()
                try await waitUntil { prepared.proof.responds() || !router.isRunning }
                try #require(router.isRunning)
                let nextAddress = try query("control.test", "A")
                try #require(try prefix.contains(TunnelPrefix(nextAddress)))
                #expect(nextAddress != answer)
            }
            let address = type == "A" ? answer : "[\(answer)]"
            #expect(try await request(proxy: proxyPort, destination: 80, host: address,
                                      httpHost: "public-ech-cover.example") == "pinned gateway")
            for name in ["site.test", "public-ech-cover.example"] {
                let result = try await request(proxy: proxyPort, destination: 443, host: address,
                                               https: (certificate, name))
                #expect(result == "pinned gateway", "Cached \(type) address, TLS name \(name).")
            }
        }
        // A missing receiver must close the primary route even though the TUN
        // policy, pinned rules and direct network remain available.
        primaryCore.terminate()
        primaryCore.waitUntilExit()
        primaryXray?.stop()
        #expect(try await request(proxy: proxyPort, destination: 80, host: "control.test") == nil)
        #expect(try await request(proxy: proxyPort, destination: 80, host: "fixed.test") == "primary gateway")
        #expect(try await request(proxy: proxyPort, destination: 80, host: "site.test") == "pinned gateway")
        #expect(try await request(proxy: proxyPort, destination: directHTTP) == "direct")

        let replacement = try primary.replacing(node: pinned, addresses: [])
        primaryXray = try replacement.xray.map { try XrayProcess($0, helpers: helpers) }
        primaryCore = try run(core, ["run", "-c", "stdin"], localConfiguration(replacement.configuration), diagnostics: diagnostics)
        try await waitUntil {
            !primaryCore.isRunning || primaryXray?.isRunning == false ||
                (primaryXray?.isReady != false && replacement.proof.responds())
        }
        try #require(primaryCore.isRunning)
        try #require(primaryXray?.isReady != false)
        #expect(try await request(proxy: proxyPort, destination: 80, host: "control.test") == "pinned gateway")
        #expect(try await request(proxy: proxyPort, destination: 80, host: "fixed.test") == "primary gateway")
        pinnedGateway.terminate()
        try await waitUntil { !pinnedGateway.isRunning }
        #expect(try await request(proxy: proxyPort, destination: 80, host: "site.test") == nil)
        #expect(try await request(proxy: proxyPort, destination: 80, host: "control.test") == nil)
        #expect(try await request(proxy: proxyPort, destination: 80, host: "fixed.test") == "primary gateway")
        #expect(try await request(proxy: proxyPort, destination: directHTTP) == "direct")
        pinnedGateway = try gateway(port: pinnedPort, originPort: pinnedHTTP, xhttp: pinnedXHTTP)
        try await waitForGateway(pinnedGateway, port: pinnedPort)
        #expect(try await request(proxy: proxyPort, destination: 80, host: "site.test") == "pinned gateway")
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_HELPERS"] != nil))
    @MainActor func servesDifferentSitesAndTheCallingProcessThroughTheirAssignedProxies() async throws {
        let helpers = try helpersURL()
        let core = helpers.appendingPathComponent("sing-box")
        let first = try await origin("first")
        let second = try await origin("second")
        defer { first.cancel(); second.cancel() }
        var ports: Set<UInt16> = []
        func port() throws -> UInt16 {
            let value = try TunnelProof.make(excluding: ports).port
            ports.insert(value)
            return value
        }
        let socksPort = try port(), httpPort = try port(), listen = try port()
        let upstreams: Object = [
            "log": ["disabled": true],
            "inbounds": [["type": "socks", "tag": "a", "listen": "127.0.0.1", "listen_port": Int(socksPort)] as Object,
                         ["type": "http", "tag": "b", "listen": "127.0.0.1", "listen_port": Int(httpPort)] as Object],
            "outbounds": [["type": "direct", "tag": "d"]],
            "route": ["rules": [
                ["inbound": ["a"], "action": "route", "outbound": "d", "override_address": "127.0.0.1", "override_port": Int(try #require(first.port).rawValue)] as Object,
                ["inbound": ["b"], "action": "route", "outbound": "d", "override_address": "127.0.0.1", "override_port": Int(try #require(second.port).rawValue)] as Object
            ]]
        ]
        let peers = try run(core, ["run", "-c", "stdin"], JSONSerialization.data(withJSONObject: upstreams))
        defer { if peers.isRunning { peers.terminate() }; peers.waitUntilExit() }
        let main = try VPNOutboundParser.parse("socks5://127.0.0.1:\(try port())")
        let socks = try VPNOutboundParser.parse("socks5://127.0.0.1:\(socksPort)")
        let http = try VPNOutboundParser.parse("http://127.0.0.1:\(httpPort)")
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let client = directory.appendingPathComponent("Client")
        let source = """
        #include <curl/curl.h>
        #include <stdlib.h>

        int main(int argc, char **argv) {
            if (argc != 3) return 1;
            CURL *curl = curl_easy_init();
            if (!curl) return 1;
            curl_easy_setopt(curl, CURLOPT_PROXY, argv[1]);
            curl_easy_setopt(curl, CURLOPT_NOPROXY, "");
            curl_easy_setopt(curl, CURLOPT_URL, argv[2]);
            curl_easy_setopt(curl, CURLOPT_TIMEOUT, 4L);
            curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
            if (getenv("FLOWMETER_TEST_XRAY_DIAGNOSTICS"))
                curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);
            CURLcode result = curl_easy_perform(curl);
            curl_easy_cleanup(curl);
            return (int)result;
        }
        """
        try check(URL(filePath: "/usr/bin/xcrun"), ["--sdk", "macosx", "clang", "-x", "c", "-", "-lcurl", "-o", client.path],
                  Data(source.utf8))
        func testApp(_ name: String) throws -> (URL, URL) {
            let bundle = directory.appendingPathComponent(name + ".app")
            let executable = bundle.appendingPathComponent("Contents/MacOS/Client")
            try FileManager.default.createDirectory(at: executable.deletingLastPathComponent(), withIntermediateDirectories: true)
            try FileManager.default.copyItem(at: client, to: executable)
            return (bundle, executable)
        }
        let (browser, firstClient) = try testApp("Fixture A")
        let (_, secondClient) = try testApp("Fixture B")
        let routes = [
            VPNRouteRule(field: .domainSuffix, value: "assets.site.invalid", action: .server, serverID: socks.id,
                         domainIsExact: true, appPath: browser.path, ports: "80", network: .tcp),
            VPNRouteRule(field: .domainSuffix, value: "*.site.invalid", action: .server, serverID: http.id),
            VPNRouteRule(field: .domainSuffix, value: "removed.invalid", action: .server, serverID: "missing"),
            VPNRouteRule(field: .processPath, value: "/usr/bin/curl", action: .server, serverID: socks.id)
        ]
        let data = try VPNEngine.configuration(node: main, port: Int(listen), routes: routes, targets: [socks.id: socks, http.id: http])
        var config = try #require(JSONSerialization.jsonObject(with: data) as? Object)
        let diagnostics = ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_DIAGNOSTICS"] != nil
        if diagnostics { config["log"] = ["level": "debug"] }
        let router = try run(core, ["run", "-c", "stdin"], JSONSerialization.data(withJSONObject: config), diagnostics: diagnostics)
        defer { if router.isRunning { router.terminate() }; router.waitUntilExit() }
        let endpoint = try #require(NWEndpoint.Port(rawValue: listen))
        try await waitUntil {
            let (step, _) = await RouteProbe.connect(host: "127.0.0.1", address: "127.0.0.1", tls: false, port: endpoint)
            return step.status == .ok
        }
        #expect(try await request(proxy: listen, destination: 80, host: "a.b.site.invalid") == "second")
        #expect(try await request(proxy: listen, destination: 80, host: "site.invalid") == "second")
        #expect(try await request(proxy: listen, destination: 80, host: "removed.invalid") == nil)
        #expect(try await request(proxy: listen, destination: 80, host: "outside.invalid") == "first")
        #expect(try await request(proxy: listen, destination: 80, host: "assets.site.invalid", executable: firstClient) == "first")
        #expect(try await request(proxy: listen, destination: 80, host: "assets.site.invalid", executable: secondClient) == "second")
        #expect(try await request(proxy: listen, destination: 80, host: "other.site.invalid", executable: firstClient) == "second")
        #expect(try await request(proxy: listen, destination: 443, host: "assets.site.invalid", executable: firstClient) == "second")
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_HELPERS"] != nil))
    @MainActor func connectsThroughAnImportedWireGuardProfileOnLoopback() async throws {
        let helpers = try helpersURL()
        let core = helpers.appendingPathComponent("sing-box")
        let origin = try await origin("wireguard")
        defer { origin.cancel() }
        let httpPort = Int(try #require(origin.port).rawValue)
        let clientKey = Curve25519.KeyAgreement.PrivateKey()
        let serverKey = Curve25519.KeyAgreement.PrivateKey()
        let wgPort = try ScopedVPNRelay.make(excluding: []).port
        let proxyPort = try TunnelProof.make(excluding: [wgPort]).port
        let peer: Object = [
            "type": "wireguard", "tag": "peer", "address": ["10.77.0.1/32"],
            "listen_port": Int(wgPort), "private_key": serverKey.rawRepresentation.base64EncodedString(),
            "peers": [["public_key": clientKey.publicKey.rawRepresentation.base64EncodedString(), "allowed_ips": ["10.77.0.2/32"]] as Object]
        ]
        let cfg: Object = ["log": ["disabled": true], "endpoints": [peer], "outbounds": [["type":"direct", "tag":"d"]],
                           "route": ["rules": [["inbound":["peer"], "action":"route", "outbound":"d",
                                                "override_address":"127.0.0.1", "override_port":httpPort] as Object]]]
        let remote = try run(core, ["run", "-c", "stdin"], JSONSerialization.data(withJSONObject: cfg))
        defer { if remote.isRunning { remote.terminate() }; remote.waitUntilExit() }
        let imported = try VPNImport.parse("""
        [Interface]
        PrivateKey = \(clientKey.rawRepresentation.base64EncodedString())
        Address = 10.77.0.2/32
        [Peer]
        PublicKey = \(serverKey.publicKey.rawRepresentation.base64EncodedString())
        AllowedIPs = 10.77.0.1/32
        Endpoint = 127.0.0.1:\(wgPort)
        """)
        let engine = VPNEngine(executable: core)
        engine.start(node: try #require(imported.nodes.first), port: Int(proxyPort))
        defer { engine.stop() }
        try await waitUntil { engine.state != .starting }
        try #require(engine.state == .connected)
        #expect(try await request(proxy: proxyPort, destination: 8080, host: "10.77.0.1") == "wireguard")
    }

    private func helpersURL() throws -> URL {
        URL(filePath: try #require(ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_HELPERS"]))
    }

    private func check(_ binary: URL, _ args: [String], _ config: Data) throws {
        let proc = try run(binary, args, config, diagnostics: true)
        proc.waitUntilExit()
        try #require(proc.terminationStatus == 0)
    }

    private func run(_ binary: URL, _ args: [String], _ config: Data, diagnostics: Bool = false, directory: URL? = nil) throws -> Process {
        let proc = Process(), input = Pipe()
        proc.currentDirectoryURL = directory
        proc.executableURL = binary
        proc.arguments = args
        proc.standardInput = input
        proc.standardOutput = diagnostics ? FileHandle.standardOutput : FileHandle.nullDevice
        if !diagnostics { proc.standardError = FileHandle.nullDevice }
        try proc.run()
        try input.fileHandleForWriting.write(contentsOf: config)
        try input.fileHandleForWriting.close()
        return proc
    }

    @MainActor private func origin(_ body: String = "flow") async throws -> NWListener {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: params, on: .any)
        let queue = DispatchQueue(label: "FlowMeter.XrayTestOrigin")
        listener.newConnectionHandler = { connection in
            connection.start(queue: queue)
            connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in
                connection.send(content: Data("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)".utf8),
                                contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
            }
        }
        listener.start(queue: queue)
        do { try await waitUntil { (listener.port?.rawValue ?? 0) > 0 } }
        catch { listener.cancel(); throw error }
        return listener
    }

    @MainActor private func waitUntil(sourceLocation: SourceLocation = #_sourceLocation,
                                    _ condition: () async -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(12)
        repeat {
            if await condition() { return }
            if ContinuousClock.now >= deadline { break }
            try await Task.sleep(for: .milliseconds(25))
        } while true
        try #require(Bool(false), "Fixture readiness timed out.", sourceLocation: sourceLocation)
    }

    @MainActor private func request(proxy: UInt16, destination: UInt16, host: String = "127.0.0.1",
                                    httpHost: String? = nil, https: (certificate: URL, name: String)? = nil) async throws -> String? {
        let curl = Process()
        curl.executableURL = URL(filePath: "/usr/bin/curl")
        curl.arguments = ["-q", "--silent", "--fail", "--noproxy", "", "--max-time", "4",
                          "--proxy", "socks5h://127.0.0.1:\(proxy)"]
        if let https {
            curl.arguments?.append(contentsOf: ["--cacert", https.certificate.path,
                                                "--connect-to", "\(https.name):\(destination):\(host):\(destination)",
                                                "https://\(https.name):\(destination)/"])
        } else {
            curl.arguments?.append("http://\(host):\(destination)/")
        }
        if let httpHost { curl.arguments?.append(contentsOf: ["--header", "Host: \(httpHost)"]) }
        if ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_DIAGNOSTICS"] != nil {
            curl.arguments?.append("--verbose")
        }
        return try await response(from: curl)
    }

    @MainActor private func request(proxy: UInt16, destination: UInt16, host: String, executable: URL) async throws -> String? {
        let client = Process()
        client.executableURL = executable
        client.arguments = ["socks5h://127.0.0.1:\(proxy)", "http://\(host):\(destination)/"]
        return try await response(from: client)
    }

    @MainActor private func response(from curl: Process) async throws -> String? {
        let output = Pipe()
        curl.standardOutput = output
        if ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_DIAGNOSTICS"] == nil {
            curl.standardError = FileHandle.nullDevice
        }
        try curl.run()
        defer { if curl.isRunning { curl.terminate() } }
        while curl.isRunning { try await Task.sleep(for: .milliseconds(20)) }
        guard curl.terminationStatus == 0, let response = try output.fileHandleForReading.readToEnd() else { return nil }
        return String(decoding: response, as: UTF8.self)
    }
}
