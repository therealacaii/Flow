import Foundation
import Combine
import Testing
@testable import FlowMeter

@Suite @MainActor
struct VPNEngineTests {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_HELPERS"] != nil))
    func cancelledProbeRetainsBothSupervisorsUntilOff() async throws {
        let helpers = URL(filePath: try #require(ProcessInfo.processInfo.environment["FLOWMETER_TEST_XRAY_HELPERS"]))
        let engine = VPNEngine(executable: helpers.appending(path: "sing-box"))
        let candidate = try VPNOutboundParser.parse("vless://11111111-2222-4333-8444-555555555555@127.0.0.1:31104?type=xhttp&path=%2Fprobe")
        var states: [VPNEngineState] = []
        let observation = engine.$state.dropFirst().sink { state in
            states.append(state)
            #expect(VPNProbe.hasRunningProbes)
            // Cancel synchronously on launch, before readiness can initiate an HTTPS request.
            if states.count == 1 { withUnsafeCurrentTask { $0?.cancel() } }
        }
        defer { observation.cancel() }
        let queued = Task { await VPNProbe.measure(candidate, engine: engine) }
        queued.cancel()
        _ = await queued.value
        #expect(states.isEmpty)
        let probe = Task { await VPNProbe.measure(candidate, engine: engine) }
        #expect(await probe.value == nil)
        #expect(states.first == .starting && states.last == .off)
        #expect(engine.state == .off && engine.port == nil)
        #expect(!VPNProbe.hasRunningProbes)
    }

    private func node(_ port: Int, kind: String = "socks") throws -> VPNNode {
        let obj: [String: Any] = ["type": kind, "server": "127.0.0.1", "server_port": port]
        return VPNNode(id: "qa", name: "QA", kind: kind, host: "127.0.0.1", port: port,
                       outboundJSON: try JSONSerialization.data(withJSONObject: obj))
    }

    @Test func latencyProbeKeepsXrayLoopbackHopAndPinsOnlyItsOuterConnection() throws {
        let candidate = try VPNOutboundParser.parse("vless://ba22b1db-34bd-4408-8454-fb7e1c7d2e18@192.0.2.9:443?type=xhttp")
        let bridge = try XrayBridge(node: candidate, excluding: [18712])
        let config = try VPNEngine.configuration(node: candidate, port: 18712, routes: [], xray: bridge,
                                                 probeBinding: .init(interface: "en7"))
        let root = try #require(JSONSerialization.jsonObject(with: config) as? [String: Any])
        let outbounds = try #require(root["outbounds"] as? [[String: Any]])
        #expect(outbounds.first { $0["tag"] as? String == "selected" }?["bind_interface"] as? String == "lo0")
        #expect(outbounds.contains { $0["tag"] as? String == "xray-outer" })
        let route = try #require(root["route"] as? [String: Any])
        #expect(route["default_interface"] as? String == "en7")
        let rules = try #require(route["rules"] as? [[String: Any]])
        #expect(rules.contains { $0["inbound"] as? [String] == ["xray-uplink"] && $0["override_address"] as? String == "192.0.2.9" })
        let local = try VPNOutboundParser.parse("socks5://127.0.0.1:10808")
        #expect(VPNProbeBinding.forNode(local)?.interface == "lo0")
    }

    @Test func createsLoopbackOnlyListenerAndOrderedRoutes() throws {
        let rules = [
            VPNRouteRule(field: .domainSuffix, value: "example.com", action: .block),
            VPNRouteRule(field: .processPath, value: "/usr/bin/curl", action: .server),
            VPNRouteRule(field: .ipCIDR, value: "127.0.0.1/32", action: .direct)
        ]
        let data = try VPNEngine.configuration(node: node(9999), port: 2080, routes: rules)
        let root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let inbound = try #require((root["inbounds"] as? [[String: Any]])?.first)
        #expect(inbound["type"] as? String == "mixed")
        #expect(inbound["listen"] as? String == "127.0.0.1")
        #expect(inbound["listen_port"] as? Int == 2080)
        let route = try #require(root["route"] as? [String: Any])
        #expect(route["final"] as? String == "selected")
        let entries = try #require(route["rules"] as? [[String: Any]])
        #expect(entries.compactMap { $0["action"] as? String } == ["reject", "route", "route"])
        #expect(entries.compactMap { $0["outbound"] as? String } == ["selected", "direct"])
        #expect(entries[0]["domain_suffix"] as? [String] == ["example.com"])
        #expect(entries[1]["process_path"] as? [String] == ["/usr/bin/curl"])
        #expect(entries[2]["ip_cidr"] as? [String] == ["127.0.0.1/32"])
    }

    @Test func rejectsInvalidConfigurationBeforeLaunching() throws {
        let engine = VPNEngine(executable: nil)
        engine.start(node: try node(9999, kind: "tun"), port: 1234)
        #expect(engine.state == .failed && engine.port == nil)
        engine.start(node: try node(9999), port: 65536)
        #expect(engine.state == .failed && engine.port == nil)
        engine.start(node: try node(9999), port: 18888)
        #expect(engine.state == .failed && engine.message.contains("ядро"))
        engine.stop()
        #expect(engine.state == .off)
    }
}
