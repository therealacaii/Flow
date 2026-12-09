import Foundation
import Testing
@testable import FlowMeter

struct VPNObservationTests {
    private typealias Object = [String: Any]

    @Test func compiledRuleIDsSurviveProofRulesAndDisabledRows() throws {
        let endpoint = try VPNObservationEndpoint()
        let node = try #require(VPNImport.parse("socks5://192.0.2.58:1080").nodes.first)
        let first = VPNRouteRule(field: .domainSuffix, value: "example.test", action: .server, appPath: "/Applications/Safari.app", ports: "443")
        var skipped = VPNRouteRule(field: .domainSuffix, value: "off.test", action: .direct)
        skipped.disabled = true
        let last = VPNRouteRule(field: .domainSuffix, value: "other.test", action: .block)
        let rules = [first, skipped, last]
        let sys = try VPNTunnelConfig.configuration(node: node, settings: .init(mode: .full, defaultDirect: true), routes: rules)
        let proof = try TunnelProof.make(excluding: [endpoint.port])
        let authenticated = try endpoint.attach(to: proof.attach(to: sys), rules: rules)
        let config = try #require(JSONSerialization.jsonObject(with: authenticated) as? Object)
        let route = try #require(config["route"] as? Object)
        let compiled = try #require(route["rules"] as? [Object])
        let options = try #require(route["flow_observation"] as? Object)
        let ids = try #require(options["rules"] as? [String])
        #expect(ids.count == compiled.count && ids.count > 2)
        let serviceRows = ids.dropLast(2)
        #expect(serviceRows == Array(repeating: "", count: serviceRows.count)[...])
        #expect(ids.suffix(2) == [first.id.uuidString, last.id.uuidString])
        #expect(options["port"] as? Int == Int(endpoint.port))
        #expect((config["log"] as? [String: Bool])?["disabled"] == true)
        #expect(config["experimental"] == nil)
    }

    @Test func onlyTheRouterReceivesAnObservationChannelWithProtectedRelay() throws {
        let rule = VPNRouteRule(field: .domainSuffix, value: "example.test", action: .server)
        let node = try #require(VPNImport.parse("socks5://192.0.2.58:1080").nodes.first)
        let config = TunnelConfiguration(settings: .init(mode: .full, defaultDirect: true), routes: [rule],
                                         server: .init(killSwitch: true))
        let prepared = try PreparedTunnel(node: node, configuration: config, addresses: ["192.0.2.58"])
        let payload = try #require(PropertyListSerialization.propertyList(from: prepared.payload, format: nil) as? Object)
        func route(_ key: String) throws -> Object {
            let data = try #require(payload[key] as? Data)
            let root = try #require(JSONSerialization.jsonObject(with: data) as? Object)
            return try #require(root["route"] as? Object)
        }
        let observer = try #require(try route("configuration")["flow_observation"] as? Object)
        #expect(observer["port"] as? Int == Int(prepared.observationEndpoint.port))
        #expect((observer["rules"] as? [String])?.last == rule.id.uuidString)
        let primary = try #require(prepared.primaryRelay)
        let root = try #require(JSONSerialization.jsonObject(with: primary.configuration) as? Object)
        #expect((root["route"] as? Object)?["flow_observation"] == nil)
        #expect(payload["relayConfiguration"] == nil)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["POTOK_TUNNEL_QA_CORE"] != nil))
    func nativeDiagnosticsAuthenticateRequestsAndResponsesOnLoopback() async throws {
        let endpoint = try VPNObservationEndpoint()
        let fixture: Object = [
            "log": ["disabled": true],
            "inbounds": [],
            "outbounds": [["type": "block", "tag": "selected"]],
            "route": ["final": "selected", "rules": []] as Object
        ]
        let config = try endpoint.attach(to: JSONSerialization.data(withJSONObject: fixture), rules: [])
        let process = Process(), input = Pipe()
        process.executableURL = URL(filePath: try #require(ProcessInfo.processInfo.environment["POTOK_TUNNEL_QA_CORE"]))
        process.arguments = ["run", "-c", "stdin"]
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        defer { if process.isRunning { process.terminate(); process.waitUntilExit() } }
        try input.fileHandleForWriting.write(contentsOf: config)
        try input.fileHandleForWriting.close()

        var groups: [String: VPNObservedGroupStatus]?
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while groups == nil, process.isRunning, ContinuousClock.now < deadline {
            groups = try? await endpoint.groups()
            if groups == nil { try await Task.sleep(for: .milliseconds(50)) }
        }
        let snapshot = try #require(groups)
        #expect(snapshot.isEmpty)
        let session = try await endpoint.start()
        let result = try await session.finish()
        #expect(result.events.isEmpty && result.dropped == 0 && !result.timedOut)
    }
}
