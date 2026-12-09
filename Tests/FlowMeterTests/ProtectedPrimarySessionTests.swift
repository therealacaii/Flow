import Foundation
import Testing
@testable import FlowMeter

@Suite @MainActor
struct ProtectedPrimarySessionTests {
    private func node(_ host: String) throws -> VPNNode {
        let outbound: [String: Any] = ["type": "socks", "server": host, "server_port": 1080]
        return VPNNode(id: host, name: "QA", kind: "socks", host: host, port: 1080,
                       outboundJSON: try JSONSerialization.data(withJSONObject: outbound))
    }

    private func waitUntil(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(15)
        while !condition() && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(50))
        }
        try #require(condition())
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["POTOK_TUNNEL_QA_CORE"] != nil))
    func replacesOnlyConfirmedRelayAndRollsBackOnFailureOrCancellation() async throws {
        let path = try #require(ProcessInfo.processInfo.environment["POTOK_TUNNEL_QA_CORE"])
        let first = try node("192.0.2.1"), second = try node("192.0.2.2")
        let initial = try ProtectedPrimaryRelay(node: first, addresses: [first.host],
                                                listener: .make(excluding: []), dns: .cloudflare, occupied: [])
        let engine = VPNEngine(executable: URL(fileURLWithPath: path))
        let session = ProtectedPrimarySession(initial, engine: engine)
        defer { session.stop() }
        try await waitUntil { session.isRunning && initial.proof.responds() }

        // All traffic stays on loopback. The external health result is supplied
        // explicitly so the test cannot contact a real VPN or public service.
        var cuts = 0
        await #expect(throws: (any Error).self) {
            _ = try await session.replace(to: node("127.0.0.1"), guardReady: { true },
                                          verifyPath: { true }, onCutover: { cuts += 1 })
        }
        #expect(cuts == 0 && session.isRunning && initial.proof.responds())

        await #expect(throws: (any Error).self) {
            _ = try await session.replace(to: second, guardReady: { true },
                                          verifyPath: { false }, onCutover: { cuts += 1 })
        }
        try await waitUntil { session.isRunning && initial.proof.responds() }
        #expect(cuts == 1 && session.committed.proof == initial.proof)

        var checking = false
        let pending = Task {
            try await session.replace(to: second, guardReady: { true }, verifyPath: {
                checking = true
                try? await Task.sleep(for: .seconds(10))
                return true
            }, onCutover: { cuts += 1 })
        }
        try await waitUntil { checking }
        await #expect(throws: (any Error).self) {
            _ = try await session.replace(to: first, guardReady: { true },
                                          verifyPath: { true }, onCutover: { cuts += 1 })
        }
        pending.cancel()
        await #expect(throws: CancellationError.self) { _ = try await pending.value }
        try await waitUntil { session.isRunning && initial.proof.responds() }
        #expect(cuts == 2)

        let addresses = try await session.replace(to: second, guardReady: { true },
                                                  verifyPath: { true }, onCutover: { cuts += 1 })
        #expect(addresses == [second.host] && cuts == 3)
        let replacement = session.committed.proof
        #expect(replacement != initial.proof && replacement.responds() && !initial.proof.responds())
        await #expect(throws: (any Error).self) {
            _ = try await session.replace(to: first, guardReady: { true },
                                          verifyPath: { session.stop(); return true }, onCutover: {})
        }
        try await waitUntil { engine.state == .off }
        #expect(!replacement.responds() && !initial.proof.responds())
    }
}
