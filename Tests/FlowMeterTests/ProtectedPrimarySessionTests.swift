import Foundation
import Testing
@testable import FlowMeter

@Suite @MainActor
struct ProtectedPrimarySessionTests {
    @MainActor
    private final class FakeEngine: ProtectedPrimaryEngine {
        var state = VPNEngineState.failed
        var starts: [TunnelProof] = []
        func start(primaryRelay: ProtectedPrimaryRelay) {
            starts.append(primaryRelay.proof)
            state = .failed
        }
        func stop() { state = .off }
    }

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

    @Test func manualSwitchRollbackAndStopBypassAutomaticCooldown() async throws {
        let first = try node("192.0.2.1"), second = try node("192.0.2.2")
        let initial = try ProtectedPrimaryRelay(node: first, addresses: [first.host],
                                                listener: .make(excluding: []), dns: .cloudflare, occupied: [])
        let engine = FakeEngine()
        let session = ProtectedPrimarySession(initial, engine: engine)
        let now = ContinuousClock.now
        session.maintain(proofResponded: false, at: now)
        session.maintain(proofResponded: false, at: now + .seconds(1))
        #expect(engine.starts.count == 2)

        await #expect(throws: VPNIssue.self) {
            _ = try await session.replace(to: second, guardReady: { true }, verifyPath: { false },
                                          onCutover: { session.maintain(proofResponded: false, at: now + .seconds(90)) })
        }
        try #require(engine.starts.count == 4)
        #expect(engine.starts[2] != initial.proof && engine.starts[3] == initial.proof)
        session.maintain(proofResponded: false, at: now + .seconds(1))
        #expect(engine.starts.count == 4)
        session.stop()
        #expect(session.stoppedForQuit)
        engine.state = .failed // Late exit notification after shutdown.
        session.maintain(proofResponded: false, at: now + .seconds(120))
        #expect(engine.starts.count == 4)
    }

    @Test func threeMissesRequiredAndARespondingProofBreaksTheStreak() throws {
        let first = try node("192.0.2.1")
        let initial = try ProtectedPrimaryRelay(node: first, addresses: [first.host],
                                                listener: .make(excluding: []), dns: .cloudflare, occupied: [])
        let engine = FakeEngine()
        let session = ProtectedPrimarySession(initial, engine: engine)
        defer { session.stop() }
        engine.state = .connected
        let now = ContinuousClock.now
        for (i, ready) in [false, false, true, false, false].enumerated() {
            session.maintain(proofResponded: ready, at: now + .seconds(i))
        }
        #expect(engine.starts.count == 1)
        session.maintain(proofResponded: false, at: now + .seconds(5))
        #expect(engine.starts.count == 2)

        // A short recovery preserves the next four-second interval.
        engine.state = .connected
        session.maintain(proofResponded: true, at: now + .seconds(6))
        engine.state = .failed
        session.maintain(proofResponded: false, at: now + .seconds(8))
        session.maintain(proofResponded: false, at: now + .seconds(11))
        #expect(engine.starts.count == 3)

        engine.state = .connected
        for t in 12...72 { session.maintain(proofResponded: true, at: now + .seconds(t)) }
        engine.state = .failed
        session.maintain(proofResponded: false, at: now + .seconds(73))
        session.maintain(proofResponded: false, at: now + .seconds(76))
        #expect(engine.starts.count == 5)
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
