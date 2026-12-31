import Foundation
import Testing
@testable import FlowMeter

@Suite @MainActor
struct ProxyRetryTests {
    @Test func onlyStableReadinessResetsTheBudget() {
        var retry = ProxyRetry()
        let start = ContinuousClock.now
        #expect(retry.unexpectedExit(at: start) == .unconfirmed)
        retry.confirmed(at: start)
        #expect(retry.unexpectedExit(at: start) == .retry(.seconds(2)))
        retry.confirmed(at: start + .seconds(2))
        #expect(retry.unexpectedExit(at: start + .seconds(61)) == .retry(.seconds(4)))
        // A failed automatic launch counts even if it never reported READY.
        #expect(retry.unexpectedExit(at: start + .seconds(65)) == .retry(.seconds(8)))
        var unstable = retry
        unstable.confirmed(at: start + .seconds(73))
        #expect(unstable.unexpectedExit(at: start + .seconds(74)) == .exhausted)
        retry.confirmed(at: start + .seconds(73))
        #expect(retry.unexpectedExit(at: start + .seconds(133)) == .retry(.seconds(2)))
    }

    @MainActor private final class Gate {
        var delays: [Duration] = []
        var pending: CheckedContinuation<Void, Never>?
        var cancelled: Bool?
        var policy: ProxyRetryPolicy {
            ProxyRetryPolicy { delay in
                self.delays.append(delay)
                await withCheckedContinuation { self.pending = $0 }
                self.cancelled = Task.isCancelled
            }
        }

        func release() {
            pending?.resume()
            pending = nil
        }
    }

    private func waitUntil(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(5)
        while !condition(), ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(condition())
    }

    private final class IdleTunnel: TunnelEngine {
        override func stopForQuit() {}
    }

    @Test func xrayExitReplacesBothSupervisorsAndInvalidatesEarlierObservations() async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let host = folder.appending(path: "FlowVPNHost")
        let script = """
        #!/bin/sh
        if [ "$2" = xray ]; then
            echo xray >> bridges
            printf 'READY\\n'
            if [ ! -f exitNow ]; then
                n=0
                while [ ! -f exitNow ] && [ "$n" -lt 400 ]; do
                    sleep 0.02
                    n=$((n+1))
                done
                exit 1
            fi
        else
            echo sing-box >> routers
            printf 'READY\\n'
        fi
        exec /bin/cat >/dev/null
        """
        try Data(script.utf8).write(to: host)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: host.path)
        try FileManager.default.createSymbolicLink(at: folder.appending(path: "xray"), withDestinationURL: host)
        let gate = Gate()
        let engine = VPNEngine(executable: host, retryPolicy: gate.policy)
        let model = VPNModel(engine: engine, makeTunnel: { IdleTunnel() })
        let node = try VPNOutboundParser.parse(
            "vless://11111111-2222-4333-8444-555555555555@127.0.0.1:41283?type=xhttp&path=%2Fprobe")
        defer { model.disconnect(); gate.release() }
        model.startProxy(node)
        try await waitUntil { engine.state == .connected }
        let before = try #require(model.observedRoutingSession)
        let first = try #require(engine.observationEndpoint)
        try Data().write(to: folder.appending(path: "exitNow"))
        try await waitUntil { gate.pending != nil }
        #expect(!model.observedSessionStillOwnsRouting(before))
        #expect(model.observationEndpoint == nil)
        gate.release()
        try await waitUntil { engine.state == .connected }
        #expect(try #require(model.observedRoutingSession) != before)
        #expect(try #require(engine.observationEndpoint) != first)
        #expect(!model.observedSessionStillOwnsRouting(before))
        model.disconnect()
        try await waitUntil { engine.state == .off }
        for name in ["routers", "bridges"] {
            let starts = try String(contentsOf: folder.appending(path: name), encoding: .utf8)
            #expect(starts.split(separator: "\n").count == 2)
        }
    }

    enum Action: CaseIterable, Sendable {
        case stop, quit, replace, recover, exhaust, disabled, neverReady, portBusy, happ, legacyHapp
    }

    @Test(arguments: Action.allCases)
    func supervisorExit(_ action: Action) async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let host = folder.appending(path: "FlowVPNHost")
        let script = """
        #!/bin/sh
        echo "$2" >> launches
        if [ -f neverReady ]; then exit 1; fi
        if [ "$2" = 2080 ] && [ ! -f exitNow ]; then
            printf 'READY\\n'
            n=0
            while [ ! -f exitNow ] && [ "$n" -lt 500 ]; do
                sleep 0.02
                n=$((n+1))
            done
            if [ -f portBusy ]; then exit 22; fi
            exit 1
        fi
        if [ -f exhaust ]; then exit 1; fi
        printf 'READY\\n'
        exec /bin/cat >/dev/null
        """
        try Data(script.utf8).write(to: host)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: host.path)
        try Data().write(to: folder.appending(path: String(describing: action)))
        let gate = Gate()
        let engine = action == .disabled ? VPNEngine(executable: host)
                                         : VPNEngine(executable: host, retryPolicy: gate.policy)
        defer {
            engine.stop()
            gate.release()
        }
        #expect(engine.state == .off)
        let node: VPNNode
        if action == .happ || action == .legacyHapp {
            let current = try await HappRelay.verifiedNode(excluding: 2080, probe: { _ in 5 }, available: { [10808] })
            node = VPNNode(id: action == .legacyHapp ? "local.potok.happ-relay" : current.id,
                           name: current.name, kind: current.kind, host: current.host,
                           port: current.port, outboundJSON: current.outboundJSON)
        } else {
            node = try VPNOutboundParser.parse("socks5://192.0.2.1:1080")
        }
        engine.start(node: node, port: 2080)
        if action != .neverReady {
            try await waitUntil { engine.state == .connected }
            try Data().write(to: folder.appending(path: "exitNow"))
        }
        switch action {
        case .disabled, .neverReady, .portBusy, .happ, .legacyHapp:
            try await waitUntil { engine.state == .failed }
            #expect(gate.delays.isEmpty)
        case .stop, .quit, .replace, .recover, .exhaust:
            try await waitUntil { gate.pending != nil }
            #expect(engine.state == .starting && engine.port == nil)
            #expect(gate.delays == [.seconds(2)])
            if action == .stop { engine.stop() }
            if action == .quit { VPNModel(engine: engine, makeTunnel: { IdleTunnel() }).prepareToQuit() }
            if action == .replace {
                engine.start(node: try VPNOutboundParser.parse("socks5://192.0.2.2:1080"), port: 2081)
            }
            gate.release()
            try await waitUntil { gate.cancelled != nil }
            #expect(gate.cancelled == (action == .stop || action == .quit || action == .replace))
            if action == .stop || action == .quit {
                #expect(engine.state == .off && engine.port == nil)
            } else if action == .exhaust {
                for _ in 0..<2 {
                    try await waitUntil { gate.pending != nil }
                    gate.release()
                }
                try await waitUntil { engine.state == .failed }
                #expect(gate.delays == [.seconds(2), .seconds(4), .seconds(8)])
            } else {
                try await waitUntil { engine.state == .connected }
                #expect(engine.port == (action == .replace ? 2081 : 2080))
            }
        }
        engine.stop()
        try await waitUntil { engine.state == .off }
        let launches = try String(contentsOf: folder.appending(path: "launches"), encoding: .utf8)
        let expected = switch action {
        case .replace: "2080\n2081\n"
        case .recover: "2080\n2080\n"
        case .exhaust: String(repeating: "2080\n", count: 4)
        default: "2080\n"
        }
        #expect(launches == expected)
    }
}
