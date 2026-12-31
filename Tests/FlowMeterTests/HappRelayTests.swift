import CryptoKit
import Darwin
import Foundation
import Testing
@testable import FlowMeter

@MainActor
struct HappRelayTests {
    @Test func parsesExecutableCandidatesAndOnlyTheOwnersIPv4LoopbackListeners() {
        let listing = """
          84 /Applications/Happ.app/Contents/PlugIns/Tunnel.appex/Contents/MacOS/Tunnel
          12 /Volumes/Applications with spaces/Happ.app/Contents/MacOS/Happ
          30 /Applications/Happ.app/Contents/PlugIns/HappVPNWidgetExtension.appex/Contents/MacOS/HappVPNWidgetExtension
          17 /tmp/NotHapp
        """
        #expect(HappRelay.candidatePIDs(in: listing) == [84, 12])
        let sockets = "p84\nf3\nn127.0.0.1:10808\nf4\nn*:9000\nf5\nn192.0.2.1:80\nn127.0.0.1:65536\np12\nn127.0.0.1:10809"
        #expect(HappRelay.listeners(in: sockets, pid: 84) == [10808])
    }

    @Test func skipsOwnListenerAndChecksOwnershipAgainAfterHTTPS() async throws {
        actor Ports {
            var reads = 0
            func read() -> [Int] { reads += 1; return reads == 1 ? [2080, 10808, 10809] : [10809] }
        }
        let ports = Ports()
        var attempted: [Int] = []
        let node = try await HappRelay.verifiedNode(excluding: 2080, probe: { node in
            attempted.append(node.port); return 42
        }, available: { await ports.read() })
        #expect(attempted == [10808, 10809])
        #expect(node.port == 10809 && node.usesHapp && node.host == "127.0.0.1")
        let decoded = try JSONSerialization.jsonObject(with: node.outboundJSON) as? [String: Any]
        #expect(decoded?["type"] as? String == "socks" && decoded?["version"] as? String == "5")
        #expect(await (try? HappRelay.verifiedNode(excluding: 10808, probe: { _ in Issue.record("Self-loop was probed"); return 1 }, available: { [10808] })) == nil)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["POTOK_LIVE_HAPP_CORE"] != nil))
    func realHappRelaySavesReloadsAndServesAppleOverHTTPS() async throws {
        let core = try #require(ProcessInfo.processInfo.environment["POTOK_LIVE_HAPP_CORE"])
        let executable = URL(fileURLWithPath: core)
        let folder = FileManager.default.temporaryDirectory.appending(path: "potok-happ-test-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let key = SymmetricKey(size: .bits256)
        actor Ownership {
            var stopped = false
            func simulateStop() { stopped = true }
            func check(_ node: VPNNode) async -> Bool {
                if stopped { return false }
                return await HappRelay.owns(node)
            }
        }
        let owner = Ownership()
        func model() -> VPNModel {
            VPNModel(store: VPNStore(directory: folder, key: { _ in key }), engine: VPNEngine(executable: executable),
                     probe: { node in await VPNProbe.measure(node, engine: VPNEngine(executable: executable)) },
                     ownsHappPort: { await owner.check($0) })
        }
        let first = model()
        first.load()
        let local = try freePort()
        #expect(await first.updateSettings(port: local, routes: []))
        let found = try await HappRelay.verifiedNode(excluding: local, probe: first.probe, available: HappRelay.ports)
        await first.prepare(source: nil, name: "Сохранённый профиль", replacingID: nil) {
            VPNImportResult(nodes: [found], skipped: 0)
        }
        let relay = try #require(first.pending?.result.nodes.first)
        #expect(relay.usesHapp && relay.port != local)
        #expect(await first.commitPreview())
        let second = model()
        second.load()
        #expect(second.selectedNode == relay && second.selectedProfile?.sourceURL == nil)
        #expect(await !second.updateSettings(port: relay.port, routes: []) && second.port == local)
        second.connect()
        defer { second.disconnect() }
        for _ in 0..<120 where second.engine.state != .connected { try await Task.sleep(for: .milliseconds(50)) }
        try #require(second.engine.state == .connected && second.engine.port == local)
        let client = Process(), output = Pipe()
        client.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        client.arguments = ["-q", "-fsS", "--max-time", "8", "--max-filesize", "4096", "--noproxy", "", "--proxy",
                            "socks5h://127.0.0.1:\(local)", "https://www.apple.com/library/test/success.html"]
        client.environment = ["LC_ALL": "C"]
        client.standardOutput = output; client.standardError = FileHandle.nullDevice
        try client.run()
        while client.isRunning { try await Task.sleep(for: .milliseconds(20)) }
        #expect(client.terminationStatus == 0)
        let data = try output.fileHandleForReading.readToEnd() ?? Data()
        #expect(String(decoding: data, as: UTF8.self).localizedCaseInsensitiveContains("<body>success</body>"))
        #expect(await HappRelay.owns(relay))
        // Simulate only the ownership observation; the user's running Happ is never stopped.
        await owner.simulateStop()
        for _ in 0..<120 where second.engine.state != .off { try await Task.sleep(for: .milliseconds(50)) }
        #expect(second.engine.state == .off && second.activeNode == nil && second.problem?.contains("остановлен") == true)
        second.connect()
        await second.happValidation?.value
        #expect(second.engine.state == .off && second.problem?.contains("недоступно") == true)
    }

    @Test func reconnectFindsTheNewVerifiedPortAndKeepsTheSameProfile() async throws {
        actor Listener {
            var ports = [31101]
            var validPort: Int? = 31101
            var checks: [Int] = []
            func move(to next: [Int], valid: Int?) { ports = next; validPort = valid }
            func owns(_ port: Int) -> Bool { ports.contains(port) }
            func probe(_ port: Int) -> Int? { checks.append(port); return port == validPort ? 5 : nil }
        }
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let listener = Listener(), key = SymmetricKey(size: .bits256)
        let store = VPNStore(directory: folder, key: { _ in key })
        let core = ProcessInfo.processInfo.environment["POTOK_HAPP_SYNTHETIC_CORE"].map { URL(filePath: $0) }
        let model = VPNModel(store: store, engine: VPNEngine(executable: core),
                             probe: { await listener.probe($0.port) },
                             ownsHappPort: { await listener.owns($0.port) }, happPorts: { await listener.ports })
        model.load()
        #expect(await model.updateSettings(port: try freePort(), routes: []))
        let existing = try await HappRelay.verifiedNode(excluding: model.port, probe: model.probe) { await listener.ports }
        await model.prepare(source: nil, name: "Сохранённый профиль", replacingID: nil) {
            VPNImportResult(nodes: [existing], skipped: 0)
        }
        try #require(await model.commitPreview())
        let profileID = try #require(model.selectedProfileID)
        #expect(model.selectedNode?.port == 31101)

        // The intermediate listener belongs to the provider but does not speak SOCKS.
        await listener.move(to: [31102,31103], valid: 31103)
        model.connect()
        await model.happValidation?.value
        defer { model.disconnect() }
        #expect(model.selectedProfileID == profileID && model.selectedNode?.port == 31103)
        #expect(model.activeNode?.port == 31103 && model.activeNode?.id == HappRelay.nodeID)
        #expect(await listener.checks == [31101,31102,31103])
        let persisted = try VPNStore(directory: folder, key: { _ in key }).read()
        #expect(persisted.profiles.count == 1 && persisted.profiles.first?.nodes.first?.port == 31103)

        if core != nil {
            for _ in 0..<120 where model.engine.state != .connected { try await Task.sleep(for: .milliseconds(50)) }
            try #require(model.engine.state == .connected)
            // A retry during teardown must not queue a launch behind the user's stop.
            model.disconnect()
            try #require(model.engine.state == .starting && model.activeNode == nil)
            model.connect()
            #expect(model.happValidation == nil)
            for _ in 0..<120 where model.engine.state != .off { try await Task.sleep(for: .milliseconds(50)) }
            try #require(model.engine.state == .off && model.activeNode == nil && model.engine.port == nil)
            model.connect()
            try #require(model.happValidation != nil)
            await model.happValidation?.value
            for _ in 0..<120 where model.engine.state != .connected { try await Task.sleep(for: .milliseconds(50)) }
            try #require(model.engine.state == .connected && model.activeNode?.port == 31103)
            await listener.move(to: [], valid: nil)
            for _ in 0..<120 where model.activeNode != nil { try await Task.sleep(for: .milliseconds(50)) }
            #expect(model.activeNode == nil && model.problem?.contains("остановлен") == true)
            for _ in 0..<120 where model.engine.state != .off { try await Task.sleep(for: .milliseconds(50)) }
            try #require(model.engine.state == .off && model.engine.port == nil)
        } else {
            model.disconnect()
            await listener.move(to: [], valid: nil)
        }
        let beforeRetry = model.engine.state
        model.connect()
        let validation = try #require(model.happValidation, "Happ retry was ignored in \(beforeRetry)")
        await validation.value
        #expect(model.activeNode == nil && model.problem?.contains("недоступно") == true)
        #expect(model.selectedNode?.port == 31103 && model.profiles.count == 1)
    }

    private func freePort() throws -> Int {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { if fd >= 0 { close(fd) } }
        var address = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        address.sin_len = UInt8(length); address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let ok = withUnsafeMutablePointer(to: &address) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { fd >= 0 && Darwin.bind(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0 }
        }
        try #require(ok)
        return Int(UInt16(bigEndian: address.sin_port))
    }
}
