import Darwin
import FlowVPNIPC
import Foundation
import Security
import Testing
@testable import FlowMeter

struct TunnelEngineTests {
    private func localPeer() throws -> (TunnelPeer, FileHandle) {
        var sockets: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0)
        return (TunnelPeer(fd: sockets[0]), FileHandle(fileDescriptor: sockets[1], closeOnDealloc: true))
    }

    @Test(arguments: [UInt8(0), UInt8(21), nil]) @MainActor
    func delayedOwnerCommitSurvivesHelperOutcome(helperStatus: UInt8?) async throws {
        let (owner, host) = try localPeer()
        let (update, helper) = try localPeer()
        let engine = TunnelEngine()
        engine.didConnect(protected: true)
        try host.write(contentsOf: Data([0x83, 0x81]))
        var pending = false
        let result = try await TunnelPolicyUpdate.commit(peer: update, owner: owner, timeout: .zero,
                                                         reconciliationTimeout: .zero, sessionActive: { true }) {
            do {
                var command: UInt8 = 0
                let count = recv(helper.fileDescriptor, &command, 1, MSG_DONTWAIT)
                #expect(count == 1 && command == UInt8(ascii: "C"))
                if let helperStatus { try helper.write(contentsOf: Data([helperStatus])) }
                else { try helper.close() }
                engine.markPolicyUnconfirmed()
                pending = true
                #expect(!engine.routingConfirmed)
                #expect(engine.policyCommitUnconfirmed)
                // Only the owner can advance this session's revision.
                try host.write(contentsOf: Data([0x83, 0x82]))
            } catch { Issue.record(error) }
        }
        #expect(pending)
        #expect(result == .confirmed(expectedRevision: 2))
        #expect(owner.guardPolicyRevision() == 2)
    }

    @Test @MainActor
    func timedOutCommitRemainsUnconfirmedUntilExactOwnerRevision() async throws {
        let (owner, host) = try localPeer()
        let (update, helper) = try localPeer()
        let result = try await TunnelPolicyUpdate.commit(peer: update, owner: owner, timeout: .zero,
                                                         reconciliationTimeout: .zero, sessionActive: { true }) {
            do {
                try helper.write(contentsOf: Data([0]))
                try host.write(contentsOf: Data([0x82]))
            } catch { Issue.record(error) }
        }
        #expect(result == .unconfirmed(expectedRevision: 1))
        #expect(!result.isConfirmed(by: owner))
        try host.write(contentsOf: Data([0x83]))
        #expect(result.isConfirmed(by: owner))
        try host.write(contentsOf: Data([0x83]))
        #expect(!result.isConfirmed(by: owner))
    }

    @Test @MainActor
    func cancellationAfterCommitDoesNotDiscardOwnerRevision() async throws {
        let (owner, host) = try localPeer()
        let (update, helper) = try localPeer()
        let task = Task { @MainActor in
            try await TunnelPolicyUpdate.commit(peer: update, owner: owner, timeout: .zero,
                                                reconciliationTimeout: .zero, sessionActive: { true }) {
                withUnsafeCurrentTask { $0?.cancel() }
                do {
                    try helper.close()
                    try host.write(contentsOf: Data([0x83]))
                } catch { Issue.record(error) }
            }
        }
        let result = try await task.value
        #expect(task.isCancelled)
        #expect(result == .confirmed(expectedRevision: 1))
    }

    @Test @MainActor
    func ownerLossAfterCommitCannotConfirmPolicy() async throws {
        let (owner, host) = try localPeer()
        let (update, helper) = try localPeer()
        let result = try await TunnelPolicyUpdate.commit(peer: update, owner: owner, timeout: .zero,
                                                         reconciliationTimeout: .zero, sessionActive: { true }) {
            do {
                try helper.write(contentsOf: Data([0]))
                try host.write(contentsOf: Data([0x83]))
                try host.close()
            } catch { Issue.record(error) }
        }
        #expect(result == .unconfirmed(expectedRevision: 1))
        #expect(!result.isConfirmed(by: owner))
    }

    @Test(arguments: [false, true]) @MainActor
    func ordinaryChannelLossCannotConfirmQuit(stopping: Bool) throws {
        let (peer, host) = try localPeer()
        let engine = TunnelEngine()
        engine.didConnect(protected: false)
        if stopping { engine.beginStopping(message: "test") }
        try host.close()
        #expect(peer.exitStatus() == 21)
        #expect(peer.terminalStatus() == nil)
        do {
            try engine.verifySessionEnd(sentPayload: true, protected: false, peer: peer)
            Issue.record("EOF accepted as a stop acknowledgement")
        } catch {
            engine.handleSessionFailure(error, retained: false)
        }
        #expect(engine.state == .failed)
        #expect(!engine.routingConfirmed)
        #expect(engine.quitStopStatus == .unconfirmed)
        // Cancelling a later authorization before delivery gives no new
        // evidence about the lost session.
        engine.beginStopping(message: "test")
        #expect(throws: (any Error).self) {
            try engine.verifySessionEnd(sentPayload: false, protected: false, peer: nil)
        }
        engine.off()
        #expect(engine.quitStopStatus == .stopped)
    }

    @Test @MainActor
    func ordinaryChannelDistinguishesTerminalBytesFromEOF() throws {
        let engine = TunnelEngine()
        let (peer, host) = try localPeer()
        try host.write(contentsOf: Data([0]))
        try host.close()
        #expect(peer.terminalStatus() == 0)
        try engine.verifySessionEnd(sentPayload: true, protected: false, peer: peer)
        let (errorPeer, errorHost) = try localPeer()
        try errorHost.write(contentsOf: Data([21]))
        try errorHost.close()
        #expect(errorPeer.terminalStatus() == 21)
        let (unused, disconnected) = try localPeer()
        try disconnected.close()
        try engine.verifySessionEnd(sentPayload: false, protected: false, peer: unused)
    }

    @Test(arguments: [false, true]) @MainActor
    func sentSystemProfileRequiresATerminalStopAcknowledgement(protected: Bool) throws {
        try TunnelEngine.confirmStop(sentPayload: false, protected: protected, status: nil)
        try TunnelEngine.confirmStop(sentPayload: true, protected: protected, status: 0)
        #expect(throws: (any Error).self) { try TunnelEngine.confirmStop(sentPayload: true, protected: protected, status: nil) }
        #expect(throws: (any Error).self) { try TunnelEngine.confirmStop(sentPayload: true, protected: protected, status: 21) }
        #expect(throws: (any Error).self) { try TunnelEngine.confirmStop(sentPayload: true, protected: protected, status: 27) }
    }

    private actor DelayedGuardEndpoint {
        private var checks = 0

        func responds() -> Bool {
            checks += 1
            return checks == 21
        }
    }

    @Test @MainActor
    func discoversTheRetainedGuardAfterAnExtendedHandoff() async {
        let engine = TunnelEngine()
        let endpoint = DelayedGuardEndpoint()
        await engine.discoverRetainedGuard(waitingForHandoff: true,
                                           probe: { await endpoint.responds() }, interval: .zero)

        #expect(engine.retainedGuardWithoutPeer)
        #expect(engine.protectionActive)
        #expect(engine.routerUnavailable)
        #expect(!engine.routingConfirmed)
    }

    @Test @MainActor
    func upstreamTimestampTracksAcceptedChecksAndClearsWhenTheConnectionResets() {
        let engine = TunnelEngine()
        let first = Date(timeIntervalSince1970: 100)
        let second = Date(timeIntervalSince1970: 200)
        engine.recordUpstreamCheck(reachable: true, at: first)
        #expect(engine.upstreamCheckedAt == nil)

        engine.didConnect(protected: false)
        engine.recordUpstreamCheck(reachable: true, at: first)
        #expect(engine.upstreamCheckedAt == first && engine.upstreamHealth == .reachable)
        engine.recordUpstreamCheck(reachable: false, at: second)
        #expect(engine.upstreamCheckedAt == second && engine.upstreamHealth == .unreachable)
        engine.powerDidChange(.systemDidWake)
        #expect(engine.upstreamCheckedAt == nil && engine.upstreamHealth == .unknown)
        engine.recordUpstreamCheck(reachable: true, at: second)
        engine.beginStopping(message: "Stopping fixture")
        engine.recordUpstreamCheck(reachable: false, at: first)
        #expect(engine.upstreamCheckedAt == nil && engine.upstreamHealth == .unknown)
        engine.off()
        #expect(engine.upstreamCheckedAt == nil)
    }

    @Test func observesTheTunnelAfterBothShortAndFullSleepTransitions() {
        let now = ContinuousClock.now
        var window = TunnelObservationWindow()
        #expect(window.permitsProbe(at: now))

        let awake = window.revision
        window.receive(.screensDidSleep, at: now)
        window.receive(.screensDidWake, at: now + .seconds(1))
        #expect(window.revision != awake)
        #expect(!window.permitsProbe(at: now + .seconds(7)))
        #expect(window.permitsProbe(at: now + .seconds(8)))

        // An idle display should not indefinitely suspend VPN supervision.
        window.receive(.screensDidSleep, at: now + .seconds(20))
        #expect(window.permitsProbe(at: now + .seconds(28)))

        window.receive(.systemWillSleep, at: now + .seconds(21))
        #expect(!window.permitsProbe(at: now + .seconds(99)))
        window.receive(.screensDidWake, at: now + .seconds(100))
        #expect(!window.permitsProbe(at: now + .seconds(101)))
        #expect(window.permitsProbe(at: now + .seconds(102)))
        window.receive(.systemDidWake, at: now + .seconds(103))
        #expect(!window.permitsProbe(at: now + .seconds(110)))
        #expect(window.permitsProbe(at: now + .seconds(111)))
    }

    @Test func ordinaryTunnelToleratesABurstOfMissesAndResetsAfterRecovery() {
        let now = SuspendingClock.now
        var loss = TunnelReadinessLoss()
        for milliseconds in [0, 250, 500, 750, 1000] {
            let shouldStop = loss.recordMiss(guardRetained: false, at: now + .milliseconds(milliseconds))
            #expect(!shouldStop)
        }

        loss.reset()
        for milliseconds in [10000, 13000, 14999] {
            let shouldStop = loss.recordMiss(guardRetained: false, at: now + .milliseconds(milliseconds))
            #expect(!shouldStop)
        }
        let shouldStop = loss.recordMiss(guardRetained: false, at: now + .seconds(15))
        #expect(shouldStop)
    }

    @Test func retainedGuardCanRecoverAfterThreeRapidMisses() {
        let now = SuspendingClock.now
        var loss = TunnelReadinessLoss()
        let first = loss.recordMiss(guardRetained: true, at: now)
        let second = loss.recordMiss(guardRetained: true, at: now + .milliseconds(250))
        let third = loss.recordMiss(guardRetained: true, at: now + .milliseconds(500))
        #expect(!first)
        #expect(!second)
        #expect(third)
    }

    @Test @MainActor
    func interfaceLossWithdrawsConfirmationUntilThereIsAValidatedProof() {
        let engine = TunnelEngine()
        engine.didConnect(protected: false)

        engine.observeOrdinaryTunnelReadiness(.init(proofResponded: false, interfaceIsUp: true))
        #expect(engine.ordinaryTunnelReadiness == .unverified && engine.routingConfirmed)
        engine.observeOrdinaryTunnelReadiness(.init(proofResponded: true, interfaceIsUp: nil))
        #expect(engine.ordinaryTunnelReadiness == .unverified && engine.routingConfirmed)
        engine.observeOrdinaryTunnelReadiness(.init(proofResponded: true, interfaceIsUp: false))
        #expect(engine.ordinaryTunnelReadiness == .interfaceMissing)
        #expect(engine.state == .connected && engine.ordinaryRoutingNeedsReconfirmation)
        #expect(!engine.routingConfirmed && !engine.protectionActive)

        engine.observeOrdinaryTunnelReadiness(.init(proofResponded: false, interfaceIsUp: true))
        #expect(engine.ordinaryTunnelReadiness == .unverified && engine.ordinaryRoutingNeedsReconfirmation)
        #expect(!engine.routingConfirmed)
        engine.observeOrdinaryTunnelReadiness(.init(proofResponded: true, interfaceIsUp: true))
        #expect(engine.ordinaryTunnelReadiness == .ready && engine.routingConfirmed)
        #expect(!engine.ordinaryRoutingNeedsReconfirmation)

        engine.observeOrdinaryTunnelReadiness(.interfaceMissing)
        engine.stop()
        engine.observeOrdinaryTunnelReadiness(.ready)
        #expect(engine.state == .stopping && !engine.routingConfirmed)
        #expect(engine.ordinaryTunnelReadiness == .ready)
    }

    @Test @MainActor
    func ordinaryReadinessTransitionsDoNotAlterGuardedTunnelState() {
        let engine = TunnelEngine()
        engine.didConnect(protected: true)
        engine.observeOrdinaryTunnelReadiness(.interfaceMissing)
        #expect(engine.ordinaryTunnelReadiness == .ready && engine.routingConfirmed)
        #expect(engine.protectionActive && !engine.ordinaryRoutingNeedsReconfirmation)
    }

    @Test func privilegedTunnelAcceptsOnlyItsOwnSocketFormatAndExactDigests() throws {
        let listener = try TunnelControl()
        #expect(FlowVPNIPC.validControlPath(listener.path))
        let canonicalPath = "/private/tmp/flow-vpn-01234567-89AB-CDEF-0123-456789ABCDEF/control"
        #expect(FlowVPNIPC.validControlPath(canonicalPath))
        #expect(!FlowVPNIPC.validControlPath(canonicalPath.lowercased()))
        #expect(!FlowVPNIPC.validControlPath(listener.path.replacingOccurrences(of: "/control", with: "/../root")))
        #expect(!FlowVPNIPC.validControlPath("/tmp/other-program/control"))
        #expect(!FlowVPNIPC.validControlPath(listener.path + "\0"))
        #expect(FlowVPNIPC.validDigest(String(repeating: "ef01", count: 16)))
        #expect(!FlowVPNIPC.validDigest(String(repeating: "ef01", count: 15)))
        #expect(!FlowVPNIPC.validDigest(String(repeating: "G", count: 64)))
    }

    @Test func persistentTunnelRequiresADeveloperIDSignatureAndKnownPeerIdentifiers() throws {
        #expect(FlowVPNIPC.signingRequirement(identifier: "io.github.therealacaii.Flow.unrelated", team: "ABCDE12345") == nil)
        #expect(FlowVPNIPC.signingRequirement(identifier: FlowVPNIPC.appID, team: "abcde12345") == nil)
        for id in [FlowVPNIPC.appID, FlowVPNIPC.serviceID] {
            let expression = try #require(FlowVPNIPC.signingRequirement(identifier: id, team: "ABCDE12345"))
            var requirement: SecRequirement?
            #expect(SecRequirementCreateWithString(expression as CFString, [], &requirement) == errSecSuccess)
            #expect(requirement != nil)
        }
    }

    @Test func detectsActiveSystemVPNWithoutMatchingTheDisplayName() {
        let list = """
        Available network connection services in the current set (*=enabled):
        * (Connected)  00112233-0000-0000-0000-000000000001 VPN (org.example.other) "host [VPN:example]"
        * (Disconnected) 00112233-0000-0000-0000-000000000002 VPN (org.example.second) "second"
        """
        #expect(TunnelServices.parse(list).available && TunnelServices.parse(list).otherActive)
        #expect(!TunnelServices.parse(list.replacingOccurrences(of: "(Connected)", with: "(Disconnected)")).otherActive)
        #expect(!TunnelServices.parse("invalid response").available)
    }

    @Test func controlSocketRejectsAnUntrustedPeerAndClosesOnStop() throws {
        let listener = try TunnelControl()
        let path = listener.path
        var info = stat()
        #expect(lstat(path, &info) == 0 && info.st_mode & 0o777 == 0o600)
        #expect(lstat(URL(filePath: path).deletingLastPathComponent().path, &info) == 0 && info.st_mode & 0o777 == 0o700)

        func connect() throws -> FileHandle {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            try #require(fd >= 0)
            var address = sockaddr_un()
            address.sun_family = sa_family_t(AF_UNIX)
            let size = socklen_t(MemoryLayout<sockaddr_un>.size)
            address.sun_len = UInt8(size)
            withUnsafeMutableBytes(of: &address.sun_path) { target in
                path.utf8CString.withUnsafeBytes { target.copyBytes(from: $0) }
            }
            let result = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, size) }
            }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            try #require(result == 0)
            return handle
        }

        let rejected = try connect()
        #expect(try listener.accept(expectedUID: getuid() == 0 ? 1 : 0) == nil)
        #expect(try rejected.read(upToCount: 1)?.isEmpty ?? true)
        let client = try connect()
        let accepted = try listener.accept(expectedUID: getuid())
        let trusted = try #require(accepted)
        try trusted.send(Data("test".utf8))
        #expect(try client.read(upToCount: 8) == Data([0, 0, 0, 4, 116, 101, 115, 116]))
        try client.write(contentsOf: Data([0x80]))
        #expect(trusted.exitStatus() == nil && trusted.guardState() == .ready)
        #expect(trusted.requestRouterRestart())
        #expect(try client.read(upToCount: 1) == Data([0x52]))
        try client.write(contentsOf: Data([0x81]))
        #expect(trusted.exitStatus() == nil && trusted.guardState() == .recovering)
        try client.write(contentsOf: Data([0x82]))
        #expect(trusted.exitStatus() == nil && trusted.guardState() == .ready)
        let recovery = trusted.guardRecoveryCount()
        try client.write(contentsOf: Data([0x81, 0x82]))
        #expect(trusted.guardState() == .ready && trusted.guardRecoveryCount() == recovery + 1)
        trusted.stop()
        #expect(try client.read(upToCount: 1)?.isEmpty ?? true)
    }

    @MainActor
    @Test func temporaryTunnelOutlivesAuthorizationAndReportsItsOwnExit() throws {
        let process = Process(), output = Pipe()
        process.executableURL = URL(filePath: "/bin/echo")
        process.arguments = ["0"]
        process.standardOutput = output
        try process.run()
        process.waitUntilExit()
        let session = TemporaryTunnelSession(authorization: process, output: output.fileHandleForReading)
        #expect(session.isRunning)

        var sockets: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0)
        let peer = TunnelPeer(fd: sockets[0])
        let host = FileHandle(fileDescriptor: sockets[1], closeOnDealloc: true)
        session.attach(peer)
        #expect(session.isRunning)
        peer.stop()
        #expect(try host.read(upToCount: 1)?.isEmpty ?? true)
        #expect(session.isRunning)
        try host.write(contentsOf: Data([26]))
        #expect(!session.isRunning)
        #expect(session.status == 26)
    }

    @Test func strictGuardRetainsItsControlAfterSupervisorLoss() throws {
        var sockets: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0)
        let peer = TunnelPeer(fd: sockets[0])
        let host = FileHandle(fileDescriptor: sockets[1], closeOnDealloc: true)

        try host.write(contentsOf: Data([0x80, 0x83, 0x84]))
        #expect(peer.guardState() == .hostLost)
        #expect(peer.guardPolicyRevision() == 1)
        #expect(peer.guardRecoveryCount() == 1)
        #expect(peer.exitStatus() == nil)

        try #require(peer.requestRouterRestart())
        #expect(try host.read(upToCount: 1) == Data("R".utf8))
        try host.write(contentsOf: Data([0x82, 0x85]))
        #expect(peer.guardState() == .backupLost)
        #expect(peer.guardRecoveryCount() == 2)

        try #require(peer.requestStrictRelease())
        peer.stop()
        #expect(try host.read(upToCount: 1) == Data("S".utf8))
        #expect(peer.exitStatus() == nil)
        try host.write(contentsOf: Data([0]))
        #expect(peer.exitStatus() == 0)
    }

    @MainActor
    @Test func strictRecoverySendsOnlyOneRestartBeforeReadyAndReopensOnNewRefusal() throws {
        var sockets: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0)
        let peer = TunnelPeer(fd: sockets[0])
        let host = FileHandle(fileDescriptor: sockets[1], closeOnDealloc: true)
        let engine = TunnelEngine()
        engine.didConnect(protected: true, confirmsRouting: false)

        func observe(_ event: UInt8) throws {
            try host.write(contentsOf: Data([event]))
            engine.observeStrictGuard(peer.guardState(), recovery: peer.guardRecoveryCount())
        }
        try observe(0x84)
        #expect(engine.strictGuardNeedsRecovery && !engine.strictGuardRetryInFlight)
        engine.retryStrictGuard(requestRestart: { false })
        #expect(!engine.strictGuardRetryInFlight)
        engine.retryStrictGuard(requestRestart: peer.requestRouterRestart)
        var command: UInt8 = 0
        #expect(recv(sockets[1], &command, 1, MSG_DONTWAIT) == 1 && command == UInt8(ascii: "R"))
        #expect(engine.strictGuardNeedsRecovery && engine.strictGuardRetryInFlight)

        engine.observeStrictGuard(peer.guardState(), recovery: peer.guardRecoveryCount())
        engine.retryStrictGuard(requestRestart: peer.requestRouterRestart)
        #expect(recv(sockets[1], &command, 1, MSG_DONTWAIT) == -1)
        #expect(engine.strictGuardRetryInFlight)
        try observe(0x81)
        #expect(engine.strictGuardRetryInFlight)
        try observe(0x82)
        #expect(!engine.strictGuardRetryInFlight && !engine.strictGuardNeedsRecovery)

        try observe(0x84)
        engine.retryStrictGuard(requestRestart: peer.requestRouterRestart)
        #expect(engine.strictGuardRetryInFlight)
        try observe(0x84)
        #expect(engine.strictGuardNeedsRecovery && !engine.strictGuardRetryInFlight)
        engine.retryStrictGuard(requestRestart: peer.requestRouterRestart)
        #expect(engine.strictGuardRetryInFlight)
        try observe(0x85)
        #expect(engine.strictGuardBackupLost && !engine.strictGuardNeedsRecovery && !engine.strictGuardRetryInFlight)
    }

    @MainActor
    @Test func explicitStopClearsAnInFlightStrictRecovery() {
        let engine = TunnelEngine()
        engine.didConnect(protected: true, confirmsRouting: false)
        engine.observeStrictGuard(.hostLost, recovery: 1)
        engine.retryStrictGuard(requestRestart: { true })
        #expect(engine.strictGuardRetryInFlight)

        engine.stop()
        #expect(engine.state == .stopping && !engine.strictGuardRetryInFlight)
        engine.retryStrictGuard(requestRestart: { true })
        #expect(!engine.strictGuardRetryInFlight)
        engine.off()
        #expect(!engine.strictGuardNeedsRecovery && !engine.strictGuardRetryInFlight)
    }

    @Test func freshGuardReleaseContainsNoProfileOrTargetPath() throws {
        let payload = try TunnelGuardRelease.encoded()
        let dictionary = try PropertyListSerialization.propertyList(from: payload, format: nil) as? [String: Bool]
        #expect(dictionary == [FlowVPNIPC.strictGuardRelease: true])
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["POTOK_TUNNEL_QA_CORE"] != nil))
    func proofMatchesOnlyTheLiveConfiguration() throws {
        guard let path = ProcessInfo.processInfo.environment["POTOK_TUNNEL_QA_CORE"] else { return }
        let proof = try TunnelProof.make()
        let node = try VPNOutboundParser.parse("socks5://192.0.2.90:1080#Synthetic")
        let settings = VPNTunnelSettings(mode: .full, defaultDirect: true)
        let routes = [VPNRouteRule(field: .domainSuffix, value: "selected.invalid", action: .server),
                      VPNRouteRule(field: .processPath, value: "/usr/bin/curl", action: .server)]
        let base = try VPNTunnelConfig.configuration(node: node, settings: settings, routes: routes)
        let domains = VPNTunnelConfig.scopedDomains(settings: settings, routes: routes)
        let full = try proof.attach(to: base, domains: domains)
        let packet = try TunnelPayload(configuration: full, dnsPort: proof.port, domains: domains).encoded()
        let decoded = try #require(PropertyListSerialization.propertyList(from: packet, format: nil) as? [String: Any])
        #expect(decoded["configuration"] as? Data == full && decoded["dnsPort"] as? Int == Int(proof.port))
        #expect(decoded["domains"] as? [String] == ["selected.invalid"])
        let binary = URL(filePath: path)
        let check = Process(), input = Pipe()
        check.executableURL = binary
        check.arguments = ["check", "-c", "stdin"]
        check.standardInput = input
        try check.run()
        try input.fileHandleForWriting.write(contentsOf: full)
        try input.fileHandleForWriting.close()
        check.waitUntilExit()
        try #require(check.terminationStatus == 0)

        // Exercise the identical proof listener and DNS rules with no TUN entry,
        // routes, external requests or network extension.
        typealias Object = [String: Any]
        var local = try #require(JSONSerialization.jsonObject(with: full) as? Object)
        local["inbounds"] = (local["inbounds"] as? [Object])?.filter { ($0["type"] as? String) != "tun" }
        let live = Process(), liveInput = Pipe()
        live.executableURL = binary
        live.arguments = ["run", "-c", "stdin"]
        live.standardInput = liveInput
        try live.run()
        defer { if live.isRunning { live.terminate() }; live.waitUntilExit() }
        try liveInput.fileHandleForWriting.write(contentsOf: JSONSerialization.data(withJSONObject: local))
        try liveInput.fileHandleForWriting.close()
        var observed = false
        for _ in 0..<40 {
            if proof.responds() { observed = true; break }
            usleep(50_000)
        }
        try #require(observed)
        let other = TunnelProof(port: proof.port, address: Data(repeating: 0xac, count: 16))
        #expect(!other.responds())

        func dns(_ name: String, type: String) throws -> String {
            let request = Process(), reply = Pipe()
            request.executableURL = URL(filePath: "/usr/bin/dig")
            request.arguments = ["@127.0.0.1", "-p", String(proof.port), "+short", "+time=1", "+tries=1", name, type]
            request.standardOutput = reply
            request.standardError = FileHandle.nullDevice
            try request.run()
            let data = try reply.fileHandleForReading.readToEnd() ?? Data()
            request.waitUntilExit()
            try #require(request.terminationStatus == 0)
            return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        }

        #expect(try dns("www.selected.invalid", type: "A").hasPrefix("198.18."))
        #expect(try dns("www.selected.invalid", type: "AAAA").hasPrefix("2001:2:"))
        #expect(try dns("www.selected.invalid", type: "TYPE65").isEmpty)
        #expect(try dns("unrelated.invalid", type: "A").isEmpty)
    }
}
