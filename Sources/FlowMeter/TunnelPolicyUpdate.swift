import Foundation

/// User-owned VPN processes belonging to a single router configuration. Both sets
/// stay alive during a policy handover so the previous router can recover on abort.
@MainActor
final class RunningTunnelPolicy {
    let prepared: PreparedTunnel
    let primary: ProtectedPrimarySession?
    var xray: XrayProcess?
    private(set) var xrayIssue: VPNIssue?

    init(_ prepared: PreparedTunnel, mayRetryXray: Bool) throws {
        self.prepared = prepared
        if let bridge = prepared.xray {
            do { xray = try XrayProcess(bridge, helpers: XrayProcess.bundledHelpers) }
            catch let issue as VPNIssue where mayRetryXray { xrayIssue = issue }
        }
        primary = prepared.primaryRelay.map { ProtectedPrimarySession($0) }
    }

    func retryXray(_ bridge: XrayBridge) {
        do {
            xray = try XrayProcess(bridge, helpers: XrayProcess.bundledHelpers)
            xrayIssue = nil
        } catch {
            xrayIssue = error as? VPNIssue ?? XrayProcess.exited
        }
    }

    func stop() {
        primary?.stop()
        xray?.stop()
    }

    var stoppedForQuit: Bool { primary?.stoppedForQuit != false && xray?.isRunning != true }

    func localReady() async -> Bool {
        guard let primary, primary.isRunning, prepared.xray == nil || xray?.isReady == true else { return false }
        let router = prepared.proof, relay = prepared.relayProof, receiver = primary.committed.proof
        return await Task.detached(priority: .userInitiated) {
            router.responds() && receiver.responds() && relay?.responds() != false
        }.value
    }
}

enum TunnelPolicyCommit: Equatable, Sendable {
    case confirmed(expectedRevision: UInt64)
    case unconfirmed(expectedRevision: UInt64)

    func isConfirmed(by owner: TunnelPeer) -> Bool {
        switch self {
        case .confirmed(let expected), .unconfirmed(let expected): return owner.confirmsPolicyRevision(expected)
        }
    }
}

@MainActor
enum TunnelPolicyUpdate {
    static func apply(_ candidate: RunningTunnelPolicy, session: String, owner: TunnelPeer, checkExit: Bool,
                      launchTunnel: (String, Data) throws -> TunnelInvocation,
                      checkSession: () throws -> Void, sessionActive: @escaping @MainActor () -> Bool,
                      onCommitSent: () -> Void) async throws -> TunnelPolicyCommit {
        let failed = VPNIssue("Не удалось применить новые правила VPN.")
        let request = try TunnelPolicyReplacement(session: session, payload: candidate.prepared.payload).encoded()
        var listener: TunnelControl? = try TunnelControl()
        guard let path = listener?.path else { throw failed }
        let launch = try launchTunnel(path, request)
        defer { launch.close() }
        var peer: TunnelPeer?
        let launchDeadline = ContinuousClock.now + .seconds(15)
        while peer == nil {
            try checkSession()
            guard launch.isRunning, launch.promptsForPassword || ContinuousClock.now < launchDeadline else { throw failed }
            peer = try listener?.accept()
            if peer == nil { try await Task.sleep(for: .milliseconds(100)) }
        }
        guard let peer else { throw failed }
        listener = nil
        defer { peer.stop() }
        if case .temporary(let session) = launch { session.attach(peer) }
        try checkSession()
        try await Task.detached(priority: .userInitiated) { try peer.send(request) }.value
        let deadline = ContinuousClock.now + .seconds(20)
        while true {
            try checkSession()
            guard launch.isRunning, peer.exitStatus() == nil, ContinuousClock.now < deadline else { throw failed }
            if candidate.prepared.xray != nil, candidate.xray?.isRunning != true { throw XrayProcess.exited }
            if peer.guardState() == .ready, await candidate.localReady() { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        try checkSession()
        if checkExit {
            guard await candidate.prepared.upstreamProbe.responds() else { throw failed }
            try checkSession()
        }
        return try await commit(peer: peer, owner: owner, sessionActive: sessionActive, onCommitSent: onCommitSent)
    }

    static func commit(peer: TunnelPeer, owner: TunnelPeer, timeout: Duration = .seconds(10),
                       reconciliationTimeout: Duration = .seconds(35),
                       sessionActive: @escaping @MainActor () -> Bool,
                       onCommitSent: () -> Void) async throws -> TunnelPolicyCommit {
        let expected = owner.guardPolicyRevision() &+ 1
        guard sessionActive(), owner.exitStatus() == nil, peer.commitPolicy() else {
            throw VPNIssue("Не удалось применить новые правила VPN.")
        }
        // After C the caller can still disconnect, but cancellation cannot
        // undo the write. Publish that state before the first suspension.
        onCommitSent()
        func wait(_ duration: Duration) async -> Bool {
            let deadline = ContinuousClock.now + duration
            return await Task { @MainActor in
                while sessionActive(), owner.exitStatus() == nil {
                    if owner.confirmsPolicyRevision(expected) { return true }
                    guard ContinuousClock.now < deadline else { break }
                    try? await Task.sleep(for: .milliseconds(50))
                }
                return false
            }.value
        }
        if await wait(timeout) { return .confirmed(expectedRevision: expected) }
        if sessionActive(), await wait(reconciliationTimeout) { return .confirmed(expectedRevision: expected) }
        return .unconfirmed(expectedRevision: expected)
    }
}
