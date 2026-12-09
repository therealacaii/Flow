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

@MainActor
enum TunnelPolicyUpdate {
    static func apply(_ candidate: RunningTunnelPolicy, session: String, owner: TunnelPeer, checkExit: Bool,
                      launchTunnel: (String, Data) throws -> TunnelInvocation,
                      checkSession: () throws -> Void) async throws {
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
        let previousRevision = owner.guardPolicyRevision()
        guard peer.commitPolicy() else { throw failed }
        // Once the commit has been sent, cancellation must not roll the Swift
        // snapshot back while the privileged router is committing the new one.
        let committed = await Task.detached(priority: .userInitiated) {
            let commitDeadline = ContinuousClock.now + .seconds(10)
            while ContinuousClock.now < commitDeadline {
                let code = peer.exitStatus()
                if owner.guardPolicyRevision() != previousRevision || code == 0 { return true }
                if code != nil || owner.exitStatus() != nil { break }
                try? await Task.sleep(for: .milliseconds(50))
            }
            peer.stop()
            // The owning host publishes its revision before acknowledging the
            // temporary helper. This also resolves a lost helper acknowledgement.
            return owner.guardPolicyRevision() != previousRevision
        }.value
        guard committed else { throw failed }
    }
}
