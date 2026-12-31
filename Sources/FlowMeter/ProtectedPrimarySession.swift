import Darwin
import Foundation

@MainActor
protocol ProtectedPrimaryEngine: AnyObject {
    var state: VPNEngineState { get }
    func start(primaryRelay: ProtectedPrimaryRelay)
    func stop()
}

extension VPNEngine: ProtectedPrimaryEngine {}

/// The retained router owns the TUN. Only the unprivileged process behind
/// its authenticated loopback outbound is replaced here.
@MainActor
final class ProtectedPrimarySession {
    private let engine: any ProtectedPrimaryEngine
    private(set) var committed: ProtectedPrimaryRelay
    private var operation: UUID?
    private var cutOver = false
    private var stopped = false
    private var retry = GuardedRetry()
    private var missedProofs = 0

    var isSwitching: Bool { operation != nil }
    var isRunning: Bool { engine.state == .connected }
    var stoppedForQuit: Bool { stopped && engine.state == .off }
    var servingCommitted: Bool { !cutOver && isRunning }

    init(_ initial: ProtectedPrimaryRelay, engine: any ProtectedPrimaryEngine = VPNEngine()) {
        self.engine = engine
        committed = initial
        engine.start(primaryRelay: initial)
    }

    /// The caller checks both the exact guard session and its router status
    /// after every suspension. No stale callback can restart a stopped relay.
    func replace(to node: VPNNode, guardReady: () -> Bool, verifyPath: () async -> Bool,
                 onCutover: () -> Void) async throws -> [String] {
        let unavailable = VPNIssue("Не удалось подтвердить переключение VPN-сервера.")
        guard !stopped, !isSwitching, guardReady() else { throw unavailable }
        let id = UUID()
        operation = id
        func check() throws {
            try Task.checkCancellation()
            guard operation == id, guardReady() else { throw unavailable }
        }
        do {
            // Resolve and validate while the previous exit is still serving.
            let addresses = try await Self.bootstrap(node.host)
            let candidate = try committed.replacing(node: node, addresses: addresses)
            try check()
            cutOver = true
            retry.observe(ready: false)
            onCutover()
            try check()
            engine.start(primaryRelay: candidate)
            let deadline = ContinuousClock.now + .seconds(20)
            while ContinuousClock.now < deadline {
                try check()
                if engine.state == .failed { throw unavailable }
                if isRunning {
                    let proof = candidate.proof
                    let ready = await Task.detached(priority: .userInitiated) { proof.responds() }.value
                    try check()
                    if ready && isRunning {
                        let reachable = await verifyPath()
                        try check()
                        guard reachable && isRunning else { throw unavailable }
                        committed = candidate
                        retry = GuardedRetry()
                        operation = nil
                        cutOver = false
                        missedProofs = 0
                        return addresses
                    }
                }
                try await Task.sleep(for: .milliseconds(100))
            }
            throw unavailable
        } catch {
            if operation == id { cancelSwitch() }
            throw error
        }
    }

    func cancelSwitch() {
        guard isSwitching else { return }
        operation = nil
        if cutOver {
            cutOver = false
            missedProofs = 0
            engine.start(primaryRelay: committed)
        }
    }

    // macOS may have a scoped Flow resolver for this very hostname. Ask the
    // physical service for the gateway while the old TUN and its DNS stay up.
    static func bootstrap(_ host: String) async throws -> [String] {
        try VPNTunnelConfig.checkEndpoint(host)
        if let literal = try? TunnelPrefix.address(host) { return [literal] }
        let issue = VPNIssue("Не удалось определить IP-адрес выбранного VPN-сервера.")
        let name = try VPNOutboundParser.canonicalHost(host)
        guard let physical = PhysicalNetworkInterface.current() else { throw issue }
        let index = if_nametoindex(physical)
        guard index != 0 else { throw issue }
        func resolve(ipv6: Bool) async -> [String] {
            await Task.detached(priority: .userInitiated) {
                RouteProbe.resolve(name, ipv6: ipv6, interfaceIndex: index).addresses
            }.value
        }
        async let v4 = resolve(ipv6: false)
        async let v6 = resolve(ipv6: true)
        let answers = await v4 + v6
        try Task.checkCancellation()
        let synthetic = try [VPNTunnelConfig.siteIPv4, VPNTunnelConfig.siteIPv6].map(TunnelPrefix.init)
        let gateways = answers.filter {
            guard let ip = try? TunnelPrefix($0), !ip.isLoopbackOrUnspecified else { return false }
            return !synthetic.contains { $0.contains(ip) }
        }
        guard !gateways.isEmpty else { throw issue }
        return Array(gateways.prefix(64))
    }

    func maintain(proofResponded: Bool, at now: ContinuousClock.Instant = .now) {
        guard !stopped, !isSwitching else { return }
        retry.observe(ready: isRunning && proofResponded, at: now)
        if isRunning { missedProofs = proofResponded ? 0 : missedProofs + 1 }
        guard engine.state == .failed || missedProofs >= 3, retry.allowRestart(at: now) else { return }
        missedProofs = 0
        engine.start(primaryRelay: committed)
    }

    func stop() {
        stopped = true
        operation = nil
        cutOver = false
        engine.stop()
    }
}
