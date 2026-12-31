import Combine
import Darwin
import FlowVPNIPC
import Foundation
import OSLog

enum TunnelEngineState: Equatable {
    case off, preparing, authorizing, connected, stopping, failed
}

enum TunnelUpstreamHealth: Equatable {
    case unknown, checking, reachable, unreachable
}

enum TunnelLocalReadiness: Equatable, Sendable {
    case ready, interfaceMissing, unverified

    init(proofResponded: Bool, interfaceIsUp: Bool?) {
        if interfaceIsUp == false { self = .interfaceMissing }
        else if interfaceIsUp == true && proofResponded { self = .ready }
        else { self = .unverified }
    }
}

struct TunnelObservationWindow {
    enum PowerEvent: String {
        case systemWillSleep, systemDidWake, screensDidSleep, screensDidWake
    }

    private var systemIsAsleep = false
    private var probeNotBefore: ContinuousClock.Instant?
    private(set) var revision: UInt64 = 0

    mutating func receive(_ event: PowerEvent, at now: ContinuousClock.Instant = .now) {
        revision &+= 1
        switch event {
        case .systemWillSleep:
            systemIsAsleep = true
        case .systemDidWake:
            systemIsAsleep = false
            deferProbes(until: now + .seconds(8))
        case .screensDidSleep:
            // The screen can turn off before macOS sleeps. A quick lid reopen
            // still needs a quiet window even if the system never sleeps.
            deferProbes(until: now + .seconds(8))
        case .screensDidWake:
            // A quick reopen can wake the screen before a system wake message
            // arrives, or without a system wake when sleep is interrupted.
            systemIsAsleep = false
            deferProbes(until: now + .seconds(2))
        }
    }

    func permitsProbe(at now: ContinuousClock.Instant = .now) -> Bool {
        !systemIsAsleep && (probeNotBefore.map { now >= $0 } ?? true)
    }

    private mutating func deferProbes(until deadline: ContinuousClock.Instant) {
        probeNotBefore = max(probeNotBefore ?? deadline, deadline)
    }
}

struct TunnelReadinessLoss {
    private var firstMiss: SuspendingClock.Instant?
    private var consecutiveMisses = 0

    mutating func recordMiss(guardRetained: Bool, at now: SuspendingClock.Instant = .now) -> Bool {
        let start = firstMiss ?? now
        firstMiss = start
        consecutiveMisses += 1
        // A guarded router can be restarted with its network block still in place.
        // Closing an ordinary tunnel instead drops its routes, so require a sustained loss.
        return consecutiveMisses >= 3 && (guardRetained || now - start >= .seconds(5))
    }

    mutating func reset() { self = Self() }
}

struct TunnelServices: Sendable {
    var otherActive = false
    var available = false

    static func parse(_ output: String) -> Self {
        guard output.hasPrefix("Available network connection services") else { return Self() }
        let active = output.split(separator: "\n").contains { line in
            guard let start = line.firstIndex(of: "("), let end = line[start...].firstIndex(of: ")"),
                  line[end...].contains(" VPN (") else { return false }
            return ["Connected", "Connecting", "Disconnecting", "Reasserting"].contains(String(line[line.index(after: start)..<end]))
        }
        return Self(otherActive: active, available: true)
    }

    static func requireFree() async throws {
        let services = await Task.detached { read() }.value
        try Task.checkCancellation()
        guard services.available else { throw VPNIssue("Не удалось проверить состояние системных VPN.") }
        guard !services.otherActive else {
            throw VPNIssue("На Mac уже работает другой VPN. Для подключения Flow сначала отключите его.")
        }
    }

    static func read() -> Self {
        let task = Process(), pipe = Pipe()
        task.executableURL = URL(filePath: "/usr/sbin/scutil")
        task.arguments = ["--nc", "list"]
        task.environment = ["LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        task.standardOutput = pipe
        task.standardError = FileHandle.nullDevice
        do {
            try task.run()
            let data = try pipe.fileHandleForReading.readToEnd() ?? Data()
            task.waitUntilExit()
            guard task.terminationStatus == 0 else { return Self() }
            return parse(String(decoding: data, as: UTF8.self))
        } catch { return Self() }
    }
}

@MainActor
class TunnelEngine: ObservableObject {
    private struct TunnelOwnerBusy: Error {}
    private struct SiteCacheTransferFailed: Error {}
    private struct TunnelStopUnconfirmed: Error { let mayRetainGuard: Bool }
    private static let siteCacheIssue = VPNIssue("Не удалось перенести адреса сайтов при обновлении VPN. Подключитесь снова.")
    private static let stopUnconfirmedIssue = VPNIssue("Системный помощник Flow не подтвердил остановку VPN.")
    private static let policyUnconfirmedIssue = VPNIssue("Flow не подтвердил смену правил VPN. Отключите VPN и подключитесь снова.")

    @Published private(set) var state: TunnelEngineState = .off
    @Published private(set) var message = "Системный VPN выключен."
    @Published private(set) var protectionActive = false
    @Published private(set) var relayUnavailable = false
    @Published private(set) var xrayFailureMessage: String?
    @Published private(set) var routerUnavailable = false
    @Published private(set) var upstreamHealth: TunnelUpstreamHealth = .unknown
    @Published private(set) var upstreamCheckedAt: Date?
    @Published private(set) var routingConfirmed = false
    @Published private(set) var policyCommitUnconfirmed = false
    @Published private(set) var ordinaryTunnelReadiness: TunnelLocalReadiness = .ready
    @Published private(set) var strictGuardNeedsRecovery = false
    @Published private(set) var strictGuardRetryInFlight = false
    @Published private(set) var retainedGuardWithoutPeer = false
    @Published private(set) var strictGuardBackupLost = false
    @Published private(set) var primaryRevision: UInt64 = 0
    private var policy: RunningTunnelPolicy?
    private struct PendingPolicy {
        let commit: TunnelPolicyCommit
        let candidate: RunningTunnelPolicy
        let node: VPNNode
        let configuration: TunnelConfiguration
        let acceptLateCommit: @MainActor () -> Bool
    }
    private var pendingPolicy: PendingPolicy?
    private var drainingPolicies: [RunningTunnelPolicy] = []
    private var primarySession: ProtectedPrimarySession? { policy?.primary }
    private var activeConfiguration: TunnelConfiguration?
    private var activeNode: VPNNode?
    private var controlPath: String?
    private var updatingPolicy = false
    private var generation = UUID()
    private var work: Task<Void, Never>?
    private var retainedGuardDiscovery: Task<Void, Never>?
    private var stopAfterRetainedGuardDiscovery = false
    private var stopUnconfirmed = false
    private var peer: TunnelPeer?
    private var invocation: TunnelInvocation?
    private var protectedPayloadSent = false
    private var strictReleaseSent = false
    private var handledStrictHostLoss: UInt64?
    private(set) var observationEndpoint: VPNObservationEndpoint?
    private var bootstrapAddresses: [String] = []
    private var observationWindow = TunnelObservationWindow()
    private let powerLog = Logger(subsystem: "io.github.therealacaii.Flow", category: "VPNPower")
    private let sessionLog = Logger(subsystem: FlowVPNIPC.appID, category: "VPNSession")

    init() {
        refreshRetainedGuard(waitingForHandoff: true)
    }

    private var canDiscoverRetainedGuard: Bool {
        state == .off || state == .failed ||
            (state == .connected && retainedGuardWithoutPeer && !protectionActive)
    }

    func refreshRetainedGuard(waitingForHandoff: Bool = false) {
        guard Bundle.main.bundleIdentifier == FlowVPNIPC.appID, canDiscoverRetainedGuard,
              retainedGuardDiscovery == nil else { return }
        retainedGuardDiscovery = Task { [weak self] in
            guard let self else { return }
            await discoverRetainedGuard(waitingForHandoff: waitingForHandoff)
            retainedGuardDiscovery = nil
            if stopAfterRetainedGuardDiscovery {
                stopAfterRetainedGuardDiscovery = false
                stopForQuit()
            }
        }
    }

    func discoverRetainedGuard(waitingForHandoff: Bool,
                               probe: @Sendable () async -> Bool = TunnelControl.strictGuardPresent,
                               interval: Duration = .milliseconds(250)) async {
        // The root reapers finish before the orphaned guard opens its client
        // socket. A fresh UI can arrive while that handoff is in progress.
        let attempts = waitingForHandoff ? 33 : 1
        for attempt in 0..<attempts {
            guard !Task.isCancelled, canDiscoverRetainedGuard else { return }
            let retained = await probe()
            guard !Task.isCancelled, canDiscoverRetainedGuard else { return }
            if retained {
                holdRetainedGuard(confirmed: true)
                return
            }
            if attempt + 1 < attempts {
                try? await Task.sleep(for: interval)
            }
        }
    }

    deinit {
        peer?.stop()
        work?.cancel()
        retainedGuardDiscovery?.cancel()
    }

    func powerDidChange(_ event: TunnelObservationWindow.PowerEvent) {
        observationWindow.receive(event)
        resetUpstreamCheck()
        if primarySession != nil {
            primarySession?.cancelSwitch()
            primaryRevision &+= 1
        }
        if state == .connected {
            powerLog.notice("Deferring VPN checks for power event: \(event.rawValue, privacy: .public)")
        }
    }

    func prepareUpdate(node: VPNNode, configuration: TunnelConfiguration) throws -> PreparedTunnel {
        // The server stays the same during a settings update. Reuse the addresses
        // resolved before TUN started, even if the current tunnel's DNS is down.
        try prepareUpdate(node: node, configuration: configuration, addresses: bootstrapAddresses)
    }

    func prepareUpdate(node: VPNNode, configuration: TunnelConfiguration, addresses: [String]) throws -> PreparedTunnel {
        try PreparedTunnel(node: node, configuration: configuration, addresses: addresses,
                           continuingSiteCache: protectionActive ? nil : policy?.prepared.siteCacheSession)
    }

    func stopForUpdate(_ next: PreparedTunnel, message: String) throws {
        if next.resumesSiteCache {
            guard next.siteCacheSession == policy?.prepared.siteCacheSession,
                  peer?.requestSiteCachePreservation() == true else { throw Self.siteCacheIssue }
        }
        stop(message: message)
    }

    var canSwitchProtectedPrimary: Bool {
        state == .connected && protectionActive && !updatingPolicy && !policyCommitUnconfirmed &&
            !routerUnavailable && primarySession != nil &&
            observationWindow.permitsProbe() && peer?.guardState() == .ready
    }

    func cancelUncommittedPrimarySwitch() {
        guard let session = primarySession, session.isSwitching else { return }
        session.cancelSwitch()
        primaryRevision &+= 1
        resetUpstreamCheck()
    }

    func switchProtectedPrimary(to node: VPNNode) async throws {
        guard canSwitchProtectedPrimary, let session = primarySession,
              let prepared = policy?.prepared, let peer else {
            throw VPNIssue("Защищённый туннель ещё не готов к переключению.")
        }
        let revision = observationWindow.revision
        let recovery = peer.guardRecoveryCount()
        do {
            let addresses = try await session.replace(to: node) {
                self.primarySession === session && self.canSwitchProtectedPrimary &&
                    self.observationWindow.revision == revision && peer.exitStatus() == nil &&
                    peer.guardRecoveryCount() == recovery
            } verifyPath: {
                let ready = await Task.detached(priority: .userInitiated) { prepared.proof.responds() }.value
                guard ready else { return false }
                return await prepared.upstreamProbe.responds()
            } onCutover: {
                self.primaryRevision &+= 1
                self.relayUnavailable = true
                self.resetUpstreamCheck()
            }
            guard primarySession === session, self.peer === peer, state == .connected else { throw CancellationError() }
            bootstrapAddresses = addresses
            activeNode = node
            primaryRevision &+= 1
            recordUpstreamCheck(reachable: true)
            // The supervisor also checks any independent relay for policy targets.
            if prepared.relayProof == nil && prepared.xray == nil { relayUnavailable = false }
        } catch {
            if primarySession === session { primaryRevision &+= 1 }
            throw error
        }
    }

    func reconfigureProtected(node: VPNNode, configuration: TunnelConfiguration,
                              acceptLateCommit: @escaping @MainActor () -> Bool) async throws {
        guard let previous = policy, let activeNode, let activeConfiguration,
              configuration.canReplacePolicy(of: activeConfiguration), state == .connected, protectionActive,
              let controlPath, let peer, peer.guardState() == .ready, !updatingPolicy, !policyCommitUnconfirmed,
              previous.primary?.isSwitching == false else {
            throw VPNIssue("Защищённый туннель ещё не готов к переключению.")
        }
        let revision = observationWindow.revision
        updatingPolicy = true
        resetUpstreamCheck()
        primaryRevision &+= 1
        defer {
            updatingPolicy = false
            primaryRevision &+= 1
        }
        func checkSession() throws {
            try Task.checkCancellation()
            guard self.policy === previous, self.peer === peer, state == .connected, protectionActive,
                  peer.exitStatus() == nil, self.observationWindow.revision == revision,
                  self.observationWindow.permitsProbe() else {
                throw VPNIssue("Не удалось применить новые правила VPN.")
            }
        }
        try checkSession()
        let addresses = node.host == activeNode.host ? bootstrapAddresses : try await ProtectedPrimarySession.bootstrap(node.host)
        try checkSession()
        let reserved = previous.prepared.reservedPorts.union(previous.primary?.committed.ports ?? [])
        let prepared = try PreparedTunnel(node: node, configuration: configuration, addresses: addresses, excluding: reserved,
                                          preserveSiteAddresses: previous.prepared.retainsSiteAddresses)
        let next = try RunningTunnelPolicy(prepared, mayRetryXray: false)
        // Staging pauses the old router. Its last proof no longer describes
        // forwarding, even while the commit is still within its deadline.
        routingConfirmed = false
        let commit: TunnelPolicyCommit
        do {
            commit = try await TunnelPolicyUpdate.apply(
                next, session: controlPath, owner: peer, checkExit: node != activeNode,
                launchTunnel: launchTunnel(controlPath:config:), checkSession: checkSession,
                sessionActive: { self.policy === previous && self.peer === peer && self.state == .connected },
                onCommitSent: { self.markPolicyUnconfirmed() })
        } catch {
            // Only pre-commit failures throw from apply.
            retirePolicy(next)
            throw error
        }
        guard policy === previous, self.peer === peer, state == .connected else {
            retirePolicy(next)
            throw CancellationError()
        }
        let replacement = PendingPolicy(commit: commit, candidate: next, node: node, configuration: configuration,
                                        acceptLateCommit: acceptLateCommit)
        guard commit.isConfirmed(by: peer) else {
            if !policyCommitUnconfirmed { markPolicyUnconfirmed() }
            pendingPolicy = replacement
            message = Self.policyUnconfirmedIssue.message
            throw Self.policyUnconfirmedIssue
        }
        adopt(replacement, replacing: previous)
        policyCommitUnconfirmed = false
        message = "Проверяем состояние туннеля VPN"
    }

    func markPolicyUnconfirmed() {
        policyCommitUnconfirmed = true
        routingConfirmed = false
        observationEndpoint = nil
        resetUpstreamCheck()
        message = "Flow ожидает подтверждения новых правил VPN."
    }

    func reconcilePolicy(_ accept: @MainActor () -> Bool) {
        guard policyCommitUnconfirmed, state == .connected, protectionActive, accept() else { return }
        policyCommitUnconfirmed = false
        // The owner revision reconciles the model. The next local proof and
        // HTTPS probe still have to establish readiness and exit health.
        routingConfirmed = false
        resetUpstreamCheck()
        message = "Проверяем состояние туннеля VPN"
    }

    private func adopt(_ replacement: PendingPolicy, replacing previous: RunningTunnelPolicy) {
        let next = replacement.candidate
        policy = next
        retirePolicy(previous)
        activeNode = replacement.node
        activeConfiguration = replacement.configuration
        observationEndpoint = next.prepared.observationEndpoint
        bootstrapAddresses = next.prepared.addresses
        resetUpstreamCheck()
        // A revision identifies the policy. Only a fresh readiness check
        // confirms forwarding, including after a backup takeover.
        routingConfirmed = false
        routerUnavailable = false
        relayUnavailable = false
        xrayFailureMessage = nil
    }

    func restartProtectedRouter() {
        guard state == .connected, protectionActive, !updatingPolicy, !policyCommitUnconfirmed, !routerUnavailable,
              peer?.requestRouterRestart() == true else { return }
        routerUnavailable = true
        relayUnavailable = true
        primarySession?.cancelSwitch()
        primaryRevision &+= 1
        resetUpstreamCheck()
    }

    func retryStrictGuard() {
        retryStrictGuard { peer?.requestRouterRestart() == true }
    }

    func retryStrictGuard(requestRestart: () -> Bool) {
        guard strictGuardNeedsRecovery, !strictGuardRetryInFlight, !retainedGuardWithoutPeer, pendingPolicy == nil,
              !strictGuardBackupLost, state == .connected, requestRestart() else { return }
        strictGuardRetryInFlight = true
    }

    func observeStrictGuard(_ guardState: TunnelPeer.GuardState, recovery: UInt64) {
        switch guardState {
        case .hostLost where recovery != handledStrictHostLoss:
            handledStrictHostLoss = recovery
            strictGuardRetryInFlight = false
            strictGuardBackupLost = false
            strictGuardNeedsRecovery = true
        case .backupLost:
            strictGuardRetryInFlight = false
            strictGuardNeedsRecovery = false
            strictGuardBackupLost = true
        case .ready:
            strictGuardRetryInFlight = false
            strictGuardNeedsRecovery = false
            strictGuardBackupLost = false
        case .starting, .recovering, .hostLost:
            break
        }
    }

    private func resetStrictGuardRecovery() {
        handledStrictHostLoss = nil
        strictGuardNeedsRecovery = false
        strictGuardRetryInFlight = false
        strictGuardBackupLost = false
    }

    func start(node: VPNNode, configuration: TunnelConfiguration, prepared: PreparedTunnel? = nil) {
        guard state == .off || state == .failed else { return }
        guard !node.usesHapp, configuration.server.tunEnabled else {
            fail(tr("Выберите сервер из обычной подписки или добавьте ссылку на отдельный сервер."))
            return
        }
        let attempt = UUID()
        generation = attempt
        resetStrictGuardRecovery()
        resetUpstreamCheck()
        state = .preparing
        message = "Подготавливаем системный VPN…"
        work = Task { [weak self] in
            guard let self else { return }
            do {
                try await TunnelServices.requireFree()
                let next: PreparedTunnel
                if let prepared {
                    next = prepared
                } else {
                    let addresses = try await VPNTunnelConfig.bootstrapAddresses(for: node)
                    next = try PreparedTunnel(node: node, configuration: configuration, addresses: addresses)
                }
                try Task.checkCancellation()
                observationEndpoint = next.observationEndpoint
                bootstrapAddresses = next.addresses
                activeNode = node
                activeConfiguration = configuration
                try await run(next, protected: configuration.server.killSwitch == true)
                if generation == attempt { off() }
            } catch {
                if generation == attempt {
                    let retained = await TunnelControl.strictGuardPresent()
                    guard generation == attempt else { return }
                    handleSessionFailure(error, retained: retained)
                }
            }
            if generation == attempt { work = nil }
        }
    }

    func handleSessionFailure(_ error: any Error, retained: Bool) {
        let unconfirmedStop = error as? TunnelStopUnconfirmed
        if protectionActive || retained || unconfirmedStop?.mayRetainGuard == true {
            holdRetainedGuard(confirmed: retained)
            if !retained { refreshRetainedGuard(waitingForHandoff: true) }
        } else if unconfirmedStop != nil || (state == .stopping && stopUnconfirmed) {
            stopUnconfirmed = true
            fail(Self.stopUnconfirmedIssue.localizedDescription)
        } else if error is SiteCacheTransferFailed {
            fail(Self.siteCacheIssue.localizedDescription)
        } else if state == .stopping {
            off()
        } else if error is TunnelOwnerBusy {
            fail(tr("Системный VPN уже запущен в другом экземпляре Flow."))
            refreshRetainedGuard(waitingForHandoff: true)
        } else {
            fail((error as? VPNIssue)?.errorDescription ?? tr("Не удалось запустить системный VPN."))
        }
    }

    func stop(message: String = "Выключаем системный VPN…") {
        strictGuardRetryInFlight = false
        if retainedGuardWithoutPeer && state == .connected {
            releaseRetainedGuard()
            return
        }
        switch state {
        case .preparing where invocation == nil:
            generation = UUID()
            work?.cancel()
            work = nil
            if stopUnconfirmed { fail(Self.stopUnconfirmedIssue.localizedDescription) }
            else { off() }
        case .authorizing, .preparing, .connected:
            let authorizing = state == .authorizing
            beginStopping(message: authorizing ? "Закройте системный запрос прав, чтобы отменить подключение." : message)
            primarySession?.stop()
            primaryRevision &+= 1
            if protectedPayloadSent, let peer {
                strictReleaseSent = peer.requestStrictRelease()
            }
            if peer == nil, invocation?.promptsForPassword == false { invocation?.close() }
        case .off, .stopping, .failed: break
        }
    }

    var quitStopStatus: FlowQuitStatus {
        if stopAfterRetainedGuardDiscovery || updatingPolicy || drainingPolicies.contains(where: { !$0.stoppedForQuit }) {
            return .stopping
        }
        switch state {
        case .preparing, .authorizing, .stopping: return .stopping
        case .connected: return .unconfirmed
        case .off, .failed: return stopUnconfirmed ? .unconfirmed : .stopped
        }
    }

    func stopForQuit() {
        if (state == .off || state == .failed) && retainedGuardDiscovery != nil {
            stopAfterRetainedGuardDiscovery = true
        } else if state == .failed && stopUnconfirmed {
            releaseRetainedGuard(recheckingStop: true)
        } else {
            stop(message: "Отключаем VPN перед выходом из Flow…")
        }
    }

    func cancelQuitStop() { stopAfterRetainedGuardDiscovery = false }

    private func retirePolicy(_ retired: RunningTunnelPolicy) {
        drainingPolicies.removeAll { $0.stoppedForQuit }
        retired.stop()
        if !retired.stoppedForQuit { drainingPolicies.append(retired) }
    }

    func launchTunnel(controlPath: String, config: Data) throws -> TunnelInvocation {
        try BundledTunnelLauncher.launch(controlPath: controlPath, config: config)
    }

    private func holdRetainedGuard(confirmed: Bool) {
        routingConfirmed = false
        resetUpstreamCheck()
        routerUnavailable = confirmed
        relayUnavailable = confirmed
        protectionActive = confirmed
        resetStrictGuardRecovery()
        retainedGuardWithoutPeer = true
        message = confirmed
            ? "Kill switch удерживает защиту. Чтобы снова подключить VPN, сначала явно отключите защиту."
            : "Flow не подтвердил состояние Kill switch. Нажмите «Отключить VPN», чтобы проверить и снять оставшуюся защиту."
        state = .connected
    }

    private func releaseRetainedGuard(recheckingStop: Bool = false) {
        beginStopping(message: "Снимаем защиту Kill switch…")
        work = Task { [weak self] in
            guard let self else { return }
            defer { work = nil }
            do {
                try await authorizeRetainedGuardRelease()
                off()
            } catch {
                if recheckingStop { fail(Self.stopUnconfirmedIssue.localizedDescription) }
                else { holdRetainedGuard(confirmed: await TunnelControl.strictGuardPresent()) }
                message = (error as? VPNIssue)?.errorDescription ?? tr("Не удалось снять защиту Kill switch.")
            }
        }
    }

    private func authorizeRetainedGuardRelease() async throws {
        // The takeover path has no saved profile or credentials. A fresh,
        // authorized helper can only release the guard belonging to this UID.
        let payload = try TunnelGuardRelease.encoded()
        let listener = try TunnelControl()
        let launch = try launchTunnel(controlPath: listener.path, config: payload)
        invocation = launch
        defer { invocation = nil; launch.close() }
        if launch.promptsForPassword { message = "Разрешите системному запросу macOS снять защиту Kill switch." }
        let deadline = ContinuousClock.now + .seconds(15)
        while launch.isRunning {
            if let peer = try listener.accept() {
                launch.attach(peer)
                try await Task.detached(priority: .userInitiated) { try peer.send(payload) }.value
                let releaseDeadline = ContinuousClock.now + .seconds(20)
                while ContinuousClock.now < releaseDeadline {
                    if let exit = peer.exitStatus() {
                        if exit == 0 { return }
                        break
                    }
                    try await Task.sleep(for: .milliseconds(100))
                }
                break
            }
            if !launch.promptsForPassword && ContinuousClock.now >= deadline { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        if launch.status == -128 || launch.status == -60006 {
            throw VPNIssue("Запрос прав администратора отменён. Kill switch удерживает защиту.")
        }
        throw VPNIssue("Снятие защиты Kill switch не подтверждено. Повторите отключение.")
    }

    private func run(_ prepared: PreparedTunnel, protected: Bool) async throws {
        var listener: TunnelControl? = try TunnelControl()
        guard let path = listener?.path else { throw VPNIssue("Канал подключения недоступен.") }
        let launch = try launchTunnel(controlPath: path, config: prepared.payload)
        invocation = launch
        controlPath = path
        defer {
            controlPath = nil
            protectedPayloadSent = false
            strictReleaseSent = false
            launch.close()
            invocation = nil
        }
        if launch.promptsForPassword {
            state = .authorizing
            message = "Разрешите системному запросу macOS включить VPN."
        } else {
            message = "Запускаем встроенный VPN…"
        }
        let launchDeadline = ContinuousClock.now + .seconds(15)
        var sentPayload = false
        var launchError: (any Error)?
        do {
            while launch.isRunning, state != .stopping, peer == nil {
                if !launch.promptsForPassword && ContinuousClock.now >= launchDeadline {
                    launch.close()
                    throw VPNIssue("Системный помощник Flow не ответил. Попробуйте подключиться снова.")
                }
                peer = try listener?.accept()
                if let peer { launch.attach(peer) }
                if peer == nil { try await Task.sleep(for: .milliseconds(100)) }
            }
            listener = nil
            if let peer, state != .stopping, launch.isRunning {
                state = .preparing
                message = "Запускаем встроенный VPN…"
                // Authorization may have stayed open while another VPN started.
                try await TunnelServices.requireFree()
                if state != .stopping {
                    let payload = prepared.payload
                    try await Task.detached(priority: .userInitiated) { try peer.send(payload) }.value
                    sentPayload = true
                    protectedPayloadSent = protected
                    if state != .stopping {
                        try await observe(launch, peer: peer, prepared: prepared, protected: protected)
                    }
                }
            }
        } catch { launchError = error }

        let stoppedPeer = peer
        if state == .stopping, protectedPayloadSent, !strictReleaseSent, let stoppedPeer {
            strictReleaseSent = stoppedPeer.requestStrictRelease()
        }
        stoppedPeer?.stop()
        peer = nil
        if case .temporary(let session) = launch { session.stopWaitingForPeer() }
        let stopDeadline = ContinuousClock.now + .seconds(20)
        while launch.isRunning {
            let waitingForUser: Bool
            if case .temporary(let session) = launch { waitingForUser = session.authorization.isRunning }
            else { waitingForUser = false }
            if !waitingForUser && ContinuousClock.now >= stopDeadline {
                try Self.confirmStop(sentPayload: sentPayload, protected: protected, status: nil)
                throw Self.stopUnconfirmedIssue
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        try verifySessionEnd(sentPayload: sentPayload, protected: protected, peer: stoppedPeer)
        if state == .stopping { return }
        if state == .connected {
            let status = stoppedPeer?.exitStatus() ?? launch.status
            sessionLog.notice("VPN session ended without a stop request; helper status: \(status.map(String.init) ?? "unavailable", privacy: .public)")
        }
        switch launch.status {
        case -128, -60006: throw VPNIssue("Запрос прав администратора отменён.")
        case 23: throw TunnelOwnerBusy()
        case 25: throw VPNIssue("Проверка встроенного VPN-ядра не пройдена. Пересоберите Flow.")
        case 26: throw VPNIssue("macOS не приняла временные настройки DNS для правил по сайтам.")
        case 27: throw SiteCacheTransferFailed()
        default:
            if let launchError { throw launchError }
            throw VPNIssue("Встроенный VPN завершился. Проверьте сервер и повторите подключение.")
        }
    }

    func verifySessionEnd(sentPayload: Bool, protected: Bool, peer: TunnelPeer?) throws {
        if state == .stopping && !sentPayload && stopUnconfirmed {
            throw TunnelStopUnconfirmed(mayRetainGuard: false)
        }
        let status = peer?.terminalStatus()
        // Keep explicit start refusals (busy, signing, DNS) distinguishable.
        // EOF after delivery is never proof of cleanup, even without a stop request.
        if state == .stopping || status == nil || (!protected && state == .connected) {
            try Self.confirmStop(sentPayload: sentPayload, protected: protected, status: status)
        }
    }

    static func confirmStop(sentPayload: Bool, protected: Bool, status: Int?) throws {
        if status == 27 { throw SiteCacheTransferFailed() }
        if sentPayload && status != 0 { throw TunnelStopUnconfirmed(mayRetainGuard: protected) }
    }

    private func observe(_ launch: TunnelInvocation, peer: TunnelPeer, prepared: PreparedTunnel, protected: Bool) async throws {
        policy = try RunningTunnelPolicy(prepared, mayRetryXray: protected)
        defer {
            strictGuardRetryInFlight = false
            if let pendingPolicy { retirePolicy(pendingPolicy.candidate) }
            pendingPolicy = nil
            policyCommitUnconfirmed = false
            if let policy { retirePolicy(policy) }
            policy = nil
            xrayFailureMessage = nil
            primaryRevision &+= 1
        }
        while let current = policy, launch.isRunning, peer.exitStatus() == nil, state != .stopping {
            try await monitor(launch, peer: peer, current: current, protected: protected)
        }
    }

    private func monitor(_ launch: TunnelInvocation, peer: TunnelPeer, current: RunningTunnelPolicy, protected: Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(15)
        let prepared = current.prepared
        let proof = prepared.proof, relayProof = prepared.relayProof, bridge = prepared.xray
        let upstreamProbe = prepared.upstreamProbe, primary = current.primary
        var xrayRetry = GuardedRetry()
        var readinessLoss = TunnelReadinessLoss()
        var nextServiceCheck = ContinuousClock.now
        var nextUpstreamCheck = ContinuousClock.now
        var upstreamTask: Task<Void, Never>?
        func invalidateUpstreamCheck() {
            upstreamTask?.cancel()
            upstreamTask = nil
            nextUpstreamCheck = .now
            resetUpstreamCheck()
        }
        defer { upstreamTask?.cancel() }
        var observedRevision = observationWindow.revision
        var observedPrimary = primaryRevision
        var observedRecovery = peer.guardRecoveryCount()
        while policy === current, launch.isRunning, peer.exitStatus() == nil, state != .stopping {
            if updatingPolicy {
                readinessLoss.reset()
                invalidateUpstreamCheck()
                try await Task.sleep(for: .milliseconds(150))
                continue
            }
            if let pendingPolicy {
                if pendingPolicy.commit.isConfirmed(by: peer) {
                    self.pendingPolicy = nil
                    adopt(pendingPolicy, replacing: current)
                    reconcilePolicy(pendingPolicy.acceptLateCommit)
                    return
                }
                try await Task.sleep(for: .milliseconds(250))
                continue
            }
            let recovery = peer.guardRecoveryCount()
            let guardState = peer.guardState()
            // The peer drains queued messages on each read. Do not combine an
            // older host-loss state with the revision of a later pause/refusal.
            guard recovery == peer.guardRecoveryCount() else { continue }
            let retained = protected && guardState != .starting
            if retained && !protectionActive { protectionActive = true }
            if recovery != observedRecovery {
                observedRecovery = recovery
                primary?.cancelSwitch()
                primaryRevision &+= 1
                invalidateUpstreamCheck()
            }
            observeStrictGuard(guardState, recovery: recovery)
            if guardState == .recovering || guardState == .hostLost || guardState == .backupLost {
                routerUnavailable = true
                relayUnavailable = true
                routingConfirmed = false
                invalidateUpstreamCheck()
                if state != .connected { didConnect(protected: true, confirmsRouting: false) }
                readinessLoss.reset()
                try await Task.sleep(for: .milliseconds(250))
                continue
            }
            let revision = observationWindow.revision
            let exitRevision = primaryRevision
            if revision != observedRevision || exitRevision != observedPrimary {
                readinessLoss.reset()
                observedRevision = revision
                observedPrimary = exitRevision
                invalidateUpstreamCheck()
            }
            if state == .connected && !observationWindow.permitsProbe() {
                try await Task.sleep(for: .seconds(1))
                continue
            }
            if ContinuousClock.now >= nextServiceCheck {
                nextServiceCheck = .now + .seconds(3)
                let services = await Task.detached(priority: .utility) { TunnelServices.read() }.value
                if state == .stopping || !launch.isRunning || policy !== current { return }
                if updatingPolicy { continue }
                if state == .connected && revision != observationWindow.revision { continue }
                if services.otherActive && !retained {
                    sessionLog.notice("Stopping the tunnel because macOS reported another active VPN")
                    throw VPNIssue("Включился другой системный VPN. Flow остановил свой туннель.")
                }
            }
            let primaryProof = primary?.servingCommitted == true ? primary?.committed.proof : nil
            let (readiness, relayReady, primaryReady) = await Task.detached(priority: .utility) {
                let proofResponded = proof.responds()
                let readiness = TunnelLocalReadiness(proofResponded: proofResponded, interfaceIsUp: Self.interfaceIsUp())
                return (readiness, readiness != .ready || relayProof?.responds() != false, primaryProof?.responds() == true)
            }.value
            if state == .stopping || !launch.isRunning || policy !== current { return }
            if updatingPolicy { continue }
            if state == .connected && (revision != observationWindow.revision || exitRevision != primaryRevision ||
                                       recovery != peer.guardRecoveryCount()) { continue }
            primary?.maintain(proofResponded: primaryReady)
            if let bridge, current.xray?.isRunning != true {
                guard protected else { throw XrayProcess.exited }
                if xrayRetry.allowRestart() { current.retryXray(bridge) }
            }
            let xrayReady = bridge == nil || current.xray?.isReady == true
            if protected, bridge != nil { xrayRetry.observe(ready: xrayReady) }
            let xrayFailure = bridge != nil && current.xray?.isRunning != true
                ? (current.xrayIssue ?? XrayProcess.exited).message : nil
            if xrayFailureMessage != xrayFailure { xrayFailureMessage = xrayFailure }
            let ready = readiness == .ready
            if ready && (!protected || retained) {
                readinessLoss.reset()
                if routerUnavailable { routerUnavailable = false }
                let unavailable = !relayReady || (protected && !xrayReady) ||
                    (primary != nil && (!primaryReady || primary?.servingCommitted != true))
                if relayUnavailable != unavailable {
                    if unavailable { primaryRevision &+= 1 }
                    relayUnavailable = unavailable
                }
                if xrayReady {
                    if state != .connected { didConnect(protected: retained) }
                    else if !protected { observeOrdinaryTunnelReadiness(.ready) }
                    else if !unavailable && !routingConfirmed && !policyCommitUnconfirmed {
                        message = "Системный туннель Flow включён."
                        routingConfirmed = true
                    }
                }
                if !unavailable && !policyCommitUnconfirmed && ContinuousClock.now >= nextUpstreamCheck {
                    upstreamTask?.cancel()
                    nextUpstreamCheck = .now + .seconds(60)
                    if upstreamHealth == .unknown { upstreamHealth = .checking }
                    upstreamTask = Task { [weak self] in
                        let reachable = await upstreamProbe.responds()
                        guard !Task.isCancelled, let self, policy === current, !updatingPolicy, state == .connected, !relayUnavailable,
                              !routerUnavailable, revision == observationWindow.revision,
                              exitRevision == primaryRevision, recovery == peer.guardRecoveryCount() else { return }
                        recordUpstreamCheck(reachable: reachable)
                    }
                } else if unavailable {
                    invalidateUpstreamCheck()
                }
            } else if state == .connected {
                invalidateUpstreamCheck()
                if !protected { observeOrdinaryTunnelReadiness(readiness) }
                if readinessLoss.recordMiss(guardRetained: retained) {
                    if !retained {
                        sessionLog.notice("Stopping the tunnel after a sustained loss of local readiness")
                        throw VPNIssue("Системный туннель перестал отвечать. Подключитесь снова.")
                    }
                    if !routerUnavailable {
                        sessionLog.notice("Requesting a guarded router restart after failed local readiness checks")
                        primary?.cancelSwitch()
                        primaryRevision &+= 1
                        _ = peer.requestRouterRestart()
                    }
                    routerUnavailable = true
                    relayUnavailable = true
                }
            }
            if state != .connected && ContinuousClock.now >= deadline {
                if retained {
                    routerUnavailable = !ready
                    relayUnavailable = true
                    didConnect(protected: true, confirmsRouting: false)
                    continue
                }
                if !xrayReady { throw XrayProcess.exited }
                throw VPNIssue("Не удалось подтвердить запуск системного туннеля.")
            }
            try await Task.sleep(for: .milliseconds(state == .connected && ready ? 1500 : 250))
        }
    }

    nonisolated private static func interfaceIsUp() -> Bool? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let head else { return nil }
        defer { freeifaddrs(head) }
        var current: UnsafeMutablePointer<ifaddrs>? = head
        let expected = [VPNTunnelConfig.ipv4Address, VPNTunnelConfig.ipv6Address].map { $0.split(separator: "/")[0] }
        while let entry = current {
            let item = entry.pointee
            current = item.ifa_next
            guard item.ifa_flags & UInt32(IFF_UP) != 0, let socket = item.ifa_addr,
                  [AF_INET, AF_INET6].contains(Int32(socket.pointee.sa_family)),
                  String(cString: item.ifa_name).hasPrefix("utun") else { continue }
            var address = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(socket, socklen_t(socket.pointee.sa_len), &address, socklen_t(address.count),
                              nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let numeric = String(decoding: address.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if let host = numeric.split(separator: "%").first, expected.contains(host) { return true }
        }
        return false
    }

    func observeOrdinaryTunnelReadiness(_ readiness: TunnelLocalReadiness) {
        guard state == .connected, !protectionActive else { return }
        let previous = ordinaryTunnelReadiness
        if readiness != previous { ordinaryTunnelReadiness = readiness }
        switch readiness {
        case .interfaceMissing:
            if previous == .ready || routingConfirmed {
                sessionLog.notice("Flow tunnel interface is no longer up; waiting for local readiness to recover")
            }
            if routingConfirmed { routingConfirmed = false }
        case .unverified:
            if previous == .ready {
                sessionLog.notice("Local readiness check could not confirm the Flow tunnel; checking again")
            }
        case .ready:
            if previous != .ready { sessionLog.notice("Local Flow tunnel readiness recovered") }
            if !routingConfirmed { routingConfirmed = true }
        }
    }

    var ordinaryRoutingNeedsReconfirmation: Bool {
        ordinaryTunnelReadiness != .ready && !routingConfirmed
    }

    private func resetUpstreamCheck() {
        if upstreamCheckedAt != nil { upstreamCheckedAt = nil }
        if upstreamHealth != .unknown { upstreamHealth = .unknown }
    }

    func recordUpstreamCheck(reachable: Bool, at timestamp: Date = .now) {
        guard state == .connected else { return }
        upstreamCheckedAt = timestamp
        upstreamHealth = reachable ? .reachable : .unreachable
    }

    func didConnect(protected: Bool, confirmsRouting: Bool = true) {
        ordinaryTunnelReadiness = .ready
        protectionActive = protected
        message = "Системный туннель Flow включён."
        state = .connected
        routingConfirmed = confirmsRouting
    }

    func beginStopping(message: String) {
        self.message = message
        strictGuardRetryInFlight = false
        resetUpstreamCheck()
        routingConfirmed = false
        state = .stopping
        ordinaryTunnelReadiness = .ready
    }

    func off() {
        stopUnconfirmed = false
        policyCommitUnconfirmed = false
        observationEndpoint = nil
        bootstrapAddresses = []
        activeNode = nil
        activeConfiguration = nil
        protectionActive = false
        relayUnavailable = false
        routerUnavailable = false
        resetStrictGuardRecovery()
        retainedGuardWithoutPeer = false
        resetUpstreamCheck()
        routingConfirmed = false
        ordinaryTunnelReadiness = .ready
        state = .off
        message = "Системный VPN выключен."
    }

    private func fail(_ reason: String) {
        observationEndpoint = nil
        bootstrapAddresses = []
        activeNode = nil
        activeConfiguration = nil
        protectionActive = false
        relayUnavailable = false
        routerUnavailable = false
        resetStrictGuardRecovery()
        retainedGuardWithoutPeer = false
        resetUpstreamCheck()
        routingConfirmed = false
        ordinaryTunnelReadiness = .ready
        state = .failed
        message = reason
    }
}
