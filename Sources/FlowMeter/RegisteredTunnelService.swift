import FlowVPNIPC
import Foundation
import ServiceManagement

@MainActor
enum TunnelInvocation {
    case registered(RegisteredTunnelService)
    case temporary(TemporaryTunnelSession)

    var promptsForPassword: Bool {
        if case .temporary = self { return true }
        return false
    }

    var isRunning: Bool {
        switch self {
        case .registered(let service): service.isRunning
        case .temporary(let session): session.isRunning
        }
    }

    var status: Int? {
        switch self {
        case .registered(let service): return service.tunnelStatus
        case .temporary(let session): return session.status
        }
    }

    func attach(_ peer: TunnelPeer) {
        switch self {
        case .registered(let service): service.attach(peer)
        case .temporary(let session): session.attach(peer)
        }
    }

    func close() {
        switch self {
        case .registered(let service): service.close()
        case .temporary(let session): session.stopWaitingForPeer()
        }
    }
}

@MainActor
final class RegisteredTunnelService {
    static let team = FlowVPNIPC.signingTeam(identifier: FlowVPNIPC.appID)

    private let connection: NSXPCConnection
    private var peer: TunnelPeer?
    private(set) var finished = false
    private(set) var status: Int?
    var tunnelStatus: Int? {
        if let peer { return peer.exitStatus() }
        return status
    }
    var isRunning: Bool { tunnelStatus == nil && (peer != nil || !finished) }

    func attach(_ peer: TunnelPeer) { self.peer = peer }

    static func requireApproval() throws {
        let service = SMAppService.daemon(plistName: FlowVPNIPC.plistName)
        if service.status == .notRegistered {
            do { try service.register() }
            catch {
                guard service.status == .requiresApproval || service.status == .enabled else {
                    throw VPNIssue("Не удалось зарегистрировать системный помощник Flow.")
                }
            }
        }
        switch service.status {
        case .enabled: return
        case .requiresApproval:
            SMAppService.openSystemSettingsLoginItems()
            throw VPNIssue("Разрешите системный помощник Flow в настройках macOS и снова нажмите «Подключить VPN».")
        default: throw VPNIssue("Системный помощник Flow недоступен. Запустите полностью собранное приложение.")
        }
    }

    init(team: String, controlPath: String, configHash: String, hostHash: String, coreHash: String) throws {
        guard let requirement = FlowVPNIPC.signingRequirement(identifier: FlowVPNIPC.serviceID, team: team) else {
            throw VPNIssue("Не удалось проверить подпись системного помощника Flow.")
        }
        connection = NSXPCConnection(machServiceName: FlowVPNIPC.serviceID, options: .privileged)
        connection.setCodeSigningRequirement(requirement)
        connection.remoteObjectInterface = NSXPCInterface(with: FlowVPNServiceProtocol.self)
        let disconnected: @Sendable () -> Void = { [weak self] in
            Task { @MainActor in self?.finish(21) }
        }
        connection.interruptionHandler = disconnected
        connection.invalidationHandler = disconnected
        connection.activate()
        guard let remote = connection.remoteObjectProxyWithErrorHandler({ _ in disconnected() }) as? FlowVPNServiceProtocol else {
            connection.invalidate()
            throw VPNIssue("Не удалось открыть канал системного помощника Flow.")
        }
        remote.runTunnel(controlPath: controlPath, configurationHash: configHash, hostHash: hostHash, coreHash: coreHash) { [weak self] code in
            Task { @MainActor in self?.finish(Int(code)) }
        }
    }

    func close() {
        connection.invalidate()
        finish(21)
    }

    private func finish(_ code: Int) {
        guard !finished else { return }
        status = code
        finished = true
    }
}
