import Darwin
import FlowVPNIPC
import Foundation
import MachO

private final class TunnelService: NSObject, FlowVPNServiceProtocol {
    let helperDirectory: URL
    let team: String
    private var started = false
    private var task: Process?

    init(helperDirectory: URL, team: String) {
        self.helperDirectory = helperDirectory
        self.team = team
    }

    func runTunnel(controlPath: String, configurationHash: String, hostHash: String, coreHash: String,
                   reply: @escaping @Sendable (Int32) -> Void) {
        guard !started, let peer = NSXPCConnection.current(), peer.effectiveUserIdentifier != 0,
              FlowVPNIPC.validControlPath(controlPath),
              [configurationHash, hostHash, coreHash].allSatisfy(FlowVPNIPC.validDigest) else {
            reply(20)
            return
        }
        started = true

        let task = Process()
        task.executableURL = URL(filePath: "/bin/sh")
        task.arguments = ["-c", FlowVPNIPC.stageAndRun, "flow-vpn",
                          helperDirectory.appending(path: "FlowVPNHost").path,
                          helperDirectory.appending(path: "sing-box").path,
                          hostHash, coreHash, controlPath, String(peer.effectiveUserIdentifier),
                          configurationHash, team]
        task.environment = FlowVPNIPC.cleanEnvironment
        task.standardInput = FileHandle.nullDevice
        task.standardOutput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        task.terminationHandler = { process in reply(process.terminationStatus) }
        self.task = task
        do { try task.run() }
        catch { reply(21) }
    }
}

private final class ServiceListener: NSObject, NSXPCListenerDelegate {
    let helperDirectory: URL
    let team: String
    let clientRequirement: String

    init(helperDirectory: URL, team: String, clientRequirement: String) {
        self.helperDirectory = helperDirectory
        self.team = team
        self.clientRequirement = clientRequirement
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.setCodeSigningRequirement(clientRequirement)
        connection.exportedInterface = NSXPCInterface(with: FlowVPNServiceProtocol.self)
        connection.exportedObject = TunnelService(helperDirectory: helperDirectory, team: team)
        connection.activate()
        return true
    }
}

@main
enum FlowVPNService {
    static func main() {
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        var size = UInt32(path.count)
        guard geteuid() == 0, let team = FlowVPNIPC.signingTeam(identifier: FlowVPNIPC.serviceID),
              let clientRequirement = FlowVPNIPC.signingRequirement(identifier: FlowVPNIPC.appID, team: team),
              _NSGetExecutablePath(&path, &size) == 0, path[0] == 47 else { exit(20) }
        let helpers = URL(fileURLWithFileSystemRepresentation: path, isDirectory: false, relativeTo: nil)
            .deletingLastPathComponent()
        let delegate = ServiceListener(helperDirectory: helpers, team: team, clientRequirement: clientRequirement)
        let listener = NSXPCListener(machServiceName: FlowVPNIPC.serviceID)
        listener.delegate = delegate
        listener.activate()
        withExtendedLifetime(delegate) { dispatchMain() }
    }
}
