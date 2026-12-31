import CryptoKit
import Darwin
import FlowVPNIPC
import Foundation
import os

struct TunnelPayload: Encodable {
    let configuration: Data
    var relayConfiguration: Data? = nil
    let dnsPort: UInt16
    let domains: [String]
    var retainProtection = false
    var siteCacheSession: UUID?
    var resumeSiteCache: Bool?

    private(set) var captureGeometry: Data?

    func encoded() throws -> Data {
        var copy = self
        if retainProtection,
           let config = try JSONSerialization.jsonObject(with: configuration) as? [String: Any],
           let inputs = config["inbounds"] as? [[String: Any]],
           var capture = inputs.first(where: { $0["type"] as? String == "tun" }) {
            // The packet stack may change, but an inherited interface keeps its
            // original OS addresses, routes, MTU and DNS mode.
            capture.removeValue(forKey: "stack")
            for key in ["route_address", "route_exclude_address"] {
                if let routes = capture[key] as? [String] { capture[key] = routes.sorted() }
            }
            copy.captureGeometry = Data(SHA256.hash(data: try JSONSerialization.data(withJSONObject: capture, options: [.sortedKeys])))
        }
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        return try encoder.encode(copy)
    }
}

/// A separately authorized hash binds both the new settings and the exact
/// live session that is allowed to receive them.
struct TunnelPolicyReplacement: Encodable {
    let session: String
    let payload: Data

    func encoded() throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        return try encoder.encode(self)
    }
}

struct TunnelGuardRelease {
    static func encoded() throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: [FlowVPNIPC.strictGuardRelease: true],
                                           format: .binary, options: 0)
    }
}

/// An ephemeral, private socket for one authorized launch. The profile is
/// sent only to root and never written as a plaintext file or argument.
final class TunnelControl {
    let path: String
    private let directory: String
    private let listener: Int32

    init() throws {
        let directory = FlowVPNIPC.socketPrefix + UUID().uuidString
        let path = directory + FlowVPNIPC.socketSuffix
        guard mkdir(directory, 0o700) == 0 else { throw Self.unavailable }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var ready = false
        defer {
            if !ready {
                if fd >= 0 { close(fd) }
                unlink(path)
                rmdir(directory)
            }
        }
        guard fd >= 0, fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
              fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw Self.unavailable }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let name = path.utf8CString
        try withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            guard name.count <= buffer.count else { throw Self.unavailable }
            name.withUnsafeBytes { buffer.copyBytes(from: $0) }
        }
        let length = socklen_t(address.sun_len)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, length) }
        }
        guard bound == 0, chmod(path, 0o600) == 0, listen(fd, 4) == 0 else { throw Self.unavailable }
        ready = true
        self.listener = fd
        self.path = path
        self.directory = directory
    }

    deinit {
        close(listener)
        unlink(path)
        rmdir(directory)
    }

    func accept(expectedUID: uid_t = 0) throws -> TunnelPeer? {
        let fd = Darwin.accept(listener, nil, nil)
        if fd < 0 {
            if errno == EAGAIN || errno == EINTR || errno == ECONNABORTED { return nil }
            throw Self.unavailable
        }
        var uid: uid_t = 0, gid: gid_t = 0
        var timeout = timeval(tv_sec: 10, tv_usec: 0)
        guard getpeereid(fd, &uid, &gid) == 0, uid == expectedUID,
              fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, 0) == 0,
              fcntl(fd, F_SETNOSIGPIPE, 1) == 0,
              setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else {
            close(fd)
            return nil
        }
        return TunnelPeer(fd: fd)
    }

    static func strictGuardPresent() async -> Bool {
        guard Bundle.main.bundleIdentifier == FlowVPNIPC.appID else { return false }
        return await Task.detached(priority: .utility) { probeStrictGuard() }.value
    }

    private static func probeStrictGuard() -> Bool {
        let path = FlowVPNIPC.strictGuardSocket
        var metadata = stat()
        guard lstat(path, &metadata) == 0, metadata.st_uid == getuid(),
              metadata.st_mode & S_IFMT == S_IFSOCK, metadata.st_mode & 0o777 == 0o600 else { return false }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return false }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let name = path.utf8CString
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            name.withUnsafeBytes { buffer.copyBytes(from: $0) }
        }
        let length = socklen_t(address.sun_len)
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, length) }
        }
        var uid: uid_t = 1, gid: gid_t = 0
        guard connected == 0, getpeereid(fd, &uid, &gid) == 0, uid == 0 else { return false }
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        var reply: UInt8 = 0
        return poll(&event, 1, 150) > 0 && recv(fd, &reply, 1, MSG_DONTWAIT) == 1 && reply == 0x84
    }

    private static var unavailable: VPNIssue { VPNIssue("Не удалось открыть локальный канал системного VPN.") }
}

final class TunnelPeer: Sendable {
    private let handle: FileHandle
    enum GuardState { case starting, ready, recovering, hostLost, backupLost }
    private struct Status {
        var guardState: GuardState = .starting
        var recoveryCount: UInt64 = 0
        var policyRevision: UInt64 = 0
        var exit: Int?
        var channelLost = false
    }
    private let status = OSAllocatedUnfairLock(initialState: Status())

    init(fd: Int32) { handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true) }

    func send(_ config: Data) throws {
        guard (1...(2 * 1024 * 1024)).contains(config.count) else {
            throw VPNIssue("Профиль системного VPN слишком большой.")
        }
        var size = UInt32(config.count).bigEndian
        try handle.write(contentsOf: withUnsafeBytes(of: &size) { Data($0) })
        try handle.write(contentsOf: config)
    }

    // EOF ends a normal session or cancels an uncommitted policy update.
    // A strict session holds its routes until explicitly released.
    func stop() { shutdown(handle.fileDescriptor, SHUT_WR) }

    func requestSiteCachePreservation() -> Bool {
        var command = UInt8(ascii: "P")
        return Darwin.send(handle.fileDescriptor, &command, 1, MSG_DONTWAIT) == 1
    }

    func requestStrictRelease() -> Bool {
        var command = UInt8(ascii: "S")
        return Darwin.send(handle.fileDescriptor, &command, 1, MSG_DONTWAIT) == 1
    }

    func requestRouterRestart() -> Bool {
        var command: UInt8 = 0x52 // R, restart the already authorized router.
        return Darwin.send(handle.fileDescriptor, &command, 1, MSG_DONTWAIT) == 1
    }

    func commitPolicy() -> Bool {
        var command = UInt8(ascii: "C")
        return Darwin.send(handle.fileDescriptor, &command, 1, MSG_DONTWAIT) == 1
    }

    func guardPolicyRevision() -> UInt64 { readStatus().policyRevision }

    func confirmsPolicyRevision(_ expected: UInt64) -> Bool {
        let value = readStatus()
        return !value.channelLost && value.exit == nil && value.policyRevision == expected
    }

    // Transport loss ends supervision, but is not a terminal acknowledgement.
    func exitStatus() -> Int? {
        let value = readStatus()
        return value.channelLost ? 21 : value.exit
    }

    func terminalStatus() -> Int? { readStatus().exit }
    func guardState() -> GuardState { readStatus().guardState }
    func guardRecoveryCount() -> UInt64 { readStatus().recoveryCount }

    private func readStatus() -> Status {
        status.withLock { value in
            for _ in 0..<32 where value.exit == nil && !value.channelLost {
                var byte: UInt8 = 0
                let count = recv(handle.fileDescriptor, &byte, 1, MSG_DONTWAIT)
                if count == 1 {
                    switch byte {
                    case 0x80, 0x82: value.guardState = .ready
                    case 0x83: value.policyRevision &+= 1
                    case 0x81:
                        if value.guardState != .recovering { value.recoveryCount &+= 1 }
                        value.guardState = .recovering
                    case 0x84:
                        value.recoveryCount &+= 1
                        value.guardState = .hostLost
                    case 0x85:
                        value.recoveryCount &+= 1
                        value.guardState = .backupLost
                    default: value.exit = Int(byte)
                    }
                } else if count == 0 || (errno != EAGAIN && errno != EINTR) {
                    value.channelLost = true
                } else {
                    break
                }
            }
            return value
        }
    }
}

@MainActor
final class TemporaryTunnelSession {
    let authorization: Process
    private let output: FileHandle
    private var authorizedAt: ContinuousClock.Instant?
    private var peer: TunnelPeer?
    private var awaitingPeer = true
    private(set) var status: Int?

    init(authorization: Process, output: FileHandle) {
        self.authorization = authorization
        self.output = output
    }

    func attach(_ peer: TunnelPeer) { self.peer = peer }
    func stopWaitingForPeer() { awaitingPeer = false }

    var isRunning: Bool {
        if status != nil { return false }
        if authorization.isRunning { return true }
        if authorizedAt == nil {
            let result = (try? output.readToEnd()).flatMap {
                Int(String(decoding: $0, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
            }
            try? output.close()
            guard authorization.terminationStatus == 0, result == 0 else {
                status = result == 0 ? 21 : result ?? 21
                return false
            }
            authorizedAt = .now
        }
        if let peer {
            status = peer.exitStatus()
        } else if !awaitingPeer || authorizedAt.map({ .now >= $0 + .seconds(15) }) == true {
            status = 21
        }
        return status == nil
    }
}

@MainActor
enum BundledTunnelLauncher {
    static func launch(controlPath: String, config: Data, bundle: Bundle = .main) throws -> TunnelInvocation {
        let helpers = bundle.bundleURL.appending(path: "Contents/Helpers")
        let core = helpers.appending(path: "sing-box")
        let host = helpers.appending(path: "FlowVPNHost")
        guard FileManager.default.isExecutableFile(atPath: core.path), FileManager.default.isExecutableFile(atPath: host.path),
              let hostHash = bundle.object(forInfoDictionaryKey: "PotokVPNHostSHA256") as? String,
              let coreHash = bundle.object(forInfoDictionaryKey: "PotokVPNCoreSHA256") as? String,
              FlowVPNIPC.validDigest(hostHash), FlowVPNIPC.validDigest(coreHash) else {
            throw VPNIssue("В этой сборке отсутствуют компоненты системного VPN. Запустите собранное приложение Flow.")
        }

        let configHash = SHA256.hash(data: config).map { String(format: "%02x", $0) }.joined()
        if let team = RegisteredTunnelService.team {
            try RegisteredTunnelService.requireApproval()
            let session = try RegisteredTunnelService(team: team, controlPath: controlPath, configHash: configHash,
                                                      hostHash: hostHash, coreHash: coreHash)
            return .registered(session)
        }
        let output = Pipe()
        let task = Process()
        task.executableURL = URL(filePath: "/usr/bin/osascript")
        task.arguments = ["-e", script, "--", FlowVPNIPC.stageAndRun, host.path, core.path, hostHash, coreHash,
                          controlPath, String(getuid()), configHash]
        task.environment = FlowVPNIPC.cleanEnvironment
        task.standardOutput = output
        task.standardError = FileHandle.nullDevice
        do { try task.run() } catch { throw VPNIssue("Не удалось запросить права администратора для VPN.") }
        return .temporary(TemporaryTunnelSession(authorization: task, output: output.fileHandleForReading))
    }

    private static let script = """
    on run argv
        set commandText to "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C /bin/sh -c " & quoted form of (item 1 of argv) & " flow-vpn"
        repeat with i from 2 to count of argv
            set commandText to commandText & " " & quoted form of (item i of argv)
        end repeat
        try
            do shell script commandText with administrator privileges
            return 0
        on error number errorCode
            return errorCode
        end try
    end run
    """

}
