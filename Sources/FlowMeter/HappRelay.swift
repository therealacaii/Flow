import Foundation
import Security

extension VPNNode {
    var usesHapp: Bool { id == HappRelay.nodeID || id == "local.potok.happ-relay" }
}

enum HappRelay {
    static let nodeID = "io.github.therealacaii.Flow.happ-relay"
    private static let requirement = #"anchor apple generic and (identifier "su.ffg.happ.tunnel" or identifier "su.ffg.happ")"#

    static func ports() async throws -> [Int] {
        try await Task.detached(priority: .utility) {
            let listing = try run("/bin/ps", ["-A", "-o", "pid=,comm="])
            var ports = Set<Int>()
            // ps supplies only executable names. The signature, not the name, establishes identity.
            let candidates = candidatePIDs(in: listing).filter(isHapp)
            guard !candidates.isEmpty else { return [] }
            let pidList = candidates.map(String.init).joined(separator: ",")
            let output = try run("/usr/sbin/lsof", ["-nP", "-a", "-p", pidList, "-iTCP", "-sTCP:LISTEN", "-Fpn"], allowingEmpty: true)
            for pid in candidates {
                if isHapp(pid) { ports.formUnion(listeners(in: output, pid: pid)) }
            }
            return ports.sorted { ($0 == 10808 ? 0 : $0) < ($1 == 10808 ? 0 : $1) }
        }.value
    }

    static func candidatePIDs(in output: String) -> [Int32] {
        output.split(whereSeparator: \.isNewline).compactMap { line in
            let fields = line.trimmingCharacters(in: .whitespaces).split(maxSplits: 1, whereSeparator: \.isWhitespace)
            guard fields.count == 2, let pid = Int32(fields[0]), pid > 0 else { return nil }
            let executable = fields[1]
            return executable.hasSuffix("/Contents/PlugIns/Tunnel.appex/Contents/MacOS/Tunnel") ||
                   executable.hasSuffix("/Contents/MacOS/Happ") ? pid : nil
        }
    }

    static func listeners(in output: String, pid: Int32) -> Set<Int> {
        var owner: Int32?
        var ports = Set<Int>()
        for field in output.split(whereSeparator: \.isNewline) {
            if field.first == "p" { owner = Int32(field.dropFirst()); continue }
            let prefix = "n127.0.0.1:"
            if owner == pid, field.hasPrefix(prefix), let port = Int(field.dropFirst(prefix.count)),
               (1...65535).contains(port) { ports.insert(port) }
        }
        return ports
    }

    private static func run(_ path: String, _ arguments: [String], allowingEmpty: Bool = false) throws -> String {
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "C"]
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        try process.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 || (allowingEmpty && process.terminationStatus == 1) else {
            throw VPNIssue("Не удалось определить, какие локальные порты открыл Happ.")
        }
        return String(decoding: data, as: UTF8.self)
    }

    private static func isHapp(_ pid: Int32) -> Bool {
        let attrs = [kSecGuestAttributePid as String: NSNumber(value: pid)]
        var code: SecCode?
        var staticCode: SecStaticCode?
        var rule: SecRequirement?
        var info: CFDictionary?
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(requirement as CFString, [], &rule) == errSecSuccess, let rule,
              SecCodeCheckValidity(code, [], rule) == errSecSuccess,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess
        else { return false }
        // The Mac App Store signs the distribution with an Apple leaf certificate.
        // The publisher's Team ID lives in the validated CodeDirectory.
        return (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String == "A6NW69KD84"
    }

    static func owns(_ node: VPNNode) async -> Bool {
        guard node.usesHapp, node.host == "127.0.0.1" else { return false }
        return (try? await ports())?.contains(node.port) == true
    }

    static func verifiedNode(excluding localPort: Int, probe: @MainActor @Sendable (VPNNode) async -> Int?,
                             available: @Sendable () async throws -> [Int] = ports) async throws -> VPNNode {
        let candidates = try await available()
        guard !candidates.isEmpty else { throw VPNIssue("Включите подключение в Happ и повторите проверку. Локальный прокси Happ не найден.") }
        for port in candidates where port != localPort {
            try Task.checkCancellation()
            let outbound: [String: Any] = ["type": "socks", "server": "127.0.0.1", "server_port": port, "version": "5"]
            let node = VPNNode(id: nodeID, name: "Текущий сервер Happ", kind: "socks", host: "127.0.0.1", port: port,
                               outboundJSON: try JSONSerialization.data(withJSONObject: outbound, options: .sortedKeys))
            if await probe(node) != nil, try await available().contains(port) { return node }
        }
        if candidates.contains(localPort) { throw VPNIssue("Порт Flow занят Happ. Выберите другой порт в настройках локального прокси и повторите проверку.") }
        throw VPNIssue("Прокси Happ не открыл тестовую страницу Apple по HTTPS. Проверьте подключение в Happ и повторите попытку.")
    }
}
