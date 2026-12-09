import Foundation

struct TunnelUpstreamProbe: Sendable {
    let port: UInt16
    static let host = "www.apple.com"
    static let tag = "flow-upstream-check"

    /// Connect to the router's fixed-destination listener. TLS still verifies
    /// the real destination and ordinary system proxy settings are bypassed.
    func responds() async -> Bool {
        let curl = Process(), output = Pipe()
        curl.executableURL = URL(filePath: "/usr/bin/curl")
        curl.arguments = ["-q", "--silent", "--fail", "--noproxy", "*", "--proto", "=https",
                          "--connect-to", "\(Self.host):443:127.0.0.1:\(port)",
                          "--connect-timeout", "4", "--max-time", "6", "--max-filesize", "4096",
                          "https://\(Self.host)/library/test/success.html"]
        curl.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "C"]
        curl.standardInput = FileHandle.nullDevice
        curl.standardError = FileHandle.nullDevice
        curl.standardOutput = output
        do {
            try Task.checkCancellation()
            try curl.run()
            defer { if curl.isRunning { curl.terminate() } }
            while curl.isRunning { try await Task.sleep(for: .milliseconds(50)) }
            guard !Task.isCancelled, curl.terminationStatus == 0,
                  let data = try output.fileHandleForReading.readToEnd(), data.count <= 4096 else { return false }
            return String(decoding: data, as: UTF8.self).localizedCaseInsensitiveContains("<body>success</body>")
        } catch { return false }
    }
}
