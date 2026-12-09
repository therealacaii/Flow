import Darwin
import Foundation

/// A short-lived candidate can use its own outer connection while the user's
/// normal traffic continues through the running system tunnel.
struct VPNProbeBinding {
    let interface: String

    static func forNode(_ node: VPNNode) -> Self? {
        // The same endpoint rule which excludes a local proxy from TUN applies
        // in reverse for probes: a local upstream is reached on loopback.
        if (try? VPNTunnelConfig.checkEndpoint(node.host)) == nil {
            return Self(interface: "lo0")
        }
        guard let physical = PhysicalNetworkInterface.current() else { return nil }
        return Self(interface: physical)
    }
}

/// Test through a separate loopback-only listener, with the candidate as its only
/// outbound. A user's active proxy, system routes and proxy preferences stay independent.
@MainActor
enum VPNProbe {
    static func measure(_ node: VPNNode) async -> Int? {
        await measure(node, engine: VPNEngine())
    }

    static func measure(_ node: VPNNode, engine: VPNEngine) async -> Int? {
        guard !Task.isCancelled, let port = ephemeralPort(), let binding = VPNProbeBinding.forNode(node) else { return nil }
        engine.start(node: node, port: port, probeBinding: binding)
        defer { engine.stop() }
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(5))
        while engine.state == .starting && clock.now < deadline {
            do { try await Task.sleep(for: .milliseconds(50)) } catch { return nil }
        }
        guard !Task.isCancelled, engine.state == .connected else { return nil }

        let curl = Process()
        let result = Pipe()
        curl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        curl.arguments = ["-q", "--silent", "--fail", "--proto", "=https",
                          "--proxy", "socks5h://127.0.0.1:\(port)", "--noproxy", "",
                          "--connect-timeout", "4", "--max-time", "6", "--max-filesize", "4096",
                          "https://www.apple.com/library/test/success.html"]
        curl.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "C"]
        curl.standardOutput = result
        curl.standardError = FileHandle.nullDevice
        curl.standardInput = FileHandle.nullDevice
        let start = clock.now
        do {
            try curl.run()
            defer { if curl.isRunning { curl.terminate() } }
            while curl.isRunning { try await Task.sleep(for: .milliseconds(20)) }
            guard !Task.isCancelled, curl.terminationStatus == 0,
                  let data = try result.fileHandleForReading.readToEnd(), data.count <= 4096,
                  String(decoding: data, as: UTF8.self).localizedCaseInsensitiveContains("<body>success</body>") else { return nil }
            let elapsed = start.duration(to: clock.now).components
            return max(1, Int(elapsed.seconds) * 1000 + Int(elapsed.attoseconds / 1_000_000_000_000_000))
        } catch { return nil }
    }

    static func ephemeralPort() -> Int? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let success = withUnsafeMutablePointer(to: &address) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0
            }
        }
        return success ? Int(UInt16(bigEndian: address.sin_port)) : nil
    }
}
