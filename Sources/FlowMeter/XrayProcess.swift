import Darwin
import Foundation

/// Runs Xray at the app's UID, including when the router uses a privileged TUN.
@MainActor
final class XrayProcess {
    static let exited = VPNIssue("Xray завершился. Проверьте сервер XHTTP и повторите подключение.")
    static var bundledHelpers: URL { Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers", isDirectory: true) }

    private let process = Process()
    private let writes = DispatchQueue(label: "FlowMeter.Xray.control", qos: .userInitiated)
    private var control: FileHandle?
    private var listening = false
    var isRunning: Bool { process.isRunning }
    var isReady: Bool { listening && isRunning }

    init(_ bridge: XrayBridge, helpers: URL,
         onChange: (@MainActor (XrayProcess) -> Void)? = nil) throws {
        let xray = helpers.appendingPathComponent("xray")
        guard FileManager.default.isExecutableFile(atPath: xray.path) else {
            throw VPNIssue("В сборке отсутствует ядро Xray для XHTTP.")
        }
        let input = Pipe(), output = Pipe()
        let writer = input.fileHandleForWriting
        guard fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
            throw VPNIssue("Не удалось запустить Xray.")
        }
        process.executableURL = helpers.appendingPathComponent("FlowVPNHost")
        process.arguments = [xray.path, "xray", String(bridge.port)]
        process.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "C"]
        process.currentDirectoryURL = helpers
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.stop()
                onChange?(self)
            }
        }
        do { try process.run() } catch { throw VPNIssue("Не удалось запустить Xray.") }
        control = writer

        var length = UInt32(bridge.configuration.count).bigEndian
        var command = withUnsafeBytes(of: &length) { Data($0) }
        command.append(bridge.configuration)
        let frame = command
        writes.async {
            do { try writer.write(contentsOf: frame) }
            catch { try? writer.close() }
        }
        let reader = output.fileHandleForReading
        Task.detached(priority: .utility) { [weak self] in
            defer { try? reader.close() }
            var marker = Data()
            while marker.count < 6,
                  let chunk = try? reader.read(upToCount: 6 - marker.count), !chunk.isEmpty {
                marker.append(chunk)
            }
            if marker == Data("READY\n".utf8) {
                await self?.didListen(onChange)
            }
        }
    }

    private func didListen(_ onChange: (@MainActor (XrayProcess) -> Void)?) {
        guard control != nil, isRunning else { return }
        listening = true
        onChange?(self)
    }

    func stop() {
        listening = false
        if let writer = control {
            control = nil
            writes.async { try? writer.close() }
        }
    }

    deinit {
        if let writer = control { writes.async { try? writer.close() } }
    }
}
