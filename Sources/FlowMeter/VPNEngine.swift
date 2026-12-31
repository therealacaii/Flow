import Combine
import Darwin
import Foundation

enum VPNEngineState: Equatable {
    case off, starting, connected, failed
}

@MainActor
final class VPNEngine: ObservableObject {
    @Published private(set) var state: VPNEngineState = .off
    @Published private(set) var message = "Локальный прокси выключен."
    @Published private(set) var port: Int?

    private(set) var observationEndpoint: VPNObservationEndpoint?
    private(set) var interruptionID = UUID()

    private struct Launch {
        let observation: VPNObservationEndpoint?
        let config: Data
        let port: Int
        let xray: XrayBridge?
    }

    private enum Next {
        case off
        case start(Launch)
        case retry(Duration)
        case fail(String)
    }

    private let executable: URL?
    private let writes = DispatchQueue(label: "FlowMeter.VPN.control", qos: .userInitiated)
    private var child: Process?
    private var control: FileHandle?
    private var replacement: Next?
    private var xray: XrayProcess?
    private var proxyReady = false

    private let retryPolicy: ProxyRetryPolicy?
    private var retry = ProxyRetry()
    private var retryTask: Task<Void, Never>?
    private var restart: (@MainActor (VPNEngine) -> Void)?
    private var serverChange: UUID?

    init(executable: URL? = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/sing-box"),
         retryPolicy: ProxyRetryPolicy? = nil) {
        self.executable = executable
        self.retryPolicy = retryPolicy
    }

    deinit {
        retryTask?.cancel()
        if let writer = control {
            writes.async { try? writer.close() }
        }
    }

    func start(node: VPNNode, port: Int, routes: [VPNRouteRule] = [], targets: [String: VPNNode] = [:], groups: [VPNServerGroup] = [], observe: Bool = false, probeBinding: VPNProbeBinding? = nil) {
        serverChange = nil
        cancelRetry()
        // A Happ listener must pass a fresh ownership check in the model.
        if retryPolicy != nil, probeBinding == nil, !node.usesHapp,
           !targets.values.contains(where: \.usesHapp) {
            // Rebuild private observation credentials and Xray ports on every launch.
            restart = { engine in
                engine.prepare(node: node, port: port, routes: routes, targets: targets,
                               groups: groups, observe: observe, probeBinding: nil)
            }
        }
        prepare(node: node, port: port, routes: routes, targets: targets, groups: groups,
                observe: observe, probeBinding: probeBinding)
    }

    private func prepare(node: VPNNode, port: Int, routes: [VPNRouteRule], targets: [String: VPNNode],
                         groups: [VPNServerGroup], observe: Bool, probeBinding: VPNProbeBinding?) {
        do {
            guard let localPort = UInt16(exactly: port), localPort != 0 else {
                throw VPNIssue("Некорректная конфигурация локального прокси.")
            }
            let bridges = try XrayBridge.prepare(main: node, targets: targets, excluding: [localPort])
            let endpoint = observe ? try VPNObservationEndpoint(excluding: bridges.occupied) : nil
            let config = try Self.configuration(node: node, port: port, routes: routes, xray: bridges.primary, targets: targets, bridges: bridges.extra, groups: groups, probeBinding: probeBinding)
            let activeConfig = try endpoint?.attach(to: config, rules: routes) ?? config
            transition(to: .start(Launch(observation: endpoint, config: activeConfig, port: port, xray: bridges.process)))
        } catch {
            transition(to: .fail((error as? VPNIssue)?.errorDescription ?? (error as? VPNImportError)?.errorDescription ??
                                 tr("Проверьте параметры локального порта, узла и правил.")))
        }
    }

    func start(primaryRelay: ProtectedPrimaryRelay) {
        serverChange = nil
        cancelRetry()
        transition(to: .start(Launch(observation: nil, config: primaryRelay.configuration,
                                     port: Int(primaryRelay.readinessPort), xray: primaryRelay.xray)))
    }

    func stop() {
        serverChange = nil
        transition(to: .off)
    }

    // Keep an existing listener alive while the model saves or probes a new
    // destination. An exit during this interval must not launch its old config.
    func beginServerChange() -> UUID? {
        guard state == .connected || interruptedServerChange else { return nil }
        let token = UUID()
        serverChange = token
        return token
    }

    func endServerChange(_ token: UUID?) {
        if token == serverChange { serverChange = nil }
    }

    var interruptedServerChange: Bool {
        guard serverChange != nil else { return false }
        if case .fail? = replacement { return true } // Reaping the second core.
        return state == .failed
    }

    private func cancelRetry() {
        retryTask?.cancel()
        retryTask = nil
        restart = nil
        retry = ProxyRetry()
    }

    private func unexpectedExit(_ reason: String) {
        interruptionID = UUID()
        guard restart != nil, serverChange == nil else { return transition(to: .fail(reason)) }
        switch retry.unexpectedExit() {
        case .unconfirmed: transition(to: .fail(reason))
        case .retry(let delay): transition(to: .retry(delay))
        case .exhausted:
            transition(to: .fail("Не удалось восстановить локальный прокси. Проверьте сервер и подключитесь снова."))
        }
    }

    private func transition(to next: Next) {
        switch next {
        case .off, .fail: cancelRetry()
        case .start, .retry: break
        }
        observationEndpoint = nil
        port = nil
        proxyReady = false
        guard child == nil && xray == nil else {
            // A rollback can reuse both the sing-box and Xray ports. Wait for
            // both supervisors to exit and reap their children before launch.
            replacement = next
            xray?.stop()
            state = .starting
            if case .start = next { message = "Переключаем локальный прокси…" }
            else { message = "Останавливаем локальный прокси…" }
            if let handle = control {
                control = nil
                writes.async { try? handle.close() }
            }
            return
        }
        switch next {
        case .off:
            state = .off
            message = "Локальный прокси выключен."
        case .fail(let reason):
            state = .failed
            message = reason
        case .start(let request):
            launch(request)
        case .retry(let delay):
            guard let retryPolicy, restart != nil else { return transition(to: .off) }
            retryTask = Task { [weak self] in
                do { try await retryPolicy.wait(delay) } catch { return }
                guard !Task.isCancelled, let self, let restart = self.restart else { return }
                self.retryTask = nil
                restart(self)
            }
            state = .starting
            message = "Локальный прокси остановился. Повторяем подключение…"
        }
    }

    private func launch(_ request: Launch) {
        guard let executable, FileManager.default.isExecutableFile(atPath: executable.path) else {
            transition(to: .fail(tr("В сборке отсутствует ядро локального прокси.")))
            return
        }
        let host = executable.deletingLastPathComponent().appendingPathComponent("FlowVPNHost")
        if let bridge = request.xray {
            do {
                xray = try XrayProcess(bridge, helpers: host.deletingLastPathComponent()) { [weak self] engine in
                    guard let self, self.xray === engine else { return }
                    if engine.isRunning { self.publishIfReady(port: request.port) }
                    else {
                        self.xray = nil
                        if self.replacement != nil { self.finishReplacementIfStopped() }
                        else { self.unexpectedExit(XrayProcess.exited.localizedDescription) }
                    }
                }
            } catch {
                transition(to: .fail((error as? VPNIssue)?.errorDescription ?? tr("Не удалось запустить Xray.")))
                return
            }
        }
        let process = Process()
        let input = Pipe(), output = Pipe()
        let writer = input.fileHandleForWriting
        guard fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
            transition(to: .fail(tr("Не удалось открыть канал управления локальным прокси.")))
            return
        }
        process.executableURL = host
        process.arguments = [executable.path, String(request.port)]
        process.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "C"]
        process.currentDirectoryURL = executable.deletingLastPathComponent()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        let listeningPort = request.port
        process.terminationHandler = { [weak self] finished in
            Task { @MainActor in self?.didExit(finished, port: listeningPort) }
        }
        do { try process.run() } catch {
            transition(to: .fail(tr("Не удалось запустить помощник локального прокси.")))
            return
        }
        observationEndpoint = request.observation
        child = process
        control = writer
        state = .starting
        message = "Запускаем локальный прокси…"
        var length = UInt32(request.config.count).bigEndian
        var command = withUnsafeBytes(of: &length) { Data($0) }
        command.append(request.config)
        let frame = command
        writes.async {
            do {
                try writer.write(contentsOf: frame)
            } catch {
                // An early child exit or truncated command must also close the
                // control channel, so the supervisor cannot wait for more bytes.
                try? writer.close()
            }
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
                await self?.didListen(process, port: listeningPort)
            }
        }
    }

    private func didListen(_ process: Process, port: Int) {
        guard child === process, replacement == nil, process.isRunning else { return }
        proxyReady = true
        publishIfReady(port: port)
    }

    private func publishIfReady(port: Int) {
        guard proxyReady, replacement == nil, child?.isRunning == true, xray?.isReady != false else { return }
        if restart != nil { retry.confirmed() }
        self.port = port
        state = .connected
        message = "Локальный HTTP/SOCKS5-прокси готов."
    }

    private func didExit(_ process: Process, port: Int) {
        guard child === process else { return }
        child = nil
        if let writer = control {
            control = nil
            writes.async { try? writer.close() }
        }
        if replacement != nil {
            finishReplacementIfStopped()
        } else if process.terminationStatus == 22 {
            transition(to: .fail(tr("Порт \(port) уже занят. Выберите другой локальный порт.")))
        } else {
            unexpectedExit(tr("Ядро локального прокси завершилось. Проверьте узел и повторите подключение."))
        }
    }

    private func finishReplacementIfStopped() {
        guard child == nil, xray == nil, let next = replacement else { return }
        replacement = nil
        transition(to: next)
    }

    // Only the importer can supply the upstream object. Everything capable of
    // opening a listener, changing routes or configuring logging is built here.
    static func configuration(node: VPNNode, port: Int, routes: [VPNRouteRule], xray: XrayBridge? = nil, targets: [String: VPNNode] = [:], bridges: [String: XrayBridge] = [:], groups: [VPNServerGroup] = [], probeBinding: VPNProbeBinding? = nil) throws -> Data {
        guard (1...65535).contains(port), routes.count <= 4096,
              node.usesXray == (xray != nil),
              node.outboundJSON.count <= 1_048_576 else {
            throw VPNIssue("Некорректная конфигурация локального прокси.")
        }
        let upstream = try xray?.selected ?? VPNTunnelConfig.approvedOutbound(node)
        var rules: [[String: Any]] = try RoutingRuleMatcher.entries(routes).map { rule, matcher in
            var object = matcher.kernelMatch()
            object.merge(VPNRuleDestinations.action(rule, main: node, targets: targets, groups: groups)) { _, new in new }
            return object
        }
        var inbounds: [[String: Any]] = [["type": "mixed", "tag": "loopback", "listen": "127.0.0.1", "listen_port": port]]
        var outbounds: [[String: Any]] = [upstream, ["type": "direct", "tag": "direct"]]
        if let xray {
            inbounds.append(xray.singBoxInbound)
            outbounds[0] = xray.selected
            outbounds.append(xray.outerOutbound(resolver: "system-dns"))
            rules.insert(xray.outerRule(for: node), at: 0)
        }
        var route: [String: Any] = ["rules": rules, "default_domain_resolver": "system-dns", "final": "selected"]
        if let probeBinding {
            guard routes.isEmpty, targets.isEmpty, groups.isEmpty else { throw VPNIssue("Проверка задержки требует отдельного прокси без правил.") }
            route["default_interface"] = probeBinding.interface
        }
        if routes.contains(where: { $0.isEnabled && $0.routingApp != nil }) { route["find_process"] = true }
        var config: [String: Any] = [
            "log": ["disabled": true],
            "dns": ["servers": [["type": "local", "tag": "system-dns"]], "final": "system-dns"],
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": route
        ]
        try VPNRuleDestinations.attach(targets, main: node, bridges: bridges, config: &config, resolver: "system-dns", tunnel: false, groups: groups)
        VPNEndpointImport.placeEndpoints(in: &config)
        let data = try JSONSerialization.data(withJSONObject: config)
        guard data.count <= 2 * 1024 * 1024 else { throw VPNIssue("Конфигурация слишком велика.") }
        return data
    }
}
