import AppKit
import Foundation
import Darwin

struct AppRule: Codable, Identifiable, Equatable {
    var id = UUID().uuidString
    var appPath: String
    var name: String
    var downBps: Int?
    var upBps: Int?
    var quotaBytes: Int?
    var quotaPeriod = "day"
    var afterQuotaBps: Int?
    var block = false
    var expiresAt: TimeInterval?
    // Older clients ignore this key and see an expired rule, even if they
    // rewrite the file and drop the key. Zero alone never arms a rule.
    var pendingDurationSeconds: Int?

    static let maximum = 1 << 53
    static let activationDuration = 15 * 60

    var awaitsActivation: Bool { pendingDurationSeconds != nil }

    mutating func deferUntilActivation() {
        expiresAt = 0
        pendingDurationSeconds = Self.activationDuration
    }

    func activated(at date: Date) -> AppRule {
        guard expiresAt == 0, pendingDurationSeconds == Self.activationDuration else { return self }
        var result = self
        result.expiresAt = date.timeIntervalSince1970 + Double(Self.activationDuration)
        result.pendingDurationSeconds = nil
        return result
    }

    func invalidReason(installedRequired: Bool) -> String? {
        guard !id.isEmpty, id.unicodeScalars.count <= 256, !name.isEmpty else { return tr("Некорректное имя или идентификатор правила.") }
        guard appPath.hasPrefix("/"), !appPath.contains("\0") else { return tr("Нужен абсолютный путь к приложению.") }
        if let reason = Self.unsuitableReason(for: URL(fileURLWithPath: appPath), installedRequired: installedRequired) { return reason }
        for amount in [downBps, upBps, quotaBytes, afterQuotaBps].compactMap({ $0 }) {
            guard (1...Self.maximum).contains(amount) else { return tr("Число выходит за допустимые пределы.") }
        }
        guard ["day", "month"].contains(quotaPeriod), expiresAt?.isFinite != false else { return tr("Некорректный период или срок правила.") }
        if let pendingDurationSeconds, pendingDurationSeconds != Self.activationDuration || expiresAt != 0 {
            return tr("Некорректный период или срок правила.")
        }
        guard block || downBps != nil || upBps != nil || quotaBytes != nil else { return tr("Укажите скорость, квоту или блокировку.") }
        guard afterQuotaBps == nil || quotaBytes != nil else { return tr("Для скорости после квоты укажите объём квоты.") }
        return nil
    }

    func expired(at date: Date) -> Bool { expiresAt.map { $0 <= date.timeIntervalSince1970 } ?? false }

    var summary: String {
        if block { return tr("Блокировка интернет-соединений") }
        var parts: [String] = []
        if let downBps { parts.append("↓ " + Self.amount(downBps) + tr("/с")) }
        if let upBps { parts.append("↑ " + Self.amount(upBps) + tr("/с")) }
        if let quotaBytes {
            parts.append(Self.amount(quotaBytes) + (quotaPeriod == "month" ? tr(" в месяц") : tr(" в день")))
        }
        return parts.joined(separator: "  ·  ")
    }

    static func amount(_ bytes: Int) -> String {
        Int64(bytes).formatted(.byteCount(style: .decimal, allowedUnits: .all,
                                          spellsOutZero: false).locale(FlowLocalization.shared.language.locale))
    }

    static func unsuitableReason(for url: URL, installedRequired: Bool = true) -> String? {
        let target = url.standardizedFileURL.resolvingSymlinksInPath()
        let bundle = Bundle(url: target)
        guard target.pathExtension.lowercased() == "app", !installedRequired || bundle?.executableURL != nil else {
            return tr("Для правила нужен файл приложения .app.")
        }
        if target.path.contains(",") {
            return tr("Сетевой модуль не поддерживает запятую в пути приложения.")
        }
        if ["happ.app", "happ proxy utility.app", "поток.app", "mitmproxy redirector.app"].contains(target.lastPathComponent.lowercased()) ||
            bundle?.bundleIdentifier.map({ ["su.ffg.happ", "org.mitmproxy.macos-redirector", "io.github.therealacaii.Flow"].contains($0) || $0 == Bundle.main.bundleIdentifier }) == true {
            return tr("Этот процесс обслуживает монитор или общий сетевой туннель. Выберите приложение, которое создаёт трафик.")
        }
        return nil
    }
}

@MainActor
final class RulesModel: ObservableObject {
    enum State: Equatable { case off, starting, active, stopping, failed }
    struct Usage { let bytes: Int; let reset: Date }
    @Published private(set) var rules: [AppRule] = []
    @Published private(set) var state = State.off
    @Published private(set) var message = "Сетевой модуль выключен."
    @Published private(set) var usages: [String: Usage] = [:]
    @Published private(set) var observed: Set<String> = []
    @Published private(set) var rulesSubmitted = false
    @Published var problem: String?
    @Published var editing: TrafficEntry?
    let offline: OfflineLauncher
    private let directory: URL
    private let backend: URL?
    private var revision = 0
    private var child: Process?
    private var writer: FileHandle?
    private var messages: Task<Void, Never>?
    private var file: RulesJSONFile
    private var handshakeReady = false
    private var redirectorStartRequested = false
    private var earlierRedirectorUnconfirmed = false
    private var stopAcknowledged = false
    private var preparingToQuit = false
    private var handshakeTimeout: Task<Void, Never>?
    private var extensionTimeout: Task<Void, Never>?
    private let extensionStartupDeadline: Duration
    private let sendQueue = DispatchQueue(label: "io.github.therealacaii.Flow.rules.commands", qos: .userInitiated)
    var canStart: Bool { child == nil && !file.unreadable && !preparingToQuit }
    var canDeferRule: Bool { canStart && quitStopStatus == .stopped && (state == .off || state == .failed) }

    var quitStopStatus: FlowQuitStatus {
        if child != nil { return .stopping }
        let unconfirmed = earlierRedirectorUnconfirmed || (redirectorStartRequested && !stopAcknowledged)
        return unconfirmed ? .unconfirmed : .stopped
    }

    func ruleStatus(for id: String) -> String {
        switch state {
        case .off, .failed, .stopping:
            switch quitStopStatus {
            case .unconfirmed: return tr("Отключение модуля не подтверждено")
            case .stopping: return tr("Отключаем модуль…")
            case .stopped: return tr("Модуль выключен")
            }
        case .active where rulesSubmitted:
            return observed.contains(id) ? tr("Модуль обработал подходящее соединение") : tr("Пока не было подтверждённых соединений")
        case .starting, .active:
            return tr("Правило ещё не применено")
        }
    }

    func prepareToQuit() {
        preparingToQuit = true
        stop()
    }

    func quitWasCancelled() { preparingToQuit = false }

    init(directory: URL? = nil, backend: URL? = Bundle.main.resourceURL?.appendingPathComponent("Backend"),
         extensionStartupDeadline: Duration = .seconds(60)) {
        self.directory = directory ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Поток/Правила", isDirectory: true)
        self.backend = backend
        self.extensionStartupDeadline = extensionStartupDeadline
        offline = OfflineLauncher(directory: self.directory)
        file = RulesJSONFile(self.directory.appendingPathComponent("rules.json"))
        do {
            if let decoded = try file.read(RecoverableJSONArray<AppRule>.self) {
                var ids = Set<String>()
                var paths = Set<String>()
                var rejected = decoded.skippedEntries
                rules = decoded.values.compactMap { candidate in
                    guard candidate.invalidReason(installedRequired: false) == nil else {
                        rejected = true
                        return nil
                    }
                    var rule = candidate
                    rule.appPath = URL(fileURLWithPath: candidate.appPath).resolvingSymlinksInPath().standardizedFileURL.path
                    guard !ids.contains(rule.id), !paths.contains(rule.appPath) else {
                        rejected = true
                        return nil
                    }
                    ids.insert(rule.id)
                    paths.insert(rule.appPath)
                    return rule
                }
                if rejected {
                    file.preserveOriginal()
                    message = tr("Правила доступны только для чтения. Оригинал сохранён.")
                }
            }
        } catch {
            file.preserveOriginal()
            problem = tr("Не удалось прочитать сохранённые правила. Оригинал сохранён.")
            message = tr("Ошибка файла правил. Оригинал сохранён.")
        }
    }

    var rulesAreReadOnly: Bool { file.unreadable }

    func edit(_ entry: TrafficEntry) {
        guard !rulesAreReadOnly else { problem = message; return }
        problem = nil
        editing = entry
    }

    // An open editor may still contain the pending marker after activation.
    // Never let that draft rearm the rule or overwrite the committed deadline.
    func save(_ value: AppRule, replacing original: AppRule?) -> Bool {
        let path = URL(fileURLWithPath: value.appPath).resolvingSymlinksInPath().standardizedFileURL.path
        let matches = rules.filter { $0.id == value.id || $0.appPath == path }
        guard matches == (original.map { [$0] } ?? []), original == nil || original?.appPath == path else {
            problem = tr("Правило изменилось. Откройте его заново.")
            return false
        }
        return save(value)
    }

    func save(_ value: AppRule) -> Bool {
        guard !rulesAreReadOnly else { problem = message; return false }
        if let reason = value.invalidReason(installedRequired: true) { problem = reason; return false }
        var rule = value
        rule.appPath = URL(fileURLWithPath: value.appPath).resolvingSymlinksInPath().standardizedFileURL.path
        var next = rules.filter { $0.id != rule.id && $0.appPath != rule.appPath }
        next.append(rule)
        // Expired rules remain readable. Only the rule being edited must still be valid.
        if rule.awaitsActivation && !canDeferRule {
            problem = tr("Выберите другой срок или выключите сетевой модуль.")
            return false
        }
        guard rule.awaitsActivation || !rule.expired(at: Date()) else {
            problem = tr("Укажите будущую дату окончания правила.")
            return false
        }
        return persist(next)
    }

    func remove(_ rule: AppRule) { _ = persist(rules.filter { $0.id != rule.id }) }

    private func persist(_ next: [AppRule]) -> Bool {
        do { try file.write(next) }
        catch { problem = tr("Не удалось сохранить правило. \(error.localizedDescription)"); return false }
        problem = nil
        let retained = Set(next.filter { rules.contains($0) }.map(\.id))
        observed.formIntersection(retained)
        usages = usages.filter { retained.contains($0.key) }
        rules = next; rulesSubmitted = false
        if handshakeReady && (state == .active || state == .starting) { sync() }
        return true
    }

    func start() {
        guard child == nil, !preparingToQuit else { return }
        guard !file.unreadable else { problem = tr("Не удалось прочитать сохранённые правила. Оригинал сохранён."); return }
        do { try file.verifyUnchanged() } catch { problem = error.localizedDescription; return }
        handshakeReady = false
        guard let backend else { fail(tr("Компонент управления сетью отсутствует в сборке.")); return }
        let p = Process(), input = Pipe(), output = Pipe()
        p.executableURL = backend.appendingPathComponent("runtime/bin/python3")
        p.arguments = ["-I", "-B", backend.appendingPathComponent("service.py").path,
                       "--state", directory.appendingPathComponent("budget.sqlite3").path]
        p.standardInput = input; p.standardOutput = output; p.standardError = FileHandle.nullDevice
        guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
            fail(tr("Не удалось открыть канал управления.")); return
        }
        do { try p.run() } catch { fail(tr("Не удалось запустить сетевой модуль. \(error.localizedDescription)")); return }
        earlierRedirectorUnconfirmed = quitStopStatus == .unconfirmed
        child = p; writer = input.fileHandleForWriting
        redirectorStartRequested = false
        stopAcknowledged = false
        state = .starting; rulesSubmitted = false; observed.removeAll()
        message = tr("Запускаем сетевой модуль…")
        handshakeTimeout = Task { [weak self] in
            try? await Task.sleep(for: .seconds(15))
            guard !Task.isCancelled, let self, self.child === p, self.state == .starting, !self.handshakeReady else { return }
            self.fail(tr("Модуль не ответил при запуске."))
            self.closeInput()
        }
        let handle = output.fileHandleForReading
        let (chunks, continuation) = AsyncStream<Data>.makeStream()
        let fd = handle.fileDescriptor
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .global(qos: .utility))
        source.setEventHandler { @Sendable [weak source] in
            var buffer = [UInt8](repeating: 0, count: 16_384)
            let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if count > 0 {
                continuation.yield(Data(buffer.prefix(count)))
            } else if count == 0 || (errno != EINTR && errno != EAGAIN) {
                source?.cancel()
            }
        }
        source.setCancelHandler { @Sendable in
            try? handle.close()
            continuation.finish()
        }
        continuation.onTermination = { _ in source.cancel() }
        source.resume()
        messages = Task { [weak self] in
            var pending = Data()
            for await chunk in chunks {
                guard let self, self.child === p else { break }
                pending.append(chunk)
                if pending.count > 1_048_576, !pending.contains(10) {
                    pending.removeAll(); fail(tr("Модуль прислал некорректный ответ.")); closeInput()
                }
                while let line = pending.firstIndex(of: 10) {
                    receive(Data(pending[..<line]))
                    pending.removeSubrange(...line)
                }
            }
            source.cancel()
            guard let self, child === p else { return }
            closeInput()
            while p.isRunning {
                do { try await Task.sleep(for: .milliseconds(50)) } catch { return }
            }
            cancelStartupTimeouts()
            child = nil; handshakeReady = false
            if quitStopStatus == .unconfirmed, state == .stopping {
                fail(tr("Flow не подтвердил отключение ограничений. Запустите модуль и выключите его снова."))
            } else if state == .stopping {
                state = .off; message = "Сетевой модуль выключен."
            } else if state != .failed { fail(tr("Связь с модулем потеряна. Включите его повторно.")) }
            rulesSubmitted = false; observed.removeAll(); usages.removeAll()
        }
    }

    func stop() {
        guard child != nil, state != .stopping else { return }
        cancelStartupTimeouts()
        state = .stopping; message = tr("Отключаем модуль…"); rulesSubmitted = false
        send(["op":"stop"])
        closeInput()
    }

    private func closeInput() {
        guard let sink = writer else { return }
        writer = nil
        sendQueue.async { try? sink.close() }
        if let process = child {
            Task {
                try? await Task.sleep(for: .seconds(4))
                if process.isRunning { process.terminate() }
            }
        }
    }

    private func fail(_ reason: String) {
        cancelStartupTimeouts()
        state = .failed; rulesSubmitted = false; observed.removeAll(); usages.removeAll(); message = reason
    }

    private func cancelStartupTimeouts() {
        handshakeTimeout?.cancel()
        handshakeTimeout = nil
        extensionTimeout?.cancel()
        extensionTimeout = nil
    }

    private func receive(_ data: Data) {
        guard let event = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        switch event["event"] as? String {
        case "status":
            let text = event["message"] as? String ?? ""
            switch event["state"] as? String {
            case "ready":
                guard state == .starting, !handshakeReady else { break }
                handshakeReady = true
                handshakeTimeout?.cancel()
                handshakeTimeout = nil
                let deadline = extensionStartupDeadline
                let process = child
                extensionTimeout = Task { [weak self] in
                    do { try await Task.sleep(for: deadline) } catch { return }
                    guard let self, self.child === process, self.state == .starting else { return }
                    self.fail(tr("Расширение не подключилось вовремя. Проверьте разрешения macOS и повторите."))
                    self.closeInput()
                }
                sync()
                if state == .starting {
                    redirectorStartRequested = true
                    send(["op":"start"])
                }
            case "starting": if state == .starting { message = text }
            case "active":
                guard state == .starting, handshakeReady, redirectorStartRequested, !stopAcknowledged else { break }
                earlierRedirectorUnconfirmed = false
                cancelStartupTimeouts()
                // "ready" only opens the control channel. "active" confirms
                // redirector startup. Commit once, before queuing the new revision.
                if rules.contains(where: \.awaitsActivation) {
                    let activation = Date()
                    guard persist(rules.map { $0.activated(at: activation) }) else {
                        fail(tr("Не удалось сохранить срок правила. Сетевой модуль отключается."))
                        closeInput()
                        break
                    }
                    guard state == .starting else { break }
                }
                state = .active; message = text
            case "error":
                guard state == .starting || state == .active else { break }
                fail(text)
                // EOF requests a clean backend shutdown even if it already closed its stdin.
                closeInput()
            case "stopped": stopAcknowledged = true
            case "stopError":
                if state == .stopping { fail(text) }
            default: break
            }
        case "rulesSubmitted":
            guard state == .active, (event["revision"] as? Int) == revision else { return }
            rulesSubmitted = true
        case "ruleError":
            guard state == .active || state == .starting else { return }
            if let old = event["revision"] as? Int, old != revision { return }
            rulesSubmitted = false
            problem = event["message"] as? String ?? tr("Сетевой модуль отклонил правило.")
            fail(tr("Новые правила отклонены. Сетевой модуль отключается."))
            closeInput()
        case "usage", "flow":
            guard state == .active || state == .starting,
                  (event["revision"] as? Int) == revision,
                  let id = event["id"] as? String, let rule = rules.first(where: { $0.id == id && !$0.awaitsActivation }) else { return }
            if event["event"] as? String == "flow" {
                observed.insert(id)
            } else if rule.quotaBytes != nil, let used = event["used"] as? Int, used >= 0,
                      let reset = event["resetsAt"] as? Double, reset.isFinite, reset > 0 {
                usages[id] = Usage(bytes: used, reset: Date(timeIntervalSince1970: reset))
            }
        default: break
        }
    }

    private func sync() {
        do {
            let objects = try JSONSerialization.jsonObject(with: JSONEncoder().encode(rules.filter { !$0.awaitsActivation }))
            revision += 1
            send(["op":"rules", "revision":revision, "rules":objects])
        } catch {
            problem = error.localizedDescription
            fail(tr("Не удалось сформировать команду сетевому модулю."))
            closeInput()
        }
    }

    private func send(_ object: [String: Any]) {
        guard let sink = writer else { return }
        do {
            var bytes = try JSONSerialization.data(withJSONObject: object)
            bytes.append(10)
            let message = bytes
            // A stalled extension must not block AppKit's event loop on a full pipe.
            sendQueue.async { [weak self] in
                do { try sink.write(contentsOf: message) }
                catch {
                    Task { @MainActor in
                        guard let self, self.writer === sink else { return }
                        self.fail(tr("Не удалось передать команду сетевому модулю."))
                        self.closeInput()
                    }
                }
            }
        } catch { fail(tr("Не удалось сформировать команду сетевому модулю.")); closeInput() }
    }
}
