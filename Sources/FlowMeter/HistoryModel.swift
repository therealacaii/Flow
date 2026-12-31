import AppKit
import Darwin
import Foundation
import SystemConfiguration
import Synchronization

// SQLite connections never leave their respective queues.
// Admission and retry state are shared with producers through the mutex only.
private final class HistoryRepository: @unchecked Sendable {
    private let writer = DispatchQueue(label: "io.github.therealacaii.Flow.history.write", qos: .utility)
    private let reader = DispatchQueue(label: "io.github.therealacaii.Flow.history.read", qos: .userInitiated)
    private let url: URL
    private let now: @Sendable () -> Date
    private var database: HistoryStore?
    private var snapshot: HistoryStore?
    private var retryMaintenanceAfter: ContinuousClock.Instant?
    private struct Buffer {
        var frames: [HistoryFrame] = []
        var scheduled = false
        var retryAt: ContinuousClock.Instant?
        var delay = 1
        var failure: String?
        var notify: (@Sendable () -> Void)?
        var dropped = 0
        var firstDrop: Date?
        var lastDrop: Date?
    }
    private let buffer = Mutex(Buffer())

    init(url: URL, now: @escaping @Sendable () -> Date) {
        self.url = url
        self.now = now
        maintain(scheduled: true)
    }

    func maintain(scheduled: Bool = false) {
        writer.async { [weak self] in
            guard let self else { return }
            if !scheduled, let deadline = self.retryMaintenanceAfter, deadline > .now { return }
            guard self.database != nil || FileManager.default.fileExists(atPath: self.url.path) else { return }
            do {
                // Never create an archive just because Flow launched or a timer fired.
                let store = try self.database ?? HistoryStore(url: self.url, createIfMissing: false)
                self.database = store
                try store.maintain(now: self.now(), scheduled: scheduled)
                self.retryMaintenanceAfter = nil
            } catch {
                // Leave pending frames, write errors and their retry schedule untouched.
                // A locked archive should not cause an attempt on every chart refresh.
                self.retryMaintenanceAfter = .now.advanced(by: .seconds(60))
            }
        }
    }

    func warning(saved: Date?) -> String? {
        let (failure, count, first, last) = buffer.withLock { ($0.failure, $0.dropped, $0.firstDrop, $0.lastDrop) }
        var messages: [String] = []
        if let failure {
            messages.append(failure)
            if let saved { messages.append(tr("Последняя запись: \(saved.formatted(date: .abbreviated, time: .standard)).")) }
        }
        if let first, let last {
            let start = first.formatted(date: .abbreviated, time: .standard)
            let end = last.formatted(date: .abbreviated, time: .standard)
            messages.append(tr("Пропущено отсчётов из-за переполнения очереди: \(count) (\(start) — \(end))."))
        }
        return messages.isEmpty ? nil : messages.joined(separator: " ")
    }

    private func commit(force: Bool = false, initialize: Bool = false) {
        let batch = buffer.withLock { state -> [HistoryFrame]? in
            if !force, let deadline = state.retryAt, deadline > .now { return nil }
            return state.frames
        }
        guard let batch, !batch.isEmpty || initialize else { return }
        do {
            let store = try database ?? HistoryStore(url: url)
            database = store
            if !batch.isEmpty { try store.write(batch, now: now()) }
            buffer.withLock {
                $0.frames.removeFirst(batch.count)
                $0.failure = nil
                $0.retryAt = nil
                $0.delay = 1
            }
        } catch {
            let delay = buffer.withLock { state -> Int in
                state.failure = tr("Не удалось записать историю. Flow повторит попытку.")
                let delay = state.delay
                state.retryAt = .now.advanced(by: .seconds(delay))
                state.delay = min(30, delay * 2)
                return delay
            }
            writer.asyncAfter(deadline: .now() + .seconds(delay)) { [weak self] in
                guard let self, self.buffer.withLock({ $0.retryAt != nil }) else { return }
                self.commit(initialize: true)
                self.buffer.withLock { $0.notify }?()
            }
        }
    }

    func enqueue(_ frame: HistoryFrame?, notify: @escaping @Sendable () -> Void) {
        let schedule = buffer.withLock { state -> Bool in
            state.notify = notify
            if let frame {
                // In-flight frames remain in the buffer until COMMIT succeeds.
                guard state.frames.count < 300 else {
                    state.dropped += 1
                    if state.firstDrop == nil { state.firstDrop = frame.date.addingTimeInterval(-frame.seconds) }
                    state.lastDrop = frame.date
                    return false
                }
                state.frames.append(frame)
            }
            guard !state.scheduled, state.retryAt == nil, !state.frames.isEmpty,
                  frame == nil || state.frames.count >= 8 else { return false }
            state.scheduled = true
            return true
        }
        guard schedule else { return }
        writer.async {
            self.buffer.withLock { $0.scheduled = false }
            self.commit()
            notify()
        }
    }

    // The writer removes a batch only after SQLite acknowledges COMMIT.
    // This also covers a transaction already running when sampling stops.
    var hasPendingWrites: Bool { buffer.withLock { !$0.frames.isEmpty } }

    func requestQuitFlush() {
        guard hasPendingWrites else { return }
        writer.async {
            guard self.hasPendingWrites else { return }
            // A previous failure may have backed off for 30 seconds. Restart
            // the normal retry sequence within the shorter termination window.
            self.buffer.withLock { $0.delay = 1 }
            self.commit(force: true)
            self.buffer.withLock { $0.notify }?()
        }
    }

    func flush() -> Bool {
        writer.sync {
            commit(force: true)
            return !hasPendingWrites
        }
    }

    func dashboard(_ range: DateInterval, selection: DateInterval?, appID: String?,
                   preferredResolution: Int?, comparePrevious: Bool) async throws -> HistoryDashboard {
        let cancelled = Mutex(false)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                // Give a normal flush a chance to include the newest samples.
                // Long-running writes must not hold up the WAL reader.
                let ready = DispatchGroup()
                self.writer.async(group: ready) {
                    if !cancelled.withLock({ $0 }) { self.commit(initialize: true) }
                }
                self.reader.async {
                    do {
                        guard !cancelled.withLock({ $0 }) else { throw CancellationError() }
                        let delayed = ready.wait(timeout: .now() + .milliseconds(120)) == .timedOut
                        guard !cancelled.withLock({ $0 }) else { throw CancellationError() }
                        let store = try self.snapshot ?? HistoryStore(url: self.url, readOnly: true)
                        self.snapshot = store
                        var reports = try store.dashboard(range, selection: selection, now: self.now(),
                                                          appID: appID, preferredResolution: preferredResolution,
                                                          comparePrevious: comparePrevious)
                        reports.writePending = delayed
                        // Keep housekeeping outside the group awaited by the WAL reader.
                        self.maintain()
                        continuation.resume(returning: reports)
                    } catch { continuation.resume(throwing: error) }
                }
            }
        } onCancel: {
            cancelled.withLock { $0 = true }
        }
    }
}

struct HistoryAdapterCounter {
    struct Reading {
        let name: String
        let received: UInt64
        let sent: UInt64
    }

    private var previous: [UInt16: Reading] = [:]
    private var previousUptime: TimeInterval?
    private var names: [String: String] = [:]
    private var lastChecked: TimeInterval = -.infinity

    private static func interfaceNames() -> [String: String] {
        let interfaces = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] ?? []
        var result: [String: String] = [:]
        for interface in interfaces {
            guard let kind = SCNetworkInterfaceGetInterfaceType(interface),
                  CFEqual(kind, kSCNetworkInterfaceTypeEthernet) || CFEqual(kind, kSCNetworkInterfaceTypeIEEE80211) else { continue }
            if let bsd = SCNetworkInterfaceGetBSDName(interface) as String?,
               let label = SCNetworkInterfaceGetLocalizedDisplayName(interface) as String? {
                result[bsd] = label
            }
        }
        return result
    }

    private mutating func reset() {
        previous.removeAll()
        previousUptime = nil
        lastChecked = -.infinity
    }

    mutating func sample() -> HistoryFrame? {
        let uptime = ProcessInfo.processInfo.systemUptime
        let date = Date.now
        if uptime - lastChecked >= 60 {
            names = Self.interfaceNames()
            lastChecked = uptime
        }
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0]
        var length = 0
        guard sysctl(&mib, 6, nil, &length, nil, 0) == 0, length > 0 else { reset(); return nil }
        var storage = [UInt8](repeating: 0, count: length)
        let result = storage.withUnsafeMutableBytes { sysctl(&mib, 6, $0.baseAddress, &length, nil, 0) }
        guard result == 0 else { reset(); return nil }
        var current: [UInt16: Reading] = [:]
        storage.withUnsafeBytes { bytes in
            var offset = 0
            while offset + 4 <= length {
                let size = Int(bytes.loadUnaligned(fromByteOffset: offset, as: UInt16.self))
                guard size >= 4, offset + size <= length else { break }
                defer { offset += size }
                guard bytes[offset + 3] == UInt8(RTM_IFINFO2), size >= MemoryLayout<if_msghdr2>.size else { continue }
                let info = bytes.loadUnaligned(fromByteOffset: offset, as: if_msghdr2.self)
                var chars = [CChar](repeating: 0, count: Int(IFNAMSIZ))
                guard let namePointer = if_indextoname(UInt32(info.ifm_index), &chars) else { continue }
                current[info.ifm_index] = Reading(name: String(cString: namePointer), received: info.ifm_data.ifi_ibytes, sent: info.ifm_data.ifi_obytes)
            }
        }
        return sample(current, names: names, uptime: uptime, date: date)
    }

    mutating func sample(_ current: [UInt16: Reading], names: [String: String], uptime: TimeInterval, date: Date) -> HistoryFrame? {
        guard !current.isEmpty else { reset(); return nil }
        defer { previous = current; previousUptime = uptime }
        guard let start = previousUptime, uptime > start else { return nil }
        var values: [HistoryOwner: HistoryAmount] = [:]
        for (index, now) in current {
            guard let before = previous[index], before.name == now.name,
                  now.received >= before.received, now.sent >= before.sent else { continue }
            let amount = HistoryAmount(received: Int64(clamping: now.received - before.received), sent: Int64(clamping: now.sent - before.sent))
            guard let display = names[now.name] else { continue }
            let label = "\(display) · \(now.name)"
            values[HistoryOwner(key: "interface:" + now.name, name: label, path: nil)] = amount
        }
        guard !values.isEmpty else { return nil }
        return HistoryFrame(date: date, seconds: uptime - start, values: values, measuresApplications: false)
    }
}

struct HistoryFocus: Equatable {
    enum Target: Equatable {
        case overview, time(Date), app(HistoryOwner)
    }

    let id = UUID()
    let target: Target
}

struct HistoryMeasurement {
    let start: Date
    let end: Date
    let rows: [HistoryRow]
    let covered: Double
    let omittedBoundarySamples: Bool
    var adapterCovered: Double = 0
}

@MainActor
final class HistoryModel: ObservableObject {
    @Published private(set) var focus: HistoryFocus?
    @Published private(set) var measurementStart: Date?
    @Published private(set) var measurement: HistoryMeasurement?
    @Published private(set) var measurementEnding: Date?
    @Published private(set) var measurementTarget: HistoryOwner?
    @Published private(set) var errorMessage: String?
    @Published private(set) var monitorsApplicationTraffic = true
    @Published private(set) var monitorsAdapterTraffic = true
    private let repository: HistoryRepository
    private let maintenance: Task<Void, Never>
    private var lastDate: Date?
    private var applicationSourceAvailable = true
    private var adapterSampling = false
    private var measured: [HistoryOwner: HistoryAmount] = [:]
    private var covered = 0.0
    private var adapterCovered = 0.0
    private var adapterDurations: [String: Double] = [:]
    private var saved: Date?
    private var omittedBoundarySamples = false
    private var waitingForApplicationSamples = false
    private var waitingForAdapterSamples = false
    private var finishTask: Task<Void, Never>?

    init(url: URL? = nil, maintenanceInterval: Duration = .seconds(3600),
         now: @escaping @Sendable () -> Date = { .now }) {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let repository = HistoryRepository(url: url ?? support.appendingPathComponent("io.github.therealacaii.Flow/History.sqlite"),
                                           now: now)
        self.repository = repository
        maintenance = Task { [weak repository] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: maintenanceInterval, tolerance: maintenanceInterval / 60) }
                catch { return }
                guard !Task.isCancelled else { return }
                repository?.maintain(scheduled: true)
            }
        }
    }

    deinit { maintenance.cancel() }

    func record(_ sample: TrafficSample, deltas: [HistoryOwner: HistoryAmount]) {
        guard monitorsApplicationTraffic else { return }
        applicationSourceAvailable = true
        guard sample.date != lastDate else { return }
        lastDate = sample.date
        let interval = sample.interval.isFinite ? max(0, sample.interval) : 0
        let frame = HistoryFrame(date: sample.date, seconds: interval, values: deltas,
                                 untimedApplicationSample: interval == 0)
        measure(frame, interval: interval)
        if interval > 0 || !deltas.isEmpty { append(frame) }
    }

    func setApplicationSamplingEnabled(_ enabled: Bool) {
        guard enabled != monitorsApplicationTraffic else { return }
        monitorsApplicationTraffic = enabled
        if !enabled {
            stopWaitingForApplicationSamples()
            flushInBackground()
        }
    }

    func setApplicationSourceAvailable(_ available: Bool) {
        applicationSourceAvailable = available
        if !available { stopWaitingForApplicationSamples() }
    }

    private func stopWaitingForApplicationSamples() {
        waitingForApplicationSamples = false
        finishMeasurementIfReady()
    }

    func setAdapterSamplingEnabled(_ enabled: Bool) {
        guard enabled != monitorsAdapterTraffic else { return }
        monitorsAdapterTraffic = enabled
        if !enabled {
            setAdapterSampling(false)
            flushInBackground()
        }
    }

    func setAdapterSampling(_ active: Bool) {
        adapterSampling = active && monitorsAdapterTraffic
        if !adapterSampling {
            waitingForAdapterSamples = false
            finishMeasurementIfReady()
        }
    }

    func recordAdapters(_ frame: HistoryFrame) {
        guard adapterSampling, !Task.isCancelled else { return }
        measure(frame, interval: frame.seconds)
        if frame.seconds.isFinite && frame.seconds > 0 || !frame.values.isEmpty { append(frame) }
    }

    private func measure(_ frame: HistoryFrame, interval: TimeInterval) {
        guard let start = measurementStart else { return }
        if frame.untimedApplicationSample, !frame.values.isEmpty, frame.date > start,
           measurementEnding.map({ frame.date <= $0 }) ?? true {
            omittedBoundarySamples = true
        }
        if interval > 0, frame.date > start {
            let sampleStart = frame.date.addingTimeInterval(-interval)
            if sampleStart >= start, measurementEnding.map({ frame.date <= $0 }) ?? true {
                for (owner, amount) in frame.values { measured[owner, default: HistoryAmount()].add(amount) }
                if frame.measuresApplications { covered += frame.seconds }
                else {
                    adapterCovered += frame.seconds
                    for owner in frame.values.keys { adapterDurations[owner.key, default: 0] += frame.seconds }
                }
            } else if measurementEnding.map({ sampleStart < $0 }) ?? true {
                omittedBoundarySamples = true
            }
        }
        if let end = measurementEnding, frame.date >= end {
            if frame.measuresApplications { waitingForApplicationSamples = false }
            else { waitingForAdapterSamples = false }
            finishMeasurementIfReady()
        }
    }

    private func finishMeasurementIfReady() {
        guard let end = measurementEnding, !waitingForApplicationSamples, !waitingForAdapterSamples else { return }
        finishMeasurement(at: end)
    }

    private func append(_ frame: HistoryFrame?) {
        repository.enqueue(frame) { [weak self] in
            Task { @MainActor in self?.updateWarning() }
        }
    }

    private func updateWarning() {
        let warning = repository.warning(saved: saved)
        if errorMessage != warning { errorMessage = warning }
    }

    func openHistory(_ target: HistoryFocus.Target) {
        repository.maintain()
        focus = HistoryFocus(target: target)
    }

    func consumeFocus() -> HistoryFocus? {
        guard let request = focus else { return nil }
        focus = nil
        return request
    }

    func gap() {
        if let end = measurementEnding { finishMeasurement(at: end) }
        flushInBackground()
    }

    private func flushInBackground() {
        // A pending transaction must not hold the main thread during system sleep.
        append(nil)
    }

    var hasPendingWrites: Bool { repository.hasPendingWrites }

    func requestQuitFlush() { repository.requestQuitFlush() }

    @discardableResult
    func flush() -> Bool {
        let saved = repository.flush()
        updateWarning()
        return saved
    }

    func report(_ range: DateInterval, appID: String? = nil) async throws -> HistoryReport {
        try await dashboard(range, selection: nil, appID: appID).chart
    }

    func dashboard(_ range: DateInterval, selection: DateInterval? = nil, appID: String? = nil,
                   preferredResolution: Int? = nil, comparePrevious: Bool = false) async throws -> HistoryDashboard {
        let reports = try await repository.dashboard(range, selection: selection, appID: appID,
                                                     preferredResolution: preferredResolution,
                                                     comparePrevious: comparePrevious)
        saved = reports.saved
        updateWarning()
        if reports.writePending, errorMessage == nil {
            errorMessage = saved.map { tr("Последняя запись: \($0.formatted(date: .abbreviated, time: .standard)).") }
                ?? tr("Нет измерений")
        }
        return reports
    }

    func beginMeasurement(at start: Date = .now, target: HistoryOwner? = nil) {
        guard measurementStart == nil else { return }
        measurement = nil
        measured = [:]
        covered = 0
        adapterCovered = 0
        adapterDurations = [:]
        omittedBoundarySamples = false
        waitingForApplicationSamples = false
        waitingForAdapterSamples = false
        measurementTarget = target
        measurementStart = start
    }

    func endMeasurement(at end: Date = .now) {
        guard measurementStart != nil, measurementEnding == nil else { return }
        waitingForApplicationSamples = monitorsApplicationTraffic && applicationSourceAvailable
        waitingForAdapterSamples = adapterSampling
        measurementEnding = end
        finishMeasurementIfReady()
        guard measurementEnding != nil else { return }
        // nettop emits each interval one header later. Include those in-flight samples.
        finishTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(4))
            guard !Task.isCancelled else { return }
            self?.finishMeasurement(at: end)
        }
    }

    private func finishMeasurement(at end: Date) {
        guard let start = measurementStart else { return }
        finishTask?.cancel()
        finishTask = nil
        measurementEnding = nil
        let rows = measured.map { HistoryRow(owner: $0.key, amount: $0.value, adapterCovered: adapterDurations[$0.key.key] ?? 0) }
            .sorted { $0.order > $1.order }
        let finish = max(start, end)
        measurement = HistoryMeasurement(start: start, end: finish, rows: rows,
                                         covered: min(covered, finish.timeIntervalSince(start)),
                                         omittedBoundarySamples: omittedBoundarySamples,
                                         adapterCovered: min(adapterCovered, finish.timeIntervalSince(start)))
        measurementStart = nil
        measured.removeAll()
    }
}
