import AppKit
import Darwin
import Foundation
import SystemConfiguration

private final class HistoryRepository: @unchecked Sendable {
    private let queue = DispatchQueue(label: "io.github.therealacaii.Flow.history", qos: .utility)
    private let url: URL
    private var database: HistoryStore?
    private var pending: [HistoryFrame] = []

    init(url: URL) { self.url = url }

    private func store() throws -> HistoryStore {
        if let database { return database }
        let opened = try HistoryStore(url: url)
        database = opened
        return opened
    }

    private func commit() throws {
        guard !pending.isEmpty else { return }
        try store().write(pending, now: .now)
        pending.removeAll(keepingCapacity: true)
    }

    func append(_ frame: HistoryFrame, onError: @escaping @Sendable (String) -> Void) {
        queue.async {
            // Keep at most five minutes in memory during persistent I/O failure.
            if self.pending.count >= 300 { self.pending.removeFirst() }
            self.pending.append(frame)
            if self.pending.count >= 8 {
                do { try self.commit() } catch { onError(error.localizedDescription) }
            }
        }
    }

    func dashboard(_ range: DateInterval, selection: DateInterval?, appID: String?,
                   preferredResolution: Int?) async throws -> HistoryDashboard {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                do {
                    try self.commit()
                    let reports = try self.store().dashboard(range, selection: selection, now: .now,
                                                             appID: appID, preferredResolution: preferredResolution)
                    continuation.resume(returning: reports)
                } catch { continuation.resume(throwing: error) }
            }
        }
    }

    func flush() throws { try queue.sync { try commit() } }

    func flushInBackground(onError: @escaping @Sendable (String) -> Void) {
        queue.async {
            do { try self.commit() } catch { onError(error.localizedDescription) }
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
        let values = deltas(now: uptime)
        guard !previous.isEmpty else { reset(); return nil }
        let start = previousUptime
        previousUptime = uptime
        guard let start, uptime > start else { return nil }
        return HistoryFrame(date: date, seconds: uptime - start, values: values, measuresApplications: false)
    }

    private mutating func deltas(now: TimeInterval) -> [HistoryOwner: HistoryAmount] {
        if now - lastChecked >= 60 {
            names = Self.interfaceNames()
            lastChecked = now
        }
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0]
        var length = 0
        guard sysctl(&mib, 6, nil, &length, nil, 0) == 0, length > 0 else { reset(); return [:] }
        var storage = [UInt8](repeating: 0, count: length)
        let result = storage.withUnsafeMutableBytes { sysctl(&mib, 6, $0.baseAddress, &length, nil, 0) }
        guard result == 0 else { reset(); return [:] }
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
        defer { previous = current }
        var values: [HistoryOwner: HistoryAmount] = [:]
        for (index, now) in current {
            guard let before = previous[index], before.name == now.name,
                  now.received >= before.received, now.sent >= before.sent else { continue }
            let amount = HistoryAmount(received: Int64(clamping: now.received - before.received), sent: Int64(clamping: now.sent - before.sent))
            guard amount.received > 0 || amount.sent > 0 else { continue }
            guard let display = names[now.name] else { continue }
            let label = "\(display) · \(now.name)"
            values[HistoryOwner(key: "interface:" + now.name, name: label, path: nil)] = amount
        }
        return values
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
    private var lastDate: Date?
    private var applicationSourceAvailable = true
    private var adapterSampling = false
    private var measured: [HistoryOwner: HistoryAmount] = [:]
    private var covered = 0.0
    private var omittedBoundarySamples = false
    private var waitingForApplicationSamples = false
    private var waitingForAdapterSamples = false
    private var finishTask: Task<Void, Never>?

    init(url: URL? = nil) {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        repository = HistoryRepository(url: url ?? support.appendingPathComponent("io.github.therealacaii.Flow/History.sqlite"))
    }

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
        if !frame.values.isEmpty { append(frame) }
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

    private func append(_ frame: HistoryFrame) {
        repository.append(frame) { [weak self] message in
            Task { @MainActor in self?.errorMessage = message }
        }
    }

    func openHistory(_ target: HistoryFocus.Target) { focus = HistoryFocus(target: target) }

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
        repository.flushInBackground { [weak self] message in
            Task { @MainActor in self?.errorMessage = message }
        }
    }

    func flush() {
        do { try repository.flush() } catch { errorMessage = error.localizedDescription }
    }

    func report(_ range: DateInterval, appID: String? = nil) async throws -> HistoryReport {
        try await dashboard(range, selection: nil, appID: appID).chart
    }

    func dashboard(_ range: DateInterval, selection: DateInterval? = nil, appID: String? = nil,
                   preferredResolution: Int? = nil) async throws -> HistoryDashboard {
        let reports = try await repository.dashboard(range, selection: selection, appID: appID,
                                                     preferredResolution: preferredResolution)
        errorMessage = nil
        return reports
    }

    func beginMeasurement(at start: Date = .now, target: HistoryOwner? = nil) {
        guard measurementStart == nil else { return }
        measurement = nil
        measured = [:]
        covered = 0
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
        let rows = measured.map { HistoryRow(owner: $0.key, amount: $0.value) }.sorted { $0.order > $1.order }
        let finish = max(start, end)
        measurement = HistoryMeasurement(start: start, end: finish, rows: rows,
                                         covered: min(covered, finish.timeIntervalSince(start)),
                                         omittedBoundarySamples: omittedBoundarySamples)
        measurementStart = nil
        measured.removeAll()
    }
}
