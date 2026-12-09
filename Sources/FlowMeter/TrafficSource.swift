import Darwin
import Foundation

struct ProcessTraffic: Sendable {
    let pid: Int32
    let name: String
    let received: UInt64
    let sent: UInt64
}

struct TrafficSample: Sendable {
    let date: Date
    let interval: TimeInterval
    let processes: [ProcessTraffic]
}

enum TrafficSourceEvent: Sendable {
    case sample(TrafficSample)
    case unavailable(String)
}

struct TrafficSource: Sendable {
    let events: AsyncStream<TrafficSourceEvent>
    let stop: @Sendable () -> Void

    static func netTop() -> TrafficSource {
        let (events, continuation) = AsyncStream<TrafficSourceEvent>.makeStream()
        let session = NetTopSession(continuation: continuation)
        continuation.onTermination = { _ in session.stop() }
        session.start()
        return TrafficSource(events: events, stop: { continuation.finish() })
    }
}

// Each repeated CSV header begins a snapshot. nettop -d emits lifetime counts
// in the first snapshot and interval deltas in all subsequent snapshots.
struct NetTopDecoder {
    private struct Header {
        let timed: Bool
        let receivedFirst: Bool
    }

    private var pending = Data()
    private var header: Header?
    private var isBaseline = true
    private var openedAt = Date.distantPast
    private var frameTime: TimeInterval?
    private var previousSourceDate: Date?
    private var lastSampleDate: Date?
    private var lastRead: (date: Date, uptime: TimeInterval)?
    private var rows: [ProcessTraffic] = []

    mutating func append(_ chunk: Data, date: Date, uptime: TimeInterval) -> [TrafficSample] {
        pending.append(chunk)
        guard let lastNewline = pending.lastIndex(of: 10) else { return [] }
        let lines = pending[..<lastNewline].split(separator: 10).map { bytes in
            let text = String(decoding: bytes.last == 13 ? bytes.dropLast() : bytes, as: UTF8.self)
            return text.split(separator: ",", omittingEmptySubsequences: false)
        }
        pending.removeSubrange(...lastNewline)

        // The producer clock measures time within a read and across reads.
        // Compare wall and monotonic arrivals only to detect clock corrections.
        let clockChanged = lastRead.map { abs(date.timeIntervalSince($0.date) - (uptime - $0.uptime)) > 1 } ?? false
        lastRead = (date, uptime)
        var samples: [TrafficSample] = []
        for fields in lines {
            if let next = Self.parseHeader(fields) {
                if header != nil {
                    let sourceDate = frameTime.map { Self.sourceDate($0, near: openedAt) }
                    if !isBaseline {
                        var interval: TimeInterval = 0
                        if let sourceDate, let previousSourceDate, !clockChanged {
                            interval = max(0, sourceDate.timeIntervalSince(previousSourceDate))
                        }
                        var sampleDate = sourceDate ?? openedAt
                        // Keep distinct payloads when the source reports equal timestamps.
                        if let lastSampleDate, sampleDate == lastSampleDate || sampleDate == previousSourceDate {
                            sampleDate = lastSampleDate.addingTimeInterval(0.000_001)
                        }
                        samples.append(TrafficSample(date: sampleDate, interval: interval, processes: rows))
                        lastSampleDate = sampleDate
                    }
                    previousSourceDate = clockChanged ? nil : sourceDate
                    isBaseline = false
                }
                header = next
                openedAt = date
                frameTime = nil
                rows.removeAll(keepingCapacity: true)
            } else if let header, let row = Self.processRow(fields, header: header) {
                // nettop stamps each row. The first valid row is the frame's reference.
                if header.timed, frameTime == nil, let stamp = fields.first {
                    frameTime = Self.secondsOfDay(stamp)
                }
                if !isBaseline { rows.append(row) }
            }
        }
        return samples
    }

    private static func parseHeader(_ fields: [Substring]) -> Header? {
        let timed = fields.first == "time"
        let order = fields.dropFirst(timed ? 1 : 0)
        guard order.count >= 3, order.first?.isEmpty == true else { return nil }
        if order.dropFirst().starts(with: ["bytes_in", "bytes_out"]) { return Header(timed: timed, receivedFirst: true) }
        if order.dropFirst().starts(with: ["bytes_out", "bytes_in"]) { return Header(timed: timed, receivedFirst: false) }
        return nil
    }

    private static func secondsOfDay(_ field: Substring) -> TimeInterval? {
        let parts = field.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0].count == 2, parts[1].count == 2 else { return nil }
        let secondsParts = parts[2].split(separator: ".", omittingEmptySubsequences: false)
        guard let whole = secondsParts.first, whole.count == 2, secondsParts.count <= 2,
              parts.prefix(2).allSatisfy(Self.isDecimalASCII), secondsParts.allSatisfy(Self.isDecimalASCII),
              let hours = Int(parts[0]), (0..<24).contains(hours),
              let minutes = Int(parts[1]), (0..<60).contains(minutes),
              let seconds = Double(parts[2]), (0..<60).contains(seconds) else { return nil }
        return Double(hours * 3_600 + minutes * 60) + seconds
    }

    private static func isDecimalASCII(_ field: Substring) -> Bool {
        !field.isEmpty && field.utf8.allSatisfy { (48...57).contains($0) }
    }

    private static func sourceDate(_ seconds: TimeInterval, near date: Date) -> Date {
        // The subprocess uses UTC. Choose the closest UTC day when a delayed
        // read crosses midnight without a date column in the CSV.
        let day = ((date.timeIntervalSince1970 - seconds) / 86_400).rounded()
        return Date(timeIntervalSince1970: day * 86_400 + seconds)
    }

    private static func processRow(_ fields: [Substring], header: Header) -> ProcessTraffic? {
        // nettop writes unquoted process labels on some releases, including any
        // commas in an executable name. The two rightmost fields are counters.
        var columns = fields.dropFirst(header.timed ? 1 : 0)
        if columns.last?.isEmpty == true { columns = columns.dropLast() }
        guard columns.count >= 3,
              let secondField = columns.popLast(), let second = UInt64(secondField),
              let firstField = columns.popLast(), let first = UInt64(firstField) else { return nil }
        var label = columns.joined(separator: ",")
        if label.first == "\"", label.last == "\"", label.count > 1 {
            label = String(label.dropFirst().dropLast()).replacingOccurrences(of: "\"\"", with: "\"")
        }
        guard let dot = label.lastIndex(of: "."), dot != label.startIndex,
              let pid = Int32(label[label.index(after: dot)...]), pid >= 0 else { return nil }
        return ProcessTraffic(pid: pid, name: String(label[..<dot]),
                              received: header.receivedFirst ? first : second,
                              sent: header.receivedFirst ? second : first)
    }
}

// All mutable state belongs to this serial queue. The dispatch sources keep
// the collector idle between samples and let cancellation close the pipe.
private final class NetTopSession: @unchecked Sendable {
    // Order teardown of the old session before launch of its replacement.
    private static let queue = DispatchQueue(label: "FlowMeter.nettop", qos: .utility)
    private let continuation: AsyncStream<TrafficSourceEvent>.Continuation
    private var process: Process?
    private var reader: DispatchSourceRead?
    private var watchdog: DispatchSourceTimer?
    private var lastFrame = 0.0
    private var decoder = NetTopDecoder()
    private var stopped = false
    private var restartDelay = 3
    private var launchedAt = 0.0

    init(continuation: AsyncStream<TrafficSourceEvent>.Continuation) {
        self.continuation = continuation
    }

    func start() {
        Self.queue.async { [self] in
            guard !self.stopped else { return }
            self.launch()
            let timer = DispatchSource.makeTimerSource(queue: Self.queue)
            timer.schedule(deadline: .now() + 8, repeating: 4, leeway: .seconds(1))
            timer.setEventHandler { [weak self] in
                guard let self, process != nil,
                      ProcessInfo.processInfo.systemUptime - lastFrame > 7 else { return }
                fail(tr("macOS не прислала новые счётчики трафика."))
            }
            watchdog = timer
            timer.resume()
        }
    }

    func stop() {
        Self.queue.async {
            guard !self.stopped else { return }
            self.stopped = true
            self.watchdog?.cancel()
            self.watchdog = nil
            self.closeProcess()
        }
    }

    private func launch() {
        guard !stopped else { return }
        let child = Process()
        // A regular nettop pipe can buffer several seconds of complete frames.
        // macOS stdbuf enables line buffering, then execs nettop in-place.
        child.executableURL = URL(fileURLWithPath: "/usr/bin/stdbuf")
        child.arguments = ["-o", "L", "/usr/bin/nettop", "-n", "-P", "-x", "-d",
                           "-s", "1", "-L", "0", "-J", "time,bytes_in,bytes_out"]
        child.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"]
        // nettop spins on EOF. Process keeps the pipe's writer open while it runs.
        child.standardInput = Pipe()
        child.standardError = FileHandle.nullDevice
        let output = Pipe()
        child.standardOutput = output
        do {
            try child.run()
        } catch {
            fail(tr("Не удалось запустить системный монитор сети."))
            return
        }

        process = child
        decoder = NetTopDecoder()
        lastFrame = ProcessInfo.processInfo.systemUptime
        launchedAt = lastFrame
        let handle = output.fileHandleForReading
        let fd = handle.fileDescriptor
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: Self.queue)
        source.setEventHandler { [weak self] in
            guard let self, process === child else { return }
            readAvailable(from: fd)
        }
        source.setCancelHandler { try? handle.close() }
        reader = source
        source.resume()
    }

    private func readAvailable(from fd: Int32) {
        var buffer = [UInt8](repeating: 0, count: 16_384)
        let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
        guard count > 0 else {
            if count == -1, errno == EINTR || errno == EAGAIN { return }
            fail(tr("Системный монитор сети завершил работу."))
            return
        }
        let uptime = ProcessInfo.processInfo.systemUptime
        let samples = decoder.append(Data(buffer.prefix(count)), date: Date(), uptime: uptime)
        for sample in samples {
            lastFrame = uptime
            if uptime - launchedAt >= 15 { restartDelay = 3 }
            continuation.yield(.sample(sample))
        }
    }

    private func closeProcess() {
        reader?.cancel()
        reader = nil
        if let process, process.isRunning { process.terminate() }
        process = nil
    }

    private func fail(_ message: String) {
        closeProcess()
        continuation.yield(.unavailable(message))
        let delay = restartDelay
        restartDelay = min(delay * 2, 60)
        Self.queue.asyncAfter(deadline: .now() + .seconds(delay)) { [weak self] in self?.launch() }
    }
}
