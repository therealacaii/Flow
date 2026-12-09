import AppKit
import Darwin
import Foundation

struct TrafficEntry: Identifiable, Sendable {
    let id: String
    let name: String
    let bundleURL: URL?
    fileprivate(set) var received: UInt64 = 0
    fileprivate(set) var sent: UInt64 = 0
    fileprivate(set) var receiveRate: Double = 0
    fileprivate(set) var sendRate: Double = 0
}

struct TrafficLedger {
    private struct Account {
        var entry: TrafficEntry
        let owner: HistoryOwner

        init(_ entry: TrafficEntry) {
            self.entry = entry
            owner = HistoryOwner(entry)
        }
    }

    private var attribution = ProcessAttribution()
    private var byID: [String: Account] = [:]
    private var activeIDs = Set<String>()
    private var lastDate: Date?

    private(set) var received: UInt64 = 0
    private(set) var sent: UInt64 = 0
    private(set) var receiveRate: Double = 0
    private(set) var sendRate: Double = 0
    var entries: [TrafficEntry] { byID.values.map(\.entry) }

    mutating func clearRates() {
        for id in activeIDs {
            byID[id]?.entry.receiveRate = 0
            byID[id]?.entry.sendRate = 0
        }
        activeIDs.removeAll(keepingCapacity: true)
        receiveRate = 0
        sendRate = 0
    }

    @discardableResult
    mutating func ingest(_ sample: TrafficSample) -> [HistoryOwner: HistoryAmount] {
        guard lastDate != sample.date else { return [:] }
        lastDate = sample.date
        clearRates()
        attribution.update(sample.processes)
        let seconds = sample.interval
        let measured = seconds.isFinite && seconds > 0
        var deltas: [HistoryOwner: HistoryAmount] = [:]

        for process in sample.processes where process.received > 0 || process.sent > 0 {
            guard var owner = attribution.owner(for: process.pid) else { continue }
            // A long-running monitor may encounter generated executable names.
            // Keep a bounded list while preserving every observed byte in the totals.
            if byID.count >= 8191, byID[owner.id] == nil {
                owner = TrafficEntry(id: "overflow", name: "Остальные процессы", bundleURL: nil)
            }
            let id = owner.id
            var account = byID[id] ?? Account(owner)
            account.entry.received = account.entry.received.summing(process.received)
            account.entry.sent = account.entry.sent.summing(process.sent)
            deltas[account.owner, default: HistoryAmount()].add(
                HistoryAmount(received: Int64(clamping: process.received), sent: Int64(clamping: process.sent))
            )
            received = received.summing(process.received)
            sent = sent.summing(process.sent)
            if measured {
                let incoming = Double(process.received) / seconds
                let outgoing = Double(process.sent) / seconds
                account.entry.receiveRate += incoming
                account.entry.sendRate += outgoing
                receiveRate += incoming
                sendRate += outgoing
                activeIDs.insert(id)
            }
            byID[id] = account
        }
        return deltas
    }
}

private extension UInt64 {
    func summing(_ other: UInt64) -> UInt64 {
        let sum = addingReportingOverflow(other)
        return sum.overflow ? .max : sum.partialValue
    }
}

struct ProcessAttribution {
    struct Birth: Equatable {
        let seconds: UInt64
        let microseconds: UInt64
    }

    struct Metadata {
        let birth: Birth
        let parent: pid_t?
    }

    private struct Cached {
        let processName: String
        let birth: Birth?
        let owner: TrafficEntry
    }

    private var cache: [Int32: Cached] = [:]

    mutating func update(_ processes: [ProcessTraffic],
                         metadata: (Int32) -> Metadata? = Self.readMetadata,
                         resolve: (ProcessTraffic, pid_t?) -> TrafficEntry = Self.resolve) {
        var current: [Int32: Cached] = [:]
        current.reserveCapacity(processes.count)
        for process in processes {
            // Even an idle row can be the last chance to identify a live process.
            let info = process.pid > 0 ? metadata(process.pid) : nil
            let birth = info?.birth
            if let cached = cache[process.pid], cached.processName == process.name,
               birth == nil || cached.birth == birth {
                // nettop can deliver a final row after the process has exited.
                current[process.pid] = cached
            } else {
                let owner = resolve(process, info?.parent)
                current[process.pid] = Cached(processName: process.name, birth: birth, owner: owner)
            }
        }
        cache = current
    }

    func owner(for pid: Int32) -> TrafficEntry? { cache[pid]?.owner }

    private static func readMetadata(_ pid: pid_t) -> Metadata? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return Metadata(birth: Birth(seconds: info.pbi_start_tvsec, microseconds: info.pbi_start_tvusec),
                        parent: pid_t(exactly: info.pbi_ppid))
    }

    private static func resolve(_ process: ProcessTraffic, parent: pid_t?) -> TrafficEntry {
        let executable = executableURL(process.pid)
        var app = executable.flatMap(outerApplication(containing:))
        if app == nil, process.pid > 0 {
            app = NSRunningApplication(processIdentifier: process.pid)?.bundleURL
                .flatMap(outerApplication(containing:))
        }
        // A system-hosted XPC service can live outside its client's bundle.
        // Only use a known application parent, and only for this kind of service.
        if app == nil, let executable, let parent, parent > 1,
           executable.pathComponents.contains(where: { $0.hasSuffix(".xpc") || $0.hasSuffix(".appex") }) {
            app = executableURL(parent).flatMap(outerApplication(containing:))
        }
        if let app { return applicationEntry(for: app) }
        let name = executable?.lastPathComponent ?? process.name
        return TrafficEntry(id: "process:" + name, name: name, bundleURL: nil)
    }

    static func applicationEntry(for app: URL) -> TrafficEntry {
        let copy = app.resolvingSymlinksInPath().standardizedFileURL
        let bundle = Bundle(url: copy)
        let name = bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String
            ?? bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String
            ?? copy.deletingPathExtension().lastPathComponent
        return TrafficEntry(id: "app-path:" + copy.path, name: name, bundleURL: copy)
    }

    static func outerApplication(containing location: URL) -> URL? {
        let parts = location.pathComponents
        for (index, part) in parts.enumerated() where part.lowercased().hasSuffix(".app") {
            if index == parts.count - 1 || parts[index + 1] == "Contents" {
                let path = NSString.path(withComponents: Array(parts.prefix(index + 1)))
                return URL(fileURLWithPath: path, isDirectory: true)
            }
        }
        return nil
    }

    private static func executableURL(_ pid: pid_t) -> URL? {
        guard pid > 0 else { return nil }
        // PROC_PIDPATHINFO_MAXSIZE is a macro unavailable to Swift.
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let count = buffer.withUnsafeMutableBytes {
            proc_pidpath(pid, $0.baseAddress, UInt32($0.count))
        }
        guard count > 0 else { return nil }
        let path = String(decoding: buffer.prefix(Int(count)).prefix(while: { $0 != 0 }), as: UTF8.self)
        return URL(fileURLWithPath: path)
    }
}
