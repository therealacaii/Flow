import Foundation
import SQLite3

struct HistoryOwner: Hashable, Sendable {
    let key: String
    let name: String
    let path: String?
    var isAdapter: Bool { key.hasPrefix("interface:") }
    var combinesApplicationCopies: Bool { key.hasPrefix("app:") }
    var applicationLocation: String? {
        combinesApplicationCopies ? nil : path
    }
}

extension HistoryOwner {
    init(_ entry: TrafficEntry) {
        self.init(key: entry.id, name: entry.name, path: entry.bundleURL?.path)
    }

    var trafficEntry: TrafficEntry {
        TrafficEntry(id: key, name: name, bundleURL: combinesApplicationCopies ? nil : path.map { URL(fileURLWithPath: $0) })
    }
}

struct HistoryAmount: Sendable {
    var received: Int64 = 0
    var sent: Int64 = 0

    var isEmpty: Bool { received == 0 && sent == 0 }

    mutating func add(_ amount: Self) {
        received += min(Int64.max - received, amount.received)
        sent += min(Int64.max - sent, amount.sent)
    }
}

struct HistoryFrame: Sendable {
    let date: Date
    let seconds: Double
    let values: [HistoryOwner: HistoryAmount]
    let measuresApplications: Bool
    let untimedApplicationSample: Bool

    init(date: Date, seconds: Double, values: [HistoryOwner: HistoryAmount], measuresApplications: Bool = true,
         untimedApplicationSample: Bool = false) {
        self.date = date
        self.seconds = seconds
        self.values = values
        self.measuresApplications = measuresApplications
        self.untimedApplicationSample = untimedApplicationSample
    }
}

struct HistoryRow: Identifiable, Sendable {
    let owner: HistoryOwner
    let amount: HistoryAmount
    let measuredAmount: HistoryAmount
    let adapterCovered: Double
    var id: String { owner.key }
    var order: Double { Double(amount.received) + Double(amount.sent) }

    init(owner: HistoryOwner, amount: HistoryAmount, measuredAmount: HistoryAmount? = nil, adapterCovered: Double = 0) {
        self.owner = owner
        self.amount = amount
        self.measuredAmount = measuredAmount ?? amount
        self.adapterCovered = adapterCovered
    }
}

struct HistoryPoint: Identifiable, Sendable {
    let time: Double
    let covered: Double
    let amount: HistoryAmount
    let measuredAmount: HistoryAmount
    var id: Double { time }

    init(time: Double, covered: Double, amount: HistoryAmount, measuredAmount: HistoryAmount? = nil) {
        self.time = time
        self.covered = covered
        self.amount = amount
        self.measuredAmount = measuredAmount ?? amount
    }
}

struct HistoryReport: Sendable {
    let range: DateInterval
    let resolution: Int
    let binWidth: Int
    let covered: Double
    let points: [HistoryPoint]
    let gaps: [DateInterval]
    let rows: [HistoryRow]
    var adapterCovered: Double = 0
    var apps: [HistoryRow] { rows.filter { !$0.owner.isAdapter } }
    var adapters: [HistoryRow] { rows.filter { $0.owner.isAdapter } }
}

struct HistoryDashboard: Sendable {
    let chart: HistoryReport
    let detail: HistoryReport
    var saved: Date? = nil
    var writePending = false
    var previous: HistoryReport? = nil
}

struct HistoryArchiveError: LocalizedError {
    let detail: String
    var errorDescription: String? { tr("Ошибка архива трафика. \(detail)") }
}

private enum SQLValue {
    case integer(Int64), real(Double), text(String), null
}

// Each connection belongs to exactly one repository queue.
final class HistoryStore {
    private let db: OpaquePointer
    private var statements: [String: OpaquePointer] = [:]
    private var ids: [String: (owner: HistoryOwner, id: Int64)] = [:]
    private var ownerVersion: Int64?
    private var needsOwnerSweep = true
    private var lastPrune = Date.distantPast
    private var cachedChart: (version: Int64, cutoff: Int64, appID: String?, report: HistoryReport)?
    static let detailAge: TimeInterval = 15 * 60
    static let archiveAge: TimeInterval = 30 * 24 * 3600
    private static let detailRetentionGrace: TimeInterval = 5 * 60
    private static let targetBinCount = 180
    private static let chartBinWidths = [1, 2, 5, 10, 15, 30, 60, 120, 180, 300, 600, 900, 1800,
                                        3600, 7200, 10_800, 14_400, 21_600, 43_200, 86_400]

    init(url: URL, readOnly: Bool = false, createIfMissing: Bool = true) throws {
        if !readOnly && createIfMissing {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                   attributes: [.posixPermissions: 0o700])
        }
        var handle: OpaquePointer?
        let mode = readOnly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE | (createIfMissing ? SQLITE_OPEN_CREATE : 0)
        let status = sqlite3_open_v2(url.path, &handle, mode | SQLITE_OPEN_NOMUTEX, nil)
        guard status == SQLITE_OK, let handle else {
            if let handle { sqlite3_close(handle) }
            throw HistoryArchiveError(detail: tr("Не удалось открыть базу данных."))
        }
        db = handle
        sqlite3_busy_timeout(db, 60)
        guard !readOnly else { return }
        try executeSQL("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS owner(id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, name TEXT NOT NULL, path TEXT);
            CREATE TABLE IF NOT EXISTS detail(t INTEGER NOT NULL, owner INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, PRIMARY KEY(t,owner)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS archive(t INTEGER NOT NULL, owner INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, PRIMARY KEY(t,owner)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS detail_clock(t INTEGER PRIMARY KEY, covered REAL NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS archive_clock(t INTEGER PRIMARY KEY, covered REAL NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS detail_untimed(t INTEGER NOT NULL, owner INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, PRIMARY KEY(t,owner)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS archive_untimed(t INTEGER NOT NULL, owner INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, PRIMARY KEY(t,owner)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS detail_adapter_clock(t INTEGER NOT NULL, owner INTEGER NOT NULL, covered REAL NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, PRIMARY KEY(t,owner)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS archive_adapter_clock(t INTEGER NOT NULL, owner INTEGER NOT NULL, covered REAL NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, PRIMARY KEY(t,owner)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS history_status(id INTEGER PRIMARY KEY, saved REAL NOT NULL);
            """)
    }

    deinit {
        for statement in statements.values { sqlite3_finalize(statement) }
        sqlite3_close(db)
    }

    private func executeSQL(_ sql: String) throws {
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw failure() }
    }

    private func failure() -> HistoryArchiveError {
        HistoryArchiveError(detail: String(cString: sqlite3_errmsg(db)))
    }

    private func run(_ sql: String, _ arguments: [SQLValue] = [], row: (OpaquePointer) -> Void = { _ in }) throws {
        let statement: OpaquePointer
        if let existing = statements[sql] { statement = existing }
        else {
            var compiled: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &compiled, nil) == SQLITE_OK, let compiled else { throw failure() }
            statement = compiled
            statements[sql] = compiled
        }
        defer {
            sqlite3_reset(statement)
            sqlite3_clear_bindings(statement)
        }
        for (index, value) in arguments.enumerated() {
            let at = Int32(index + 1)
            let status: Int32
            switch value {
            case .integer(let n): status = sqlite3_bind_int64(statement, at, n)
            case .real(let n): status = sqlite3_bind_double(statement, at, n)
            case .text(let s): status = sqlite3_bind_text(statement, at, s, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
            case .null: status = sqlite3_bind_null(statement, at)
            }
            guard status == SQLITE_OK else { throw failure() }
        }
        var result = sqlite3_step(statement)
        while result == SQLITE_ROW {
            row(statement)
            result = sqlite3_step(statement)
        }
        guard result == SQLITE_DONE else { throw failure() }
    }

    private func ownerID(_ owner: HistoryOwner) throws -> Int64 {
        if let cached = ids[owner.key], cached.owner == owner { return cached.id }
        let sql = """
            INSERT INTO owner(key,name,path) VALUES(?,?,?)
            ON CONFLICT(key) DO UPDATE SET name=excluded.name,path=COALESCE(excluded.path,owner.path) RETURNING id
            """
        var id: Int64 = 0
        try run(sql, [.text(owner.key), .text(owner.name), owner.path.map(SQLValue.text) ?? .null]) {
            id = sqlite3_column_int64($0, 0)
        }
        ids[owner.key] = (owner, id)
        return id
    }

    private static func detailCutoff(at now: Date, extraRetention: TimeInterval = 0) -> Int64 {
        // Retain the boundary seconds while a rolling 15-minute request is in the repository queue.
        Int64(floor(now.timeIntervalSince1970 - detailAge - 2 - extraRetention))
    }

    private func prune(now: Date, scheduled: Bool) throws {
        guard scheduled || abs(now.timeIntervalSince(lastPrune)) >= 60 else { return }
        let detailLimit = Self.detailCutoff(at: now, extraRetention: Self.detailRetentionGrace)
        let archiveLimit = Int64(now.addingTimeInterval(-Self.archiveAge).timeIntervalSince1970) / 60 * 60
        try run("DELETE FROM detail WHERE t < ?", [.integer(detailLimit)])
        try run("DELETE FROM detail_clock WHERE t < ?", [.integer(detailLimit)])
        try run("DELETE FROM detail_untimed WHERE t < ?", [.integer(detailLimit)])
        try run("DELETE FROM detail_adapter_clock WHERE t < ?", [.integer(detailLimit)])
        let before = sqlite3_total_changes64(db)
        try run("DELETE FROM archive WHERE t < ?", [.integer(archiveLimit)])
        try run("DELETE FROM archive_clock WHERE t < ?", [.integer(archiveLimit)])
        try run("DELETE FROM archive_untimed WHERE t < ?", [.integer(archiveLimit)])
        try run("DELETE FROM archive_adapter_clock WHERE t < ?", [.integer(archiveLimit)])
        if sqlite3_total_changes64(db) != before { needsOwnerSweep = true }
        // Avoid scanning a month of surviving rows on every chart refresh.
        if needsOwnerSweep && (scheduled || !Calendar.current.isDate(now, inSameDayAs: lastPrune)) {
            try executeSQL("DELETE FROM owner WHERE id NOT IN (SELECT owner FROM archive UNION SELECT owner FROM archive_untimed)")
            ids.removeAll()
            needsOwnerSweep = false
        }
        lastPrune = now
    }

    // Housekeeping does not acknowledge samples or move the last successful save time.
    func maintain(now: Date, scheduled: Bool = false) throws {
        guard scheduled || abs(now.timeIntervalSince(lastPrune)) >= 60 else { return }
        try transaction([], now: now, scheduled: scheduled)
    }

    func write(_ frames: [HistoryFrame], now: Date) throws {
        try transaction(frames, now: now, scheduled: false)
    }

    private func transaction(_ frames: [HistoryFrame], now: Date, scheduled: Bool) throws {
        let detailLimit = Self.detailCutoff(at: now, extraRetention: Self.detailRetentionGrace)
        let archiveLimit = Int64(now.addingTimeInterval(-Self.archiveAge).timeIntervalSince1970) / 60 * 60
        try executeSQL("BEGIN IMMEDIATE")
        do {
            let before = sqlite3_total_changes64(db)
            // Another writer may have pruned an owner and reused its integer ID.
            // Check under the write lock, before using any cached IDs.
            if !frames.isEmpty {
                try run("PRAGMA data_version") { statement in
                    let version = sqlite3_column_int64(statement, 0)
                    if ownerVersion != version { ids.removeAll() }
                    ownerVersion = version
                }
            }
            for frame in frames {
                let timed = frame.seconds.isFinite && frame.seconds > 0 && !frame.untimedApplicationSample
                guard timed || frame.untimedApplicationSample || !frame.measuresApplications else { continue }
                let end = frame.date.timeIntervalSince1970
                if timed {
                    // The sample's timestamp closes the interval. Use its exact
                    // boundary so adjacent samples share slots without overlap.
                    let start = end - frame.seconds
                    try writeInterval(frame, start: start, end: end, table: "detail", step: 1, cutoff: detailLimit)
                    try writeInterval(frame, start: start, end: end, table: "archive", step: 60, cutoff: archiveLimit)
                } else {
                    let t = Int64(floor(end))
                    if t >= detailLimit {
                        try writeSlot(frame, table: "detail", time: t, seconds: frame.seconds, values: frame.values)
                    }
                    if t >= archiveLimit {
                        try writeSlot(frame, table: "archive", time: t / 60 * 60, seconds: frame.seconds, values: frame.values)
                    }
                }
            }
            try prune(now: now, scheduled: scheduled)
            if !frames.isEmpty {
                try run("INSERT OR REPLACE INTO history_status(id,saved) VALUES(1,?)", [.real(now.timeIntervalSince1970)])
            }
            try executeSQL("COMMIT")
            if sqlite3_total_changes64(db) != before { cachedChart = nil }
        } catch {
            try? executeSQL("ROLLBACK")
            ids.removeAll()
            needsOwnerSweep = true
            lastPrune = .distantPast
            throw error
        }
    }

    private func writeInterval(_ frame: HistoryFrame, start: Double, end: Double, table: String,
                               step: Int64, cutoff: Int64) throws {
        let width = Double(step)
        let first = Int64(floor(max(start, Double(cutoff)) / width)) * step
        let last = Int64(ceil(end / width)) * step
        guard first < last else { return }
        if last - first == step && start >= Double(first) {
            try writeSlot(frame, table: table, time: first, seconds: frame.seconds, values: frame.values)
            return
        }
        let owners = frame.values.filter { $0.key.isAdapter || !$0.value.isEmpty }
        let duration = frame.seconds
        func cumulative(_ total: Int64, at time: Double) -> Int64 {
            if time <= start { return 0 }
            if time >= end { return total }
            let estimate = (Double(total) * ((time - start) / duration)).rounded()
            return estimate >= Double(total) ? total : Int64(estimate)
        }
        for time in stride(from: first, to: last, by: Int(step)) {
            let lower = Double(time), upper = lower + width
            let covered = min(end, upper) - max(start, lower)
            guard covered > 0 else { continue }
            let values = owners.mapValues { amount in
                HistoryAmount(received: cumulative(amount.received, at: upper) - cumulative(amount.received, at: lower),
                              sent: cumulative(amount.sent, at: upper) - cumulative(amount.sent, at: lower))
            }.filter { $0.key.isAdapter || !$0.value.isEmpty }
            try writeSlot(frame, table: table, time: time, seconds: covered, values: values)
        }
    }

    private func writeSlot(_ frame: HistoryFrame, table: String, time: Int64, seconds: Double,
                           values: [HistoryOwner: HistoryAmount]) throws {
        let suffix = frame.untimedApplicationSample ? "_untimed" : ""
        var appTotal = HistoryAmount()
        var measuresAdapters = !frame.measuresApplications
        func adapterClock(_ id: Int64, _ amount: HistoryAmount) throws {
            guard seconds.isFinite, seconds > 0 else { return }
            try run("""
                INSERT INTO \(table)_adapter_clock(t,owner,covered,rx,tx) VALUES(?,?,?,?,?)
                ON CONFLICT(t,owner) DO UPDATE SET covered=covered+excluded.covered,rx=rx+excluded.rx,tx=tx+excluded.tx
                """, [.integer(time), .integer(id), .real(seconds), .integer(amount.received), .integer(amount.sent)])
        }
        for (owner, amount) in values {
            let id = try ownerID(owner)
            try run("""
                INSERT INTO \(table)\(suffix)(t,owner,rx,tx) VALUES(?,?,?,?)
                ON CONFLICT(t,owner) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx
                """, [.integer(time), .integer(id), .integer(amount.received), .integer(amount.sent)])
            if owner.isAdapter {
                measuresAdapters = true
                try adapterClock(id, amount)
            } else { appTotal.add(amount) }
        }
        // All physical interfaces are sampled together. Owner 0 counts this
        // interval once, including a valid frame with no attributed changes.
        if measuresAdapters { try adapterClock(0, .init()) }
        guard frame.measuresApplications, !frame.untimedApplicationSample else { return }
        try run("""
            INSERT INTO \(table)_clock(t,covered,rx,tx) VALUES(?,?,?,?)
            ON CONFLICT(t) DO UPDATE SET covered=covered+excluded.covered,rx=rx+excluded.rx,tx=tx+excluded.tx
            """, [.integer(time), .real(seconds), .integer(appTotal.received), .integer(appTotal.sent)])
    }

    func report(_ requested: DateInterval, now: Date, appID: String? = nil) throws -> HistoryReport {
        try dashboard(requested, selection: nil, now: now, appID: appID).chart
    }

    func dashboard(_ requested: DateInterval, selection: DateInterval?, now: Date, appID: String? = nil,
                   preferredResolution: Int? = nil, comparePrevious: Bool = false) throws -> HistoryDashboard {
        func ranges(step: Int) -> (DateInterval, DateInterval, DateInterval?) {
            let chart = Self.rounded(requested, step: step)
            var detail = chart
            if let selection, let clipped = chart.intersection(with: selection), clipped.duration > 0 {
                detail = Self.rounded(clipped, step: step)
            }
            let previous = comparePrevious
                ? DateInterval(start: detail.start.addingTimeInterval(-detail.duration), end: detail.start)
                : nil
            return (chart, detail, previous)
        }

        // A chart can retain its resolution while the person explores a frozen range.
        // Once detail expires, both reports switch to the archive together.
        let extraRetention = preferredResolution == 1 ? Self.detailRetentionGrace : 0
        let cutoff = Self.detailCutoff(at: now, extraRetention: extraRetention)
        let canUseDetail = preferredResolution != 60 && Int64(floor(requested.start.timeIntervalSince1970)) >= cutoff
        var step = canUseDetail ? 1 : 60
        var (range, selectedRange, previousRange) = ranges(step: step)
        if step == 1, let start = previousRange?.start, start.timeIntervalSince1970 < Double(cutoff) {
            step = 60
            (range, selectedRange, previousRange) = ranges(step: step)
        }
        // Reading must never need the write lock, even if monitoring is paused.
        let archiveLimit = Int64(now.addingTimeInterval(-Self.archiveAge).timeIntervalSince1970) / 60 * 60
        try executeSQL("BEGIN")
        do {
            var tables = Set<String>()
            try run("SELECT name FROM sqlite_master WHERE type='table'") {
                if let name = sqlite3_column_text($0, 0) { tables.insert(String(cString: name)) }
            }
            // Pin the read snapshot before checking whether the chart is reusable.
            var version: Int64 = 0
            try run("PRAGMA data_version") { version = sqlite3_column_int64($0, 0) }
            // A legacy database may be locked before the writer can add the new tables.
            let hasClocks = tables.contains(step == 1 ? "detail_adapter_clock" : "archive_adapter_clock")
            let chart: HistoryReport
            if let cachedChart, cachedChart.version == version, cachedChart.cutoff == archiveLimit, cachedChart.appID == appID,
               cachedChart.report.range == range, cachedChart.report.resolution == step {
                chart = cachedChart.report
            } else {
                chart = try makeReport(range, step: step, appID: appID, cutoff: archiveLimit, hasClocks: hasClocks)
                cachedChart = (version, archiveLimit, appID, chart)
            }
            let detail = selectedRange == range ? chart : try makeReport(selectedRange, step: step, appID: appID,
                                                                         cutoff: archiveLimit, hasClocks: hasClocks)
            var previous: HistoryReport?
            if let previousRange, previousRange.start.timeIntervalSince1970 >= Double(archiveLimit) {
                previous = try makeReport(previousRange, step: step, appID: appID,
                                          cutoff: archiveLimit, hasClocks: hasClocks)
            }
            var saved: Date?
            if tables.contains("history_status") {
                try run("SELECT saved FROM history_status WHERE id=1") {
                    saved = Date(timeIntervalSince1970: sqlite3_column_double($0, 0))
                }
            }
            try executeSQL("COMMIT")
            return HistoryDashboard(chart: chart, detail: detail, saved: saved, previous: previous)
        } catch {
            try? executeSQL("ROLLBACK")
            throw error
        }
    }

    private static func rounded(_ requested: DateInterval, step: Int) -> DateInterval {
        let start = Int64(floor(requested.start.timeIntervalSince1970 / Double(step))) * Int64(step)
        let end = max(start + Int64(step), Int64(ceil(requested.end.timeIntervalSince1970 / Double(step))) * Int64(step))
        return DateInterval(start: Date(timeIntervalSince1970: Double(start)), end: Date(timeIntervalSince1970: Double(end)))
    }

    private func makeReport(_ range: DateInterval, step: Int, appID: String?, cutoff: Int64, hasClocks: Bool) throws -> HistoryReport {
        let start = Int64(range.start.timeIntervalSince1970)
        let end = Int64(range.end.timeIntervalSince1970)
        // Rounding both endpoints can add one storage slot to a rolling window.
        // Keep the same bin width when that slot is the only difference.
        let minimumBin = Int(ceil(max(0, range.duration - Double(step)) / Double(Self.targetBinCount)))
        let bin = Self.chartBinWidths.first { $0 >= minimumBin && $0.isMultiple(of: step) }
            ?? max(step, ((minimumBin + step - 1) / step) * step)
        let table = step == 1 ? "detail" : "archive"
        var points: [HistoryPoint] = []
        var rows: [HistoryRow] = []
        let limits: [SQLValue] = [.integer(max(start, cutoff)), .integer(end)]
        let appParameter = appID.map { [SQLValue.text($0)] } ?? []
        // Coverage belongs to the clock, even when a selected app was idle.
        let source = appID == nil ? "c" : "v"
        let join = appID == nil ? "" : """
            LEFT JOIN \(table) v ON v.t = c.t AND v.owner = (SELECT id FROM owner WHERE key = ?5)
            """
        try run("""
            SELECT ?6 + ((c.t - ?6) / ?3) * ?3 AS bucket,SUM(MIN(c.covered,?4)),
                   COALESCE(SUM(\(source).rx),0),COALESCE(SUM(\(source).tx),0)
            FROM \(table)_clock c \(join) WHERE c.t >= ?1 AND c.t < ?2 AND c.covered > 0
            GROUP BY bucket ORDER BY bucket
            """, limits + [.integer(Int64(bin)), .integer(Int64(step)), appParameter.first ?? .null, .integer(start)]) {
            points.append(HistoryPoint(time: sqlite3_column_double($0, 0), covered: sqlite3_column_double($0, 1),
                                       amount: .init(received: sqlite3_column_int64($0, 2), sent: sqlite3_column_int64($0, 3))))
        }
        let untimedFilter = appID == nil ? "" : "AND v.owner = (SELECT id FROM owner WHERE key = ?4)"
        var untimedPoints: [Double: HistoryAmount] = [:]
        try run("""
            SELECT ?5 + ((v.t - ?5) / ?3) * ?3 AS bucket,SUM(v.rx),SUM(v.tx)
            FROM \(table)_untimed v WHERE v.t >= ?1 AND v.t < ?2 \(untimedFilter)
            GROUP BY bucket
            """, limits + [.integer(Int64(bin)), appParameter.first ?? .null, .integer(start)]) {
            untimedPoints[sqlite3_column_double($0, 0)] = .init(received: sqlite3_column_int64($0, 1),
                                                                sent: sqlite3_column_int64($0, 2))
        }
        if !untimedPoints.isEmpty {
            points = points.map { point in
                guard let extra = untimedPoints.removeValue(forKey: point.time) else { return point }
                var total = point.amount
                total.add(extra)
                return HistoryPoint(time: point.time, covered: point.covered, amount: total, measuredAmount: point.amount)
            }
            points += untimedPoints.map { HistoryPoint(time: $0.key, covered: 0, amount: $0.value, measuredAmount: .init()) }
            points.sort { $0.time < $1.time }
        }
        // A wide visual bin can span both activity and a sleep interval.
        // Keep the true coverage runs at storage resolution for the overlay.
        var gaps: [DateInterval] = []
        var cursor = start
        // The clock primary key is already in chronological order. Reading
        // its ticks once avoids sorting a month of intermediate window rows.
        try run("""
            SELECT t FROM \(table)_clock WHERE t >= ?1 AND t < ?2 AND covered > 0 ORDER BY t
            """, limits) {
            let from = sqlite3_column_int64($0, 0)
            if from > cursor {
                gaps.append(DateInterval(start: Date(timeIntervalSince1970: Double(cursor)), duration: Double(from - cursor)))
            }
            cursor = from + Int64(step)
        }
        if end > cursor {
            gaps.append(DateInterval(start: Date(timeIntervalSince1970: Double(cursor)), duration: Double(end - cursor)))
        }
        let appFilter = appID == nil ? "" : "AND v.owner = (SELECT id FROM owner WHERE key = ?3)"
        var adapterCovered = 0.0
        var clocks: [Int64: (seconds: Double, bytes: HistoryAmount)] = [:]
        if appID == nil && hasClocks {
            try run("""
                SELECT owner,SUM(MIN(covered,?3)),SUM(rx),SUM(tx)
                FROM \(table)_adapter_clock WHERE t>=?1 AND t<?2 GROUP BY owner
                """, limits + [.integer(Int64(step))]) {
                let id = sqlite3_column_int64($0, 0)
                let seconds = sqlite3_column_double($0, 1)
                if id == 0 { adapterCovered = seconds }
                else {
                    clocks[id] = (seconds, .init(received: sqlite3_column_int64($0, 2), sent: sqlite3_column_int64($0, 3)))
                }
            }
        }
        // Group numeric keys before joining labels and paths. Adapter volume
        // remains visible even when the application clock has a gap.
        try run("""
            WITH totals AS (
                SELECT v.owner,SUM(v.rx) AS rx,SUM(v.tx) AS tx FROM \(table) v
                LEFT JOIN \(table)_clock c ON c.t=v.t
                WHERE v.t>=?1 AND v.t<?2 \(appFilter)
                  AND (c.covered > 0 OR v.owner IN (SELECT id FROM owner WHERE key LIKE 'interface:%'))
                GROUP BY v.owner
            )
            SELECT o.key,o.name,o.path,totals.rx,totals.tx,o.id FROM totals
            JOIN owner o ON o.id=totals.owner
            """, limits + appParameter) {
            guard let key = sqlite3_column_text($0, 0), let name = sqlite3_column_text($0, 1) else { return }
            let owner = HistoryOwner(key: String(cString: key), name: String(cString: name), path: sqlite3_column_text($0, 2).map { String(cString: $0) })
            let clock = clocks[sqlite3_column_int64($0, 5)]
            // Existing archives contain bytes but no physical sampling clock.
            rows.append(HistoryRow(owner: owner, amount: .init(received: sqlite3_column_int64($0, 3), sent: sqlite3_column_int64($0, 4)),
                                   measuredAmount: owner.isAdapter ? (clock?.bytes ?? .init()) : nil,
                                   adapterCovered: clock?.seconds ?? 0))
        }
        var untimedRows: [String: HistoryRow] = [:]
        try run("""
            SELECT o.key,o.name,o.path,SUM(v.rx),SUM(v.tx) FROM \(table)_untimed v
            JOIN owner o ON o.id=v.owner WHERE v.t>=?1 AND v.t<?2 \(appFilter)
            GROUP BY o.id
            """, limits + appParameter) {
            guard let key = sqlite3_column_text($0, 0), let name = sqlite3_column_text($0, 1) else { return }
            let owner = HistoryOwner(key: String(cString: key), name: String(cString: name), path: sqlite3_column_text($0, 2).map { String(cString: $0) })
            untimedRows[owner.key] = HistoryRow(owner: owner,
                amount: .init(received: sqlite3_column_int64($0, 3), sent: sqlite3_column_int64($0, 4)), measuredAmount: .init())
        }
        if !untimedRows.isEmpty {
            rows = rows.map { row in
                guard let extra = untimedRows.removeValue(forKey: row.id) else { return row }
                var total = row.amount
                total.add(extra.amount)
                return HistoryRow(owner: row.owner, amount: total, measuredAmount: row.amount)
            }
            rows += untimedRows.values
        }
        rows.sort { $0.order == $1.order ? $0.owner.name < $1.owner.name : $0.order > $1.order }
        return HistoryReport(range: range, resolution: step, binWidth: bin,
                             covered: points.reduce(0) { $0 + $1.covered }, points: points, gaps: gaps, rows: rows,
                             adapterCovered: adapterCovered)
    }
}
