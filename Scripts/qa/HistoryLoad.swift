// Standalone macOS SQLite read benchmark. Compile with -O -DQA_HISTORY_LOAD,
// HistoryRoundtrip.swift (model stubs) and the target HistoryStore.swift.
import Foundation
import SQLite3
import Darwin

@main
struct HistoryLoad {
    static func main() throws {
        let count = 12
        let minutes = 30 * 1440
        let folder = FileManager.default.temporaryDirectory.appending(path: "flow-bench-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                 attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: folder) }
        let url = folder.appending(path: "synthetic.sqlite")
        let writer = try HistoryStore(url: url)
        let apps = (0..<count).map { HistoryOwner(key: "app:synthetic\($0)", name: "Fixture \($0)", path: nil) }
        let values = Dictionary(uniqueKeysWithValues: apps.map { ($0, HistoryAmount(received: 1000, sent: 200)) })
        let end = Date(timeIntervalSince1970: 1_798_632_000)
        for day in 0..<30 {
            let frames = (1...1440).map { minute in
                HistoryFrame(date: end.addingTimeInterval(Double(day * 1440 + minute - minutes) * 60),
                             seconds: 60, values: values)
            }
            try writer.write(frames, now: end)
        }
        var db: OpaquePointer?
        guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK else { exit(2) }
        defer { sqlite3_close(db) }
        var statement: OpaquePointer?
        defer { sqlite3_finalize(statement) }
        guard sqlite3_prepare_v2(db, "SELECT count(*) FROM archive", -1, &statement, nil) == SQLITE_OK,
              sqlite3_step(statement) == SQLITE_ROW, sqlite3_column_int64(statement, 0) == count * minutes
        else { exit(3) }
        var translated: Int32 = 0
        var length = MemoryLayout.size(ofValue: translated)
        let status = sysctlbyname("sysctl.proc_translated", &translated, &length, nil, 0)
        guard status == 0 || errno == ENOENT else { exit(5) }
        #if arch(arm64)
        let arch = "arm64"
        #elseif arch(x86_64)
        let arch = "x86_64"
        #else
        let arch = "other"
        #endif
        var results: [String: Any] = [
            "arch": arch, "translated": translated == 1,
            "rows": count * minutes, "apps": count, "sqlite": String(cString: sqlite3_libversion()),
            "unit": "ms", "scope": "Time inside HistoryStore.report, system page cache retained"
        ]
        #if QA_HISTORY_271
        results["reader"] = "2.7.1 normal store connection"
        #else
        results["reader"] = "current read-only store connection"
        #endif
        for (key, seconds, filtered) in [("15m", 900, false), ("24h", 86400, false), ("7d", 604800, false),
                                          ("30d", 2592000, false), ("30d_app", 2592000, true)] {
            let interval = DateInterval(start: end.addingTimeInterval(-Double(seconds)), end: end)
            var fresh = [Double](), cached = [Double]()
            for i in 0...101 {
                #if QA_HISTORY_271
                let reader = try HistoryStore(url: url)
                #else
                let reader = try HistoryStore(url: url, readOnly: true)
                #endif
                for pass in 0...1 {
                    let start = DispatchTime.now().uptimeNanoseconds
                    let r = try reader.report(interval, now: end, appID: filtered ? apps[0].key : nil)
                    let ms = Double(DispatchTime.now().uptimeNanoseconds - start) / 1e6
                    guard r.apps.count == (filtered ? 1 : count), r.covered == Double(seconds), r.gaps.isEmpty,
                          r.apps.allSatisfy({ $0.amount.received == seconds / 60 * 1000 && $0.amount.sent == seconds / 60 * 200 }),
                          r.points.reduce(Int64.zero, { $0 + $1.amount.received }) == seconds / 60 * 1000 * r.apps.count
                    else { exit(4) }
                    if i != 0 {
                        if pass == 0 { fresh.append(ms) } else { cached.append(ms) }
                    }
                }
            }
            results[key] = ["fresh": fresh, "repeated": cached]
        }
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: results, options: [.sortedKeys]))
    }
}
