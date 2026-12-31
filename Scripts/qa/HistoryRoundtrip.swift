// A standalone storage client, compiled once against each version of the
// real HistoryStore. It has no application delegate, network or keychain.
import Foundation

struct TrafficEntry {
    let id: String
    let name: String
    let bundleURL: URL?
}

func tr(_ text: String) -> String { text }

#if !QA_HISTORY_LOAD
@main
struct HistoryRoundtrip {
    static func main() throws {
        let args = CommandLine.arguments
        guard args.count == 3, let step = Int(args[2]), (1...4).contains(step) else { exit(2) }
        let path = URL(filePath: args[1])
        let store = try HistoryStore(url: path)
        let app = HistoryOwner(key: "app:test", name: "Synthetic", path: nil)
        let link = HistoryOwner(key: "interface:test", name: "Test link", path: nil)
        let base = Date(timeIntervalSince1970: 1_798_632_000)
        let now = base.addingTimeInterval(600)
        let date = base.addingTimeInterval(TimeInterval(step))
        try store.write([
            HistoryFrame(date: date, seconds: 1, values: [app: HistoryAmount(received: 101, sent: 7)]),
            HistoryFrame(date: date, seconds: 1, values: [link: HistoryAmount(received: 23, sent: 5)],
                         measuresApplications: false)
        ], now: now)
        let interval = DateInterval(start: base, duration: 60)
        // 2.7.1 also prunes on read. Select the minute archive explicitly so
        // the next launch never jumps back two hours after pruning detail.
        for resolution in [1, 60] {
            let report = try store.dashboard(interval, selection: nil, now: now,
                                             preferredResolution: resolution).chart
            let n = Int64(step)
            guard report.resolution == resolution, report.apps.count == 1, report.adapters.count == 1,
                  let application = report.apps.first, let adapter = report.adapters.first,
                  application.amount.received == n * 101, application.amount.sent == n * 7,
                  adapter.amount.received == n * 23, adapter.amount.sent == n * 5,
                  report.covered == Double(n)
            else {
                print("Inconsistent totals after step \(step), resolution \(resolution)")
                exit(1)
            }
            #if QA_CURRENT
            // A write by the previous version has no adapter clock.
            guard adapter.measuredAmount.received == n / 2 * 23,
                  adapter.adapterCovered == Double(n / 2) else {
                print("Old adapter volume became an invented speed sample")
                exit(1)
            }
            #endif
        }
    }
}
#endif
