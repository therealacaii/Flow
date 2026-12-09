import Foundation
import Testing
@testable import FlowMeter

struct TrafficSourceTests {
    private let header = "time,,bytes_in,bytes_out,\r\n"
    private let start = Date(timeIntervalSince1970: 1_000)

    @Test func baselineIsDiscardedAndAnEmptyFrameHasNoMeasuredDuration() throws {
        var decoder = NetTopDecoder()
        #expect(decoder.append(Data((header + "00:16:40.000000,Worker.19,9999,500,\r\n").utf8),
                               date: start, uptime: 100).isEmpty)
        #expect(decoder.append(Data((header + "00:16:41.500000,Worker.19,15,2,\r\n").utf8),
                               date: start.addingTimeInterval(1.5), uptime: 101.5).isEmpty)
        let sample = try #require(decoder.append(Data(header.utf8), date: start.addingTimeInterval(2.5),
                                                uptime: 102.5).first)
        #expect(sample.date == start.addingTimeInterval(1.5))
        #expect(sample.interval == 1.5)
        let row = try #require(sample.processes.first)
        #expect(row.received == 15 && row.sent == 2 && row.pid == 19)
        let idle = try #require(decoder.append(Data(header.utf8), date: start.addingTimeInterval(3.5),
                                              uptime: 103.5).first)
        #expect(idle.processes.isEmpty && idle.interval == 0)
    }

    @Test func chunkBoundariesAndCommasInProcessNamesPreserveUTF8AndCounters() throws {
        var decoder = NetTopDecoder()
        let reverse = "time,,bytes_out,bytes_in,\n"
        _ = decoder.append(Data((reverse + "00:16:40.000000,Worker.19,0,0,\n").utf8), date: start, uptime: 10)
        _ = decoder.append(Data(reverse.utf8), date: start.addingTimeInterval(2), uptime: 12)
        let row = "00:16:42.000000,Тест, Helper.A.42,3,20000000000,\n"
        for byte in row.utf8 {
            _ = decoder.append(Data([byte]), date: start.addingTimeInterval(2), uptime: 12)
        }
        let sample = try #require(decoder.append(Data(reverse.utf8), date: start.addingTimeInterval(3),
                                                uptime: 13).first)
        let record = try #require(sample.processes.first)
        #expect(record.name == "Тест, Helper.A" && record.pid == 42)
        #expect(record.received == 20_000_000_000 && record.sent == 3)
        #expect(sample.interval == 2)
    }

    enum Delivery: CaseIterable { case regular, backlog, splitBacklog }

    @Test(arguments: Delivery.allCases)
    func sourceTimestampsPreserveIntervalsRatesAndDeltas(_ delivery: Delivery) {
        var decoder = NetTopDecoder()
        _ = decoder.append(Data((header + "00:16:40.000000,Worker.19,9999,777,\n").utf8), date: start, uptime: 10)
        let first = header + "00:16:41.000000,Worker.19,1200,300,\n"
        let second = header + "00:16:42.000000,Worker.19,900,200,\n"
        let third = header + "00:16:43.000000,Worker.19,600,250,\n"
        let reads: [(offset: Double, payload: String)] = switch delivery {
        case .regular: [(1, first), (2, second), (3, third), (4, header)]
        case .backlog: [(4, first + second + third + header)]
        case .splitBacklog: [(3, first + second), (3.25, third), (4, header)]
        }
        let samples = reads.flatMap {
            decoder.append(Data($0.payload.utf8), date: start.addingTimeInterval($0.offset), uptime: 10 + $0.offset)
        }
        #expect(samples.map(\.date) == [1, 2, 3].map { start.addingTimeInterval($0) })
        #expect(samples.map(\.interval) == [1, 1, 1])
        var ledger = TrafficLedger()
        var receiveRates: [Double] = []
        var sendRates: [Double] = []
        for sample in samples {
            ledger.ingest(sample)
            receiveRates.append(ledger.receiveRate)
            sendRates.append(ledger.sendRate)
        }
        #expect(receiveRates == [1200, 900, 600] && sendRates == [300, 200, 250])
        #expect(ledger.received == 2_700 && ledger.sent == 750)
    }

    @Test func missingOrRepeatedTimestampsPreserveBytesWithoutInventingRates() {
        var decoder = NetTopDecoder()
        let baseline = header + "00:16:40.000000,Worker.19,9999,777,\n"
        let good = header + "00:16:41.000000,Worker.19,10,3,\n"
        let repeated = header + "00:16:41.000000,Worker.19,20,7,\n"
        let bad = header + "invalid,Worker.19,30,11,\n"
        let recovered = header + "00:16:44.000000,Worker.19,40,13,\n"
        let later = header + "00:16:47.000000,Worker.19,60,15,\n"
        _ = decoder.append(Data(baseline.utf8), date: start, uptime: 10)
        let samples = decoder.append(Data((good + repeated + bad + recovered + later + header).utf8),
                                     date: start.addingTimeInterval(8), uptime: 18)
        #expect(samples.map(\.interval) == [1, 0, 0, 0, 3])
        #expect(Set(samples.map(\.date)).count == 5)
        #expect(samples.flatMap(\.processes).map(\.received) == [10, 20, 30, 40, 60])
    }

    @Test func sourceIntervalsCrossUTCMidnightEvenWhenTheReadArrivesTomorrow() throws {
        var decoder = NetTopDecoder()
        let midnight = Date(timeIntervalSince1970: 86_400)
        let baseline = header + "23:59:59.250000,Worker.19,777,999,\n"
        let sample = header + "00:00:00.250000,Worker.19,65,32,\n"
        let result = try #require(decoder.append(Data((baseline + sample + header).utf8),
                                                date: midnight.addingTimeInterval(3), uptime: 100).first)
        #expect(result.date == midnight.addingTimeInterval(0.25) && result.interval == 1)
        #expect(result.processes.first?.received == 65)
    }

    @Test func untimedLegacyRowsStillKeepTheByteDeltas() throws {
        var decoder = NetTopDecoder()
        let legacy = ",bytes_in,bytes_out,\n"
        let payload = legacy + "Worker.19,9999,777,\n" + legacy + "Worker.19,70,20,\n" + legacy
        let result = try #require(decoder.append(Data(payload.utf8), date: start, uptime: 100).first)
        #expect(result.processes.first?.received == 70 && result.interval == 0)
    }

    @Test func wallClockChangeDoesNotTurnTheElapsedTimeIntoASpeed() {
        var decoder = NetTopDecoder()
        let baseline = header + "00:16:40.000000,Worker.19,9999,777,\n"
        let oldFrame = header + "00:16:41.000000,Worker.19,15,4,\n"
        let movedFrame = header + "01:16:42.000000,Worker.19,26,8,\n"
        let newFrame = header + "01:16:43.000000,Worker.19,0,0,\n"
        _ = decoder.append(Data(baseline.utf8), date: start, uptime: 100)
        _ = decoder.append(Data(oldFrame.utf8), date: start.addingTimeInterval(1), uptime: 101)
        let displaced = decoder.append(Data(movedFrame.utf8), date: start.addingTimeInterval(3602), uptime: 102)
        let first = decoder.append(Data(newFrame.utf8), date: start.addingTimeInterval(3603), uptime: 103)
        let idle = decoder.append(Data(header.utf8), date: start.addingTimeInterval(3604), uptime: 104)
        #expect((displaced + first + idle).map(\.interval) == [0, 0, 1])
        #expect((displaced + first + idle).flatMap(\.processes).map(\.received) == [15, 26, 0])
    }

    @Test @MainActor func historyRetainsUntimedBytesWithoutGivingThemCoverageOrARate() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("History.sqlite")
        let history = HistoryModel(url: file)
        let base = Date(timeIntervalSince1970: floor(Date.now.timeIntervalSince1970 / 60) * 60 - 120)
        let id = "process:fixture"
        var ledger = TrafficLedger()
        let inputs: [(Double, Double, UInt64, UInt64)] = [(1, 1, 50, 20), (2, 0, 120, 45), (3, 1, 30, 10)]
        for (offset, seconds, rx, tx) in inputs {
            let sample = TrafficSample(date: base.addingTimeInterval(offset), interval: seconds,
                                       processes: [ProcessTraffic(pid: -1, name: "fixture", received: rx, sent: tx)])
            history.record(sample, deltas: ledger.ingest(sample))
        }
        history.flush()
        let interval = DateInterval(start: base, duration: 60)
        let detail = try await history.report(interval, appID: id)
        #expect(detail.resolution == 1 && detail.covered == 2)
        // The untimed bytes and the next completed interval share a slot.
        // Only the measured bytes from that slot can contribute to its rate.
        #expect(detail.points.map(\.covered) == [1, 1])
        #expect(detail.points.map(\.amount.received) == [50, 150])
        #expect(detail.points.map(\.measuredAmount.received) == [50, 30])
        #expect(detail.apps.first?.amount.received == 200 && detail.apps.first?.measuredAmount.received == 80)

        let reopened = try HistoryStore(url: file)
        let owners: [String?] = [id, nil]
        for owner in owners {
            let archive = try reopened.report(interval, now: base.addingTimeInterval(1_200), appID: owner)
            #expect(archive.resolution == 60 && archive.covered == 2)
            #expect(archive.points.first?.amount.sent == 75 && archive.points.first?.measuredAmount.sent == 30)
            #expect(archive.apps.first?.amount.received == 200 && archive.apps.first?.measuredAmount.received == 80)
        }
    }
}
