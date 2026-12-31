import Foundation
import SQLite3
import Testing
@testable import FlowMeter

@MainActor
struct ApplicationTerminationTests {
    @Test func noNetworkControlAllowsQuitWithoutAPrompt() {
        let proceed = FlowQuitPrompt.canProceed(vpnTitle: nil, limits: .stopped) { _ in
            Issue.record("Unexpected prompt with all components off")
            return false
        }
        #expect(proceed)
    }

    @Test(arguments: [FlowQuitStatus.stopping, .unconfirmed])
    func activeOrUnconfirmedLimitsRequireAnExplicitChoice(limits: FlowQuitStatus) throws {
        let limitsOnly = try #require(FlowQuitPrompt(vpnTitle: nil, limits: limits))
        #expect(limitsOnly.title == tr("Остановить ограничения и выйти…"))
        let both = try #require(FlowQuitPrompt(vpnTitle: "VPN", limits: limits))
        #expect(both.title == "VPN" && both.message.contains(limitsOnly.message))
        #expect(!FlowQuitPrompt.canProceed(vpnTitle: nil, limits: limits) { _ in false })
        #expect(FlowQuitPrompt.canProceed(vpnTitle: nil, limits: limits) { _ in true })
    }

    private func archiveURL() -> URL {
        FileManager.default.temporaryDirectory.appending(path: "FlowQuit-\(UUID())/history.sqlite")
    }

    @Test func stalledStopCancelsQuit() async {
        let released = await waitForFlowStop(timeout: .milliseconds(5)) { [.stopped, .stopping] }
        #expect(!released)
    }

    @Test func quitRequiresConfirmationFromEveryOperation() async {
        #expect(await waitForFlowStop { [.stopped, .stopped, .stopped, .stopped] })
        #expect(await !waitForFlowStop { [.stopped, .stopped, .unconfirmed, .stopped] })
        #expect(await !waitForFlowStop(timeout: .milliseconds(5)) { [.stopped, .stopped, .stopped, .stopping] })
    }

    @Test func probesGateBothSuspensionAndTheFinalReply() async {
        let archive = HistoryModel(url: archiveURL())
        var running = true
        var pauses = 0
        var resumes = 0
        func attempt() async -> FlowQuitResult {
            await prepareFlowTermination(archive: archive, stopTimeout: .milliseconds(5),
                                         archiveTimeout: .milliseconds(5), statuses: {
                [.stopped, .stopped, .stopped, .stopped, running ? .stopping : .stopped]
            }) {
                pauses += 1
                running = true
            } resume: { resumes += 1 }
        }
        let blocked = await attempt()
        #expect(blocked == .stopFailed && pauses == 0 && resumes == 0)
        running = false
        let lateProbe = await attempt()
        #expect(lateProbe == .stopFailed && pauses == 1 && resumes == 1)
    }

    @Test func quitWaitsForSQLiteCommitAndPreservesSamplesAfterCancellation() async throws {
        let file = archiveURL()
        let archive = HistoryModel(url: file)
        let start = Date(timeIntervalSince1970: floor(Date.now.timeIntervalSince1970) - 30)
        let range = DateInterval(start: start, duration: 10)
        let app = HistoryOwner(key: "app:quit", name: "Fixture", path: nil)
        _ = try await archive.dashboard(range)
        // A dashboard can queue retention work after its read transaction.
        // Drain only that setup work before taking the intentional test lock.
        try #require(archive.flush())
        var db: OpaquePointer?
        try #require(sqlite3_open_v2(file.path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
        defer { sqlite3_close(db) }
        try #require(sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK)
        func record(_ offset: Double, _ bytes: Int64) {
            archive.record(.init(date: start.addingTimeInterval(offset), interval: 1, processes: []),
                           deltas: [app: .init(received: bytes)])
        }
        record(1, 123)
        var paused = false
        var resumes = 0
        func pause() {
            paused = true
            archive.gap()
        }
        func resume() {
            paused = false
            resumes += 1
        }
        let failed = await prepareFlowTermination(archive: archive, archiveTimeout: .milliseconds(200),
                                                  statuses: { [.stopped] }, suspend: pause, resume: resume)
        #expect(failed == .archivePending && !paused && resumes == 1)
        #expect(archive.hasPendingWrites)
        #expect(!archive.flush())
        record(2, 77)
        let reader = try HistoryStore(url: file, readOnly: true)
        let before = try reader.report(range, now: .now)
        #expect(before.apps.isEmpty)

        // Release only after the new exit request has stopped sampling and
        // observed the outstanding write. The main actor must remain available.
        var unlocked = false
        let clock = ContinuousClock.now
        let result = await prepareFlowTermination(archive: archive, statuses: {
            if paused && !unlocked && clock.duration(to: .now) >= .milliseconds(200) {
                unlocked = sqlite3_exec(db, "ROLLBACK", nil, nil, nil) == SQLITE_OK
            }
            return [.stopped]
        }, suspend: pause, resume: resume)
        #expect(result == .confirmed && unlocked && paused && resumes == 1)
        #expect(!archive.hasPendingWrites)
        let after = try reader.report(range, now: .now)
        #expect(after.apps.first?.amount.received == 200 && after.covered == 2)

        let repeated = await prepareFlowTermination(archive: archive, statuses: { [.stopped] },
                                                    suspend: pause, resume: resume)
        #expect(repeated == .confirmed && archive.flush())
        let final = try reader.report(range, now: .now)
        #expect(final.apps.first?.amount.received == 200 && final.covered == 2)
    }
}
