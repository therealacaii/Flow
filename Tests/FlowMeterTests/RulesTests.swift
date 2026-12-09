import Foundation
import Testing
@testable import FlowMeter

@MainActor
struct RulesTests {
    private func folder() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("PotokRuleTest-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func makeRule(at root: URL) throws -> AppRule {
        let app = root.appendingPathComponent("Fixture.app")
        let inside = app.appendingPathComponent("Contents")
        try FileManager.default.createDirectory(at: inside.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        let info = ["CFBundleIdentifier": "io.github.therealacaii.Flow.test-fixture", "CFBundleExecutable": "Fixture", "CFBundlePackageType": "APPL"]
        try PropertyListEncoder().encode(info).write(to: inside.appendingPathComponent("Info.plist"))
        try Data().write(to: inside.appendingPathComponent("MacOS/Fixture"))
        return AppRule(id: "fixture-rule", appPath: app.path, name: "Fixture", downBps: 1_000, quotaBytes: 2_000)
    }

    private func backend(at root: URL, script: String) throws -> URL {
        let url = root.appendingPathComponent("FakeBackend")
        let bin = url.appendingPathComponent("runtime/bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        let executable = bin.appendingPathComponent("python3")
        try Data(("#!/bin/sh\nset -eu\n" + script).utf8).write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        return url
    }

    private func wait(until done: () -> Bool) async throws {
        for _ in 0..<250 {
            if done() { return }
            try await Task.sleep(for: .milliseconds(20))
        }
        throw RulesFileError(message: "Тестовый модуль не ответил.")
    }

    @Test func corruptAndExternallyChangedFilesKeepOriginalContents() throws {
        let root = try folder()
        let rule = try makeRule(at: root)
        let file = root.appendingPathComponent("rules.json")
        let offline = root.appendingPathComponent("offline.json")
        let broken = Data("[broken".utf8)
        try broken.write(to: file)
        try broken.write(to: offline)
        let model = RulesModel(directory: root, backend: nil)
        #expect(!model.save(rule))
        #expect(try Data(contentsOf: file) == broken)
        #expect(model.offline.problem != nil)
        var guarded = RulesJSONFile(offline)
        #expect(throws: (any Error).self) { try guarded.read([OfflineSession].self) }
        #expect(throws: RulesFileError.self) { try guarded.write([OfflineSession]()) }
        #expect(try Data(contentsOf: offline) == broken)

        let other = try folder()
        let separate = RulesModel(directory: other, backend: nil)
        #expect(separate.save(rule))
        try broken.write(to: other.appendingPathComponent("rules.json"))
        #expect(!separate.save(rule))
        #expect(try Data(contentsOf: other.appendingPathComponent("rules.json")) == broken)
    }

    @Test func quitWaitsForRedirectorAcknowledgementAndBackendExit() async throws {
        let root = try folder()
        let state = root.appendingPathComponent("budget.sqlite3")
        let gate = URL(fileURLWithPath: state.path + "-exit")
        defer { try? Data().write(to: gate) }
        let fake = try backend(at: root, script: #"""
        printf '%s\n' '{"event":"status","state":"ready"}'
        IFS= read -r rules
        IFS= read -r start
        printf '%s\n' '{"event":"status","state":"active"}'
        IFS= read -r stop
        printf '%s\n' '{"event":"status","state":"stopped"}'
        touch "$5-acknowledged"
        until [ -e "$5-exit" ]; do sleep 0.02; done
        """#)
        let model = RulesModel(directory: root, backend: fake)
        model.start()
        try await wait { model.state == .active }
        model.prepareToQuit()
        model.prepareToQuit()
        try await wait { FileManager.default.fileExists(atPath: state.path + "-acknowledged") }
        #expect(model.state == .stopping && model.quitStopStatus == .stopping)
        try Data().write(to: gate)
        try await wait { model.state == .off }
        #expect(model.quitStopStatus == .stopped && !model.canStart)
        try FileManager.default.removeItem(at: root)
    }

    @Test func quitRefusesUnacknowledgedStopAndCanBeRetriedAfterRestart() async throws {
        let root = try folder()
        defer { try? FileManager.default.removeItem(at: root) }
        let fake = try backend(at: root, script: #"""
        printf '%s\n' '{"event":"status","state":"ready"}'
        IFS= read -r rules
        IFS= read -r start
        printf '%s\n' '{"event":"status","state":"active"}'
        IFS= read -r stop
        if [ -e "$5-retry" ]; then
            printf '%s\n' '{"event":"status","state":"stopped"}'
        else
            touch "$5-retry"
        fi
        """#)
        let model = RulesModel(directory: root, backend: fake)
        model.start()
        try await wait { model.state == .active }
        model.prepareToQuit()
        try await wait { model.quitStopStatus == .unconfirmed }
        #expect(model.state == .failed)
        model.quitWasCancelled()
        #expect(model.canStart)

        model.start()
        try await wait { model.state == .active }
        model.prepareToQuit()
        try await wait { model.quitStopStatus == .stopped }
        #expect(model.state == .off)
    }

    @Test(arguments: [false, true])
    func partiallyInvalidRulesAreVisibleButCannotBeAppliedOrSaved(invalidFirst: Bool) throws {
        let root = try folder()
        defer { try? FileManager.default.removeItem(at: root) }
        var rule = try makeRule(at: root)
        rule.appPath = URL(fileURLWithPath: rule.appPath).resolvingSymlinksInPath().standardizedFileURL.path
        var invalid = rule
        invalid.downBps = -1
        let validJSON = try JSONSerialization.jsonObject(with: JSONEncoder().encode(rule))
        let invalidJSON = try JSONSerialization.jsonObject(with: JSONEncoder().encode(invalid))
        let records = invalidFirst ? [invalidJSON, false, validJSON, validJSON] : [validJSON, validJSON, false, invalidJSON]
        let bytes = try JSONSerialization.data(withJSONObject: records)
        let file = root.appendingPathComponent("rules.json")
        try bytes.write(to: file)
        let fake = try backend(at: root, script: #"printf '%s' attempted > "$5-wire""#)
        let model = RulesModel(directory: root, backend: fake)

        #expect(model.rules == [rule])
        #expect(model.rulesAreReadOnly && !model.canStart)
        model.start()
        #expect(model.state == .off && !model.rulesSubmitted && model.observed.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: root.appendingPathComponent("budget.sqlite3-wire").path))
        #expect(!model.save(rule))
        model.remove(rule)
        #expect(model.rules == [rule])
        #expect(try Data(contentsOf: file) == bytes)
    }

    @Test func secondCopyCannotSaveOrApplyRulesBasedOnAnOlderSnapshot() throws {
        let root = try folder()
        defer { try? FileManager.default.removeItem(at: root) }
        let rule = try makeRule(at: root)
        let first = RulesModel(directory: root, backend: nil)
        let second = RulesModel(directory: root, backend: nil)
        try #require(first.save(rule))
        let file = root.appendingPathComponent("rules.json")
        let bytes = try Data(contentsOf: file)
        var stale = rule
        stale.downBps = 3_000
        #expect(!second.save(stale))
        #expect(second.problem?.contains(tr("Файл изменился после запуска. Откройте Flow заново, чтобы загрузить изменения.")) == true)
        #expect(second.rules.isEmpty)
        second.start()
        #expect(second.state == .off && !second.rulesSubmitted)
        #expect(try Data(contentsOf: file) == bytes)

        let reopened = RulesModel(directory: root, backend: nil)
        #expect(reopened.save(stale))
        #expect(RulesModel(directory: root, backend: nil).rules.first?.downBps == 3_000)
    }

    @Test func invalidRuleCannotReplaceValidConfiguration() throws {
        let root = try folder()
        var rule = try makeRule(at: root)
        let model = RulesModel(directory: root, backend: nil)
        #expect(model.save(rule))
        let file = root.appendingPathComponent("rules.json")
        let saved = try Data(contentsOf: file)
        rule.quotaBytes = (1 << 53) + 1
        #expect(!model.save(rule))
        #expect(try Data(contentsOf: file) == saved)
        #expect(RulesModel(directory: root, backend: nil).rules.first?.quotaBytes == 2_000)
    }

    @Test func bridgeSendsCorrectProtocolAndIgnoresStaleEvents() async throws {
        let root = try folder()
        let fake = try backend(at: root, script: #"""
        printf '%s\n' '{"event":"status","state":"ready"}'
        IFS= read -r line
        printf '%s\n' "$line" > "$5-wire"
        IFS= read -r start
        printf '%s\n' "$start" >> "$5-wire"
        printf '%s\n' '{"event":"status","state":"active"}' '{"event":"rulesSubmitted","revision":0}'
        IFS= read -r update
        printf '%s\n' '{"event":"rulesSubmitted","revision":2}' '{"event":"flow","revision":2,"id":"fixture-rule"}' '{"event":"usage","revision":2,"id":"fixture-rule","used":12,"resetsAt":2000000000}' '{"event":"rulesSubmitted","revision":1}' '{"event":"usage","revision":1,"id":"fixture-rule","used":99,"resetsAt":2000000000}' '{"event":"usage","revision":2,"id":"gone","used":99,"resetsAt":2000000000}'
        IFS= read -r final
        printf '%s\n' '{"event":"ruleError","revision":3,"message":"Fixture rejection"}'
        cat >/dev/null
        """#)
        let model = RulesModel(directory: root, backend: fake)
        var rule = try makeRule(at: root)
        #expect(model.save(rule))
        model.start()
        defer { model.stop() }
        try await wait { model.state == .active }
        #expect(!model.rulesSubmitted)
        let lines = try String(contentsOf: root.appendingPathComponent("budget.sqlite3-wire"), encoding: .utf8).split(separator: "\n")
        #expect(lines.count == 2)
        let first = try #require(JSONSerialization.jsonObject(with: Data(lines[0].utf8)) as? [String: Any])
        #expect(first["op"] as? String == "rules")
        let sent = try #require((first["rules"] as? [[String: Any]])?.first)
        #expect(sent["downBps"] as? Int == 1000 && sent["quotaBytes"] as? Int == 2000)
        #expect(sent["upBps"] == nil)
        rule.upBps = 600
        #expect(model.save(rule))
        try await wait { model.rulesSubmitted && model.observed.contains(rule.id) && model.usages[rule.id]?.bytes == 12 }
        #expect(model.usages["gone"] == nil)
        rule.upBps = 750
        #expect(model.save(rule))
        try await wait { model.state == .failed }
        #expect(!model.rulesSubmitted && model.observed.isEmpty)
        #expect(model.problem == "Fixture rejection")
    }

    @Test func vanishedBackendInputCannotTerminateTheMonitor() async throws {
        let root = try folder()
        let fake = try backend(at: root, script: #"""
        exec 0<&-
        printf '%s\n' '{"event":"status","state":"ready"}'
        """#)
        let model = RulesModel(directory: root, backend: fake)
        model.start()
        try await wait { model.state == .failed }
        #expect(!model.rulesSubmitted)
    }

    @Test func extensionStartupTimesOutAfterBackendHandshake() async throws {
        let root = try folder()
        let fake = try backend(at: root, script: #"""
        printf '%s\n' '{"event":"status","state":"ready"}'
        IFS= read -r rules
        IFS= read -r start
        printf '%s\n' '{"event":"status","state":"starting"}'
        cat >/dev/null
        printf '%s\n' '{"event":"status","state":"active"}' '{"event":"rulesSubmitted","revision":1}'
        """#)
        let model = RulesModel(directory: root, backend: fake, extensionStartupDeadline: .milliseconds(300))
        model.start()
        try await wait { model.state == .failed && model.canStart }
        #expect(model.message == tr("Расширение не подключилось вовремя. Проверьте разрешения macOS и повторите."))
        #expect(!model.rulesSubmitted && model.observed.isEmpty)
    }

    @Test func submittedRulesDoNotPromiseObservedConnections() async throws {
        let root = try folder()
        let fake = try backend(at: root, script: #"""
        printf '%s\n' '{"event":"status","state":"ready"}'
        IFS= read -r rules
        IFS= read -r start
        printf '%s\n' '{"event":"status","state":"active"}' '{"event":"rulesSubmitted","revision":1}' '{"event":"flow","revision":0,"id":"fixture-rule"}'
        cat >/dev/null
        """#)
        let model = RulesModel(directory: root, backend: fake)
        #expect(model.save(try makeRule(at: root)))
        model.start()
        defer { model.stop() }
        try await wait { model.rulesSubmitted }
        #expect(model.observed.isEmpty)
    }

    @Test(arguments: [false, true])
    func quotaStorageFailureSurvivesProcessExitAndRetryRestoresUsage(_ alreadyActive: Bool) async throws {
        let root = try folder()
        defer { try? FileManager.default.removeItem(at: root) }
        let fake = try backend(at: root, script: #"""
        printf '%s\n' '{"event":"status","state":"ready"}'
        IFS= read -r rules
        IFS= read -r start
        if [ ! -e "$5-recovered" ]; then
            touch "$5-recovered"
            if [ "\#(alreadyActive ? "yes" : "no")" = yes ]; then
                printf '%s\n' '{"event":"status","state":"active"}'
            fi
            printf '%s\n' '{"event":"status","state":"error","message":"Quota storage unavailable"}' '{"event":"status","state":"stopped"}'
            exit 0
        fi
        printf '%s\n' '{"event":"status","state":"active"}' '{"event":"usage","revision":2,"id":"fixture-rule","used":120,"resetsAt":2000000000}'
        IFS= read -r stop
        printf '%s\n' '{"event":"status","state":"stopped"}'
        """#)
        let model = RulesModel(directory: root, backend: fake)
        #expect(model.save(try makeRule(at: root)))
        model.start()
        try await wait { model.state == .failed && model.canStart }
        #expect(model.message == "Quota storage unavailable")
        #expect(model.rules.first?.quotaBytes == 2_000 && model.usages.isEmpty)

        model.start()
        defer { model.stop() }
        try await wait { model.state == .active && model.usages["fixture-rule"]?.bytes == 120 }
        model.stop()
        try await wait { model.state == .off && model.canStart }
        #expect(model.rules.first?.quotaBytes == 2_000 && model.usages.isEmpty)
    }
}
