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
        if FlowQuitPrompt.canProceed(vpnTitle: nil, limits: model.quitStopStatus, confirm: { _ in false }) {
            model.prepareToQuit()
        }
        #expect(model.state == .active)
        if FlowQuitPrompt.canProceed(vpnTitle: nil, limits: model.quitStopStatus, confirm: { _ in true }) {
            model.prepareToQuit()
        }
        #expect(model.state == .stopping)
        model.prepareToQuit()
        try await wait { FileManager.default.fileExists(atPath: state.path + "-acknowledged") }
        #expect(model.state == .stopping && model.quitStopStatus == .stopping)
        try Data().write(to: gate)
        try await wait { model.state == .off }
        #expect(model.quitStopStatus == .stopped && !model.canStart)
        try FileManager.default.removeItem(at: root)
    }

    @Test(arguments: [false, true])
    func quitRefusesUnacknowledgedStopAndCanBeRetriedAfterRestart(reportsStopError: Bool) async throws {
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
            if \#(reportsStopError ? "true" : "false"); then
                printf '%s\n' '{"event":"status","state":"stopError","message":"Fixture stop failed"}'
            fi
        fi
        """#)
        let model = RulesModel(directory: root, backend: fake)
        model.start()
        try await wait { model.state == .active }
        model.prepareToQuit()
        try await wait { model.quitStopStatus == .unconfirmed }
        #expect(model.state == .failed)
        #expect(model.ruleStatus(for: "fixture-rule") == tr("Отключение модуля не подтверждено"))
        model.quitWasCancelled()
        #expect(model.canStart)

        model.start()
        try await wait { model.state == .active }
        model.prepareToQuit()
        try await wait { model.quitStopStatus == .stopped }
        #expect(model.state == .off)
        #expect(model.ruleStatus(for: "fixture-rule") == tr("Модуль выключен"))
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

    @Test func expiredRuleNeedsExplicitRenewalBeforeSavingEdits() throws {
        let root = try folder()
        defer { try? FileManager.default.removeItem(at: root) }
        var saved = try makeRule(at: root)
        saved.appPath = URL(fileURLWithPath: saved.appPath).resolvingSymlinksInPath().standardizedFileURL.path
        let deadline = Date(timeIntervalSince1970: 1_700_000_000)
        saved.expiresAt = deadline.timeIntervalSince1970
        let file = root.appendingPathComponent("rules.json")
        let original = try JSONEncoder().encode([saved])
        try original.write(to: file)
        let model = RulesModel(directory: root, backend: nil)
        var draft = try #require(model.rules.first)
        #expect(!model.rulesAreReadOnly)
        #expect(!draft.expired(at: deadline.addingTimeInterval(-1)))
        #expect(draft.expired(at: deadline))
        draft.downBps = 2_000
        #expect(!model.save(draft))
        #expect(model.problem != nil)
        #expect(model.rules == [saved])
        #expect(try Data(contentsOf: file) == original)

        draft.expiresAt = Date().addingTimeInterval(900).timeIntervalSince1970
        try #require(model.save(draft))
        #expect(RulesModel(directory: root, backend: nil).rules == [draft])
        draft.expiresAt = nil
        #expect(model.save(draft))
        #expect(model.rules.first?.expiresAt == nil)
    }

    @Test func deferredMarkerStaysExpiredWhenAnOlderClientDropsTheNewKey() throws {
        let root = try folder()
        defer { try? FileManager.default.removeItem(at: root) }
        var rule = try makeRule(at: root)
        rule.deferUntilActivation()
        let model = RulesModel(directory: root, backend: nil)
        try #require(model.save(rule))
        let file = root.appendingPathComponent("rules.json")
        let data = try Data(contentsOf: file)
        var rows = try #require(JSONSerialization.jsonObject(with: data) as? [[String: Any]])
        #expect(rows[0]["pendingDurationSeconds"] as? Int == 900)
        #expect(rows[0]["expiresAt"] as? Double == 0)
        // 2.7.1 preserves the absolute deadline when saving another rule.
        rows[0].removeValue(forKey: "pendingDurationSeconds")
        try JSONSerialization.data(withJSONObject: rows).write(to: file)
        let older = RulesModel(directory: root, backend: nil)
        let expired = try #require(older.rules.first)
        #expect(!expired.awaitsActivation && expired.expired(at: .now))
        #expect(expired.activated(at: .now) == expired)
        #expect(!older.save(expired))

        let invalidMarkers: [(Int, Double?)] = [(900, nil), (900, 2_000_000_000), (901, 0)]
        for (duration, expiry) in invalidMarkers {
            rule.pendingDurationSeconds = duration
            rule.expiresAt = expiry
            let invalid = try JSONEncoder().encode([rule])
            try invalid.write(to: file)
            let reopened = RulesModel(directory: root, backend: nil)
            #expect(reopened.rulesAreReadOnly && !reopened.canStart && reopened.rules.isEmpty)
            #expect(try Data(contentsOf: file) == invalid)
        }
    }

    @Test func activationPreservesAbsoluteDeadlinesAndDoesNotRestartAfterClockRollback() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        var rule = AppRule(appPath: "/Fixture.app", name: "Fixture", block: true)
        #expect(rule.activated(at: start) == rule)
        rule.expiresAt = start.timeIntervalSince1970 + 30
        #expect(rule.activated(at: start) == rule)
        rule.deferUntilActivation()
        let fixed = rule.activated(at: start)
        #expect(fixed.expiresAt == 1_800_000_900)
        #expect(!fixed.expired(at: start.addingTimeInterval(899)))
        #expect(fixed.expired(at: start.addingTimeInterval(900)))
        #expect(fixed.activated(at: start.addingTimeInterval(901)) == fixed)
        #expect(fixed.activated(at: start.addingTimeInterval(-60)) == fixed)
    }

    @Test func deferredRuleStartsOnlyOnceAfterActiveAndSurvivesRestart() async throws {
        let root = try folder()
        let gate = root.appendingPathComponent("budget.sqlite3-continue")
        defer { try? FileManager.default.removeItem(at: root) }
        var rule = try makeRule(at: root)
        rule.deferUntilActivation()
        try #require(RulesModel(directory: root, backend: nil).save(rule))
        let file = root.appendingPathComponent("rules.json")
        let pending = try Data(contentsOf: file)
        let fake = try backend(at: root, script: #"""
        printf '%s\n' '{"event":"status","state":"ready"}'
        IFS= read -r rules
        IFS= read -r start
        printf '%s\n' "$rules" > "$5-initial"
        printf '%s\n' '{"event":"status","state":"starting","message":"Waiting"}'
        until [ -e "$5-continue" ]; do [ -e "$5-initial" ] || exit 1; sleep 0.02; done
        printf '%s\n' '{"event":"status","state":"active"}' '{"event":"rulesSubmitted","revision":1}'
        IFS= read -r update
        printf '%s\n' "$update" > "$5-applied"
        printf '%s\n' '{"event":"status","state":"active"}' '{"event":"flow","revision":1,"id":"fixture-rule"}'
        printf '%s\n' '{"event":"rulesSubmitted","revision":2}'
        IFS= read -r stop
        printf '%s\n' '{"event":"status","state":"stopped"}'
        """#)
        let model = RulesModel(directory: root, backend: fake)
        let draft = try #require(model.rules.first)
        try #require(draft.awaitsActivation)
        model.start()
        defer { try? Data().write(to: gate); model.stop() }
        try await wait { model.message == "Waiting" }
        #expect(!model.canDeferRule && !model.save(draft))
        #expect(try Data(contentsOf: file) == pending)
        struct Command: Decodable { let revision: Int; let rules: [AppRule] }
        func command(_ suffix: String) throws -> Command {
            let data = try Data(contentsOf: root.appendingPathComponent("budget.sqlite3-" + suffix))
            return try JSONDecoder().decode(Command.self, from: data)
        }
        let first = try command("initial")
        #expect(first.revision == 1 && first.rules.isEmpty)
        let earliest = Date().timeIntervalSince1970 + 900
        try Data().write(to: gate)
        try await wait { model.state == .active && model.rulesSubmitted }
        let applied = try command("applied")
        let fixed = try #require(model.rules.first)
        let end = try #require(fixed.expiresAt)
        #expect(earliest <= end && end <= Date().timeIntervalSince1970 + 900)
        #expect(!fixed.awaitsActivation && model.observed.isEmpty)
        #expect(applied.revision == 2 && applied.rules == [fixed])
        let committed = try Data(contentsOf: file)
        #expect(try JSONDecoder().decode([AppRule].self, from: committed) == [fixed])
        model.stop()
        try await wait { model.state == .off }
        #expect(!model.save(draft, replacing: draft))
        #expect(try Data(contentsOf: file) == committed)

        let restart = try backend(at: root, script: #"""
        printf '%s\n' '{"event":"status","state":"ready"}'
        IFS= read -r rules
        IFS= read -r start
        printf '%s\n' "$rules" > "$5-restarted"
        printf '%s\n' '{"event":"status","state":"active"}' '{"event":"rulesSubmitted","revision":1}'
        IFS= read -r stop
        printf '%s\n' '{"event":"status","state":"stopped"}'
        """#)
        let reopened = RulesModel(directory: root, backend: restart)
        reopened.start()
        defer { reopened.stop() }
        try await wait { reopened.rulesSubmitted }
        #expect(try command("restarted").rules == [fixed])
        #expect(reopened.rules == [fixed])
        #expect(try Data(contentsOf: file) == committed)
        reopened.stop()
        try await wait { reopened.state == .off }
        var edited = fixed
        edited.downBps = 3_000
        try #require(reopened.save(edited, replacing: fixed))
        #expect(reopened.rules.first?.expiresAt == end)
        edited.deferUntilActivation()
        try #require(reopened.save(edited, replacing: reopened.rules.first))
        #expect(reopened.rules.first?.awaitsActivation == true)
    }

    @Test(arguments: ["denied", "conflict", "lock"])
    func failedActivationNeverSendsOrOverwritesPendingRule(_ failure: String) async throws {
        let root = try folder()
        defer { try? FileManager.default.removeItem(at: root) }
        var rule = try makeRule(at: root)
        rule.deferUntilActivation()
        let file = root.appendingPathComponent("rules.json")
        let pending = try JSONEncoder().encode([rule])
        try pending.write(to: file)
        let fake = try backend(at: root, script: #"""
        printf '%s\n' '{"event":"status","state":"ready"}'
        IFS= read -r rules
        IFS= read -r start
        printf '%s\n' "$rules" > "$5-initial"
        printf '%s\n' '{"event":"status","state":"starting","message":"Waiting"}'
        until [ -e "$5-continue" ]; do [ -e "$5-initial" ] || exit 1; sleep 0.02; done
        printf '%s\n' '{"event":"status","state":"\#(failure == "denied" ? "error" : "active")","message":"Fixture"}'
        cat > "$5-after"
        printf '%s\n' '{"event":"status","state":"stopped"}'
        """#)
        let gate = root.appendingPathComponent("budget.sqlite3-continue")
        let model = RulesModel(directory: root, backend: fake)
        model.start()
        defer { try? Data().write(to: gate); model.stop() }
        try await wait { model.message == "Waiting" }
        let external = Data("[]".utf8)
        if failure == "conflict" {
            try external.write(to: file, options: .atomic)
        } else if failure == "lock" {
            try FileManager.default.createDirectory(at: file.appendingPathExtension("lock"), withIntermediateDirectories: false)
        }
        try Data().write(to: gate)
        try await wait { model.state == .failed && model.canStart }
        #expect(!model.rulesSubmitted && model.rules.first?.awaitsActivation == true)
        #expect(try Data(contentsOf: file) == (failure == "conflict" ? external : pending))
        let initial = try Data(contentsOf: root.appendingPathComponent("budget.sqlite3-initial"))
        let command = try #require(JSONSerialization.jsonObject(with: initial) as? [String: Any])
        #expect((command["rules"] as? [Any])?.isEmpty == true)
        #expect(try Data(contentsOf: root.appendingPathComponent("budget.sqlite3-after")).isEmpty)
        if failure != "denied" { #expect(model.problem != nil) }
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
