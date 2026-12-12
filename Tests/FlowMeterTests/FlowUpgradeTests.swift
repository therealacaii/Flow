import Foundation
import Testing
@testable import FlowMeter

@MainActor
struct FlowUpgradeTests {
    @Test func importsOnlyMissingFlowPreferencesOnce() throws {
        let suite = "FlowUpgradeTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        defaults.set("light", forKey: "appearance.theme")
        defaults.set(false, forKey: "traffic.monitorsApplications")
        let legacy: [String: Any] = [
            "appearance.theme": "dark", "appearance.language": "en",
            "appearance.panelTransparency": "opaque", "appearance.animatesPanel": false,
            "welcome.shown": true, "unrelated": "ignore"
        ]
        FlowUpgrade.restorePreferences(from: legacy, into: defaults)
        let settings = AppearanceSettings(defaults: defaults)
        #expect(settings.theme == .light && settings.language == .english)
        #expect(settings.transparency == .opaque && !settings.animatesPanel)
        #expect(!settings.monitorsApplicationTraffic && settings.monitorsAdapterTraffic)
        #expect(defaults.bool(forKey: "welcome.shown"))
        #expect(defaults.object(forKey: "unrelated") == nil)
        defaults.removeObject(forKey: "appearance.animatesPanel")
        FlowUpgrade.restorePreferences(from: legacy, into: defaults)
        #expect(AppearanceSettings(defaults: defaults).animatesPanel)
    }

    @Test func migratesDiagnosticsWithoutReplacingCurrentOrRepopulatingClearedLists() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let legacy = root.appending(path: "old/routes.json")
        let current = root.appending(path: "new/routes.json")
        let oldModel = RouteModel(file: legacy)
        oldModel.setPreferredService(.imaps)
        let id = try #require(oldModel.add("mail.example.org", service: .imaps))
        let original = try Data(contentsOf: legacy)
        let upgraded = RouteModel(file: current, legacyFile: legacy)
        #expect(upgraded.preferredService == .imaps)
        #expect(upgraded.targets.map(\.id) == [id])
        #expect(try Data(contentsOf: legacy) == original)
        #expect(RouteModel(file: current).targets.map(\.id) == [id])
        upgraded.setPreferredService(.smtps)
        let reopened = RouteModel(file: current, legacyFile: legacy)
        #expect(reopened.preferredService == .smtps)
        try Data(#"{"targets":[]}"#.utf8).write(to: current)
        #expect(RouteModel(file: current, legacyFile: legacy).targets.isEmpty)
        try FileManager.default.removeItem(at: current)
        #expect(RouteModel(file: current, legacyFile: legacy).targets.isEmpty)
    }

    @Test func limitsKeepQuotaIdentityAndRemainInactiveOnRelaunch() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let rule = AppRule(id: "old-limit", appPath: "/Applications/Fixture.app", name: "Fixture",
                           downBps: 1000, upBps: 500, quotaBytes: 12000, quotaPeriod: "month",
                           afterQuotaBps: 100, expiresAt: 2_000_000_000)
        let file = root.appending(path: "rules.json")
        let data = try JSONEncoder().encode([rule])
        try data.write(to: file)
        let upgraded = RulesModel(directory: root, backend: nil)
        #expect(upgraded.rules == [rule])
        #expect(upgraded.state == .off)
        #expect(try Data(contentsOf: file) == data)
    }
}
