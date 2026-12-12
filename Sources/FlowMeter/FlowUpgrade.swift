import FlowVPNIPC
import Foundation

/// Flow 2.6 changed its bundle identifier. Later releases share the current
/// preferences domain and support directory, so they need no version-by-version copy.
enum FlowUpgrade {
    static let legacyID = "local.potok.FlowMeter"

    // Keep an independent receipt beside each store. Removing the current
    // data file must not bring back obsolete subscriptions or automatic probes.
    static func imported(_ file: URL) -> Bool {
        FileManager.default.fileExists(atPath: file.appendingPathExtension("migrated").path)
    }

    static func markImported(_ file: URL) {
        guard !imported(file) else { return }
        try? Data().write(to: file.appendingPathExtension("migrated"), options: .withoutOverwriting)
    }

    static var legacySupport: URL? {
        guard Bundle.main.bundleIdentifier == FlowVPNIPC.appID else { return nil }
        return URL.applicationSupportDirectory.appending(path: legacyID)
    }

    static func restorePreferences() {
        guard Bundle.main.bundleIdentifier == FlowVPNIPC.appID else { return }
        let defaults = UserDefaults.standard
        guard !defaults.bool(forKey: migrationKey),
              let legacy = defaults.persistentDomain(forName: legacyID) else { return }
        restorePreferences(from: legacy, into: defaults)
    }

    private static let migrationKey = "upgrade.importedPotokPreferences"

    static func restorePreferences(from legacy: [String: Any], into defaults: UserDefaults) {
        guard !defaults.bool(forKey: migrationKey) else { return }
        // Only Flow-owned settings. Never import arbitrary framework or launch defaults.
        let keys = [
            "appearance.theme", "appearance.panelTransparency", "appearance.animatesPanel",
            FlowLanguage.defaultsKey, "welcome.shown", "NSWindow Frame PotokWorkspace",
            "NSStatusItem Preferred Position FlowMeter"
        ]
        for key in keys where defaults.object(forKey: key) == nil {
            if let value = legacy[key] { defaults.set(value, forKey: key) }
        }
        defaults.set(true, forKey: migrationKey)
    }
}
