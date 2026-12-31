import Foundation
import Observation

struct FlowRelease: Decodable {
    private struct Asset: Decodable {
        let name: String
        let state: String
    }

    static let latestURL = URL(string: "https://api.github.com/repos/therealacaii/Flow/releases/latest")!
    private static let releasesURL = URL(string: "https://github.com/therealacaii/Flow/releases")!

    private let tagName: String
    private let draft: Bool
    private let prerelease: Bool
    private let assets: [Asset]

    struct Update: Equatable {
        let version: String
        let downloadURL: URL
        let releaseURL: URL
    }

    enum Architecture: Sendable {
        case arm64, x86_64

        #if arch(x86_64)
        static let current = Self.x86_64
        #else
        static let current = Self.arm64
        #endif
    }

    func update(after installedVersion: String, architecture: Architecture = .current) -> Update? {
        guard !draft, !prerelease, tagName.hasPrefix("v") else { return nil }
        let version = String(tagName.dropFirst())
        guard let latest = Self.versionComponents(version),
              let installed = Self.versionComponents(installedVersion),
              installed.lexicographicallyPrecedes(latest) else { return nil }
        // The original, unsuffixed image has always been Apple Silicon only.
        // Never offer it as a fallback on an Intel Mac.
        let suffix = architecture == .x86_64 ? "-x86_64" : ""
        let diskImage = "Flow-\(version)\(suffix).dmg"
        guard assets.contains(where: { $0.name == diskImage && $0.state == "uploaded" }) else { return nil }
        return Update(version: version,
                      downloadURL: Self.releasesURL.appending(path: "download").appending(path: tagName).appending(path: diskImage),
                      releaseURL: Self.releasesURL.appending(path: "tag").appending(path: tagName))
    }

    private static func versionComponents(_ version: String) -> [Int]? {
        let parts = version.split(separator: ".", omittingEmptySubsequences: false)
        let numbers = parts.compactMap { part -> Int? in
            guard part.utf8.allSatisfy({ (48...57).contains($0) }),
                  part.count == 1 || part.first != "0" else { return nil }
            return Int(part)
        }
        return parts.count == 3 && numbers.count == 3 ? numbers : nil
    }
}

struct FlowUpdateSchedule {
    private var failures = 0

    mutating func nextDelay(success: Bool) -> Duration {
        if success {
            failures = 0
            return .seconds(12 * 3600)
        }
        let minutes = [30, 60, 120, 240, 480, 720]
        let delay = minutes[failures]
        failures = min(failures + 1, minutes.count - 1)
        return .seconds(delay * 60)
    }
}

@MainActor
@Observable
final class FlowUpdates {
    enum Result {
        case unchecked, checked, failed
    }

    typealias Load = @Sendable (URLRequest) async throws -> (Data, Int)
    @ObservationIgnored private let savePreference: (Bool) -> Void
    @ObservationIgnored private let load: Load
    @ObservationIgnored private var schedule = FlowUpdateSchedule()
    @ObservationIgnored private var periodicCheck: Task<Void, Never>?
    @ObservationIgnored private var request: Task<Void, Never>?
    @ObservationIgnored private var automatedRequest = false
    @ObservationIgnored private var started = false
    let installedVersion: String?
    private(set) var result: Result = .unchecked
    private(set) var update: FlowRelease.Update?
    private(set) var isChecking = false
    var checksAutomatically: Bool {
        didSet {
            guard oldValue != checksAutomatically else { return }
            savePreference(checksAutomatically)
            if started { start() }
        }
    }

    convenience init(defaults: UserDefaults = .standard, bundle: Bundle = .main) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForResource = 15
        let session = URLSession(configuration: configuration)
        let key = "updates.checksAutomatically"
        self.init(installedVersion: bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
                  automatic: defaults.object(forKey: key) as? Bool ?? true,
                  savePreference: { defaults.set($0, forKey: key) },
                  load: { request in
                      let (data, response) = try await session.data(for: request)
                      return (data, (response as? HTTPURLResponse)?.statusCode ?? 0)
                  })
    }

    init(installedVersion: String?, automatic: Bool, savePreference: @escaping (Bool) -> Void,
         load: @escaping Load) {
        self.installedVersion = installedVersion
        self.checksAutomatically = automatic
        self.savePreference = savePreference
        self.load = load
    }

    func start() {
        started = true
        periodicCheck?.cancel()
        periodicCheck = nil
        guard checksAutomatically else {
            if automatedRequest { cancelRequest() }
            return
        }
        check(automatic: true)
    }

    func stop() {
        started = false
        periodicCheck?.cancel()
        periodicCheck = nil
        cancelRequest()
    }

    private func cancelRequest() {
        request?.cancel()
        request = nil
        automatedRequest = false
        isChecking = false
    }

    func check() { check(automatic: false) }

    private func check(automatic: Bool) {
        guard !isChecking, let installedVersion else { return }
        periodicCheck?.cancel()
        periodicCheck = nil
        automatedRequest = automatic
        isChecking = true
        var query = URLRequest(url: FlowRelease.latestURL)
        query.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        query.setValue("Flow", forHTTPHeaderField: "User-Agent")
        request = Task { [weak self, load, query] in
            guard !Task.isCancelled else { return }
            let response = try? await load(query)
            guard !Task.isCancelled, let self else { return }
            defer {
                isChecking = false
                request = nil
                automatedRequest = false
                scheduleNext()
            }
            let decoder = JSONDecoder()
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            guard let (data, status) = response, status == 200, data.count <= 2 * 1024 * 1024,
                  let release = try? decoder.decode(FlowRelease.self, from: data) else {
                if response?.1 == 404 { update = nil }
                result = .failed
                return
            }
            update = release.update(after: installedVersion)
            result = .checked
        }
    }

    private func scheduleNext() {
        guard started, checksAutomatically else { return }
        let delay = schedule.nextDelay(success: result == .checked)
        periodicCheck = Task { [weak self] in
            do { try await Task.sleep(for: delay) }
            catch { return }
            guard !Task.isCancelled, let self, started, checksAutomatically else { return }
            periodicCheck = nil
            check(automatic: true)
        }
    }
}
