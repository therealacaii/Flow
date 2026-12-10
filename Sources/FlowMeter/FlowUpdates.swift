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

    func update(after installedVersion: String) -> Update? {
        guard !draft, !prerelease, tagName.hasPrefix("v") else { return nil }
        let version = String(tagName.dropFirst())
        guard let latest = Self.versionComponents(version),
              let installed = Self.versionComponents(installedVersion),
              installed.lexicographicallyPrecedes(latest) else { return nil }
        let diskImage = "Flow-\(version).dmg"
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

@MainActor
@Observable
final class FlowUpdates {
    enum Result {
        case unchecked, checked, failed
    }

    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let session: URLSession
    @ObservationIgnored private var periodicCheck: Task<Void, Never>?
    @ObservationIgnored private var request: Task<Void, Never>?
    let installedVersion: String?
    private(set) var result: Result = .unchecked
    private(set) var update: FlowRelease.Update?
    private(set) var isChecking = false
    var checksAutomatically: Bool {
        didSet {
            defaults.set(checksAutomatically, forKey: "updates.checksAutomatically")
            start()
        }
    }

    init(defaults: UserDefaults = .standard, bundle: Bundle = .main) {
        self.defaults = defaults
        installedVersion = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        checksAutomatically = defaults.object(forKey: "updates.checksAutomatically") as? Bool ?? true
        let configuration = URLSessionConfiguration.ephemeral
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForResource = 15
        session = URLSession(configuration: configuration)
    }

    func start() {
        periodicCheck?.cancel()
        periodicCheck = nil
        guard checksAutomatically, installedVersion != nil else { return }
        periodicCheck = Task { [weak self] in
            while !Task.isCancelled {
                self?.check()
                do { try await Task.sleep(for: .seconds(600)) }
                catch { return }
            }
        }
    }

    func stop() {
        periodicCheck?.cancel()
        request?.cancel()
    }

    func check() {
        guard !isChecking, let installedVersion else { return }
        isChecking = true
        request = Task {
            defer {
                isChecking = false
                request = nil
            }
            var query = URLRequest(url: FlowRelease.latestURL)
            query.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
            query.setValue("Flow", forHTTPHeaderField: "User-Agent")
            do {
                let (data, response) = try await session.data(for: query)
                try Task.checkCancellation()
                let status = (response as? HTTPURLResponse)?.statusCode
                guard status == 200 else {
                    if status == 404 { update = nil }
                    result = .failed
                    return
                }
                let decoder = JSONDecoder()
                decoder.keyDecodingStrategy = .convertFromSnakeCase
                update = try decoder.decode(FlowRelease.self, from: data).update(after: installedVersion)
                result = .checked
            } catch {
                if !Task.isCancelled { result = .failed }
            }
        }
    }
}
