import Combine
import Foundation
import Network
import SystemConfiguration

struct RouteTarget: Codable, Identifiable {
    var id: String { probeService.targetID(for: domain) }
    var domain: String
    var service: RouteService? = nil
    var probeService: RouteService { service ?? .https }
    var expectation: RouteExpectation = .any
    var latest: RouteReport?
    var previous: RouteReport?
    var baseline: RouteReport?

    var comparison: RouteReport? { baseline ?? previous }

    mutating func record(_ completed: RouteReport) {
        previous = latest
        latest = completed
    }
}

private struct RouteConfiguration: Codable {
    var targets: [RouteTarget] = []
    var automatic = false
    var preferredService: RouteService?
    var skippedEntries = false

    enum CodingKeys: String, CodingKey { case targets, automatic, preferredService }

    init(targets: [RouteTarget], automatic: Bool, preferredService: RouteService) {
        self.targets = targets
        self.automatic = automatic
        self.preferredService = preferredService
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        automatic = try values.decodeIfPresent(Bool.self, forKey: .automatic) ?? false
        do {
            preferredService = try values.decodeIfPresent(RouteService.self, forKey: .preferredService)
        } catch { skippedEntries = true }
        var entries = try values.nestedUnkeyedContainer(forKey: .targets)
        var ids = Set<String>()
        while !entries.isAtEnd {
            let item = try entries.superDecoder()
            guard let target = try? RouteTarget(from: item), RouteProbe.domain(target.domain) == target.domain,
                  ids.insert(target.id).inserted else {
                skippedEntries = true
                continue
            }
            targets.append(target)
        }
    }
}

@MainActor
final class RouteModel: ObservableObject {
    @Published private(set) var targets: [RouteTarget] = []
    @Published private(set) var temporaryTarget: RouteTarget?
    @Published private(set) var automatic = false
    @Published private(set) var preferredService: RouteService = .https
    @Published private(set) var busy = Set<String>()
    @Published var message: String?

    private var file: RulesJSONFile
    private let probe: @Sendable (String, RouteService) async -> RouteReport
    private var automaticJobs = Set<String>()
    private var jobs: [String: Task<Void, Never>] = [:]
    private var queued: [String] = []
    private var recheck = Set<String>()
    private var changeTask: Task<Void, Never>?
    private var watcher: RouteChangeWatcher?
    private var networkChangeHandler: (@MainActor (Bool) -> Void)?

    // Sharing the passive watcher does not opt anyone into domain checks.
    func observeNetworkChanges(_ handler: @escaping @MainActor (Bool) -> Void) {
        networkChangeHandler = handler
        watchChanges()
    }

    var visibleTargets: [RouteTarget] {
        // Saved lists have always been written in insertion order.
        let newestFirst = Array(targets.reversed())
        guard let temporaryTarget else { return newestFirst }
        return [temporaryTarget] + newestFirst
    }

    init(file: URL? = nil, legacyFile: URL? = nil, probe: @escaping @Sendable (String, RouteService) async -> RouteReport = {
        await RouteProbe.run($0, service: $1)
    }) {
        self.probe = probe
        let url = file ?? URL.applicationSupportDirectory.appending(path: "io.github.therealacaii.Flow/routes.json")
        self.file = RulesJSONFile(url)
        do {
            let config: RouteConfiguration
            if let current = try self.file.read(RouteConfiguration.self) {
                config = current
            } else if let legacyFile, !FlowUpgrade.imported(url) {
                var previous = RulesJSONFile(legacyFile)
                guard let legacy = try previous.read(RouteConfiguration.self) else { return }
                if !legacy.skippedEntries { try self.file.write(legacy) }
                config = legacy
            } else {
                return
            }
            targets = config.targets
            preferredService = config.preferredService ?? .https
            if config.skippedEntries {
                self.file.preserveOriginal()
                message = tr("Часть проверок не прочитана. Исходный файл сохранён.")
            } else {
                if legacyFile != nil { FlowUpgrade.markImported(url) }
                automatic = config.automatic
                if automatic { watchChanges() }
            }
        } catch {
            self.file.preserveOriginal()
            message = tr("Не удалось прочитать список доменов. Исходный файл сохранён.")
        }
    }

    @discardableResult
    func add(_ input: String, service: RouteService = .https, expectation: RouteExpectation = .any) -> String? {
        guard let domain = RouteProbe.domain(input) else {
            message = tr("Введите доменное имя, например example.org, без пути и номера порта.")
            return nil
        }
        let id = service.targetID(for: domain)
        if index(of: id) != nil {
            message = tr("Этот домен и служба уже в списке.")
            return id
        }
        let temporary = temporaryTarget.flatMap { $0.id == id ? $0 : nil }
        var target = temporary ?? RouteTarget(domain: domain, service: service)
        target.expectation = expectation
        var next = configuration
        next.targets.append(target)
        guard persist(next) else { return nil }
        targets = next.targets
        if temporaryTarget?.id == id { temporaryTarget = nil }
        return id
    }

    func checkDomain(_ input: String) -> String? {
        guard let domain = RouteProbe.domain(input) else { return nil }
        if index(of: domain) == nil && temporaryTarget?.id != domain {
            if let previous = temporaryTarget { cancelCheck(previous.id) }
            temporaryTarget = RouteTarget(domain: domain)
        }
        check([domain])
        return domain
    }

    @discardableResult
    func addAndCheck(_ input: String, service: RouteService) -> String? {
        let id: String
        if let domain = RouteProbe.domain(input), index(of: service.targetID(for: domain)) != nil {
            id = service.targetID(for: domain)
        } else {
            guard let added = add(input, service: service) else { return nil }
            id = added
        }
        check([id])
        return id
    }

    func setPreferredService(_ service: RouteService) {
        guard preferredService != service else { return }
        var next = configuration
        next.preferredService = service
        if persist(next) { preferredService = service }
    }

    func setExpectation(_ value: RouteExpectation, for id: String) {
        guard let index = index(of: id) else { return }
        var next = configuration
        next.targets[index].expectation = value
        if persist(next) { targets = next.targets }
    }

    func setAutomatic(_ enabled: Bool) {
        guard automatic != enabled else { return }
        var next = configuration
        next.automatic = enabled
        guard persist(next) else { return }
        automatic = enabled
        if enabled {
            watchChanges()
        } else {
            if networkChangeHandler == nil {
                watcher?.stop()
                watcher = nil
            }
            changeTask?.cancel()
            changeTask = nil
            recheck.removeAll()
            queued.removeAll { automaticJobs.contains($0) }
            for id in automaticJobs {
                jobs.removeValue(forKey: id)?.cancel()
                busy.remove(id)
            }
            automaticJobs.removeAll()
            startQueued()
        }
    }

    func saveBaseline(for id: String) {
        guard let index = index(of: id), let latest = targets[index].latest else { return }
        var next = configuration
        next.targets[index].baseline = latest
        if persist(next) { targets = next.targets }
    }

    func remove(_ id: String) {
        guard let index = index(of: id) else { return }
        var next = configuration
        next.targets.remove(at: index)
        guard persist(next) else { return }
        cancelCheck(id)
        targets = next.targets
        startQueued()
    }

    private func cancelCheck(_ id: String) {
        jobs.removeValue(forKey: id)?.cancel()
        busy.remove(id)
        automaticJobs.remove(id)
        queued.removeAll { $0 == id }
        recheck.remove(id)
    }

    func check(_ ids: [String]) {
        automaticJobs.subtract(ids)
        enqueue(ids, automatic: false)
    }

    private func enqueue(_ ids: [String], automatic: Bool) {
        for id in ids where !busy.contains(id) && (index(of: id) != nil || (!automatic && temporaryTarget?.id == id)) {
            if automatic { automaticJobs.insert(id) }
            busy.insert(id)
            queued.append(id)
        }
        startQueued()
    }

    private func startQueued() {
        while jobs.count < 2 && !queued.isEmpty {
            let id = queued.removeFirst()
            guard let target = targets.first(where: { $0.id == id }) ?? temporaryTarget,
                  target.id == id else {
                busy.remove(id)
                automaticJobs.remove(id)
                continue
            }
            let domain = target.domain
            let service = target.probeService
            jobs[id] = Task { [weak self, probe] in
                let result = await probe(domain, service)
                guard !Task.isCancelled, let self else { return }
                if let index = self.index(of: id) {
                    self.targets[index].record(result)
                    _ = self.persist(self.configuration)
                } else if self.temporaryTarget?.id == id {
                    self.temporaryTarget?.record(result)
                }
                self.jobs[id] = nil
                self.busy.remove(id)
                self.automaticJobs.remove(id)
                if self.recheck.remove(id) != nil { self.enqueue([id], automatic: true) }
                self.startQueued()
            }
        }
    }

    private func index(of id: String) -> Int? { targets.firstIndex { $0.id == id } }

    private func watchChanges() {
        guard watcher == nil else { return }
        watcher = RouteChangeWatcher { [weak self] uplinkChanged in
            Task { @MainActor in
                guard let self else { return }
                self.networkChangeHandler?(uplinkChanged)
                guard self.automatic else { return }
                self.changeTask?.cancel()
                self.changeTask = Task {
                    do { try await Task.sleep(for: .seconds(2)) } catch { return }
                    self.recheck.formUnion(self.jobs.keys.filter { self.index(of: $0) != nil })
                    self.enqueue(self.targets.map(\.id), automatic: true)
                }
            }
        }
    }

    private var configuration: RouteConfiguration {
        RouteConfiguration(targets: targets, automatic: automatic, preferredService: preferredService)
    }

    private func persist(_ value: RouteConfiguration) -> Bool {
        guard !file.unreadable else {
            message = tr("Список на диске не читается. Изменения доступны только в текущем сеансе.")
            return true
        }
        do {
            try file.write(value)
            message = nil
            return true
        } catch {
            message = (error as? RulesFileError)?.message ?? tr("Не удалось сохранить данные маршрутов на диске.")
            return false
        }
    }
}

final class RouteChangeWatcher: @unchecked Sendable {
    private let queue = DispatchQueue(label: "FlowMeter.route.changes", qos: .utility)
    // Watch the underlying path independently of utun. Dynamic Store below
    // still invalidates measurements when the VPN itself or its DNS changes.
    private let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.loopback, .other])
    private var store: SCDynamicStore?
    private var previousPath: NWPath?
    private final class ChangeHandler {
        let changed: @Sendable (Bool) -> Void
        init(_ changed: @escaping @Sendable (Bool) -> Void) { self.changed = changed }
    }

    static func affectsUplink(_ keys: [String]) -> Bool {
        keys.contains { key in
            let parts = key.split(separator: "/")
            guard parts.count == 5, parts[0] == "State:", parts[1] == "Network",
                  parts[2] == "Interface", ["Link", "IPv4", "IPv6"].contains(parts[4]) else { return false }
            return !parts[3].hasPrefix("utun") && !parts[3].hasPrefix("lo")
        }
    }

    init(changed: @escaping @Sendable (Bool) -> Void) {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            defer { previousPath = path }
            if let previousPath, previousPath != path { changed(true) }
        }
        monitor.start(queue: queue)
        // Proxy, split-DNS and VPN configuration can change without a new default path.
        let handler = ChangeHandler(changed)
        var context = SCDynamicStoreContext(
            version: 0, info: Unmanaged.passUnretained(handler).toOpaque(),
            retain: { pointer in
                _ = Unmanaged<ChangeHandler>.fromOpaque(pointer).retain()
                return pointer
            },
            release: { pointer in
                Unmanaged<ChangeHandler>.fromOpaque(pointer).release()
            }, copyDescription: nil
        )
        store = withExtendedLifetime(handler) {
            SCDynamicStoreCreate(nil, "Поток · маршруты" as CFString, { _, keys, raw in
                guard let raw else { return }
                let physical = (keys as? [String]).map(RouteChangeWatcher.affectsUplink) ?? true
                Unmanaged<ChangeHandler>.fromOpaque(raw).takeUnretainedValue().changed(physical)
            }, &context)
        }
        if let store {
            let patterns = ["State:/Network/Global/(IPv4|IPv6|DNS|Proxies)",
                            "State:/Network/Interface/(en|bridge|pdp_ip)[0-9]+/(Link|IPv4|IPv6)",
                            "State:/Network/Service/[^/]+/(IPv4|IPv6|DNS|Proxies|VPN|PPP|IPSec)"]
            SCDynamicStoreSetNotificationKeys(store, nil, patterns as CFArray)
            SCDynamicStoreSetDispatchQueue(store, queue)
        }
    }

    func stop() {
        monitor.cancel()
        if let store { SCDynamicStoreSetDispatchQueue(store, nil) }
    }
}
