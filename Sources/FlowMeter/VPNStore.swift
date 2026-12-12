import CryptoKit
import Darwin
import Foundation
import Security
import os

struct VPNIssue: LocalizedError {
    let message: String
    init(_ message: StaticString) { self.message = message.description }
    var errorDescription: String? { tr(verbatim: message) }
}

enum VPNRouteField: String, Codable, CaseIterable {
    case domainSuffix, ipCIDR, processPath
}

enum VPNRouteAction: String, Codable, CaseIterable {
    case server, direct, block
}

struct VPNRouteRule: Identifiable, Codable, Hashable, Sendable {
    static let limit = 256
    static let additionalHostLimit = 32

    var id = UUID()
    var field: VPNRouteField
    var value: String
    var action: VPNRouteAction
    var serverID: String? = nil
    // Nil preserves the meaning of records saved before compound routing.
    var domainIsExact: Bool?
    var site: String?
    var appPath: String?
    var cidr: String?
    var ports: String?
    var network: RoutingNetwork?
    var disabled: Bool?
    var includeServiceDomains: Bool?
    var additionalHosts: [String]?
    var discoveredHosts: [String]?
    // This metadata is stored in the encrypted vault and is excluded from kernel route comparisons.
    var lookupPage: URL?
    var serviceDomain: String?
    var serviceRuleID: UUID?
    var createdAt: Date?

    var isEnabled: Bool { disabled != true }
    var routingDomain: String? { field == .domainSuffix ? value : site }
    var routingApp: String? { field == .processPath ? value : appPath }
    var routingCIDR: String? { field == .ipCIDR ? value : cidr }
    var domainMembers: [String] { routingDomain.map { [$0] + relatedDomains } ?? [] }

    var relatedDomains: [String] { relatedMembers.map(\.host) }

    var relatedMembers: [VPNServiceDomains.Member] {
        guard domainIsExact != true, routingCIDR == nil, let domain = routingDomain.flatMap(VPNDomainBatch.domain) else { return [] }
        let usesCatalog = includeServiceDomains ?? (isPlainDomainSuffix && action == .server)
        let known = usesCatalog ? VPNServiceDomains.automaticMembers(for: domain) : []
        let exactHosts = (additionalHosts ?? []) + (discoveredHosts ?? [])
        let exact: [VPNServiceDomains.Member] = Set(exactHosts.compactMap(RouteProbe.domain)).sorted().compactMap { host in
            guard !VPNServiceDomains.covers(domain, host), !known.contains(where: { $0.matches(host) }) else { return nil }
            return VPNServiceDomains.Member(host: host, includesSubdomains: false)
        }
        return known + exact
    }

    var isPlainDomainSuffix: Bool {
        field == .domainSuffix && domainIsExact != true && routingApp == nil && routingCIDR == nil && ports == nil && network == nil
    }

    func hasSameRouting(as other: Self) -> Bool {
        var copy = self
        var comparison = other
        copy.id = other.id
        copy.createdAt = nil
        comparison.createdAt = nil
        copy.serviceDomain = nil
        comparison.serviceDomain = nil
        copy.serviceRuleID = nil
        comparison.serviceRuleID = nil
        let sameDependencies = copy.relatedMembers.elementsEqual(comparison.relatedMembers) {
            $0.host == $1.host && $0.includesSubdomains == $1.includesSubdomains
        }
        copy.includeServiceDomains = nil
        comparison.includeServiceDomains = nil
        copy.additionalHosts = nil
        comparison.additionalHosts = nil
        copy.discoveredHosts = nil
        comparison.discoveredHosts = nil
        copy.lookupPage = nil
        comparison.lookupPage = nil
        return sameDependencies && copy == comparison
    }

    static func sameRouting(_ current: [Self], _ saved: [Self]) -> Bool {
        current.elementsEqual(saved) { $0.id == $1.id && $0.hasSameRouting(as: $1) }
    }

    static func newestFirst(_ rules: [Self]) -> [Self] {
        rules.enumerated().sorted { left, right in
            let a = left.element.createdAt ?? .distantPast
            let b = right.element.createdAt ?? .distantPast
            return a == b ? left.offset > right.offset : a > b
        }.map(\.element)
    }

    func normalized() throws -> Self {
        var rule = self
        let text = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, text.utf8.count <= 1024, !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw VPNIssue("Проверьте значение в правиле маршрута.")
        }
        switch field {
        case .domainSuffix:
            guard let domain = VPNDomainBatch.domain(text) else {
                throw VPNIssue("Для домена введите имя без протокола и пути, например example.org.")
            }
            rule.value = domain
        case .ipCIDR:
            let pieces = text.split(separator: "/", omittingEmptySubsequences: false)
            guard pieces.count == 2, let bits = Int(pieces[1]), String(bits) == pieces[1] else {
                throw VPNIssue("Укажите диапазон с длиной префикса, например 192.168.1.0/24.")
            }
            let address = String(pieces[0])
            var v4 = in_addr()
            var v6 = in6_addr()
            guard (inet_pton(AF_INET, address, &v4) == 1 && (0...32).contains(bits)) ||
                  (inet_pton(AF_INET6, address, &v6) == 1 && (0...128).contains(bits)) else {
                throw VPNIssue("Проверьте IP-адрес и длину префикса.")
            }
            rule.value = text
        case .processPath:
            guard text.hasPrefix("/"), !text.hasSuffix("/") else {
                throw VPNIssue("Выберите приложение .app или укажите полный путь к исполняемому файлу.")
            }
            rule.value = URL(fileURLWithPath: text).standardizedFileURL.path
        }
        // A primary condition occupies its own field. All other fields combine with AND.
        if field == .domainSuffix { rule.site = nil }
        else if let site = rule.site {
            guard let domain = VPNDomainBatch.domain(site) else { throw VPNIssue("Проверьте домен сайта.") }
            rule.site = domain
        }
        if field == .processPath { rule.appPath = nil }
        else if let path = rule.appPath {
            rule.appPath = try Self(field: .processPath, value: path, action: .server).normalized().value
        }
        if field == .ipCIDR { rule.cidr = nil }
        else if let cidr = rule.cidr {
            rule.cidr = try Self(field: .ipCIDR, value: cidr, action: .server).normalized().value
        }
        if let ports = rule.ports { rule.ports = try RoutingRulePort(ports).description }
        if rule.domainIsExact != true || rule.routingDomain == nil { rule.domainIsExact = nil }
        if let hosts = rule.additionalHosts, !hosts.isEmpty {
            guard let domain = rule.routingDomain, rule.domainIsExact != true else {
                throw VPNIssue("Связанные адреса доступны в правиле для домена с поддоменами.")
            }
            guard rule.routingCIDR == nil else {
                throw VPNIssue("Связанные адреса нельзя добавить к правилу с диапазоном IP.")
            }
            var unique = Set<String>()
            for value in hosts {
                guard let host = RouteProbe.domain(value) else {
                    throw VPNIssue("Укажите связанные адреса без подстановочных знаков, протокола и пути.")
                }
                if !VPNServiceDomains.covers(domain, host) { unique.insert(host) }
                guard unique.count <= Self.additionalHostLimit else {
                    throw VPNIssue("К одному правилу можно добавить до 32 связанных адресов.")
                }
            }
            rule.additionalHosts = unique.isEmpty ? nil : unique.sorted()
        } else {
            rule.additionalHosts = nil
        }
        rule = rule.includingDiscoveredHosts([])
        let enteredPage = routingDomain.flatMap(VPNDomainBatch.page)
        let page = enteredPage.flatMap { $0.path.count > 1 ? $0 : nil } ?? rule.lookupPage
        rule.lookupPage = page.flatMap { VPNDomainBatch.page(for: $0.absoluteString) }.flatMap {
            $0.host == rule.routingDomain && $0.path.count > 1 && $0.absoluteString.utf8.count <= 2048 ? $0 : nil
        }
        if rule.field == .domainSuffix, let service = rule.serviceDomain.flatMap(VPNDomainBatch.domain),
           rule.serviceRuleID != rule.id, service != rule.value || rule.serviceRuleID != nil {
            rule.serviceDomain = service
        } else {
            rule.serviceDomain = nil
            rule.serviceRuleID = nil
        }
        if rule.disabled == false { rule.disabled = nil }
        if rule.action != .server { rule.serverID = nil }
        return rule
    }

    // A selected .app includes its embedded networking helpers. Previously saved
    // executable paths and manually entered paths keep matching one process.
    var processMatch: [String: [String]] {
        var paths = [value]
        // Foundation can shorten /private/tmp to /tmp again. The kernel reports
        // the physical path when sing-box looks up the connection owner.
        if let buffer = realpath(value, nil) {
            defer { free(buffer) }
            let resolved = String(cString: buffer)
            if resolved != value { paths.append(resolved) }
        }
        guard value.lowercased().hasSuffix(".app") else { return ["process_path": paths] }
        return ["process_path_regex": paths.map { "^" + NSRegularExpression.escapedPattern(for: $0 + "/") }]
    }
}

struct VPNProfile: Identifiable, Codable, Equatable, Sendable {
    let id: String
    var name: String
    var hasCustomName: Bool?
    var nodes: [VPNNode]
    let sourceURL: URL?
    var lastNodeID: String?
    var autoSelect: Bool?
    // Per-server preferences from older vaults remain in effect until shared settings are saved.
    var serverSettings: [String: VPNServerSettings]?
    var connectionSettings: VPNServerSettings?
    var importSummary: VPNImportSummary?
    var canRefresh: Bool { sourceURL != nil }

    static func defaultName(subscription: Bool) -> String { subscription ? "Подписка" : "Мои серверы" }

    var defaultName: String { Self.defaultName(subscription: canRefresh) }
    var customName: String? {
        (hasCustomName ?? (name != defaultName)) ? name : nil
    }

    var editableName: String { customName.map { vpnDisplayName($0, fallback: "") } ?? "" }
    var displayName: String { editableName.isEmpty ? localizedDefaultName : editableName }
    var localizedDefaultName: String { tr(verbatim: defaultName) }
}

struct VPNConfiguration: Codable, Equatable, Sendable {
    var version = 1
    var profiles: [VPNProfile] = []
    var selectedProfileID: String?
    var selectedNodeID: String?
    var port = 2080
    var routes: [VPNRouteRule] = []
    // Absent in vaults created by 2.1.
    var tunnelSettings: VPNTunnelSettings?
    var serverGroups: [VPNServerGroup]?
    var clientIDsByOrigin: [String: UUID]?
}

enum VPNVaultSnapshot: Sendable {
    case editable(VPNConfiguration)
    case readOnly(profileNames: [String])
}

/// Only reached after AES-GCM authentication. A degraded snapshot is for display,
/// so no partial configuration, server credentials, or rule can reach a connection.
private struct VPNVaultRecovery: Decodable {
    let version: Int
    let profiles: RecoverableJSONArray<VPNProfile>
}

// The potentially large subscription is encrypted as a whole. Only its 256-bit
// encryption key is stored in the user's login keychain.
final class VPNStore: Sendable {
    private static let currentID = "io.github.therealacaii.Flow"
    private static let legacyID = "local.potok.FlowMeter"
    struct LegacyVault: Sendable {
        let directory: URL
        let key: @Sendable () throws -> SymmetricKey
        var file: URL { directory.appending(path: "profiles.sealed") }
    }

    private let legacy: LegacyVault?
    let file: URL
    var recoveryFile: URL {
        guard let legacy, !FlowUpgrade.imported(file), !FileManager.default.fileExists(atPath: file.path),
              FileManager.default.fileExists(atPath: legacy.file.path) else { return file }
        return legacy.file
    }
    private let getKey: @Sendable (Bool) throws -> SymmetricKey
    private struct WriterState {
        var original: Data?
        var readyToWrite = false
    }
    private let writer = OSAllocatedUnfairLock(initialState: WriterState())

    convenience init() {
        let support = URL.applicationSupportDirectory
        let id = Bundle.main.bundleIdentifier
        let legacy = id == Self.currentID ? LegacyVault(
            directory: support.appending(path: Self.legacyID + "/VPN"),
            key: { try Self.keychainKey(domain: Self.legacyID, create: false) }
        ) : nil
        self.init(directory: support.appending(path: Self.currentID + "/VPN"), legacy: legacy,
                  key: { try Self.keychainKey(domain: id ?? Self.currentID, create: $0) })
    }

    init(directory folder: URL, legacy: LegacyVault? = nil, key: @escaping @Sendable (Bool) throws -> SymmetricKey) {
        file = folder.appending(path: "profiles.sealed")
        getKey = key
        self.legacy = legacy
    }

    private func ciphertext(at url: URL) throws -> Data? {
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        if fd < 0 && errno == ENOENT { return nil }
        guard fd >= 0 else { throw VPNIssue("Не удалось открыть сохранённые профили. Исходный файл сохранён.") }
        let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
            throw VPNIssue("Не удалось открыть сохранённые профили. Исходный файл сохранён.")
        }
        guard info.st_size <= 32 * 1024 * 1024 else { throw VPNIssue("Хранилище VPN превышает 32 МБ.") }
        guard let data = try? input.readToEnd(), data.count == info.st_size else {
            throw VPNIssue("Не удалось открыть сохранённые профили. Исходный файл сохранён.")
        }
        return data
    }

    func read() throws -> VPNConfiguration {
        switch try readSnapshot() {
        case .editable(let configuration): return configuration
        case .readOnly: throw VPNIssue("Сохранённые профили доступны только для чтения. Исходный файл сохранён.")
        }
    }

    func readSnapshot() throws -> VPNVaultSnapshot {
        try writer.withLock { try readSnapshot(state: &$0) }
    }

    private func readSnapshot(state: inout WriterState) throws -> VPNVaultSnapshot {
        state.readyToWrite = false
        let current = try ciphertext(at: file)
        let source: Data
        let key: SymmetricKey
        if let current {
            source = current
            key = try getKey(false)
        } else if let legacy, !FlowUpgrade.imported(file), let old = try ciphertext(at: legacy.file) {
            source = old
            do { key = try legacy.key() }
            catch { throw VPNIssue("Ключ профилей недоступен. Разблокируйте Связку ключей и повторите попытку.") }
        } else {
            state.original = nil
            state.readyToWrite = true
            return .editable(VPNConfiguration())
        }
        let data: Data
        do {
            let box = try AES.GCM.SealedBox(combined: source)
            data = try AES.GCM.open(box, using: key)
        } catch { throw VPNIssue("Не удалось открыть сохранённые профили. Исходный файл сохранён.") }

        let decoder = JSONDecoder()
        if let configuration = try? decoder.decode(VPNConfiguration.self, from: data) {
            guard configuration.version == 1 else { throw VPNIssue("Для этого формата профилей нужна более новая версия Flow.") }
            if let current {
                state.original = current
            } else {
                // Publish only fully decoded snapshots. Preserve unknown fields and leave
                // the old ciphertext and key usable by the previous version.
                state.original = nil
                do {
                    _ = try publish(data, state: &state, legacySource: source)
                } catch let issue as VPNIssue { throw issue }
                catch { throw VPNIssue("Не удалось открыть хранилище VPN для записи.") }
            }
            if legacy != nil { FlowUpgrade.markImported(file) }
            state.readyToWrite = true
            return .editable(configuration)
        }
        guard let recovery = try? decoder.decode(VPNVaultRecovery.self, from: data) else {
            throw VPNIssue("Не удалось открыть сохранённые профили. Исходный файл сохранён.")
        }
        guard recovery.version == 1 else { throw VPNIssue("Для этого формата профилей нужна более новая версия Flow.") }
        return .readOnly(profileNames: recovery.profiles.values.map(\.displayName))
    }

    @discardableResult
    func write(_ config: VPNConfiguration) throws -> Bool {
        try writer.withLock { try write(config, state: &$0) }
    }

    private func write(_ config: VPNConfiguration, state: inout WriterState) throws -> Bool {
        guard state.readyToWrite else { throw VPNIssue("Откройте сохранённые профили перед записью. Исходный файл сохранён.") }
        return try publish(JSONEncoder().encode(config), state: &state, legacySource: nil)
    }

    private func lockWriter(in folder: URL) throws -> Int32 {
        let fd = open(folder.appending(path: "writer.lock").path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw VPNIssue("Не удалось открыть хранилище VPN для записи.") }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            close(fd)
            throw VPNIssue("Хранилище занято. Повторите сохранение.")
        }
        return fd
    }

    private func publish(_ bytes: Data, state: inout WriterState, legacySource: Data?) throws -> Bool {
        guard bytes.count < 32 * 1024 * 1024 - 64 else { throw VPNIssue("Для хранения профилей отведено 32 МБ.") }
        let folder = file.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let directoryFD = open(folder.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard directoryFD >= 0 else { throw POSIXError(.EIO) }
        defer { close(directoryFD) }
        let fd = try lockWriter(in: folder)
        defer { close(fd) }
        let stale = VPNIssue("Профили были изменены другой копией Flow. Откройте приложение заново.")
        guard try ciphertext(at: file) == state.original else { throw stale }
        var legacyFD: Int32?
        defer { if let legacyFD { close(legacyFD) } }
        if state.original == nil, let legacy {
            if FlowUpgrade.imported(file) {
                guard legacySource == nil else { throw stale }
            } else {
                if legacySource != nil { legacyFD = try lockWriter(in: legacy.directory) }
                guard try ciphertext(at: legacy.file) == legacySource else { throw stale }
            }
        }
        let key = try getKey(state.original == nil)
        guard let sealed = try AES.GCM.seal(bytes, using: key).combined else { throw VPNIssue("Не удалось зашифровать профили.") }
        let temporary = folder.appending(path: ".profiles-" + UUID().uuidString)
        let outputFD = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard outputFD >= 0 else { throw POSIXError(.EIO) }
        defer { unlink(temporary.path) }
        let output = FileHandle(fileDescriptor: outputFD, closeOnDealloc: true)
        try output.write(contentsOf: sealed)
        try output.synchronize()
        try output.close()
        if state.original == nil {
            guard renamex_np(temporary.path, file.path, UInt32(RENAME_EXCL)) == 0 else {
                if errno == EEXIST { throw stale }
                throw POSIXError(.EIO)
            }
        } else {
            guard rename(temporary.path, file.path) == 0 else { throw POSIXError(.EIO) }
        }
        state.original = sealed
        // Rename has published the new file. A subsequent directory sync
        // failure affects durability, but cannot undo the published update.
        var result: Int32
        repeat { result = fsync(directoryFD) } while result == -1 && errno == EINTR
        return result == 0
    }

    private var probeCache: URL { file.deletingLastPathComponent().appending(path: "latency.sealed") }
    private static let probeCacheCapacity = 16_384
    private static let probeCacheMaxBytes = 4 * 1024 * 1024

    func readProbeCache() -> [String: VPNTestResult] {
        guard let size = try? probeCache.resourceValues(forKeys: [.fileSizeKey]).fileSize,
              size <= Self.probeCacheMaxBytes, let key = try? getKey(false) else { return [:] }
        return readProbeCache(using: key)
    }

    private func readProbeCache(using key: SymmetricKey) -> [String: VPNTestResult] {
        guard let size = try? probeCache.resourceValues(forKeys: [.fileSizeKey]).fileSize,
              size <= Self.probeCacheMaxBytes, let bytes = try? Data(contentsOf: probeCache),
              let box = try? AES.GCM.SealedBox(combined: bytes), let decoded = try? AES.GCM.open(box, using: key) else { return [:] }
        let results = (try? JSONDecoder().decode([String: VPNTestResult].self, from: decoded)) ?? [:]
        return results.filter { $0.value.hasHTTPSProbe }
    }

    // Probe history is disposable. A failed cache write cannot affect the profile vault or the current connection.
    func saveProbeCache(_ results: [String: VPNTestResult]) {
        guard !results.isEmpty, let key = try? getKey(false) else { return }
        let lock = probeCache.deletingLastPathComponent().appending(path: "latency.lock")
        let fd = open(lock.path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { return }

        var combined = readProbeCache(using: key)
        combined.merge(results) { saved, new in saved.measuredAt > new.measuredAt ? saved : new }
        if combined.count > Self.probeCacheCapacity {
            let latest = combined.sorted { $0.value.measuredAt > $1.value.measuredAt }.prefix(Self.probeCacheCapacity)
            combined = Dictionary(uniqueKeysWithValues: latest.map { ($0.key, $0.value) })
        }
        guard let encoded = try? JSONEncoder().encode(combined),
              encoded.count < Self.probeCacheMaxBytes - 64,
              let sealed = try? AES.GCM.seal(encoded, using: key).combined else { return }
        try? sealed.write(to: probeCache, options: .atomic)
    }

    private static func keychainKey(domain: String, create: Bool) throws -> SymmetricKey {
        let service = domain + ".vpn-vault"
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                   kSecAttrService as String: service, kSecAttrAccount as String: "profiles-v1"]
        var lookup = base
        lookup[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &item)
        if status == errSecSuccess, let bytes = item as? Data, bytes.count == 32 { return SymmetricKey(data: bytes) }
        guard status == errSecItemNotFound && create else {
            throw VPNIssue("Ключ профилей недоступен. Разблокируйте Связку ключей и повторите попытку.")
        }
        let key = SymmetricKey(size: .bits256)
        var record = base
        record[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
        record[kSecAttrLabel as String] = tr("Flow · ключ профилей VPN")
        record[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let added = SecItemAdd(record as CFDictionary, nil)
        if added == errSecDuplicateItem { return try keychainKey(domain: domain, create: false) }
        guard added == errSecSuccess else { throw VPNIssue("Связка ключей не разрешила сохранить ключ профилей.") }
        return key
    }
}
