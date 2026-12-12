import CryptoKit
import Darwin
import Foundation
import Testing
@testable import FlowMeter

struct VPNStoreMigrationTests {
    private struct Fixture: Sendable {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let oldKey = SymmetricKey(size: .bits256)
        let newKey = SymmetricKey(size: .bits256)
        var old: URL { root.appending(path: "local.potok.FlowMeter/VPN") }
        var current: URL { root.appending(path: "io.github.therealacaii.Flow/VPN") }
        var source: URL { old.appending(path: "profiles.sealed") }
        var destination: URL { current.appending(path: "profiles.sealed") }

        init() throws {
            try FileManager.default.createDirectory(at: old, withIntermediateDirectories: true)
        }

        func seed(_ data: Data) throws {
            let sealed = try #require(try AES.GCM.seal(data, using: oldKey).combined)
            try sealed.write(to: source, options: .atomic)
        }

        func store(lookup: (@Sendable () throws -> SymmetricKey)? = nil) -> VPNStore {
            VPNStore(directory: current, legacy: .init(directory: old, key: lookup ?? { oldKey })) { _ in newKey }
        }
    }

    @Test func reencryptsOriginalPayloadAndRetainsHappAndStaleWriteProtection() throws {
        let f = try Fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let node = VPNNode(id: "local.potok.happ-relay", name: "Fixture", kind: "socks", host: "127.0.0.1",
                           port: 10808, outboundJSON: Data("{}".utf8))
        let profile = VPNProfile(id: "old", name: "Fixture", nodes: [node],
                                 sourceURL: URL(string: "https://example.invalid/synthetic"), lastNodeID: node.id)
        let config = VPNConfiguration(profiles: [profile], selectedProfileID: profile.id, selectedNodeID: node.id,
                                      routes: [.init(field: .domainSuffix, value: "example.invalid", action: .block)],
                                      clientIDsByOrigin: ["https://example.invalid": UUID()])
        var json = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(config)) as? [String: Any])
        json["futureField"] = true
        let payload = try JSONSerialization.data(withJSONObject: json)
        try f.seed(payload)
        let original = try Data(contentsOf: f.source)
        let store = f.store()
        let migrated = try store.read()
        #expect(store.recoveryFile == f.destination)
        #expect(migrated == config)
        #expect(migrated.profiles.first?.nodes.first?.usesHapp == true)
        let box = try AES.GCM.SealedBox(combined: Data(contentsOf: f.destination))
        #expect(try AES.GCM.open(box, using: f.newKey) == payload)
        #expect(throws: (any Error).self) { try AES.GCM.open(box, using: f.oldKey) }
        let stale = f.store { Issue.record("Unexpected legacy lookup"); return f.oldKey }
        #expect(try stale.read() == config)
        var changed = config
        changed.port += 1
        _ = try store.write(changed)
        #expect(throws: VPNIssue.self) { try stale.write(config) }
        #expect(try stale.read() == changed)
        #expect(try Data(contentsOf: f.source) == original)
        try FileManager.default.removeItem(at: f.destination)
        #expect(try stale.read() == VPNConfiguration())
        _ = try stale.write(VPNConfiguration())
        #expect(try f.store().read() == VPNConfiguration())
    }

    @Test func unavailableKeyBlocksWritingAndAllowsRetry() throws {
        let f = try Fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let config = VPNConfiguration(port: 4000)
        try f.seed(JSONEncoder().encode(config))
        let unlocked = f.root.appending(path: "unlocked")
        let store = f.store {
            guard FileManager.default.fileExists(atPath: unlocked.path) else {
                throw NSError(domain: "synthetic-secret", code: 1)
            }
            return f.oldKey
        }
        let issue = try #require(throws: VPNIssue.self) { try store.readSnapshot() }
        #expect(!issue.message.contains("synthetic-secret"))
        #expect(throws: VPNIssue.self) { try store.write(VPNConfiguration()) }
        #expect(!FileManager.default.fileExists(atPath: f.destination.path))
        try Data().write(to: unlocked)
        #expect(try store.read() == config)
    }

    @Test func inaccessibleCorruptPartialOrFutureVaultNeverBecomesEditable() throws {
        let f = try Fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let store = f.store()
        try FileManager.default.createSymbolicLink(at: f.source, withDestinationURL: f.root.appending(path: "missing"))
        #expect(throws: VPNIssue.self) { try store.readSnapshot() }
        try FileManager.default.removeItem(at: f.source)
        try Data("invalid".utf8).write(to: f.source)
        #expect(throws: VPNIssue.self) { try store.readSnapshot() }
        try f.seed(Data(#"{"version":1,"profiles":[]}"#.utf8))
        guard case .readOnly = try store.readSnapshot() else { Issue.record("Expected read-only recovery"); return }
        #expect(store.recoveryFile == f.source)
        #expect(throws: VPNIssue.self) { try store.write(VPNConfiguration()) }
        try f.seed(JSONEncoder().encode(VPNConfiguration(version: 2)))
        #expect(throws: VPNIssue.self) { try store.readSnapshot() }
        #expect(!FileManager.default.fileExists(atPath: f.destination.path))
    }

    @Test func changedSourceAndLegacyWriterLockBlockPublication() throws {
        let f = try Fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let store = f.store()
        #expect(try store.read() == VPNConfiguration())
        try f.seed(JSONEncoder().encode(VPNConfiguration(port: 3000)))
        #expect(throws: VPNIssue.self) { try store.write(VPNConfiguration()) }
        let newer = VPNConfiguration(port: 4000)
        let racing = f.store {
            try f.seed(JSONEncoder().encode(newer))
            return f.oldKey
        }
        #expect(throws: VPNIssue.self) { try racing.readSnapshot() }
        let fd = open(f.old.appending(path: "writer.lock").path, O_RDWR | O_CREAT, 0o600)
        try #require(fd >= 0)
        defer { close(fd) }
        try #require(flock(fd, LOCK_EX | LOCK_NB) == 0)
        #expect(throws: VPNIssue.self) { try store.readSnapshot() }
        #expect(!FileManager.default.fileExists(atPath: f.destination.path))
        try #require(flock(fd, LOCK_UN) == 0)
        #expect(try store.read() == newer)
    }

    @Test func currentVaultAppearingDuringKeyLookupWinsEvenIfUnreadable() throws {
        let f = try Fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try f.seed(JSONEncoder().encode(VPNConfiguration(port: 3000)))
        let competitor = Data("newer".utf8)
        let store = VPNStore(directory: f.current, legacy: .init(directory: f.old, key: { f.oldKey })) { create in
            if create { try competitor.write(to: f.destination, options: .withoutOverwriting) }
            return f.newKey
        }
        #expect(throws: VPNIssue.self) { try store.readSnapshot() }
        #expect(throws: VPNIssue.self) { try store.readSnapshot() }
        #expect(throws: VPNIssue.self) { try store.write(VPNConfiguration()) }
        #expect(try Data(contentsOf: f.destination) == competitor)
    }
}
