import AppKit
import Darwin
import Security

private struct OfflineQualification: Codable {
    let identifier: String
    let version: String
    let osBuild: String
    let cdhash: String
}

struct OfflineSession: Codable, Identifiable {
    var id: String { url.path }
    let url: URL
    let name: String
    let pid: Int32
    let birth: UInt64
}

@MainActor
final class OfflineLauncher: ObservableObject {
    @Published private(set) var sessions: [OfflineSession] = []
    @Published private(set) var busy = false
    @Published var problem: String?
    private var file: RulesJSONFile
    private let qualified: [OfflineQualification]
    private var children: [Int32: Process] = [:]
    private var watch: Task<Void, Never>?

    init(directory: URL? = nil) {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let folder = directory ?? support.appendingPathComponent("Поток/Правила")
        file = RulesJSONFile(folder.appendingPathComponent("offline.json"))
        let data = Bundle.main.url(forResource: "OfflineCompatibility", withExtension: "json").flatMap { try? Data(contentsOf: $0) }
        qualified = data.flatMap { try? JSONDecoder().decode([OfflineQualification].self, from: $0) } ?? []
        do {
            let saved = try file.read([OfflineSession].self) ?? []
            guard Set(saved.map(\.id)).count == saved.count,
                  saved.allSatisfy({ $0.url.isFileURL && $0.url.pathExtension.lowercased() == "app" && $0.pid > 0 && $0.birth > 0 }) else {
                throw RulesFileError(message: tr("Некорректные данные о запусках."))
            }
            sessions = saved.filter { Self.birth(of: $0.pid) == $0.birth }
        } catch {
            file.preserveOriginal()
            problem = tr("Не удалось прочитать список запусков без сети. Оригинал сохранён.")
        }
        watch = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                guard let self else { break }
                let living = sessions.filter { Self.birth(of: $0.pid) == $0.birth }
                if living.count != sessions.count { sessions = living; persist() }
            }
        }
    }

    private static func birth(of pid: Int32) -> UInt64? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout.size(ofValue: info))
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec
    }

    private static var osBuild: String {
        var bytes = [CChar](repeating: 0, count: 128)
        var size = bytes.count
        guard sysctlbyname("kern.osversion", &bytes, &size, nil, 0) == 0 else { return "" }
        return String(decoding: bytes.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    func compatible(_ url: URL) -> Bool {
        guard !file.unreadable, let bundle = Bundle(url: url),
              let version = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String else { return false }
        let matches = qualified.filter { $0.identifier == bundle.bundleIdentifier && $0.version == version && $0.osBuild == Self.osBuild }
        guard !matches.isEmpty else { return false }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return false }
        return matches.contains { record in
            var requirement: SecRequirement?
            guard record.cdhash.count == 40, record.cdhash.allSatisfy(\.isHexDigit),
                  SecRequirementCreateWithString("cdhash H\"\(record.cdhash)\"" as CFString, [], &requirement) == errSecSuccess else { return false }
            return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess
        }
    }

    private func readyToChange() -> Bool {
        do { try file.verifyUnchanged(); problem = nil; return true }
        catch { problem = error.localizedDescription; return false }
    }

    // Called only after the person confirms the application restart in the UI.
    func launch(_ entry: TrafficEntry) async {
        guard !busy, readyToChange() else { return }
        guard let url = entry.bundleURL?.resolvingSymlinksInPath(), compatible(url),
              let executable = Bundle(url: url)?.executableURL,
              let profile = Bundle.main.url(forResource: "offline", withExtension: "sb") else {
            problem = tr("Для этой версии приложения запуск без сети сейчас недоступен."); return
        }
        busy = true
        defer { busy = false }
        guard await requestQuit(url: url) else { return }
        guard compatible(url), !Self.hasLiveExecutable(inside: url) else {
            problem = tr("Версия приложения изменилась или его помощник всё ещё работает. Запуск отменён."); return
        }
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/sandbox-exec")
        child.arguments = ["-f", profile.path, executable.path]
        child.standardInput = FileHandle.nullDevice
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        do {
            try child.run()
            let pid = child.processIdentifier
            children[pid] = child
            child.terminationHandler = { [weak self] _ in Task { @MainActor in self?.children[pid] = nil } }
            let expected = executable.resolvingSymlinksInPath().standardizedFileURL.path
            for _ in 0..<20 {
                if !child.isRunning || Self.executablePath(pid) == expected { break }
                try? await Task.sleep(for: .milliseconds(100))
            }
            guard child.isRunning, Self.executablePath(pid) == expected, let birth = Self.birth(of: pid) else {
                problem = tr("Приложение завершилось при запуске в ограниченном режиме."); return
            }
            sessions.removeAll { $0.url == url }
            sessions.append(OfflineSession(url: url, name: entry.name, pid: pid, birth: birth))
            persist()
        } catch { problem = error.localizedDescription }
    }

    func restore(_ session: OfflineSession) async {
        guard !busy, readyToChange(), Self.birth(of: session.pid) == session.birth else { return }
        busy = true
        defer { busy = false }
        guard await requestQuit(url: session.url, only: session.pid), Self.birth(of: session.pid) != session.birth else {
            if problem == nil { problem = tr("Завершите приложение обычным способом, затем откройте его снова.") }
            return
        }
        do {
            _ = try await NSWorkspace.shared.openApplication(at: session.url, configuration: .init())
            sessions.removeAll { $0.id == session.id }; persist()
        } catch { problem = error.localizedDescription }
    }

    private func requestQuit(url: URL, only pid: Int32? = nil) async -> Bool {
        let running = NSWorkspace.shared.runningApplications.filter {
            $0.bundleURL?.resolvingSymlinksInPath() == url && (pid == nil || $0.processIdentifier == pid)
        }
        if running.contains(where: { !$0.terminate() }) {
            problem = tr("Приложение отклонило запрос на выход."); return false
        }
        for _ in 0..<120 {
            if running.allSatisfy(\.isTerminated) { return true }
            try? await Task.sleep(for: .milliseconds(250))
        }
        problem = tr("Приложение ещё открыто. Сохраните документы и завершите его перед новым запуском.")
        return false
    }

    private static func executablePath(_ pid: Int32) -> String? {
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let count = buffer.withUnsafeMutableBytes { proc_pidpath(pid, $0.baseAddress, UInt32($0.count)) }
        guard count > 0 else { return nil }
        return String(decoding: buffer.prefix(Int(count)).prefix { $0 != 0 }, as: UTF8.self)
    }

    private static func hasLiveExecutable(inside url: URL) -> Bool {
        let capacity = max(512, Int(proc_listallpids(nil, 0)) + 128)
        var pids = [Int32](repeating: 0, count: capacity)
        let count = pids.withUnsafeMutableBytes { proc_listallpids($0.baseAddress, Int32($0.count)) }
        guard count > 0 else { return true }
        let prefix = url.path + "/"
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        for pid in pids.prefix(Int(count)) where pid > 0 {
            let n = buffer.withUnsafeMutableBytes { proc_pidpath(pid, $0.baseAddress, UInt32($0.count)) }
            if n > 0, String(decoding: buffer.prefix(Int(n)).prefix { $0 != 0 }, as: UTF8.self).hasPrefix(prefix) { return true }
        }
        return false
    }

    private func persist() {
        do { try file.write(sessions) } catch { problem = error.localizedDescription }
    }
}
