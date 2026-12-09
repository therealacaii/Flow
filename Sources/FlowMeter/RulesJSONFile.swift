import Darwin
import Foundation

struct RulesFileError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

// All cooperating copies share one permanent sidecar lock per file. Locking
// the JSON itself would lose mutual exclusion when an atomic rename replaces it.
struct RulesJSONFile {
    let url: URL
    private var original: Data?
    private var didRead = false
    private(set) var unreadable = false

    init(_ url: URL) { self.url = url }

    var lockURL: URL { url.appendingPathExtension("lock") }

    mutating func read<T: Decodable>(_ type: T.Type) throws -> T? {
        didRead = false
        unreadable = false
        do {
            let data = try bytesOnDisk()
            let decoded = try data.map { try JSONDecoder().decode(type, from: $0) }
            original = data
            didRead = true
            return decoded
        } catch { unreadable = true; throw error }
    }

    mutating func preserveOriginal() { unreadable = true }

    func verifyUnchanged() throws {
        guard didRead, !unreadable else {
            throw RulesFileError(message: tr("Существующий файл не удалось прочитать. Оригинал сохранён."))
        }
        let current: Data?
        do { current = try bytesOnDisk() }
        catch { throw RulesFileError(message: tr("Не удалось сверить файл. Повторите попытку.")) }
        guard current == original else {
            throw RulesFileError(message: tr("Файл изменился после запуска. Откройте Flow заново, чтобы загрузить изменения."))
        }
    }

    mutating func write<T: Encodable>(_ value: T) throws {
        guard didRead, !unreadable else {
            throw RulesFileError(message: tr("Существующий файл не удалось прочитать. Оригинал сохранён."))
        }
        let directory = url.deletingLastPathComponent()
        let data: Data
        do {
            data = try JSONEncoder().encode(value)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        } catch { throw RulesFileError(message: tr("Не удалось записать файл. Повторите попытку.")) }

        let lock = open(lockURL.path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard lock >= 0 else { throw RulesFileError(message: tr("Не удалось открыть блокировку файла. Повторите попытку.")) }
        defer { close(lock) }
        var attributes = stat()
        guard fstat(lock, &attributes) == 0, attributes.st_uid == getuid(),
              attributes.st_mode & S_IFMT == S_IFREG, attributes.st_mode & 0o077 == 0,
              attributes.st_nlink == 1 else {
            throw RulesFileError(message: tr("Не удалось открыть блокировку файла. Повторите попытку."))
        }
        if flock(lock, LOCK_EX | LOCK_NB) != 0 {
            let reason = errno == EWOULDBLOCK
                ? tr("Другая копия Flow сохраняет данные. Повторите попытку.")
                : tr("Не удалось открыть блокировку файла. Повторите попытку.")
            throw RulesFileError(message: reason)
        }

        try verifyUnchanged()
        do { try replaceAtomically(with: data, in: directory) }
        catch { throw RulesFileError(message: tr("Не удалось записать файл. Повторите попытку.")) }
        original = data
    }

    private func bytesOnDisk() throws -> Data? {
        do { return try Data(contentsOf: url) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
            return nil
        }
    }

    private func replaceAtomically(with data: Data, in directory: URL) throws {
        let temporary = directory.appendingPathComponent(".flow-write-" + UUID().uuidString)
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw POSIXError(.EIO) }
        defer { unlink(temporary.path) }
        let output = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try output.write(contentsOf: data)
        try output.synchronize()
        try output.close()
        guard rename(temporary.path, url.path) == 0 else { throw POSIXError(.EIO) }
    }
}
