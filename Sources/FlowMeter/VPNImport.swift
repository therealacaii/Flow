import Foundation
import CryptoKit
import Darwin
import os

struct VPNNode: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let kind: String
    let host: String
    let port: Int
    let outboundJSON: Data
    var transport: String? = nil

    var usesXray: Bool { transport == "xhttp" }
    var protocolName: String { kind.uppercased() + (usesXray ? " · XHTTP" : "") }
}

func vpnDistinctNodeLabels(_ entries: [(VPNNode, String)]) -> [String: String] {
    var seen: Set<String> = []
    let labels = entries.compactMap { node, raw -> (id: String, label: String, key: String, kind: String)? in
        guard seen.insert(node.id).inserted else { return nil }
        let label = vpnDisplayName(raw, fallback: tr("Сервер"))
        let key = label.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil)
        return (node.id, label, key, vpnDisplayName(node.protocolName, fallback: tr("Прокси")))
    }
    let counts = Dictionary(labels.map { ($0.key, 1) }, uniquingKeysWith: +)
    var sequence: [String: Int] = [:]
    var occupied = Set(labels.map(\.key))
    var result: [String: String] = [:]
    for item in labels {
        guard (counts[item.key] ?? 0) > 1 else {
            result[item.id] = item.label
            continue
        }
        var index = sequence[item.key] ?? 0
        while true {
            index += 1
            let candidate = "\(item.label) · \(item.kind) · \(index)"
            let folded = candidate.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil)
            if occupied.insert(folded).inserted {
                result[item.id] = candidate
                sequence[item.key] = index
                break
            }
        }
    }
    return result
}

struct VPNImportSummary: Codable, Equatable, Sendable {
    var received = 0
    var duplicates = 0
    var xhttp = 0
    var unsupported = 0
    var malformed = 0
    var serviceRecords = 0

    var skipped: Int { xhttp + unsupported + malformed + serviceRecords }

    var details: String {
        var items: [String] = []
        if xhttp > 0 { items.append("XHTTP: \(xhttp)") }
        if unsupported > 0 { items.append(tr("другие несовместимые: \(unsupported)")) }
        if malformed > 0 { items.append(tr("повреждённые: \(malformed)")) }
        if serviceRecords > 0 { items.append(tr("служебные: \(serviceRecords)")) }
        if duplicates > 0 { items.append(tr("одинаковые параметры: \(duplicates)")) }
        return items.joined(separator: " · ")
    }
}

struct VPNImportResult: Sendable {
    let nodes: [VPNNode]
    let skipped: Int
    var summary: VPNImportSummary? = nil
}

enum VPNImportError: LocalizedError, Equatable {
    case empty, emptyList, emptySubscription, tooLarge, unsupported, unsupportedXHTTP, malformed, encrypted, https, download, credentials, unsupportedClient, cancelled

    var errorDescription: String? { tr(verbatim: message) }

    var message: String {
        switch self {
        case .empty: "Вставьте ссылку на сервер или подписку."
        case .emptyList: "В списке нет серверов."
        case .emptySubscription: "Провайдер вернул пустой список серверов."
        case .tooLarge: "Подписка превышает лимит в 4 МБ или 4096 записей."
        case .unsupported: "Формат или параметры сервера пока не поддерживаются. Проверьте формат профиля в разделе справки «Серверы и подписки»."
        case .unsupportedXHTTP: "В узле XHTTP используются параметры, которые Flow пока не поддерживает."
        case .malformed: "Проверьте ссылку. В ней пропущены или повреждены данные сервера."
        case .encrypted: "Для этой ссылки требуется Happ. Запросите у провайдера обычную подписку со списком серверов."
        case .https: "Для загрузки подписки требуется ссылка HTTPS без встроенного логина и пароля."
        case .download: "Не удалось загрузить подписку. Проверьте подключение и доступность подписки."
        case .credentials: "Провайдер отклонил запрос. Проверьте срок действия и доступность подписки для этого клиента."
        case .unsupportedClient: "Провайдер ответил «App not supported» вместо списка серверов."
        case .cancelled: "Загрузка отменена."
        }
    }
}

enum VPNImport {
    static let maxBytes = 4 * 1024 * 1024

    static func parse(_ text: String) throws -> VPNImportResult {
        guard text.utf8.count <= maxBytes else { throw VPNImportError.tooLarge }
        let trim = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{feff}"))
        var body = text.trimmingCharacters(in: trim)
        guard !body.isEmpty else { throw VPNImportError.empty }
        if !body.contains("://"), let decoded = decodedBase64(body, wrapped: true),
           let content = String(data: decoded, encoding: .utf8) {
            body = content.trimmingCharacters(in: trim)
        }
        let lines = body.split(maxSplits: 16_384, whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard lines.count <= 16_384 else { throw VPNImportError.tooLarge }
        let first = lines.first { !$0.hasPrefix("#") && !$0.hasPrefix(";") && !$0.isEmpty } ?? ""
        if first.lowercased() == "[interface]" {
            let node = try VPNClientProfile.wireguard(lines)
            return try collect([node]) { $0 }
        }
        if ["client", "tls-client", "dev tun", "nobind"].contains(first) ||
            lines.contains("client") && !first.contains("://") {
            return try collect(VPNClientProfile.openvpn(lines)) { $0 }
        }
        if body.hasPrefix("{") || body.hasPrefix("[") {
            if let root = try? JSONSerialization.jsonObject(with: Data(body.utf8)) {
                if let list = root as? [String] {
                    guard list.allSatisfy({ !$0.contains(where: \.isNewline) }) else { throw VPNImportError.malformed }
                    return try links(list)
                }
                if let obj = root as? [String: Any] {
                    if let proxies = obj["proxies"] as? [Any] { return try records(proxies, VPNClashImport.node) }
                    if obj["outbounds"] != nil || obj["endpoints"] != nil {
                        var items: [Any] = []
                        for key in ["outbounds", "endpoints"] where obj[key] != nil {
                            guard let list = obj[key] as? [Any] else { throw VPNImportError.malformed }
                            items += list
                        }
                        return try records(items, nativeNode)
                    }
                    return try records([obj], nativeNode)
                }
                throw VPNImportError.unsupported
            }
            throw VPNImportError.unsupported
        }
        if lines.contains(where: { $0.hasPrefix("proxies:") }) {
            let document = try VPNClashImport.document(body)
            guard let proxies = document["proxies"] as? [Any] else { throw VPNImportError.malformed }
            return try records(proxies, VPNClashImport.node)
        }
        return try links(lines)
    }

    private static func records(_ records: [Any], _ parse: ([String: Any]) throws -> VPNNode) throws -> VPNImportResult {
        try collect(records) { record in
            guard let object = record as? [String: Any] else { throw VPNImportError.malformed }
            return try parse(object)
        }
    }

    private static func nativeNode(_ raw: [String: Any]) throws -> VPNNode {
        if raw["protocol"] != nil { return try VPNXrayImport.parse(raw) }
        var obj = raw
        let name = obj.removeValue(forKey: "tag") as? String
        guard let kind = obj["type"] as? String else { throw VPNImportError.unsupported }
        if VPNEndpointImport.kinds.contains(kind) { return try VPNEndpointImport.parse(obj, name: name) }
        guard let host = obj["server"] as? String, VPNEndpointImport.int(obj["server_port"], in: 1...65535) != nil else { throw VPNImportError.unsupported }
        obj["server"] = try VPNOutboundParser.canonicalHost(host)
        let node = try VPNImport.node(name: name, outbound: obj)
        do { _ = try VPNTunnelConfig.approvedOutbound(node) }
        catch { throw VPNImportError.unsupported }
        switch kind {
        case "shadowsocks": guard obj["method"] is String, obj["password"] is String else { throw VPNImportError.malformed }
        case "vmess", "vless", "tuic":
            guard let uuid = obj["uuid"] as? String, UUID(uuidString: uuid) != nil else { throw VPNImportError.malformed }
        case "trojan", "anytls": guard obj["password"] is String else { throw VPNImportError.malformed }
        default: break
        }
        return node
    }

    private static func links(_ lines: [String]) throws -> VPNImportResult {
        try collect(lines.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && !$0.hasPrefix("#") }) { item in
            guard item.utf8.count <= 32_768 else { throw VPNImportError.malformed }
            return try VPNOutboundParser.parse(item)
        }
    }

    private static func collect<T>(_ entries: [T], parse: (T) throws -> VPNNode) throws -> VPNImportResult {
        guard !entries.isEmpty else { throw VPNImportError.emptyList }
        guard entries.count <= 4096 else { throw VPNImportError.tooLarge }
        var nodes: [VPNNode] = []
        var seen = Set<String>()
        var summary = VPNImportSummary()
        var issue = VPNImportError.unsupported
        for entry in entries {
            summary.received += 1
            do {
                let node = try parse(entry)
                if seen.insert(node.id).inserted { nodes.append(node) }
                else { summary.duplicates += 1 }
            } catch {
                let reason = error as? VPNImportError ?? .malformed
                if summary.skipped == 0 || reason == .unsupportedClient { issue = reason }
                switch reason {
                case .unsupportedXHTTP: summary.xhttp += 1
                case .encrypted, .unsupportedClient: summary.serviceRecords += 1
                case .malformed: summary.malformed += 1
                default: summary.unsupported += 1
                }
            }
        }
        guard !nodes.isEmpty else { throw issue }
        return VPNImportResult(nodes: nodes, skipped: summary.skipped, summary: summary)
    }

    static func fetch(_ url: URL) async throws -> VPNImportResult {
        try await fetch(url, configuration: .ephemeral)
    }

    static func fetch(_ url: URL, clientID: UUID? = nil, configuration config: URLSessionConfiguration = .ephemeral) async throws -> VPNImportResult {
        guard let origin = subscriptionOrigin(url) else { throw VPNImportError.https }
        let redirect = VPNSubscriptionRedirect(origin: origin, clientID: clientID)
        guard let initial = redirect.request(to: url) else { throw VPNImportError.https }
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        // Session-wide identity headers would also be applied to cross-origin redirects.
        config.httpAdditionalHeaders = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 25
        config.timeoutIntervalForResource = 60
        let body = AsyncThrowingStream<Data, Error>.makeStream()
        let delegate = VPNSubscriptionBody(redirect: redirect, completion: body.continuation)
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            try Task.checkCancellation()
            session.dataTask(with: initial).resume()
            var iterator = body.stream.makeAsyncIterator()
            let received = try await iterator.next()
            try Task.checkCancellation()
            guard let received else { throw VPNImportError.download }
            guard let text = String(data: received, encoding: .utf8) else { throw VPNImportError.unsupported }
            return try parse(text)
        } catch let error as VPNImportError {
            if error == .empty || error == .emptyList { throw VPNImportError.emptySubscription }
            throw error
        } catch {
            if Task.isCancelled || (error as? URLError)?.code == .cancelled { throw VPNImportError.cancelled }
            throw VPNImportError.download
        }
    }

    static func acceptsSubscriptionURL(_ url: URL) -> Bool {
        guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false), parts.scheme?.lowercased() == "https",
              parts.percentEncodedUser == nil, parts.percentEncodedPassword == nil,
              let host = parts.encodedHost, (try? VPNOutboundParser.canonicalHost(host)) != nil,
              let serialized = parts.string, let range = parts.rangeOfHost else { return false }
        // Foundation reports nil for an explicitly empty or overflowing port as well as an omitted one.
        if serialized[range.upperBound...].hasPrefix(":") {
            guard let port = parts.port, (1...65535).contains(port) else { return false }
        }
        return true
    }

    static func subscriptionOrigin(_ url: URL) -> String? {
        guard acceptsSubscriptionURL(url), let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let host = parts.encodedHost, let name = try? VPNOutboundParser.canonicalHost(host) else { return nil }
        let canonical = name.contains(":") ? "[\(name)]" : name
        return "https://\(canonical):\(parts.port ?? 443)"
    }

    static func decodedBase64(_ source: String, wrapped: Bool = false) -> Data? {
        var encoded = source.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        if wrapped { encoded.removeAll(where: \.isWhitespace) }
        guard !encoded.isEmpty else { return nil }
        let remainder = encoded.utf8.count % 4
        if remainder == 1 { return nil }
        if remainder != 0 { encoded.append(String(repeating: "=", count: 4 - remainder)) }
        return Data(base64Encoded: encoded)
    }

    static func node(name: String?, outbound: [String: Any], address: (String, Int)? = nil) throws -> VPNNode {
        guard let kind = outbound["type"] as? String, let host = address?.0 ?? (outbound["server"] as? String),
              let port = address?.1 ?? (outbound["server_port"] as? Int) else { throw VPNImportError.malformed }
        let json = try JSONSerialization.data(withJSONObject: outbound, options: [.sortedKeys, .withoutEscapingSlashes])
        let id = SHA256.hash(data: json).map { String(format: "%02x", $0) }.joined()
        let display = (name ?? "").unicodeScalars.filter {
            $0.properties.generalCategory != .format && !CharacterSet.controlCharacters.contains($0)
        }
        let label = String(String(display).trimmingCharacters(in: .whitespacesAndNewlines).prefix(160))
        if isUnsupportedClientNotice(label: label, host: host) { throw VPNImportError.unsupportedClient }
        let transport = (outbound["transport"] as? [String: Any])?["type"] as? String
        return VPNNode(id: id, name: label.isEmpty ? host : label, kind: kind, host: host, port: port,
                       outboundJSON: json, transport: transport == "xhttp" ? transport : nil)
    }

    private static func isUnsupportedClientNotice(label: String, host: String) -> Bool {
        let marker = label.lowercased().split { !$0.isLetter && !$0.isNumber }.joined(separator: " ")
        guard ["app not supported", "приложение не поддерживается"].contains(marker) else { return false }
        let domain = host.hasSuffix(".") ? String(host.dropLast()) : host
        if ["::", "::1", "localhost", "0.0.0.0"].contains(domain) || domain.hasSuffix(".localhost")
            || domain == "invalid" || domain.hasSuffix(".invalid") { return true }
        var address = in_addr()
        return inet_pton(AF_INET, domain, &address) == 1 && (UInt32(bigEndian: address.s_addr) >> 24) == 127
    }
}

private final class VPNSubscriptionBody: NSObject, URLSessionDataDelegate {
    let redirect: VPNSubscriptionRedirect
    let completion: AsyncThrowingStream<Data, Error>.Continuation
    private let data = OSAllocatedUnfairLock(initialState: Data())

    init(redirect: VPNSubscriptionRedirect, completion: AsyncThrowingStream<Data, Error>.Continuation) {
        self.redirect = redirect
        self.completion = completion
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        redirect.urlSession(session, task: task, willPerformHTTPRedirection: response,
                            newRequest: request, completionHandler: completionHandler)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let error: VPNImportError?
        if let http = response as? HTTPURLResponse {
            if [401, 403, 410].contains(http.statusCode) { error = .credentials }
            else if !(200..<300).contains(http.statusCode) { error = .download }
            else if response.expectedContentLength > VPNImport.maxBytes { error = .tooLarge }
            else { error = nil }
        } else { error = .download }
        if let error {
            completion.finish(throwing: error)
            completionHandler(.cancel)
        } else { completionHandler(.allow) }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
        let fits = data.withLock { body in
            guard chunk.count <= VPNImport.maxBytes - body.count else { return false }
            body.append(chunk)
            return true
        }
        if !fits {
            completion.finish(throwing: VPNImportError.tooLarge)
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error { completion.finish(throwing: error) }
        else {
            completion.yield(data.withLock { $0 })
            completion.finish()
        }
    }
}

final class VPNSubscriptionRedirect: NSObject, URLSessionTaskDelegate {
    let origin: String
    let clientID: UUID?

    init(origin: String, clientID: UUID?) {
        self.origin = origin
        self.clientID = clientID
    }

    func request(to destination: URL?) -> URLRequest? {
        guard let destination, let target = VPNImport.subscriptionOrigin(destination) else { return nil }
        var result = URLRequest(url: destination)
        result.setValue("Potok/2.2", forHTTPHeaderField: "User-Agent")
        result.setValue("text/plain, application/octet-stream;q=0.8, application/json;q=0.7, application/yaml;q=0.6, text/yaml;q=0.6", forHTTPHeaderField: "Accept")
        if target == origin, let clientID {
            let os = ProcessInfo.processInfo.operatingSystemVersion
            result.setValue(clientID.uuidString.lowercased(), forHTTPHeaderField: "x-hwid")
            result.setValue("macOS", forHTTPHeaderField: "x-device-os")
            result.setValue("\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)", forHTTPHeaderField: "x-ver-os")
            result.setValue("Mac", forHTTPHeaderField: "x-device-model")
        }
        return result
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        // Recreate the GET to avoid forwarding Referer, Authorization, cookies or provider headers.
        completionHandler(self.request(to: request.url))
    }
}
