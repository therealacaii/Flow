import CryptoKit
import Darwin
import Foundation

enum VPNObservationStatus: String, Codable, Sendable {
    case routed, closed, failed, rejected
}

struct VPNObservationEvent: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let host: String?
    let ip: String?
    let processPath: String?
    let network: String
    let port: Int
    let outbound: String?
    let ruleID: UUID?
    let usedDefault: Bool
    let status: VPNObservationStatus
    var executablePath: String? = nil
    var responsiblePath: String? = nil
}

struct VPNObservationCapture: Codable, Sendable {
    let events: [VPNObservationEvent]
    let dropped: Int
    let timedOut: Bool
}

struct VPNObservedGroupStatus: Decodable, Sendable {
    let selected: String
    let reason: String
    var udpSelected: String? = nil
    var udpReason: String? = nil

    enum CodingKeys: String, CodingKey {
        case selected, reason
        case udpSelected = "udp_selected"
        case udpReason = "udp_reason"
    }
}

/// The loopback diagnostics channel is independent of system proxy settings.
/// Requests and replies are signed; the random per-engine key is never sent over HTTP.
struct VPNObservationEndpoint: Equatable, Sendable {
    let port: UInt16
    private let key: SymmetricKey

    init(excluding occupied: Set<UInt16> = []) throws {
        for _ in 0..<(occupied.count + 8) {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { break }
            defer { Darwin.close(fd) }
            var address = sockaddr_in()
            address.sin_family = sa_family_t(AF_INET)
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            var size = socklen_t(address.sin_len)
            let allocated = withUnsafeMutablePointer(to: &address) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, size) == 0 && getsockname(fd, $0, &size) == 0
                }
            }
            let port = UInt16(bigEndian: address.sin_port)
            if allocated && port > 1023 && !occupied.contains(port) {
                self.port = port
                self.key = .init(size: .bits256)
                return
            }
        }
        throw Self.unavailable
    }

    static let unavailable = VPNIssue("Канал диагностики недоступен. Проверьте подключение Flow.")
    static let expired = VPNIssue("Замер завершён ядром. Начните новую проверку.")

    func attach(to data: Data, rules: [VPNRouteRule]) throws -> Data {
        guard var config = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              var route = config["route"] as? [String: Any],
              let emitted = route["rules"] as? [[String: Any]] else { throw Self.unavailable }
        // DNS resolves may precede a packet endpoint or the final route. Only
        // terminal user routes carry IDs. Bridge routes and guards can also
        // terminate a flow, so locate each user rule by its emitted predicate.
        let enabled = try RoutingRuleMatcher.entries(rules)
        let terminals = emitted.indices.filter {
            let action = emitted[$0]["action"] as? String
            return action == "route" || action == "reject"
        }
        var ids = Array(repeating: "", count: emitted.count)
        var candidates = terminals[...]
        for (rule, matcher) in enabled.reversed() {
            let condition = matcher.kernelMatch()
            guard let match = candidates.lastIndex(where: { index in
                condition.allSatisfy { (emitted[index][$0.key] as? NSObject)?.isEqual($0.value) == true }
            }) else { continue }
            ids[candidates[match]] = rule.id.uuidString
            candidates = candidates[..<match]
        }
        let options: [String: Any] = ["port": Int(port), "key": key.withUnsafeBytes { Data($0).base64EncodedString() }, "rules": ids]
        route["flow_observation"] = options
        // The core initializes its process searcher here. It only requests identities
        // during diagnosis or when enabled matching rules already require them.
        config["route"] = route
        let encoded = try JSONSerialization.data(withJSONObject: config)
        guard encoded.count <= 2 * 1024 * 1024 else { throw VPNIssue("Конфигурация слишком велика.") }
        return encoded
    }

    func groups() async throws -> [String: VPNObservedGroupStatus] {
        let data = try await request(method: "GET", action: "groups", session: "")
        return try JSONDecoder().decode([String: VPNObservedGroupStatus]?.self, from: data) ?? [:]
    }

    func start() async throws -> VPNObservationSession {
        let id = Self.identifier()
        let session = VPNObservationSession(endpoint: self, id: id)
        try Task.checkCancellation()
        do {
            // Complete the handshake even if the sheet closes during the request.
            // Otherwise a cancelled URLSession could discard an already-accepted start.
            _ = try await Task { try await request(method: "POST", action: "start", session: id) }.value
            try Task.checkCancellation()
            return session
        } catch {
            await session.cancel()
            throw error
        }
    }

    private static func identifier() -> String { UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased() }

    fileprivate func request(method: String, action: String, session: String) async throws -> Data {
        let nonce = Self.identifier()
        let timestamp = String(Int(Date().timeIntervalSince1970))
        let path = "/flow/" + action
        var req = URLRequest(url: URL(string: "http://127.0.0.1:\(port)" + path)!)
        req.httpMethod = method
        req.timeoutInterval = 5
        let text = [method, path, timestamp, nonce, session].joined(separator: "\n")
        let signature = HMAC<SHA256>.authenticationCode(for: Data(text.utf8), using: key)
        req.setValue(signature.map { String(format: "%02x", $0) }.joined(), forHTTPHeaderField: "X-Flow-Mac")
        req.setValue(nonce, forHTTPHeaderField: "X-Flow-Nonce")
        req.setValue(timestamp, forHTTPHeaderField: "X-Flow-Time")
        req.setValue(session, forHTTPHeaderField: "X-Flow-Session")
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.urlCredentialStorage = nil
        cfg.connectionProxyDictionary = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0, "ExceptionsList": ["127.0.0.1"]]
        let client = URLSession(configuration: cfg, delegate: ObservationRedirectPolicy(), delegateQueue: nil)
        defer { client.invalidateAndCancel() }
        do {
            let (bytes, raw) = try await client.bytes(for: req)
            guard let http = raw as? HTTPURLResponse else { throw Self.unavailable }
            if http.statusCode == 410 { throw Self.expired }
            guard http.statusCode == 200, let hex = http.value(forHTTPHeaderField: "X-Flow-Mac"), hex.utf8.count == 64 else { throw Self.unavailable }
            var data = Data()
            for try await byte in bytes {
                guard data.count < 2 * 1024 * 1024 else { throw Self.unavailable }
                data.append(byte)
            }
            var mac = Data()
            var index = hex.startIndex
            for _ in 0..<32 {
                guard let end = hex.index(index, offsetBy: 2, limitedBy: hex.endIndex),
                      let byte = UInt8(hex[index..<end], radix: 16) else { throw Self.unavailable }
                mac.append(byte)
                index = end
            }
            var signed = Data((nonce + "\n").utf8)
            signed.append(data)
            guard HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: signed, using: key) else { throw Self.unavailable }
            return data
        } catch let error as VPNIssue { throw error }
        catch { throw Self.unavailable }
    }
}

private final class ObservationRedirectPolicy: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

struct VPNObservationSession: Sendable {
    fileprivate let endpoint: VPNObservationEndpoint
    fileprivate let id: String

    func finish() async throws -> VPNObservationCapture {
        do {
            let data = try await endpoint.request(method: "POST", action: "finish", session: id)
            return try JSONDecoder().decode(VPNObservationCapture.self, from: data)
        } catch {
            await cancel()
            throw error
        }
    }

    func cancel() async {
        // The parent task may already be cancelled when a check is dismissed.
        _ = await Task { try? await endpoint.request(method: "POST", action: "cancel", session: id) }.value
    }
}

extension VPNModel {
    var observationScopeDescription: String? {
        if tunnel.state == .connected {
            if engine.state == .connected {
                return tr("Проверка видит новые соединения системного туннеля Flow. Локальный прокси работает отдельно.")
            }
            return tr("Проверка видит новые соединения, которые попали в системный туннель Flow.")
        }
        if engine.state == .connected {
            return tr("Проверка видит новые соединения приложений, настроенных на локальный прокси Flow.")
        }
        return nil
    }

    var observationEndpoint: VPNObservationEndpoint? {
        if tunnel.state == .connected { return observedTunnelSettings == nil ? nil : tunnel.observationEndpoint }
        if engine.state == .connected { return engine.observationEndpoint }
        return nil
    }
}
