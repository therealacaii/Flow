import CFNetwork
import Darwin
import dnssd
import Foundation
import Network
import Security
import SystemConfiguration

enum RouteService: String, Codable, CaseIterable, Sendable {
    case https, imaps, smtps

    var port: NWEndpoint.Port {
        switch self {
        case .https: .https
        case .imaps: 993
        case .smtps: 465
        }
    }

    var title: String {
        switch self {
        case .https: "HTTPS · 443"
        case .imaps: tr("IMAP с TLS · 993")
        case .smtps: tr("SMTP с TLS · 465")
        }
    }

    func targetID(for domain: String) -> String {
        self == .https ? domain : "\(domain):\(port.rawValue)"
    }
}

enum RouteExpectation: String, Codable, CaseIterable {
    case any, direct, tunnel, proxy
    var title: String {
        switch self {
        case .any: tr("Любой маршрут")
        case .direct: tr("Физический интерфейс")
        case .tunnel: tr("Туннель")
        case .proxy: tr("Системный прокси")
        }
    }
}

enum RouteKind: String, Codable {
    case direct, tunnel, local, proxy, unknown
    var title: String {
        switch self {
        case .direct: tr("Физический интерфейс")
        case .tunnel: tr("Туннель")
        case .local: tr("Локальный интерфейс")
        case .proxy: tr("Системный прокси")
        case .unknown: tr("Маршрут не подтверждён")
        }
    }
}

struct RouteObservation: Codable, Equatable {
    var kind: RouteKind
    var interface: String?
    var label: String { [kind.title, interface].compactMap { $0 }.joined(separator: " · ") }
}

struct RouteStep: Codable, Equatable {
    enum Status: String, Codable { case ok, failed, skipped }
    var status: Status
    var detail: String
    var technicalDetail: String?
    var label: String {
        switch status {
        case .ok: return tr("готово")
        case .failed, .skipped:
            if detail.hasPrefix("ошибка DNS "), let code = Int(detail.dropFirst("ошибка DNS ".count)) {
                return tr("ошибка DNS \(code)")
            }
            return tr(verbatim: detail)
        }
    }
    static let ok = Self(status: .ok, detail: "")
    static func skipped(_ detail: String) -> Self { Self(status: .skipped, detail: detail) }
    static func failed(_ detail: String, technicalDetail: String? = nil) -> Self {
        Self(status: .failed, detail: detail, technicalDetail: technicalDetail)
    }

    static func connectionFailure(_ error: NWError) -> Self {
        let hint: String
        switch error {
        case .posix(.ECONNREFUSED): hint = "Соединение отклонено. Проверьте, принимает ли сервис подключения на указанном порту."
        case .posix(.ETIMEDOUT): hint = "Ответ не пришёл вовремя. Проверьте доступность сервиса."
        case .dns: hint = "Не удалось разрешить сетевое имя."
        case .tls: hint = "Не удалось установить защищённое TLS-соединение."
        default: hint = "Не удалось установить соединение."
        }
        return .failed(hint, technicalDetail: error.localizedDescription)
    }
}

struct RouteFamilyReport: Codable, Equatable {
    var addresses: [String]
    var dns: RouteStep
    var selectedAddress: String?
    var tcp: RouteStep = .skipped("—")
    var tls: RouteStep = .skipped("—")
    var path: RouteObservation?
}

struct RouteHTTPSReport: Codable, Equatable {
    var configuredProxy: String
    var https: RouteStep
    var proxyUsed: Bool?
    var statusCode: Int?
    var path: RouteObservation?

    var proxyLabel: String { tr(verbatim: configuredProxy) }
}

struct RouteReport: Codable, Equatable {
    var date: Date
    var ipv4: RouteFamilyReport
    var ipv6: RouteFamilyReport
    var web: RouteHTTPSReport?

    func differences(from old: Self) -> [String] {
        var changes: [String] = []
        func compare(_ label: String, _ previous: String, _ latest: String) {
            if previous != latest { changes.append("\(label): \(previous) → \(latest)") }
        }
        func list(_ ips: [String]) -> String { ips.isEmpty ? tr("нет адресов") : ips.sorted().joined(separator: ", ") }
        for (family, new, previous) in [("IPv4", ipv4, old.ipv4), ("IPv6", ipv6, old.ipv6)] {
            compare(family + tr(" · адреса"), list(previous.addresses), list(new.addresses))
            compare(family + tr(" · проверенный адрес"), previous.selectedAddress ?? "—", new.selectedAddress ?? "—")
            compare(family + " · DNS", previous.dns.label, new.dns.label)
            compare(family + " · TCP", previous.tcp.label, new.tcp.label)
            compare(family + " · TLS", previous.tls.label, new.tls.label)
            compare(family + tr(" · интерфейс"), previous.path?.label ?? tr("неизвестен"), new.path?.label ?? tr("неизвестен"))
        }
        compare(tr("Конфигурация прокси"), old.web?.proxyLabel ?? tr("без прокси"), web?.proxyLabel ?? tr("без прокси"))
        compare(tr("HTTPS системы"), old.web?.https.label ?? "—", web?.https.label ?? "—")
        compare(tr("Код HTTP"), old.web?.statusCode.map(String.init) ?? "—", web?.statusCode.map(String.init) ?? "—")
        func proxyUsage(_ value: Bool?) -> String {
            switch value {
            case true?: tr("Через системный прокси")
            case false?: tr("Без системного прокси")
            case nil: tr("Не удалось определить")
            }
        }
        compare(tr("Фактическое использование прокси"), proxyUsage(old.web?.proxyUsed), proxyUsage(web?.proxyUsed))
        compare(tr("Путь HTTPS"), old.web?.path?.label ?? tr("неизвестен"), web?.path?.label ?? tr("неизвестен"))
        return changes
    }

    var connectionSummary: String {
        if let web {
            if web.statusCode == 407 { return tr("HTTP 407. Прокси требует входа.") }
            if web.https.status != .ok { return tr("HTTPS-соединение не подтверждено.") }
            if let status = web.statusCode {
                return tr("HTTPS работает. Сервис ответил HTTP \(status).")
            }
            return tr("HTTPS-соединение установлено.")
        }
        switch (ipv4.tls.status == .ok, ipv6.tls.status == .ok) {
        case (true, true): return tr("TLS подтверждён для IPv4 и IPv6.")
        case (true, false): return tr("TLS подтверждён только для IPv4.")
        case (false, true): return tr("TLS подтверждён только для IPv6.")
        case (false, false):
            return ipv4.addresses.isEmpty && ipv6.addresses.isEmpty
                ? tr("DNS не вернул адрес для проверки.")
                : tr("TLS-соединение не подтверждено.")
        }
    }

    // A configured proxy (including PAC) is not evidence that the request used it.
    // An observed physical interface or tunnel describes Flow's socket only.
    var observedPath: String {
        if let web {
            guard let used = web.proxyUsed else { return RouteKind.unknown.title }
            if used { return tr("Через системный прокси") }
            return web.path?.label ?? tr("Без системного прокси")
        }
        let summaries = [("IPv4", ipv4), ("IPv6", ipv6)].compactMap { family, result -> String? in
            guard !result.addresses.isEmpty else { return nil }
            return "\(family): \(result.path?.label ?? RouteKind.unknown.title)"
        }
        return summaries.isEmpty ? RouteKind.unknown.title : summaries.joined(separator: " · ")
    }

    func verdict(for expected: RouteExpectation) -> String? {
        guard expected != .any else { return nil }
        let paths: [RouteKind]
        if let web {
            // A proxy can itself use a tunnel, even when its client socket is on lo0.
            // Metrics describe this HTTPS transaction and do not expose the proxy's outbound path.
            if expected == .proxy, let used = web.proxyUsed {
                return used ? tr("Маршрут совпадает") : tr("Расхождение с ожиданием")
            }
            if web.proxyUsed != false { return tr("Недостаточно данных") }
            paths = [web.path?.kind ?? .unknown]
        } else {
            paths = [ipv4, ipv6].compactMap { family in
                family.addresses.isEmpty ? nil : (family.path?.kind ?? .unknown)
            }
        }
        let known = paths.filter { $0 != .unknown }
        if known.contains(where: { $0.rawValue != expected.rawValue }) { return tr("Расхождение с ожиданием") }
        if known.isEmpty || known.count < paths.count { return tr("Недостаточно данных") }
        return tr("Маршрут совпадает")
    }
}

enum RouteProbe {
    // Foundation's URL parser converts internationalized host names to IDNA ASCII.
    static func domain(_ input: String) -> String? {
        var raw = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if raw.hasSuffix(".") { raw.removeLast() }
        guard !raw.isEmpty,
              !raw.contains(where: { $0.isWhitespace || "/:@[]\\%?#".contains($0) }),
              let host = URL(string: "https://"+raw)?.host(percentEncoded: false), host.utf8.count <= 253 else { return nil }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.allSatisfy({ label in
            !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
            label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
        }), IPv4Address(host) == nil else { return nil }
        return host
    }

    typealias ConnectionProbe = @Sendable (String, String, Bool, NWEndpoint.Port) async -> (RouteStep, RouteObservation?)

    static func run(_ host: String, service: RouteService = .https,
                    connection: @escaping ConnectionProbe = RouteProbe.connect) async -> RouteReport {
        let proxy = service == .https ? proxyType(for: host) : nil
        async let v4 = family(host: host, ipv6: false, port: service.port, viaProxy: proxy != nil, connection: connection)
        async let v6 = family(host: host, ipv6: true, port: service.port, viaProxy: proxy != nil, connection: connection)
        var web: RouteHTTPSReport?
        if let proxy {
            web = await systemHTTPS(host, configured: proxy)
        }
        return await RouteReport(date: Date(), ipv4: v4, ipv6: v6, web: web)
    }

    private static func family(host: String, ipv6: Bool, port: NWEndpoint.Port, viaProxy: Bool,
                               connection: ConnectionProbe) async -> RouteFamilyReport {
        var result = await Task.detached(priority: .utility) { resolve(host, ipv6: ipv6) }.value
        guard let address = result.addresses.first, !Task.isCancelled else { return result }
        guard !viaProxy else {
            result.tcp = .skipped("через системную конфигурацию")
            result.tls = result.tcp
            return result
        }
        result.selectedAddress = address
        let tcp = await connection(host, address, false, port)
        result.tcp = tcp.0
        result.path = tcp.1
        if result.tcp.status == .ok && !Task.isCancelled {
            let tls = await connection(host, address, true, port)
            result.tls = tls.0
            result.path = tls.1 ?? result.path
        }
        return result
    }

    private final class Answers {
        var addresses: [String] = []
        var done = false
        var error: DNSServiceErrorType = 0
    }

    static func resolve(_ domain: String, ipv6: Bool, interfaceIndex: UInt32 = 0) -> RouteFamilyReport {
        let answers = Answers()
        var ref: DNSServiceRef?
        let proto = UInt32(ipv6 ? kDNSServiceProtocol_IPv6 : kDNSServiceProtocol_IPv4)
        let code = DNSServiceGetAddrInfo(&ref, 0, interfaceIndex, proto, domain, { _, flags, _, error, _, address, _, raw in
            guard let raw else { return }
            let state = Unmanaged<Answers>.fromOpaque(raw).takeUnretainedValue()
            state.error = error
            if error == 0, flags & UInt32(kDNSServiceFlagsAdd) != 0, let address,
               let ip = RouteProbe.numericAddress(address), !state.addresses.contains(ip) {
                state.addresses.append(ip)
            }
            state.done = error != 0 || flags & UInt32(kDNSServiceFlagsMoreComing) == 0
        }, Unmanaged.passUnretained(answers).toOpaque())
        guard code == 0, let ref else { return RouteFamilyReport(addresses: [], dns: .failed("ошибка DNS \(code)")) }
        defer { DNSServiceRefDeallocate(ref) }
        let deadline = ProcessInfo.processInfo.systemUptime + 4
        var descriptor = pollfd(fd: DNSServiceRefSockFD(ref), events: Int16(POLLIN), revents: 0)
        while !answers.done {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            guard remaining > 0 else { break }
            let result = poll(&descriptor, 1, Int32(remaining * 1000))
            if result == -1 && errno == EINTR { continue }
            guard result > 0 else { break }
            let read = DNSServiceProcessResult(ref)
            if read != 0 { answers.error = read; break }
        }
        if !answers.addresses.isEmpty { return RouteFamilyReport(addresses: answers.addresses, dns: .ok) }
        let noRecord = answers.error == kDNSServiceErr_NoSuchRecord || answers.error == kDNSServiceErr_NoSuchName
        let detail = noRecord ? "нет записи" : (answers.error == 0 ? "тайм-аут DNS" : "ошибка DNS \(answers.error)")
        return RouteFamilyReport(addresses: [], dns: .failed(detail))
    }

    private static func numericAddress(_ address: UnsafePointer<sockaddr>) -> String? {
        var bytes = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(address, socklen_t(address.pointee.sa_len), &bytes, socklen_t(bytes.count),
                          nil, 0, NI_NUMERICHOST) == 0 else { return nil }
        return bytes.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    }

    private static func addressKey(_ address: String) -> Data? {
        let plain = String(address.split(separator: "%", maxSplits: 1).first ?? "")
        return IPv4Address(plain)?.rawValue ?? IPv6Address(plain)?.rawValue
    }

    static func interface(forLocal address: String?, scope: String? = nil) -> RouteObservation? {
        guard let address, let key = addressKey(address) else { return nil }
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return nil }
        defer { freeifaddrs(first) }
        var matches = Set<String>()
        var node: UnsafeMutablePointer<ifaddrs>? = first
        while let item = node?.pointee {
            if let local = item.ifa_addr, [AF_INET, AF_INET6].contains(Int32(local.pointee.sa_family)),
               let ip = numericAddress(local), addressKey(ip) == key {
                matches.insert(String(cString: item.ifa_name))
            }
            node = item.ifa_next
        }
        let name: String
        if let scope, matches.contains(scope) { name = scope }
        else if matches.count == 1, let unique = matches.first { name = unique }
        else { return nil }
        var kind = RouteKind.unknown
        if ["utun","tun","ppp","ipsec","tap"].contains(where: { name.hasPrefix($0) }) { kind = .tunnel }
        else if name.hasPrefix("lo") { kind = .local }
        else if let all = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface],
                let item = all.first(where: { SCNetworkInterfaceGetBSDName($0) as String? == name }) {
            let type = SCNetworkInterfaceGetInterfaceType(item)
            if type == kSCNetworkInterfaceTypeEthernet || type == kSCNetworkInterfaceTypeIEEE80211 {
                kind = .direct
            }
        }
        return RouteObservation(kind: kind, interface: name)
    }

    private static func observation(_ connection: NWConnection) -> RouteObservation? {
        guard case let .hostPort(host, _) = connection.currentPath?.localEndpoint else { return nil }
        switch host {
        case .ipv4(let ip): return interface(forLocal: ip.debugDescription, scope: ip.interface?.name)
        case .ipv6(let ip): return interface(forLocal: ip.debugDescription, scope: ip.interface?.name)
        default: return nil
        }
    }

    private final class ConnectionAttempt: @unchecked Sendable {
        // The network callback and the deadline are both scheduled on this serial queue.
        let queue = DispatchQueue(label: "FlowMeter.route.connection", qos: .utility)
        let connection: NWConnection
        var continuation: CheckedContinuation<(RouteStep, RouteObservation?), Never>?

        init(_ connection: NWConnection) { self.connection = connection }
        func finish(_ state: RouteStep) {
            guard let continuation else { return }
            self.continuation = nil
            let path = state.status == .ok ? observation(connection) : nil
            connection.stateUpdateHandler = nil
            connection.cancel()
            continuation.resume(returning: (state, path))
        }
    }

    static func connect(host: String, address: String, tls: Bool, port: NWEndpoint.Port = .https) async -> (RouteStep, RouteObservation?) {
        let security = tls ? NWProtocolTLS.Options() : nil
        if let security { sec_protocol_options_set_tls_server_name(security.securityProtocolOptions, host) }
        let params = NWParameters(tls: security, tcp: NWProtocolTCP.Options())
        let connection = NWConnection(host: NWEndpoint.Host(address), port: port, using: params)
        let attempt = ConnectionAttempt(connection)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let cancelled = Task.isCancelled
                attempt.queue.async {
                    attempt.continuation = continuation
                    guard !cancelled else { attempt.finish(.skipped("отменено")); return }
                    connection.stateUpdateHandler = { state in
                        switch state {
                        case .ready: attempt.finish(.ok)
                        case .failed(let error), .waiting(let error):
                            attempt.finish(.connectionFailure(error))
                        default: break
                        }
                    }
                    connection.start(queue: attempt.queue)
                    attempt.queue.asyncAfter(deadline: .now() + 4) { attempt.finish(.failed("тайм-аут")) }
                }
            }
        } onCancel: { attempt.queue.async { attempt.finish(.skipped("отменено")) } }
    }

    static func proxyType(for host: String) -> String? {
        guard let url = URL(string: "https://"+host),
              let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue(),
              let entries = CFNetworkCopyProxiesForURL(url as CFURL, settings).takeRetainedValue() as? [[String: Any]],
              let type = entries.first?[kCFProxyTypeKey as String] as? String else { return "Системная конфигурация" }
        if type == kCFProxyTypeNone as String { return nil }
        if type == kCFProxyTypeAutoConfigurationJavaScript as String ||
            type == kCFProxyTypeAutoConfigurationURL as String { return "PAC" }
        if type == kCFProxyTypeSOCKS as String { return "SOCKS" }
        if type == kCFProxyTypeHTTPS as String { return "HTTPS-прокси" }
        if type == kCFProxyTypeHTTP as String { return "HTTP-прокси" }
        return "Системный прокси"
    }

    final class WebMetrics: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        typealias Observation = (isProxy: Bool, localAddress: String?)
        private let metrics = AsyncStream<Observation>.makeStream(bufferingPolicy: .bufferingNewest(1))

        func observation() async -> Observation? {
            // URLSession can deliver metrics separately from resuming data(for:).
            await withTaskGroup(of: Observation?.self) { group in
                group.addTask { [metrics] in
                    var observations = metrics.stream.makeAsyncIterator()
                    return await observations.next()
                }
                group.addTask {
                    try? await Task.sleep(for: .milliseconds(500))
                    return nil
                }
                let observation = await group.next() ?? nil
                group.cancelAll()
                return observation
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
            record(metrics.transactionMetrics.last.map { ($0.isProxyConnection, $0.localAddress) })
        }

        func record(_ observation: Observation?) {
            if let observation { metrics.continuation.yield(observation) }
            metrics.continuation.finish()
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            let trust = challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust
            completionHandler(trust ? .performDefaultHandling : .rejectProtectionSpace, nil)
        }
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    private static func systemHTTPS(_ host: String, configured: String) async -> RouteHTTPSReport {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 5
        config.timeoutIntervalForResource = 7
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        let metrics = WebMetrics()
        let session = URLSession(configuration: config, delegate: metrics, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var result = RouteHTTPSReport(configuredProxy: configured, https: .skipped("—"))
        guard let url = URL(string: "https://"+host) else { return result }
        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"
        do {
            let (_, response) = try await session.data(for: request)
            let status = (response as? HTTPURLResponse)?.statusCode
            result.statusCode = status
            result.https = status == 407 ? .failed("прокси требует входа") : .ok
            if let (used, address) = await metrics.observation() {
                result.proxyUsed = used
                let route = interface(forLocal: address)
                result.path = used ? RouteObservation(kind: .proxy, interface: route?.interface) : route
            }
        } catch { result.https = .failed("Не удалось получить ответ HTTPS.", technicalDetail: error.localizedDescription) }
        return result
    }
}
