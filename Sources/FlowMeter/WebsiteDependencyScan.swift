import Darwin
import Foundation
import Network

/// Inspects a public document without executing page code or visiting the candidates it discovers.
@MainActor
enum WebsiteDependencyScan {
    private static let maxDocumentBytes = 768 * 1024
    private static let maxResourceBytes = 512 * 1024
    private static let maxTotalBytes = 4 * 1024 * 1024
    private static let maxResources = 24
    private static let maxHosts = 32

    enum ResourceKind: Equatable, Sendable { case document, script, stylesheet }

    struct Response: Sendable {
        let url: URL
        let body: Data
        let transferredBytes: Int

        init(url: URL, body: Data, transferredBytes: Int? = nil) {
            self.url = url
            self.body = body
            self.transferredBytes = transferredBytes ?? body.count
        }
    }

    static func scan(_ url: URL, node: VPNNode, dns: VPNServerDNS = .cloudflare) async throws -> [String] {
        let rejected = VPNIssue("Для поиска адресов укажите публичную HTTPS-страницу.")
        let unavailable = VPNIssue("Не удалось загрузить страницу через выбранный сервер.")
        guard let page = publicURL(url) else { throw rejected }
        guard let port = VPNProbe.ephemeralPort() else { throw unavailable }
        let engine = VPNEngine()
        let deadline = ContinuousClock.now + .seconds(11)
        engine.start(node: node, port: port, observe: true)
        defer { engine.stop() }
        while engine.state == .starting && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(50))
        }
        try Task.checkCancellation()
        guard engine.state == .connected, let endpoint = engine.observationEndpoint else { throw unavailable }

        let observation = try await endpoint.start()
        let transport = Transport(proxyPort: port, deadline: deadline, dns: dns)
        let hosts: [String]
        do {
            hosts = try await inspect(page) { url, kind, limit in
                try await transport.fetch(url, kind: kind, limit: limit)
            }
        } catch {
            await observation.cancel()
            try Task.checkCancellation()
            throw unavailable
        }
        let events = try await observation.finish()
        try Task.checkCancellation()
        guard events.events.contains(where: { $0.outbound == "selected" && $0.status != .rejected }) else { throw unavailable }
        return hosts
    }

    static func publicURL(_ url: URL) -> URL? {
        guard url.absoluteString.utf8.count <= 2_048,
              var parts = URLComponents(url: url, resolvingAgainstBaseURL: true),
              parts.scheme?.lowercased() == "https", parts.user == nil, parts.password == nil,
              parts.port == nil || parts.port == 443,
              let raw = parts.host, let host = RouteProbe.domain(raw),
              let suffix = host.split(separator: ".").last, host.contains("."), suffix.contains(where: \.isLetter),
              !["localhost", "local", "localdomain", "internal", "lan", "onion", "arpa"].contains(suffix) else { return nil }
        parts.scheme = "https"
        parts.host = host
        parts.port = nil
        parts.query = nil
        parts.fragment = nil
        if parts.path.isEmpty { parts.path = "/" }
        return parts.url
    }

    // DNS answers are pinned as numeric destinations. Reject special-use ranges
    // before opening a connection, including mapped and transition addresses.
    static func isPublicAddress(_ address: String) -> Bool {
        if let ip = IPv4Address(address) {
            let b = Array(ip.rawValue)
            switch b[0] {
            case 0, 10, 127, 224...255: return false
            case 100: return !(64...127).contains(b[1])
            case 169: return b[1] != 254
            case 172: return !(16...31).contains(b[1])
            case 192: return b[1] != 168 && !(b[1] == 0 && [0, 2].contains(b[2])) && !(b[1] == 88 && b[2] == 99)
            case 198: return ![18, 19].contains(b[1]) && !(b[1] == 51 && b[2] == 100)
            case 203: return b[1] != 0 || b[2] != 113
            default: return true
            }
        }
        guard let ip = IPv6Address(address), !address.contains("%") else { return false }
        let b = Array(ip.rawValue)
        guard (0x20...0x3f).contains(b[0]) else { return false }
        if b[0] == 0x20 && b[1] == 0x01 {
            return b[2] >= 2 && !(b[2] == 0x0d && b[3] == 0xb8)
        }
        if b[0] == 0x20 && b[1] == 0x02 { return false }
        return !(b[0] == 0x3f && b[1] == 0xff && b[2] < 0x10)
    }

    static func inspect(_ input: URL, load: @escaping @MainActor @Sendable (URL, ResourceKind, Int) async throws -> Response) async throws -> [String] {
        guard let page = publicURL(input), let root = page.host else { throw VPNIssue("Для поиска адресов укажите публичную HTTPS-страницу.") }
        let document = try await load(page, .document, maxDocumentBytes)
        guard document.transferredBytes >= document.body.count, document.transferredBytes <= maxDocumentBytes,
              publicURL(document.url) == document.url, let origin = document.url.host else {
            throw VPNIssue("Не удалось загрузить страницу через выбранный сервер.")
        }
        let html = String(decoding: document.body, as: UTF8.self)
        let references = HTMLReferences(source: html, url: document.url)
        var declared = Set(references.resources.compactMap(\.host))
        var endpoints = references.inlineScripts.reduce(into: Set<String>()) { $0.formUnion(scriptHosts($1, base: document.url)) }
        for style in references.inlineStyles { declared.formUnion(styleHosts(style, base: document.url)) }
        if origin != root { endpoints.insert(origin) }
        var remaining = maxTotalBytes - document.transferredBytes
        var queued = Set<URL>()
        let files = Array(references.files.filter { $0.url.host == origin && queued.insert($0.url).inserted }.prefix(maxResources))
        for start in stride(from: 0, to: files.count, by: 4) {
            try Task.checkCancellation()
            guard remaining > 0 else { break }
            let batch = files[start..<min(files.count, start + 4)]
            let limit = min(remaining / batch.count, maxResourceBytes)
            guard limit > 0 else { break }
            let replies = await withTaskGroup(of: (ResourceKind, Response?).self) { group in
                for (url, kind) in batch {
                    group.addTask {
                        (kind, try? await load(url, kind, limit))
                    }
                }
                var replies: [(ResourceKind, Response?)] = []
                for await reply in group { replies.append(reply) }
                return replies
            }
            for (kind, result) in replies {
                guard let response = result, response.transferredBytes >= response.body.count,
                      response.transferredBytes <= limit, publicURL(response.url) == response.url else {
                    // A failed connection may already have spent its full allowance.
                    remaining -= limit
                    continue
                }
                remaining -= response.transferredBytes
                if let redirectHost = response.url.host { declared.insert(redirectHost) }
                let source = String(decoding: response.body, as: UTF8.self)
                if kind == .script { endpoints.formUnion(scriptHosts(source, base: response.url)) }
                else { declared.formUnion(styleHosts(source, base: response.url)) }
            }
        }
        try Task.checkCancellation()
        func external(_ name: String) -> Bool { !VPNServiceDomains.covers(root, name) }
        let distinctEndpoints = endpoints.filter(external).sorted()
        let other = declared.subtracting(endpoints).filter(external).sorted()
        return Array((distinctEndpoints + other).prefix(maxHosts))
    }

    private static func referencedURL(_ raw: String, base: URL) -> URL? {
        let text = raw.replacingOccurrences(of: "&amp;", with: "&")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, !text.hasPrefix("#"), !text.contains("\\"), !text.contains("$"),
              let url = URL(string: text, relativeTo: base)?.absoluteURL else { return nil }
        return publicURL(url)
    }

    private static let scriptReferences = try! NSRegularExpression(pattern:
        #"(?i)(?:\b(?:fetch|import|importScripts)\s*\(\s*|\bbaseURL\s*:\s*|\.open\(\s*['"]GET['"]\s*,\s*|\baxios\.(?:get|head)\(\s*)['"]([^'"\r\n]{1,2048})['"]"#)
    private static let styleReferences = try! NSRegularExpression(pattern:
        #"(?i)(?:\burl\(\s*|@import\s+)['"]?([^'")\s]{1,2048})"#)

    private static func referencedHosts(_ expression: NSRegularExpression, source: String, base: URL) -> Set<String> {
        let range = NSRange(source.startIndex..<source.endIndex, in: source)
        return Set(expression.matches(in: source, range: range).prefix(512).compactMap { match in
            guard let target = Range(match.range(at: 1), in: source) else { return nil }
            return referencedURL(String(source[target]), base: base)?.host
        })
    }

    private static func scriptHosts(_ source: String, base: URL) -> Set<String> {
        referencedHosts(scriptReferences, source: source, base: base)
    }

    private static func styleHosts(_ source: String, base: URL) -> Set<String> {
        referencedHosts(styleReferences, source: source, base: base)
    }

    @MainActor private struct HTMLReferences {
        let resources: Set<URL>
        let files: [(url: URL, kind: ResourceKind)]
        let inlineScripts: [String]
        let inlineStyles: [String]

        private static let tags = try! NSRegularExpression(pattern:
            #"(?is)<!--.*?(?:-->|$)|<(script|style)\b([^<>]{0,4096})>(.*?)(?:</\1\s*>|$)|<(img|link|iframe|source|audio|video)\b([^<>]{0,4096})>"#)
        private static let attributes = try! NSRegularExpression(pattern:
            #"([A-Za-z][A-Za-z0-9:_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#)

        init(source: String, url: URL) {
            let range = NSRange(source.startIndex..<source.endIndex, in: source)
            var resources = Set<URL>()
            var files: [(URL, ResourceKind)] = []
            var scripts: [String] = []
            var styles: [String] = []
            for match in Self.tags.matches(in: source, range: range).prefix(768) {
                func value(_ index: Int) -> String? { Range(match.range(at: index), in: source).map { String(source[$0]) } }
                guard let tag = (value(1) ?? value(4))?.lowercased() else { continue }
                let attributes = Self.values(value(2) ?? value(5) ?? "")
                func reference(_ key: String) -> URL? {
                    attributes[key].flatMap { WebsiteDependencyScan.referencedURL($0, base: url) }
                }
                switch tag {
                case "script":
                    if let type = attributes["type"]?.lowercased(), !["", "module", "text/javascript", "application/javascript"].contains(type) { continue }
                    if let script = reference("src") {
                        resources.insert(script)
                        files.append((script, .script))
                    } else if attributes["src"] == nil, let code = value(3) { scripts.append(code) }
                case "style":
                    if let style = value(3) { styles.append(style) }
                case "link":
                    guard let href = reference("href"), let kind = attributes["rel"]?.lowercased() else { continue }
                    if kind == "stylesheet" { files.append((href, .stylesheet)) }
                    else if kind == "modulepreload" || (kind == "preload" && attributes["as"] == "script") { files.append((href, .script)) }
                    guard ["stylesheet", "modulepreload", "preload", "icon", "manifest"].contains(kind) else { continue }
                    resources.insert(href)
                default:
                    for key in ["src", "poster"] {
                        if let resource = reference(key) { resources.insert(resource) }
                    }
                }
            }
            self.resources = resources
            self.files = files
            self.inlineScripts = scripts
            self.inlineStyles = styles
        }

        private static func values(_ source: String) -> [String: String] {
            let range = NSRange(source.startIndex..<source.endIndex, in: source)
            var values: [String: String] = [:]
            for match in attributes.matches(in: source, range: range) {
                guard let key = Range(match.range(at: 1), in: source) else { continue }
                let name = source[key].lowercased()
                guard values[name] == nil else { continue }
                values[name] = (2...4).compactMap { Range(match.range(at: $0), in: source) }.first.map { String(source[$0]) }
            }
            return values
        }
    }

    @MainActor struct DNSQuery {
        enum RecordType: UInt16, CaseIterable { case ipv4 = 1, ipv6 = 28 }
        static let mime = "application/dns-message"
        static let maxResponseBytes = 16 * 1024

        let url: URL
        let address: String
        private let name: String
        private let type: RecordType

        init?(name: String, type: RecordType, dns: VPNServerDNS) {
            guard let host = RouteProbe.domain(name) else { return nil }
            var request = [UInt8](repeating: 0, count: 12)
            request[2] = 1 // RD
            request[5] = 1 // one question; RFC 8484 recommends transaction ID zero
            for label in host.split(separator: ".") {
                request.append(UInt8(label.utf8.count))
                request.append(contentsOf: label.utf8)
            }
            request += [0, UInt8(type.rawValue >> 8), UInt8(truncatingIfNeeded: type.rawValue), 0, 1] // root label, QTYPE, IN
            let wire = Data(request).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
            let endpoint = dns.endpoint
            var components = URLComponents()
            components.scheme = "https"
            components.host = endpoint.name
            components.path = "/dns-query"
            components.queryItems = [URLQueryItem(name: "dns", value: wire)]
            guard let url = components.url else { return nil }
            self.url = url
            self.address = endpoint.address
            self.name = host
            self.type = type
        }

        func publicAddresses(in packet: Data) -> [String]? {
            guard (12...Self.maxResponseBytes).contains(packet.count) else { return nil }
            var message = DNSMessage(bytes: Array(packet))
            guard message.word() == 0, let flags = message.word(), flags & 0xfa00 == 0x8000,
                  message.word() == 1, let answerCount = message.word(), answerCount <= 256,
                  message.word() != nil, message.word() != nil, message.name() == name,
                  message.word() == type.rawValue, message.word() == 1 else { return nil }
            let status = flags & 0x000f
            if status == 3 { return [] }
            guard status == 0 else { return nil }

            var aliases: [String: String] = [:]
            var addresses: [String: [String]] = [:]
            for _ in 0..<answerCount {
                guard let owner = message.name(), let recordType = message.word(), let recordClass = message.word(),
                      message.word() != nil, message.word() != nil, let length = message.word(),
                      let record = message.data(count: Int(length)) else { return nil }
                guard recordClass == 1 else { continue }
                if recordType == 5 {
                    var alias = message
                    alias.offset = record.lowerBound
                    guard let target = alias.name(), alias.offset == record.upperBound else { return nil }
                    if let existing = aliases[owner], existing != target { return nil }
                    aliases[owner] = target
                } else if recordType == type.rawValue {
                    let raw = Data(message.bytes[record])
                    let address = type == .ipv4 ? IPv4Address(raw)?.debugDescription : IPv6Address(raw)?.debugDescription
                    guard let address else { return nil }
                    if isPublicAddress(address) { addresses[owner, default: []].append(address) }
                }
            }
            var current = name
            var visited = Set<String>()
            while visited.count < 16, visited.insert(current).inserted {
                guard let target = aliases[current] else { return addresses[current] ?? [] }
                current = target
            }
            return nil
        }

        private struct DNSMessage {
            let bytes: [UInt8]
            var offset = 0

            mutating func data(count: Int) -> Range<Int>? {
                guard count <= bytes.count - offset else { return nil }
                let range = offset..<(offset + count)
                offset = range.upperBound
                return range
            }

            mutating func word() -> UInt16? {
                guard let range = data(count: 2) else { return nil }
                return UInt16(bytes[range.lowerBound]) << 8 | UInt16(bytes[range.lowerBound + 1])
            }

            mutating func name() -> String? {
                var cursor = offset
                var afterPointer: Int?
                var depth = 0
                var length = 1
                var labels: [String] = []
                while cursor < bytes.count {
                    let prefix = Int(bytes[cursor])
                    if prefix == 0 {
                        offset = afterPointer ?? cursor + 1
                        return labels.joined(separator: ".")
                    }
                    if prefix & 0xc0 == 0xc0 {
                        guard depth < 16, cursor + 1 < bytes.count else { return nil }
                        let pointer = (prefix & 0x3f) << 8 | Int(bytes[cursor + 1])
                        // A DNS compression pointer refers to an earlier name in this packet.
                        guard pointer >= 12, pointer < cursor else { return nil }
                        if afterPointer == nil { afterPointer = cursor + 2 }
                        cursor = pointer
                        depth += 1
                        continue
                    }
                    let start = cursor + 1
                    let end = start + prefix
                    length += prefix + 1
                    guard prefix <= 63, end < bytes.count, length <= 255 else { return nil }
                    let label = bytes[start..<end]
                    guard label.allSatisfy({ byte in
                        (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte)
                            || byte == 45 || byte == 95
                    }) else { return nil }
                    labels.append(String(decoding: label, as: UTF8.self).lowercased())
                    cursor = end
                }
                return nil
            }
        }
    }

    @MainActor private final class Transport {
        private enum Failure: Error { case deadline, invalidResponse, unsafeAddress }

        private struct HTTPResponse {
            let status: Int
            let headers: [String: String]
            let body: Data
            var contentType: String {
                headers["content-type"]?.components(separatedBy: ";").first?.trimmingCharacters(in: .whitespaces).lowercased() ?? ""
            }

            init(wire: Data) throws {
                let marker = Data([13, 10, 13, 10])
                var cursor = wire.startIndex
                while let boundary = wire.range(of: marker, in: cursor..<wire.endIndex) {
                    let header = String(decoding: wire[cursor..<boundary.lowerBound], as: UTF8.self)
                    let lines = header.components(separatedBy: "\r\n")
                    guard let first = lines.first, first.hasPrefix("HTTP/"),
                          let code = first.split(separator: " ").dropFirst().first.flatMap({ Int($0) }) else { break }
                    cursor = boundary.upperBound
                    if (100..<200).contains(code), code != 101 { continue }
                    status = code
                    headers = lines.dropFirst().reduce(into: [String: String]()) { result, line in
                        guard let colon = line.firstIndex(of: ":") else { return }
                        let field = line[..<colon].lowercased()
                        if result[field] == nil {
                            result[field] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        }
                    }
                    body = Data(wire[cursor...])
                    return
                }
                throw Failure.invalidResponse
            }
        }

        private let proxyPort: Int
        private let deadline: ContinuousClock.Instant
        private let dns: VPNServerDNS
        private var pinned: [String: String] = [:]
        private var lookups = 0

        init(proxyPort: Int, deadline: ContinuousClock.Instant, dns: VPNServerDNS) {
            self.proxyPort = proxyPort
            self.deadline = deadline
            self.dns = dns
        }

        func fetch(_ initial: URL, kind: ResourceKind, limit: Int) async throws -> Response {
            var next = initial
            var remaining = limit
            for _ in 0..<4 {
                guard let url = publicURL(next), let host = url.host else { throw Failure.unsafeAddress }
                let address = try await publicAddress(for: host)
                let response = try await download(url, address: address, limit: remaining, accept: Self.accept(kind))
                remaining -= response.body.count
                if [301, 302, 303, 307, 308].contains(response.status) {
                    guard remaining > 0, let location = response.headers["location"],
                          let redirected = referencedURL(location, base: url), redirected != url else {
                        throw Failure.invalidResponse
                    }
                    next = redirected
                    continue
                }
                guard (200..<300).contains(response.status), Self.accepts(response.contentType, as: kind) else { throw Failure.invalidResponse }
                return Response(url: url, body: response.body, transferredBytes: limit - remaining)
            }
            throw Failure.invalidResponse
        }

        private func publicAddress(for host: String) async throws -> String {
            if let address = pinned[host] { return address }
            guard lookups < maxHosts else { throw Failure.unsafeAddress }
            lookups += 1
            for type in DNSQuery.RecordType.allCases {
                guard let query = DNSQuery(name: host, type: type, dns: dns) else { throw Failure.invalidResponse }
                let response = try await download(query.url, address: query.address, limit: DNSQuery.maxResponseBytes, accept: DNSQuery.mime)
                guard response.status == 200, response.contentType == DNSQuery.mime,
                      let addresses = query.publicAddresses(in: response.body) else { throw Failure.invalidResponse }
                if let address = addresses.first {
                    pinned[host] = address
                    return address
                }
            }
            throw Failure.unsafeAddress
        }

        private func download(_ url: URL, address: String, limit: Int, accept: String) async throws -> HTTPResponse {
            try Task.checkCancellation()
            let time = ContinuousClock.now.duration(to: deadline).components
            let remaining = Double(time.seconds) + Double(time.attoseconds) / 1e18
            guard remaining > 0.05, limit > 0, let host = url.host, isPublicAddress(address) else { throw Failure.deadline }
            let lifetime = String(format: "%.3f", locale: Locale(identifier: "en_US_POSIX"), min(3, remaining))
            let numeric = address.contains(":") ? "[\(address)]" : address
            func quote(_ value: String) -> String {
                value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            }
            // Curl preserves the URL's TLS name and Host header while the remote SOCKS
            // destination is the vetted numeric IP. No second DNS lookup can change it.
            let config = """
                url = "\(quote(url.absoluteString))"
                connect-to = "\(host):443:\(numeric):443"
                """ + "\n"
            let process = Process()
            let input = Pipe()
            let output = Pipe()
            process.executableURL = URL(filePath: "/usr/bin/curl")
            process.arguments = ["-q", "--config", "-", "--silent", "--globoff", "--request", "GET", "--proto", "=https",
                                 "--proxy", "socks5://127.0.0.1:\(proxyPort)", "--noproxy", "",
                                 "--connect-timeout", lifetime, "--max-time", lifetime, "--max-filesize", String(limit),
                                 "--http1.1", "--dump-header", "-", "--suppress-connect-headers",
                                 "--user-agent", "Mozilla/5.0", "--header", "Accept: \(accept)",
                                 "--header", "Accept-Encoding: identity", "--header", "Cache-Control: no-store"]
            process.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "C"]
            process.standardInput = input
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            let source = output.fileHandleForReading
            let sink = input.fileHandleForWriting
            guard fcntl(sink.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else { throw Failure.invalidResponse }
            let (chunks, continuation) = AsyncStream<Data>.makeStream()
            defer {
                source.readabilityHandler = nil
                try? source.close()
                try? sink.close()
                if process.isRunning { process.terminate() }
            }
            source.readabilityHandler = { handle in
                let bytes = handle.availableData
                if bytes.isEmpty { handle.readabilityHandler = nil; continuation.finish() }
                else { continuation.yield(bytes) }
            }
            try process.run()
            try sink.write(contentsOf: Data(config.utf8))
            try sink.close()
            var received = Data()
            for await bytes in chunks {
                try Task.checkCancellation()
                guard received.count + bytes.count <= limit + 128 * 1024 else { throw Failure.invalidResponse }
                received.append(bytes)
            }
            while process.isRunning {
                guard ContinuousClock.now < deadline else { throw Failure.deadline }
                try await Task.sleep(for: .milliseconds(10))
            }
            try Task.checkCancellation()
            guard process.terminationStatus == 0 else { throw Failure.invalidResponse }
            let response = try HTTPResponse(wire: received)
            guard response.body.count <= limit else { throw Failure.invalidResponse }
            return response
        }

        private static func accept(_ kind: ResourceKind) -> String {
            switch kind {
            case .document: "text/html, application/xhtml+xml"
            case .script: "application/javascript, text/javascript"
            case .stylesheet: "text/css"
            }
        }

        private static func accepts(_ mime: String, as kind: ResourceKind) -> Bool {
            switch kind {
            case .document: ["text/html", "application/xhtml+xml"].contains(mime)
            case .script: ["application/javascript", "text/javascript", "application/ecmascript", "text/ecmascript"].contains(mime)
            case .stylesheet: mime == "text/css"
            }
        }
    }
}
