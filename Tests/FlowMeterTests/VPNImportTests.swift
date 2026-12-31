import Foundation
import Testing
@testable import FlowMeter

struct VPNImportTests {
    @Test func clashUnsafeYAMLIsRejected() {
        #expect(throws: VPNImportError.unsupported) {
            try VPNClashImport.document("first: &fixture test\nsecond: *fixture")
        }
        let nested = "value: " + String(repeating: "[", count: 50) + "0" + String(repeating: "]", count: 50)
        #expect(throws: VPNImportError.tooLarge) { try VPNClashImport.document(nested) }
    }

    private let userID = "9ab4e4b7-75ec-4335-be99-6b05112b9f08"
    private let realityKey = Data(repeating: 7, count: 32).base64EncodedString()
        .replacingOccurrences(of: "=", with: "")

    private func fixtures() throws -> [String] {
        let legacyVMess: [String: Any] = ["v": "2", "ps": "Тест VMess", "add": "v.example", "port": 443,
                                           "id": userID, "aid": "0", "scy": "auto", "net": "ws",
                                           "type": "none", "host": "front.example", "path": "/test", "tls": "tls"]
        let vmess = try JSONSerialization.data(withJSONObject: legacyVMess).base64EncodedString()
        let ss = Data("aes-256-gcm:test/p@ss".utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        return [
            "socks5://u:p%40ss@[::1]:1080#Тест SOCKS",
            "http://127.0.0.1:8081",
            "https://u:pw@127.0.0.1:8443#TLS",
            "ss://\(ss)@127.0.0.1:10001",
            "vless://\(userID)@127.0.0.1:10002?type=tcp&encryption=none&flow=xtls-rprx-vision&security=reality&sni=s.example&fp=chrome&pbk=\(realityKey)&sid=01fe",
            "vless://\(userID)@127.0.0.1:10003?type=ws&security=tls&sni=ws.example&path=%2Fstream&host=front.example&alpn=http%2F1.1",
            "vmess://\(vmess)",
            "vmess://\(userID)@127.0.0.1:10008?type=grpc&security=tls&serviceName=test&mode=gun",
            "trojan://synthetic%23secret@127.0.0.1:10004?sni=t.example&security=tls",
            "hy2://user:dummy@127.0.0.1:10005?obfs=salamander&obfs-password=dummy-key&sni=h.example",
            "tuic://\(userID):dummy@127.0.0.1:10006?sni=t.example&congestion_control=bbr&udp_relay_mode=native"
        ]
    }

    private func fields(_ node: VPNNode) throws -> [String: Any] {
        try #require(JSONSerialization.jsonObject(with: node.outboundJSON) as? [String: Any])
    }

    @Test func coversProtocolsAndPreservesWireSettings() throws {
        let records = try fixtures()
        let result = try VPNImport.parse(records.joined(separator: "\r\n"))
        #expect(result.skipped == 0)
        #expect(result.nodes.count == records.count)
        let nodes = result.nodes
        #expect(nodes[0].host == "::1")
        #expect(nodes[0].name == "Тест SOCKS")
        #expect(try fields(nodes[0])["password"] as? String == "p@ss")
        #expect(try fields(nodes[2])["tls"] != nil)
        #expect(try fields(nodes[3])["password"] as? String == "test/p@ss")
        let reality = try #require(try fields(nodes[4])["tls"] as? [String: Any])
        #expect(reality["server_name"] as? String == "s.example")
        #expect((reality["reality"] as? [String: Any])?["public_key"] as? String == realityKey)
        #expect((reality["utls"] as? [String: Any])?["fingerprint"] as? String == "chrome")
        #expect(try fields(nodes[4])["flow"] as? String == "xtls-rprx-vision")
        let ws = try #require(try fields(nodes[5])["transport"] as? [String: Any])
        #expect(ws["path"] as? String == "/stream")
        #expect((ws["headers"] as? [String: String])?["Host"] == "front.example")
        #expect(nodes[6].name == "Тест VMess")
        #expect(try fields(nodes[9])["password"] as? String == "user:dummy")
        #expect(try fields(nodes[10])["congestion_control"] as? String == "bbr")
        #expect(try nodes.allSatisfy { try fields($0)["tag"] == nil })
    }

    @Test func normalizesSubscriptionsLabelsAndAddresses() throws {
        let a = "trojan://pa%3Ass@SERVER.EXAMPLE:443?sni=front.example&security=tls#Первый"
        let b = "trojan://pa%3Ass@server.example:443?security=tls&sni=front.example#Второй"
        let list = "#profile-title: synthetic\n\(a)\n\(b)\nhapp://routing/onadd/opaque\nsocks5://[0:0::1]:1080"
        let encoded = Data(list.utf8).base64EncodedString(options: [.lineLength64Characters])
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let result = try VPNImport.parse(encoded)
        #expect(result.nodes.count == 2)
        #expect(result.skipped == 1)
        #expect(result.nodes[0].id == (try VPNImport.parse(b)).nodes[0].id)
        #expect(result.nodes[0].name == "Первый")
        #expect(result.nodes[1].host == "::1")
        #expect(try VPNImport.parse("socks5://[::1]:1080").nodes[0].id == result.nodes[1].id)
        let url = "https://proxy.example/?sni=proxy.example&insecure=1"
        let tls = try #require(try fields(VPNImport.parse(url).nodes[0])["tls"] as? [String: Any])
        #expect(tls["insecure"] as? Bool == true)
    }

    @Test func rejectsUnimplementedOrMalformedOptionsAndNeverEchoesSecrets() throws {
        let rejected = [
            "vless://\(userID)@example.test:443?type=xhttp&mode=invalid",
            "vless://\(userID)@example.test:443?security=tls&sni=a.example&sni=b.example",
            "vless://\(userID)@example.test:443?type=ws&path=%2Fx%3Fed%3Dbroken",
            "vless://\(userID)@example.test:443?security=reality&pbk=\(realityKey)&fp=unknown",
            "vless://\(userID)@example.test:443?security=reality&pbk=\(realityKey)&fp=chrome&spx=%2Ftest",
            "socks5://example.test:65536", "http://example.test:", "https://example.test:999999999999999999999999",
            "https://example.test/subscription?token=private-test-value",
            "socks5://example.test:1080?detour=private-test-value",
            "ss://aes-256-gcm:private-test-value@example.test:443/?plugin=arbitrary",
            "hy2://private-test-value@example.test:443?pinSHA256=aa",
            "hy2://private-test-value@example.test:443?insecure=maybe",
            "happ://crypt5/private-test-value", #"{"outbounds":[{"type":"direct"}]}"#,
            "socks5://127.0.0.1:0", "socks5://%FF:x@localhost:1080"
        ]
        for source in rejected {
            do {
                _ = try VPNImport.parse(source)
                Issue.record("Повреждённая или неподдерживаемая тестовая запись прошла импорт")
            } catch {
                #expect(error is VPNImportError)
                #expect(!error.localizedDescription.contains("private-test-value"))
                #expect(!error.localizedDescription.contains("example.test"))
            }
        }
        let mixed = try VPNImport.parse((rejected + ["socks5://127.0.0.1:8080"]).joined(separator: "\n"))
        #expect(mixed.nodes.count == 1 && mixed.skipped == rejected.count)
        #expect(throws: VPNImportError.self) { try VPNImport.parse(String(repeating: "A", count: VPNImport.maxBytes + 1)) }
        #expect(throws: VPNImportError.self) { try VPNImport.parse(String(repeating: "socks5://localhost:1080\n", count: 4097)) }
    }

    @Test func legacyShadowsocksAndSOCKSAuthentication() throws {
        let ss = Data("aes-128-gcm:pa@ss/word@host.example:8080".utf8).base64EncodedString()
        #expect(try fields(VPNImport.parse("ss://" + ss).nodes[0])["password"] as? String == "pa@ss/word")
        let userinfo = Data("name:pa:ss".utf8).base64EncodedString()
        #expect(try fields(VPNImport.parse("socks://\(userinfo)@host.example:1080").nodes[0])["password"] as? String == "pa:ss")
    }

    @Test func providerNoticesRequireBothTheMarkerAndADummyEndpoint() throws {
        let providerPlaceholder = "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#App%20not%20supported"
        #expect(throws: VPNImportError.unsupportedClient) { try VPNImport.parse(Data(providerPlaceholder.utf8).base64EncodedString()) }
        let notice = "vless://\(userID)@127.0.0.1:1?encryption=none#%E2%9A%A0%EF%B8%8F%20App%20not%20supported"
        let realLocal = "vless://\(userID)@127.0.0.1:1?encryption=none#Мой локальный узел"
        let sameName = "socks5://gateway.example:1080#App%20not%20supported"
        let similar = "socks5://localhost:1080#App%20not%20supported%20test%20lab"
        let encoded = Data(("unknown://synthetic\n" + notice).utf8).base64EncodedString()
        #expect(throws: VPNImportError.unsupportedClient) { try VPNImport.parse(encoded) }
        #expect(throws: VPNImportError.unsupportedClient) { try VPNImport.parse("socks5://[::1]:1#APP%20NOT%20SUPPORTED") }
        #expect(throws: VPNImportError.unsupportedClient) { try VPNImport.parse("socks5://0.0.0.0:1#App%20not%20supported") }
        let mixed = try VPNImport.parse([notice, realLocal, sameName, similar].joined(separator: "\n"))
        #expect(mixed.skipped == 1 && mixed.nodes.count == 3)
        #expect(mixed.nodes.first?.name == "Мой локальный узел")
    }

    @Test func checksHTTPSLimitsResponsesAndRedactsProviderErrors() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [VPNImportTestProtocol.self]
        let url = URL(string: "https://synthetic.invalid/ok")!
        #expect(try await VPNImport.fetch(url, configuration: config).nodes[0].port == 1080)
        let redirect = VPNSubscriptionRedirect(origin: "https://synthetic.invalid:443", clientID: nil)
        #expect(redirect.request(to: URL(string: "http://fixture.invalid/token")) == nil)
        #expect(redirect.request(to: URL(string: "https://user:pass@fixture.invalid/")) == nil)
        for invalid in ["https://%FF@fixture.invalid", "https://fixture.invalid:999999999999999999999", "https://fixture.invalid:/"] {
            #expect(redirect.request(to: URL(string: invalid)) == nil)
        }
        let next = try #require(redirect.request(to: url))
        #expect(next.url == url && next.value(forHTTPHeaderField: "x-hwid") == nil && next.value(forHTTPHeaderField: "User-Agent") == "Potok/2.2")
        for (resource, expected) in [("expired", VPNImportError.credentials), ("length", .tooLarge), ("chunked", .tooLarge),
                                     ("empty", .emptySubscription), ("empty-list", .emptySubscription)] {
            do {
                _ = try await VPNImport.fetch(url.deletingLastPathComponent().appendingPathComponent(resource), configuration: config)
                Issue.record("Некорректный тестовый ответ прошёл проверку")
            } catch {
                #expect(error.localizedDescription == expected.localizedDescription)
            }
        }
        await #expect(throws: VPNImportError.self) { try await VPNImport.fetch(URL(string: "http://synthetic.invalid")!) }
    }

    @Test func syntheticSessionSendsIdentityOnlyToConsentedOrigin() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [VPNIdentityTestProtocol.self]
        let origin = URL(string: "https://SOURCE.invalid/start")!
        let id = VPNIdentityTestProtocol.fixture
        let result = try await VPNImport.fetch(origin, clientID: id, configuration: config)
        #expect(result.nodes.first?.host == "ok.invalid")
        let plain = try await VPNImport.fetch(URL(string: "https://source.invalid/plain")!, configuration: config)
        #expect(plain.nodes.first?.host == "ok.invalid")
        let builder = VPNSubscriptionRedirect(origin: try #require(VPNImport.subscriptionOrigin(origin)), clientID: id)
        #expect(builder.request(to: URL(string: "https://source.invalid:443/update"))?.value(forHTTPHeaderField: "x-hwid") == id.uuidString.lowercased())
        for target in ["https://other.invalid/sub", "https://source.invalid:444/sub", "https://source.invalid./sub"] {
            let req = try #require(builder.request(to: URL(string: target)))
            for key in ["x-hwid", "x-device-os", "x-ver-os", "x-device-model", "Authorization", "Referer"] {
                #expect(req.value(forHTTPHeaderField: key) == nil)
            }
        }
        #expect(builder.request(to: URL(string: "http://source.invalid/sub")) == nil)
    }

    private func additionalTransports() -> [String] {
        [
            "vless://\(userID)@example.test:443?type=httpupgrade&host=edge.example&path=%2Fupgrade&security=tls&sni=edge.example",
            "vless://\(userID)@example.test:443?type=h2&host=edge.example&path=%2Fvless&security=tls&sni=edge.example",
            "vless://\(userID)@example.test:443?type=ws&path=%2Fv%3Fed%3D2048%26keep%3Dyes&packetEncoding=xudp",
            "anytls://synthetic-password@example.test:443?sni=edge.example"
        ]
    }

    @Test func reportsMissingNodesAndImportsCompatibleTransportsFromJSONList() throws {
        let supported = additionalTransports()
        let raw = supported + [supported[0], "vless://\(userID)@example.test:443?type=xhttp",
                               "vless://\(userID)@example.test:443?type=xhttp&mode=invalid",
                               "happ://crypt5/opaque", "socks5://example.test:0"]
        let payload = try JSONSerialization.data(withJSONObject: raw)
        let result = try VPNImport.parse(String(decoding: payload, as: UTF8.self))
        #expect(result.nodes.count == 5 && result.nodes.last?.usesXray == true && result.skipped == 3)
        #expect(result.summary?.received == 9)
        #expect(result.summary?.duplicates == 1 && result.summary?.xhttp == 1)
        #expect(result.summary?.serviceRecords == 1 && result.summary?.malformed == 1)
        let ws = try #require(try fields(result.nodes[2])["transport"] as? [String: Any])
        #expect(ws["path"] as? String == "/v?keep=yes")
        #expect(ws["max_early_data"] as? Int == 2048)
        #expect(ws["early_data_header_name"] as? String == "Sec-WebSocket-Protocol")
        #expect(!result.summary!.details.contains("opaque"))
    }

    @Test func syntheticOutboundsPassTheActualSingBoxConfigCheck() throws {
        let project = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let engine = ProcessInfo.processInfo.environment["FLOWMETER_TEST_SING_BOX"].map { URL(fileURLWithPath: $0) }
            ?? project.appendingPathComponent(".build/vpn-engine-check/sing-box")
        guard FileManager.default.isExecutableFile(atPath: engine.path) else { return }
        var outbounds: [[String: Any]] = []
        for node in try VPNImport.parse((fixtures() + additionalTransports()).joined(separator: "\n")).nodes {
            var out = try fields(node)
            out["tag"] = node.id
            outbounds.append(out)
        }
        let check = Process()
        check.executableURL = engine
        check.arguments = ["check", "-c", "stdin"]
        let input = Pipe()
        check.standardInput = input
        let config = try JSONSerialization.data(withJSONObject: ["outbounds": outbounds])
        try check.run()
        try input.fileHandleForWriting.write(contentsOf: config)
        try input.fileHandleForWriting.close()
        check.waitUntilExit()
        #expect(check.terminationStatus == 0)
    }
}

private final class VPNImportTestProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let url = request.url else { return }
        let path = url.lastPathComponent
        let headers = path == "length" ? ["Content-Length": String(VPNImport.maxBytes + 1)] : [:]
        let response = HTTPURLResponse(url: url, statusCode: path == "expired" ? 403 : 200, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        let bytes = switch path {
        case "chunked": Data(repeating: 65, count: VPNImport.maxBytes + 1)
        case "empty": Data()
        case "empty-list": Data("[]".utf8)
        default: Data("socks5://localhost:1080".utf8)
        }
        client?.urlProtocol(self, didLoad: bytes)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

private final class VPNIdentityTestProtocol: URLProtocol, @unchecked Sendable {
    static let fixture = UUID(uuidString: "E991232F-BCFC-48D5-9C3A-41368239855E")!
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let url = request.url else { return }
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let expected = ["x-hwid": Self.fixture.uuidString.lowercased(), "x-device-os": "macOS", "x-device-model": "Mac",
                        "x-ver-os": "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"]
        let identifies = ["/start", "/same"].contains(url.path)
        let matches = expected.allSatisfy { key, value in
            request.value(forHTTPHeaderField: key) == (identifies ? value : nil)
        }
        guard request.value(forHTTPHeaderField: "User-Agent") == "Potok/2.2", matches else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        let next: URL? = switch url.path {
        case "/start": URL(string: "https://source.invalid:443/same")
        case "/same": URL(string: "https://other.invalid/end")
        default: nil
        }
        if let next {
            let response = HTTPURLResponse(url: url, statusCode: 302, httpVersion: "HTTP/1.1", headerFields: ["Location": next.absoluteString])!
            var suggested = request
            suggested.url = next
            client?.urlProtocol(self, wasRedirectedTo: suggested, redirectResponse: response)
            return
        }
        let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("socks5://ok.invalid:1080".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
