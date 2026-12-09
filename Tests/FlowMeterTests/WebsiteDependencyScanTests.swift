import Foundation
import Testing
@testable import FlowMeter

@MainActor
struct WebsiteDependencyScanTests {
    private typealias Query = WebsiteDependencyScan.DNSQuery

    @Test func dnsUsesTheSelectedResolversTLSPeerAndNumericPin() throws {
        for (dns, host, pin): (VPNServerDNS, String, String) in [
            (.cloudflare, "cloudflare-dns.com", "1.1.1.1"),
            (.quad9, "dns.quad9.net", "9.9.9.9"),
            (.google, "dns.google", "8.8.8.8")
        ] {
            let query = try #require(Query(name: "www.example.com", type: .ipv4, dns: dns))
            #expect(query.url.scheme == "https" && query.url.host == host && query.address == pin)
            #expect(query.url.path == "/dns-query")
            #expect(query.url.query == "dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB")
        }
    }

    @Test func dnsAcceptsCompressedPublicAnswersOnlyAlongTheQueriedAliasChain() throws {
        let query = try #require(Query(name: "www.example.com", type: .ipv4, dns: .quad9))
        let original: [UInt8] = [0xc0, 12]
        let target: [UInt8] = [4] + Array("edge".utf8) + [0xc0, 16]
        let unrelated: [UInt8] = [5] + Array("other".utf8) + [0xc0, 16]
        let packet = try dnsResponse(to: query, records: [
            dnsRecord(original, type: 5, data: target),
            dnsRecord(target, type: 1, data: [127, 0, 0, 1]),
            dnsRecord(unrelated, type: 1, data: [8, 8, 4, 4]),
            dnsRecord(target, type: 1, data: [1, 1, 1, 1])
        ])
        #expect(query.publicAddresses(in: packet) == ["1.1.1.1"])
        #expect(query.publicAddresses(in: Data(packet.dropLast())) == nil)
        let loopingAlias = try dnsResponse(to: query, records: [
            dnsRecord(original, type: 5, data: target),
            dnsRecord(target, type: 5, data: original)
        ])
        #expect(query.publicAddresses(in: loopingAlias) == nil)
    }

    @Test func dnsChecksQuestionAndTypeAndRejectsReservedIPv6OrMalformedCompression() throws {
        let query = try #require(Query(name: "www.example.com", type: .ipv6, dns: .google))
        let otherType = try #require(Query(name: "www.example.com", type: .ipv4, dns: .google))
        let publicAddress: [UInt8] = [0x26, 6, 0x47, 0] + Array(repeating: 0, count: 10) + [0x11, 0x11]
        let linkLocal: [UInt8] = [0xfe, 0x80] + Array(repeating: 0, count: 13) + [1]
        let packet = try dnsResponse(to: query, records: [
            dnsRecord([0xc0, 12], type: 28, data: linkLocal),
            dnsRecord([0xc0, 12], type: 28, data: publicAddress)
        ])
        #expect(query.publicAddresses(in: packet) == ["2606:4700::1111"])
        #expect(otherType.publicAddresses(in: packet) == nil)
        let truncated = try dnsResponse(to: query, flags: 0x8380, records: [])
        #expect(query.publicAddresses(in: truncated) == nil)
        let empty = try dnsResponse(to: query, records: [])
        #expect(query.publicAddresses(in: empty) == [])
        let badPointer = try dnsResponse(to: query, records: [
            dnsRecord([0xff, 0xff], type: 28, data: publicAddress)
        ])
        #expect(query.publicAddresses(in: badPointer) == nil)
    }

    private func dnsResponse(to query: Query, flags: UInt16 = 0x8180, records: [[UInt8]]) throws -> Data {
        let components = try #require(URLComponents(url: query.url, resolvingAgainstBaseURL: false))
        let encoded = try #require(components.queryItems?.first?.value)
        var base64 = encoded.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        let request = try #require(Data(base64Encoded: base64))
        let header: [UInt8] = [0, 0, UInt8(flags >> 8), UInt8(truncatingIfNeeded: flags),
                               0, 1, 0, UInt8(records.count), 0, 0, 0, 0]
        var response = Data(header)
        response.append(contentsOf: request.dropFirst(12))
        for record in records { response.append(contentsOf: record) }
        return response
    }

    private func dnsRecord(_ name: [UInt8], type: UInt8, data: [UInt8]) -> [UInt8] {
        name + [0, type, 0, 1, 0, 0, 0, 60, 0, UInt8(data.count)] + data
    }

    @Test func validatesASinglePublicHTTPSOriginAndDropsQueries() throws {
        let input = try #require(URL(string: "https://Site.Example:443/check-ip/?private=value#fragment"))
        #expect(WebsiteDependencyScan.publicURL(input)?.absoluteString == "https://site.example/check-ip/")
        for raw in ["http://site.example/", "https://localhost/", "https://other.localhost/",
                    "https://device.internal/", "https://test.home.arpa/", "https://127.1/",
                    "https://[::1]/", "https://site.example:8080/", "https://person:password@site.example/"] {
            #expect(WebsiteDependencyScan.publicURL(try #require(URL(string: raw))) == nil)
        }
    }

    @Test func restrictsNumericDestinationsToPublicAddresses() {
        for address in ["127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.80.1", "172.31.8.1",
                        "192.168.1.1", "192.0.2.7", "198.19.1.1", "224.0.0.1", "255.255.255.255",
                        "::1", "::ffff:127.0.0.1", "fe80::1", "fd00::1", "2001:db8::7", "2002:7f00:1::1", "3fff::1"] {
            #expect(!WebsiteDependencyScan.isPublicAddress(address), "\(address)")
        }
        #expect(WebsiteDependencyScan.isPublicAddress("1.1.1.1"))
        #expect(WebsiteDependencyScan.isPublicAddress("2606:4700::1111"))
    }

    @Test func discoversExternalCandidatesWithoutFetchingThemOrVisitingLinks() async throws {
        let page = try #require(URL(string: "https://site.example/check-ip/?secret=value"))
        var requested: [(String, WebsiteDependencyScan.ResourceKind)] = []
        let found = try await WebsiteDependencyScan.inspect(page) { url, kind, limit in
            #expect(url.query == nil && limit > 0)
            let path = url.path
            requested.append((path, kind))
            let body: String
            switch path {
            case "/check-ip":
                body = #"""
                    <a href="https://normal-link.test/">Read more</a>
                    <!-- <img src="https://in-comment.test/1.png"> -->
                    <iframe src="https://frame.fixture.test/plugin"></iframe>
                    <script src="https://script.fixture.test/asset.js"></script>
                    <script src="/app.js?cache=bust"></script>
                    <link rel="stylesheet" href="/theme.css">
                    <img src="https://assets.site.example/icon.png">
                    <script type="application/ld+json">fetch("https://metadata-only.test/api")</script>
                    <script>fetch("https://inline-api.fixture.test/value");</script>
                    """#
            case "/app.js":
                body = #"let api=client.create({baseURL:"https://api.fixture.test"});api.get("/json");"#
            case "/theme.css":
                body = #"body { background: url("https://images.fixture.test/background.webp") }"#
            default:
                Issue.record("Unexpected fetch: \(path)")
                body = ""
            }
            return .init(url: url, body: Data(body.utf8))
        }
        #expect(requested.first?.0 == "/check-ip" && requested.first?.1 == .document)
        #expect(requested.count == 3)
        #expect(requested.contains { $0.0 == "/app.js" && $0.1 == .script })
        #expect(requested.contains { $0.0 == "/theme.css" && $0.1 == .stylesheet })
        #expect(found == ["api.fixture.test", "inline-api.fixture.test", "frame.fixture.test",
                          "images.fixture.test", "script.fixture.test"])
    }

    @Test func staticInspectionBoundsDocumentsAndHostCount() async throws {
        let page = try #require(URL(string: "https://site.example/"))
        await #expect(throws: VPNIssue.self) {
            try await WebsiteDependencyScan.inspect(page) { url, _, limit in
                .init(url: url, body: Data(repeating: 0, count: limit + 1))
            }
        }
        let found = try await WebsiteDependencyScan.inspect(page) { url, kind, _ in
            #expect(kind == .document)
            let links = (0..<75).map { "<img src=\"https://img-\($0).fixture.test/asset.png\">" }.joined()
            return .init(url: url, body: Data(links.utf8))
        }
        #expect(found.count == 32)
    }
}
