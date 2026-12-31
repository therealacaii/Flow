import Darwin
import Foundation
import Network
import Testing
@testable import FlowMeter

struct RouteTests {
    private static let answered = RouteFamilyReport(
        addresses: ["192.0.2.1"], dns: .ok, selectedAddress: "192.0.2.1", tcp: .ok, tls: .ok,
        path: RouteObservation(kind: .tunnel, interface: "utun3")
    )
    private static let absent = RouteFamilyReport(addresses: [], dns: .failed("нет записи"))

    @Test func namesAreNormalizedAndCannotSpecifyCredentialsOrArbitraryURLs() {
        #expect(RouteProbe.domain("  ExAmPle.OrG.  ") == "example.org")
        #expect(RouteProbe.domain("пример.рф") == "xn--e1afmkfd.xn--p1ai")
        for raw in ["", "a..b", "-invalid.org", "user@host.org", "host.org:22", "https://host.org/",
                    "host.org?x=y", "127.0.0.1", "a%2fb.org"] {
            #expect(RouteProbe.domain(raw) == nil)
        }
    }

    @Test func httpsProbeWaitsForMetricsAfterTheResponse() async throws {
        let metrics = RouteProbe.WebMetrics()
        async let pending = metrics.observation()
        try await Task.sleep(for: .milliseconds(10))
        metrics.record((true, "192.0.2.1"))
        let observation = await pending
        #expect(observation?.isProxy == true)
        #expect(observation?.localAddress == "192.0.2.1")
    }

    @Test func absentFamilyAndUnreachableFamilyGiveDifferentVerdicts() {
        var report = RouteReport(date: .now, ipv4: Self.answered, ipv6: Self.absent)
        #expect(report.verdict(for: .tunnel) == "Маршрут совпадает")
        #expect(report.verdict(for: .direct) == "Расхождение с ожиданием")
        report.ipv6 = RouteFamilyReport(addresses: ["2001:db8::1"], dns: .ok)
        #expect(report.verdict(for: .tunnel) == "Недостаточно данных")
        report.web = RouteHTTPSReport(configuredProxy: "PAC", https: .ok, proxyUsed: true,
                                      path: RouteObservation(kind: .proxy, interface: nil))
        #expect(report.verdict(for: .proxy) == "Маршрут совпадает")
        #expect(report.verdict(for: .tunnel) == "Недостаточно данных")
    }

    @Test func matchingPathDoesNotPresentARejectedTLSHandshakeAsSuccess() {
        var report = RouteReport(date: .now, ipv4: Self.answered, ipv6: Self.absent)
        report.ipv4.tls = .failed("synthetic handshake failure")
        #expect(report.ipv4.tcp.status == .ok)
        #expect(report.verdict(for: .tunnel) == tr("Маршрут совпадает"))
        #expect(report.connectionSummary == tr("TLS-соединение не подтверждено."))

        report.ipv4.tls = .ok
        #expect(report.connectionSummary == tr("TLS подтверждён только для IPv4."))
        report.web = RouteHTTPSReport(configuredProxy: "PAC", https: .ok, proxyUsed: true, statusCode: 503)
        #expect(report.connectionSummary == tr("HTTPS работает. Сервис ответил HTTP \(503)."))
        #expect(report.web?.statusCode == 503)
        report.web?.https = .failed("synthetic proxy failure")
        #expect(report.connectionSummary == tr("HTTPS-соединение не подтверждено."))
    }

    @Test(arguments: [200, 403, 503])
    func systemHTTPSReportsServiceStatusSeparatelyFromProxyPath(code: Int) {
        let web = RouteHTTPSReport(configuredProxy: "PAC", https: .ok, proxyUsed: true, statusCode: code,
                                   path: RouteObservation(kind: .proxy, interface: "lo0"))
        let report = RouteReport(date: .now, ipv4: Self.absent, ipv6: Self.absent, web: web)
        #expect(report.connectionSummary == tr("HTTPS работает. Сервис ответил HTTP \(code)."))
        #expect(report.observedPath == tr("Через системный прокси"))
        #expect(report.verdict(for: .proxy) == tr("Маршрут совпадает"))
        #expect(report.verdict(for: .tunnel) == tr("Недостаточно данных"))
        #expect(report.verdict(for: .direct) == tr("Недостаточно данных"))
    }

    @Test func proxyAuthenticationAndMissingMetricsDoNotConfirmTheDestination() {
        let web = RouteHTTPSReport(configuredProxy: "PAC", https: .failed("прокси требует входа"), statusCode: 407)
        var report = RouteReport(date: .now, ipv4: Self.answered, ipv6: Self.absent, web: web)
        #expect(report.connectionSummary == tr("HTTP 407. Прокси требует входа."))
        #expect(report.observedPath == RouteKind.unknown.title)
        #expect(report.verdict(for: .proxy) == tr("Недостаточно данных"))
        report.web?.https = .ok
        report.web?.statusCode = 403
        #expect(report.observedPath == RouteKind.unknown.title)
        #expect(report.verdict(for: .tunnel) == tr("Недостаточно данных"))
        report.web?.proxyUsed = false
        #expect(report.observedPath == tr("Без системного прокси"))
        #expect(report.verdict(for: .direct) == tr("Недостаточно данных"))
        report.web?.path = Self.answered.path
        #expect(report.observedPath == Self.answered.path?.label)
        #expect(report.verdict(for: .tunnel) == tr("Маршрут совпадает"))
        #expect(report.verdict(for: .proxy) == tr("Расхождение с ожиданием"))
    }

    @MainActor @Test func addAndCheckUsesEnteredServiceAndPreservesSavedResultDuringRetry() async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let file = folder.appending(path: "routes.json")
        defer { try? FileManager.default.removeItem(at: folder) }
        let fixed = RouteReport(date: .distantPast, ipv4: Self.answered, ipv6: Self.absent)
        let model = RouteModel(file: file) { domain, service in
            #expect(domain == "example.org")
            #expect(service == .imaps)
            return fixed
        }
        try #require(model.add("example.org") == "example.org")
        #expect(model.addAndCheck("https://example.org", service: .imaps) == nil)
        #expect(model.busy.isEmpty)
        let id = try #require(model.addAndCheck("EXAMPLE.ORG.", service: .imaps))
        #expect(id == "example.org:993")
        #expect(model.busy == Set([id]))
        for _ in 0..<100 where !model.busy.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        try #require(model.targets.last?.latest == fixed)
        model.setExpectation(.tunnel, for: id)
        model.saveBaseline(for: id)
        #expect(model.addAndCheck("example.org", service: .imaps) == id)
        #expect(model.busy == Set([id]))
        #expect(model.targets.last?.latest == fixed)
        for _ in 0..<100 where !model.busy.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        try #require(model.busy.isEmpty)
        #expect(model.targets.count == 2)
        #expect(model.targets.first?.latest == nil)
        let saved = try #require(model.targets.last)
        #expect(saved.expectation == .tunnel)
        #expect(saved.previous == fixed && saved.baseline == fixed && saved.latest == fixed)
    }

    @Test func baselineDiffIgnoresDNSOrderingAndReportsInterfaceAndReachability() {
        var previous = RouteReport(date: .now, ipv4: Self.answered, ipv6: Self.absent)
        previous.ipv4.addresses.append("192.0.2.2")
        var changed = previous
        changed.date = .distantFuture
        changed.ipv4.addresses.reverse()
        #expect(changed.differences(from: previous).isEmpty)
        changed.ipv4.tls = .failed("тайм-аут")
        changed.ipv4.path = RouteObservation(kind: .direct, interface: "en0")
        #expect(changed.differences(from: previous).count == 2)
        #expect(changed.differences(from: previous).joined().contains("utun3"))
        #expect(changed.differences(from: previous).joined().contains("en0"))
    }

    @MainActor @Test func localFileRoundTripIncludesExpectationsResultsAndSavedBaseline() async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let file = folder.appending(path: "routes.json")
        defer { try? FileManager.default.removeItem(at: folder) }
        let fixed = RouteReport(date: Date(timeIntervalSince1970: 123), ipv4: Self.answered, ipv6: Self.absent)
        let model = RouteModel(file: file) { _, _ in fixed }
        #expect(model.add("EXAMPLE.ORG", expectation: .tunnel) == "example.org")
        #expect(model.add("example.org") == "example.org")
        #expect(model.targets.count == 1 && model.busy.isEmpty && !model.automatic)
        model.check(["example.org"])
        for _ in 0..<100 where !model.busy.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        model.saveBaseline(for: "example.org")
        let reopened = RouteModel(file: file)
        let item = try #require(reopened.targets.first)
        #expect(item.expectation == .tunnel && item.latest == fixed && item.baseline == fixed)
        #expect(!reopened.automatic && reopened.busy.isEmpty)
        #expect(reopened.add("new.example.org") == "new.example.org")
        #expect(reopened.add("example.org") == "example.org")
        #expect(RouteModel(file: file).visibleTargets.map(\.id) == ["new.example.org", "example.org"])
    }

    @MainActor @Test func servicesKeepSeparateReportsAndLegacyRecordsRemainHTTPS() async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let file = folder.appending(path: "routes.json")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let legacy = #"{"targets":[{"domain":"example.org","expectation":"tunnel"}],"automatic":false}"#
        try Data(legacy.utf8).write(to: file)
        let model = RouteModel(file: file) { domain, service in
            #expect(domain == "example.org")
            return RouteReport(date: Date(timeIntervalSince1970: Double(service.port.rawValue)),
                               ipv4: Self.answered, ipv6: Self.absent)
        }
        #expect(model.targets.first?.probeService == .https && model.preferredService == .https)
        model.setPreferredService(.imaps)
        #expect(model.add("example.org", service: .imaps) == "example.org:993")
        #expect(model.add("example.org", service: .smtps) == "example.org:465")
        #expect(model.checkDomain("example.org") == "example.org")
        model.check(["example.org:993", "example.org:465"])
        for _ in 0..<100 where !model.busy.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        try #require(model.busy.isEmpty)
        model.saveBaseline(for: "example.org:993")

        let reopened = RouteModel(file: file)
        #expect(reopened.preferredService == .imaps)
        #expect(reopened.targets.map(\.id) == ["example.org", "example.org:993", "example.org:465"])
        #expect(reopened.targets.map { $0.latest?.date.timeIntervalSince1970 } == [443, 993, 465])
        #expect(reopened.targets[1].baseline == reopened.targets[1].latest)
        #expect(reopened.targets[0].baseline == nil && reopened.targets[2].baseline == nil)
    }

    @MainActor @Test func staleCopyCannotRemoveAnotherTargetOrReplaceItsBaseline() async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let file = folder.appending(path: "routes.json")
        defer { try? FileManager.default.removeItem(at: folder) }
        let checked = RouteReport(date: .distantPast, ipv4: Self.answered, ipv6: Self.absent)
        let seed = RouteModel(file: file) { _, _ in checked }
        try #require(seed.add("shared.example.org") != nil)
        seed.check(["shared.example.org"])
        for _ in 0..<100 where !seed.busy.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        try #require(seed.busy.isEmpty)
        let first = RouteModel(file: file)
        let second = RouteModel(file: file)
        try #require(first.add("other.example.org", service: .imaps) == "other.example.org:993")
        first.saveBaseline(for: "shared.example.org")
        let bytes = try Data(contentsOf: file)

        second.remove("shared.example.org")
        second.saveBaseline(for: "shared.example.org")
        #expect(second.add("stale.example.org") == nil)
        #expect(second.targets.first?.baseline == nil)
        #expect(second.targets.map(\.id) == ["shared.example.org"])
        #expect(second.message == tr("Файл изменился после запуска. Откройте Flow заново, чтобы загрузить изменения."))
        #expect(try Data(contentsOf: file) == bytes)

        let reopened = RouteModel(file: file)
        #expect(reopened.targets.map(\.id) == ["shared.example.org", "other.example.org:993"])
        #expect(reopened.targets.first?.baseline == checked)
        #expect(reopened.add("retry.example.org") == "retry.example.org")
    }

    @MainActor @Test func corruptEntryKeepsOtherTargetsReadableAndPreservesOriginalFile() throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let file = folder.appending(path: "routes.json")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let bytes = Data(#"{"targets":[{"domain":"web.example.org","expectation":"any"},false,{"domain":"future.example.org","expectation":"any","service":"future"},{"domain":"mail.example.org","expectation":"any","service":"imaps"}],"automatic":false}"#.utf8)
        try bytes.write(to: file)
        let model = RouteModel(file: file)
        #expect(model.targets.map(\.id) == ["web.example.org", "mail.example.org:993"])
        #expect(model.message == tr("Часть проверок не прочитана. Исходный файл сохранён."))
        #expect(model.add("new.example.org") == "new.example.org")
        #expect(try Data(contentsOf: file) == bytes)
    }

    @Test(arguments: [RouteService.imaps, .smtps])
    func mailProbeRequestsTheSelectedPortForTCPAndTLS(service: RouteService) async throws {
        actor Calls {
            var entries: [(String, Bool, UInt16)] = []
            func add(_ host: String, _ tls: Bool, _ port: UInt16) { entries.append((host, tls, port)) }
        }
        let calls = Calls()
        let report = await RouteProbe.run("localhost.", service: service) { host, _, tls, port in
            await calls.add(host, tls, port.rawValue)
            return (.ok, RouteObservation(kind: .local, interface: "lo0"))
        }
        let entries = await calls.entries
        #expect(report.web == nil)
        #expect(entries.contains { $0.1 } && entries.contains { !$0.1 })
        let expectedPort: UInt16 = service == .imaps ? 993 : 465
        #expect(entries.allSatisfy { $0.0 == "localhost." && $0.2 == expectedPort })
    }

    @Test func systemResolverSeparatesLoopbackFamilies() {
        let v4 = RouteProbe.resolve("localhost.", ipv6: false)
        let v6 = RouteProbe.resolve("localhost.", ipv6: true)
        #expect(v4.addresses.contains("127.0.0.1"))
        #expect(v6.addresses.contains("::1"))
        #expect(RouteProbe.interface(forLocal: "127.0.0.1")?.kind == .local)
    }

    @MainActor @Test func quickCheckKeepsTheResultTemporaryUntilTheDomainIsSaved() async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let file = folder.appending(path: "routes.json")
        defer { try? FileManager.default.removeItem(at: folder) }
        let report = RouteReport(date: .now, ipv4: Self.answered, ipv6: Self.absent)
        let model = RouteModel(file: file) { _, _ in report }

        #expect(model.checkDomain("https://example.org") == nil)
        #expect(model.checkDomain("EXAMPLE.ORG.") == "example.org")
        for _ in 0..<100 where !model.busy.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        #expect(model.temporaryTarget?.latest == report)
        #expect(model.visibleTargets.map(\.id) == ["example.org"])
        #expect(model.targets.isEmpty && !FileManager.default.fileExists(atPath: file.path))

        #expect(model.add("example.org", expectation: .tunnel) == "example.org")
        #expect(model.temporaryTarget == nil && model.visibleTargets.count == 1)
        let saved = try #require(RouteModel(file: file).targets.first)
        #expect(saved.latest == report && saved.expectation == .tunnel)

        #expect(model.checkDomain("example.org") == "example.org")
        for _ in 0..<100 where !model.busy.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        #expect(model.temporaryTarget == nil && model.targets.first?.previous == report)
    }

    @MainActor @Test func previousCompletedCheckRotatesAndExplicitBaselineKeepsPriority() async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let file = folder.appending(path: "routes.json")
        defer { try? FileManager.default.removeItem(at: folder) }
        let domain = "example.org"
        let initial = RouteReport(date: .distantPast, ipv4: Self.answered, ipv6: Self.absent)
        func check(_ report: RouteReport) async throws -> RouteModel {
            let model = RouteModel(file: file) { _, _ in report }
            if model.targets.isEmpty { model.add(domain) }
            model.check([domain])
            for _ in 0..<100 where !model.busy.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
            try #require(model.targets.first?.latest == report)
            return model
        }

        let first = try await check(initial)
        #expect(first.targets.first?.comparison == nil)
        var failed = initial
        failed.ipv4.tls = .failed("тайм-аут")
        let second = try await check(failed)
        #expect(second.targets.first?.comparison == initial)
        #expect(second.targets.first?.baseline == nil)

        let recovered = try await check(initial)
        #expect(recovered.targets.first?.comparison == failed)
        recovered.saveBaseline(for: domain)
        _ = try await check(failed)
        _ = try await check(initial)
        let saved = try #require(RouteModel(file: file).targets.first)
        #expect(saved.previous == failed)
        #expect(saved.comparison == initial && saved.baseline == initial)
    }

    @Test func TCPAndTLSOutcomesAreIndependentOnALoopbackSocket() async throws {
        let server = socket(AF_INET, SOCK_STREAM, 0)
        try #require(server >= 0)
        defer { close(server) }
        var bindAddress = sockaddr_in()
        bindAddress.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        bindAddress.sin_family = sa_family_t(AF_INET)
        bindAddress.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ready = withUnsafeMutablePointer(to: &bindAddress) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(server, $0, length) == 0 && listen(server, 2) == 0 && getsockname(server, $0, &length) == 0
            }
        }
        try #require(ready)
        let port = try #require(NWEndpoint.Port(rawValue: UInt16(bigEndian: bindAddress.sin_port)))
        let tcp = await RouteProbe.connect(host: "localhost", address: "127.0.0.1", tls: false, port: port)
        #expect(tcp.0.status == .ok)
        #expect(tcp.1?.kind == .local)
        let tls = await RouteProbe.connect(host: "localhost", address: "127.0.0.1", tls: true, port: port)
        #expect(tls.0.status == .failed)
    }
}
