import Foundation
import Testing
@testable import FlowMeter

struct FlowUpdateTests {
    @Test
    func selectsPublishedDMGWithNumericallyNewerVersion() throws {
        let release = try decodeRelease(tag: "v2.10.0", asset: "Flow-2.10.0.dmg")
        let update = try #require(release.update(after: "2.9.9", architecture: .arm64))
        #expect(update.version == "2.10.0")
        #expect(update.downloadURL.absoluteString == "https://github.com/therealacaii/Flow/releases/download/v2.10.0/Flow-2.10.0.dmg")
        #expect(update.releaseURL.absoluteString == "https://github.com/therealacaii/Flow/releases/tag/v2.10.0")
    }

    @Test
    func intelRequiresItsOwnUploadedImage() throws {
        let intel = try decodeRelease(tag: "v2.10.0", asset: "Flow-2.10.0-x86_64.dmg")
        let apple = try decodeRelease(tag: "v2.10.0", asset: "Flow-2.10.0.dmg")
        #expect(apple.update(after: "2.9.9", architecture: .x86_64) == nil)
        #expect(intel.update(after: "2.9.9", architecture: .arm64) == nil)
        let update = try #require(intel.update(after: "2.9.9", architecture: .x86_64))
        #expect(update.downloadURL.lastPathComponent == "Flow-2.10.0-x86_64.dmg")
        #if arch(x86_64)
        #expect(intel.update(after: "2.9.9") == update)
        #else
        #expect(apple.update(after: "2.9.9") != nil)
        #endif
    }

    @Test
    func automaticChecksBackOffAndResetAfterSuccess() {
        var plan = FlowUpdateSchedule()
        #expect(plan.nextDelay(success: true) == .seconds(43_200))
        for minutes in [30, 60, 120, 240, 480, 720, 720] {
            #expect(plan.nextDelay(success: false) == .seconds(minutes * 60))
        }
        #expect(plan.nextDelay(success: true) == .seconds(43_200))
        #expect(plan.nextDelay(success: false) == .seconds(1800))
    }

    @MainActor @Test
    func turningOffAutomaticChecksCancelsOnlyTheBackgroundRequest() async throws {
        var preferences: [Bool] = []
        let updates = FlowUpdates(installedVersion: "2.7.2", automatic: true,
                                  savePreference: { preferences.append($0) }) { request in
            #expect(request.url == FlowRelease.latestURL)
            #expect(request.value(forHTTPHeaderField: "User-Agent") == "Flow")
            return (Data(#"{"tag_name":"v2.7.2","draft":false,"prerelease":false,"assets":[]}"#.utf8), 200)
        }
        updates.start()
        #expect(updates.isChecking)
        updates.checksAutomatically = false
        #expect(!updates.isChecking)
        await Task.yield()
        #expect(updates.result == .unchecked)
        updates.check()
        updates.checksAutomatically = true
        updates.checksAutomatically = false
        #expect(updates.isChecking)
        let deadline = ContinuousClock.now + .seconds(3)
        while updates.isChecking && ContinuousClock.now < deadline {
            await Task.yield()
        }
        #expect(updates.result == .checked)
        #expect(preferences == [false, true, false])
        updates.stop()
        #expect(!updates.isChecking)
    }

    @Test(arguments: ["2.10.0", "2.11.0", "2.10", "invalid"])
    func ignoresCurrentOlderOrUnknownVersions(installed: String) throws {
        let release = try decodeRelease(tag: "v2.10.0", asset: "Flow-2.10.0.dmg")
        #expect(release.update(after: installed) == nil)
    }

    @Test(arguments: ["v2.10.0-rc.1", "v2.010.0", "v2.10", "2.10.0", "v2.10.0/../unexpected"])
    func ignoresTagsOutsideTheStableVersionFormat(tag: String) throws {
        let release = try decodeRelease(tag: tag, asset: "Flow-\(tag.dropFirst()).dmg")
        #expect(release.update(after: "2.9.9") == nil)
    }

    @Test
    func requiresStableReleaseAndUploadedVersionMatchedImage() throws {
        let cases = [
            try decodeRelease(tag: "v2.10.0", asset: "Flow-2.10.0.dmg", draft: true),
            try decodeRelease(tag: "v2.10.0", asset: "Flow-2.10.0.dmg", prerelease: true),
            try decodeRelease(tag: "v2.10.0", asset: "Flow-2.10.0.dmg", state: "new"),
            try decodeRelease(tag: "v2.10.0", asset: "Flow-2.9.9.dmg")
        ]
        for release in cases {
            #expect(release.update(after: "2.9.9") == nil)
        }
    }

    private func decodeRelease(tag: String, asset: String, state: String = "uploaded",
                               draft: Bool = false, prerelease: Bool = false) throws -> FlowRelease {
        let json = """
        {"tag_name":"\(tag)","draft":\(draft),"prerelease":\(prerelease),"assets":[
          {"name":"\(asset)","state":"\(state)","browser_download_url":"https://example.com/other.dmg"}
        ]}
        """
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(FlowRelease.self, from: Data(json.utf8))
    }
}
