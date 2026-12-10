import Foundation
import Testing
@testable import FlowMeter

struct FlowUpdateTests {
    @Test
    func selectsPublishedDMGWithNumericallyNewerVersion() throws {
        let release = try decodeRelease(tag: "v2.10.0", asset: "Flow-2.10.0.dmg")
        let update = try #require(release.update(after: "2.9.9"))
        #expect(update.version == "2.10.0")
        #expect(update.downloadURL.absoluteString == "https://github.com/therealacaii/Flow/releases/download/v2.10.0/Flow-2.10.0.dmg")
        #expect(update.releaseURL.absoluteString == "https://github.com/therealacaii/Flow/releases/tag/v2.10.0")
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
