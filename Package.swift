// swift-tools-version: 6.2
import PackageDescription

// Plain SwiftPM development keeps the native preview. Packaged apps link the
// architecture-specific Rust archive; the privileged service never links it.
let policyArchive = Context.environment["FLOW_POLICY_ARCHIVE"]
var policyFlags: [SwiftSetting] = policyArchive == nil ? [] : [.define("FLOW_PORTABLE_POLICY")]
if let digest = Context.environment["FLOW_POLICY_DIGEST"], digest.count == 64, digest.allSatisfy(\.isHexDigit) {
    policyFlags.append(.define("FLOW_POLICY_\(digest)"))
}
let policyLink: [LinkerSetting] = policyArchive.map { [.unsafeFlags(["-Xlinker", $0])] } ?? []

let package = Package(
    name: "FlowMeter",
    defaultLocalization: "ru",
    platforms: [.macOS(.v15)],
    products: [
        .executable(name: "FlowMeter", targets: ["FlowMeter"]),
        .executable(name: "FlowVPNService", targets: ["FlowVPNService"])
    ],
    dependencies: [.package(url: "https://github.com/jpsim/Yams.git", exact: "6.2.2")],
    targets: [
        .systemLibrary(name: "CFlowPolicy", path: "crates/flow-policy/include"),
        .target(name: "FlowVPNIPC"),
        .executableTarget(
            name: "FlowMeter",
            dependencies: ["FlowVPNIPC", "Yams", "CFlowPolicy"],
            resources: [.process("ru.lproj/FlowHelp.md"), .process("en.lproj/FlowHelp.md"), .process("en.lproj/Localizable.strings")],
            swiftSettings: policyFlags,
            linkerSettings: policyLink
        ),
        .executableTarget(name: "FlowVPNService", dependencies: ["FlowVPNIPC"]),
        .testTarget(name: "FlowMeterTests", dependencies: ["FlowMeter", "FlowVPNIPC", "CFlowPolicy"], swiftSettings: policyFlags)
    ]
)
