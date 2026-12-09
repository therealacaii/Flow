// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "FlowMeter",
    defaultLocalization: "ru",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "FlowMeter", targets: ["FlowMeter"]),
        .executable(name: "FlowVPNService", targets: ["FlowVPNService"])
    ],
    dependencies: [.package(url: "https://github.com/jpsim/Yams.git", exact: "6.2.2")],
    targets: [
        .target(name: "FlowVPNIPC"),
        .executableTarget(
            name: "FlowMeter",
            dependencies: ["FlowVPNIPC", "Yams"],
            resources: [.process("ru.lproj/FlowHelp.md"), .process("en.lproj/FlowHelp.md"), .process("en.lproj/Localizable.strings")]
        ),
        .executableTarget(name: "FlowVPNService", dependencies: ["FlowVPNIPC"]),
        .testTarget(name: "FlowMeterTests", dependencies: ["FlowMeter", "FlowVPNIPC"])
    ]
)
