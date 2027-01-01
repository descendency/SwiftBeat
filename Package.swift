// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SwiftBeat",
    platforms: [
        // Match SwiftPacket's floor: macOS 13 gives us modern Swift
        // Concurrency and Swift Testing without back-deployment work.
        .macOS(.v13)
    ],
    products: [
        .library(name: "SwiftBeatEVE", targets: ["SwiftBeatEVE"]),
        .library(name: "SwiftBeatZeek", targets: ["SwiftBeatZeek"]),
        .library(name: "SwiftBeatCapture", targets: ["SwiftBeatCapture"]),
        .library(name: "SwiftBeatCore", targets: ["SwiftBeatCore"]),
        // Rule parsing and matching.
        .library(name: "SwiftBeatDetect", targets: ["SwiftBeatDetect"]),
        // The command-line daemon.
        .executable(name: "swiftbeat", targets: ["swiftbeat"]),
    ],
    dependencies: [
        .package(url: "https://github.com/descendency/SwiftPacket.git", .upToNextMinor(from: "0.10.2")),
        .package(url: "https://github.com/descendency/SwiftFlow.git", .upToNextMinor(from: "0.18.0")),
        .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.5.0"),
    ],
    targets: [
        .target(name: "SwiftBeatEVE", dependencies: [.product(name: "SwiftFlowCore", package: "SwiftFlow")]),
        .target(name: "SwiftBeatZeek", dependencies: [.product(name: "SwiftFlowCore", package: "SwiftFlow")]),
        .target(name: "SwiftBeatCapture", dependencies: [
            .product(name: "SwiftPacket", package: "SwiftPacket"),
            .product(name: "SwiftFlow", package: "SwiftFlow"),
        ]),
        .target(
            name: "SwiftBeatCore",
            dependencies: [
                .product(name: "SwiftPacketCore", package: "SwiftPacket"),
                .product(name: "SwiftFlowCore", package: "SwiftFlow"),
                "SwiftBeatZeek", "SwiftBeatEVE",
            ]
        ),
        .executableTarget(
            name: "swiftbeat",
            dependencies: [
                "SwiftBeatCore", "SwiftBeatCapture",
                "SwiftBeatDetect",
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
            ]
        ),
        // The detection engine. Phase 7 is the rule language (model +
        // parser); later phases add matching against SwiftBeatCore's
        // packets and transactions, which is why it depends on core.
        .target(
            name: "SwiftBeatDetect",
            dependencies: ["SwiftBeatCore", "SwiftBeatEVE", .product(name: "SwiftFlowCore", package: "SwiftFlow")]
        ),
        // Tests use Swift Testing (@Test / #expect), matching SwiftPacket.
        // SwiftPacket is declared explicitly because BootstrapTests
        // imports it directly for the linkage smoke test.
        .testTarget(
            name: "SwiftBeatCoreTests",
            dependencies: [
                "SwiftBeatCore", "SwiftBeatCapture", "SwiftBeatZeek", "SwiftBeatEVE", .product(name: "SwiftFlowCore", package: "SwiftFlow"),
                .product(name: "SwiftPacket", package: "SwiftPacket"),
            ],
            resources: [.copy("Fixtures")]
        ),
        .testTarget(
            name: "SwiftBeatDetectTests",
            dependencies: [
                "SwiftBeatDetect", "SwiftBeatCore", .product(name: "SwiftFlowCore", package: "SwiftFlow"),
            ]
        ),
    ],
    // Swift 6 language mode: complete concurrency checking is on by
    // default, so data races are compile-time errors.
    swiftLanguageModes: [.v6]
)
