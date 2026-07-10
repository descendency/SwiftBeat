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
        // The reusable engine: flows, reassembly, analyzers (later phases).
        .library(name: "SwiftBeatCore", targets: ["SwiftBeatCore"]),
        // The detection engine: rule language and (later) matching.
        .library(name: "SwiftBeatDetect", targets: ["SwiftBeatDetect"]),
        // The command-line daemon.
        .executable(name: "swiftbeat", targets: ["swiftbeat"]),
    ],
    dependencies: [
        // SwiftPacket's 0.2.0 work (StackDecoder slots, checksum validation,
        // fingerprints, the CapturedPacket defrag round-trip, the HTTP
        // framer) lives on its `gopacket-parity` branch — upstream `main`
        // was reset to the pre-0.2.0 initial build. It is also tagged
        // `0.2.0` (same commit). We track the branch to match SwiftFlow's
        // requirement (SwiftPM can't mix a branch and a version pin for the
        // same package); once SwiftFlow pins the tag, switch both to:
        //   .package(url: "https://github.com/descendency/SwiftPacket.git", exact: "0.2.0")
        .package(url: "https://github.com/descendency/SwiftPacket.git", branch: "gopacket-parity"),
        // The stateful monitoring middle layer: decode-once sessions,
        // reassembly, flow tracking, analyzers. Tracks main until tagged.
        .package(url: "https://github.com/descendency/SwiftFlow.git", branch: "main"),
        .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.5.0"),
        // File hashing (files framework). On Apple platforms the system
        // CryptoKit is used; on Linux swift-crypto provides the same API
        // under `import Crypto` — the same split SwiftPacket uses.
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
    ],
    targets: [
        // Core engine. Everything testable lives here; the executable
        // stays a thin shell around it.
        .target(
            name: "SwiftBeatCore",
            dependencies: [
                .product(name: "SwiftPacket", package: "SwiftPacket"),
                .product(name: "SwiftFlow", package: "SwiftFlow"),
                .product(
                    name: "Crypto", package: "swift-crypto",
                    condition: .when(platforms: [.linux])),
            ]
        ),
        .executableTarget(
            name: "swiftbeat",
            dependencies: [
                "SwiftBeatCore",
                "SwiftBeatDetect",
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
            ]
        ),
        // The detection engine. Phase 7 is the rule language (model +
        // parser); later phases add matching against SwiftBeatCore's
        // packets and transactions, which is why it depends on core.
        .target(
            name: "SwiftBeatDetect",
            dependencies: ["SwiftBeatCore"]
        ),
        // Tests use Swift Testing (@Test / #expect), matching SwiftPacket.
        // SwiftPacket is declared explicitly because BootstrapTests
        // imports it directly for the linkage smoke test.
        .testTarget(
            name: "SwiftBeatCoreTests",
            dependencies: [
                "SwiftBeatCore",
                .product(name: "SwiftPacket", package: "SwiftPacket"),
            ]
        ),
        .testTarget(
            name: "SwiftBeatDetectTests",
            dependencies: ["SwiftBeatDetect", "SwiftBeatCore"]
        ),
    ],
    // Swift 6 language mode: complete concurrency checking is on by
    // default, so data races are compile-time errors.
    swiftLanguageModes: [.v6]
)
