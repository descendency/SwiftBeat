import Testing
import SwiftPacket
@testable import SwiftBeatCore

@Suite("Phase 0 bootstrap")
struct BootstrapTests {
    @Test("Version string follows semantic versioning")
    func versionIsSemver() {
        let parts = BuildInfo.version.split(separator: ".")
        #expect(parts.count == 3)
        #expect(parts.allSatisfy { UInt($0) != nil })
    }

    @Test("Banner embeds the version")
    func bannerContainsVersion() {
        #expect(BuildInfo.banner.contains(BuildInfo.version))
    }

    // Smoke test that the SwiftPacket dependency resolves, compiles,
    // and links. BPFProgram compiles a filter in userspace, so this
    // needs no capture privileges — safe on CI runners.
    //
    // Uses the exact API shown in SwiftPacket's README; if the
    // signature has drifted, fix it here rather than removing the
    // test — it's the canary for upstream API changes.
    @Test("SwiftPacket dependency links and compiles a BPF filter")
    func swiftPacketSmokeTest() throws {
        _ = try BPFProgram("udp port 53")
    }
}
