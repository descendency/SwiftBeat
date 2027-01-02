import Testing

@testable import SwiftBeatDetect

@Suite("Rules for remote shells and file sharing")
struct RemoteServiceRuleTests {
    @Test("Rules can name the protocols", arguments: ["telnet", "rlogin", "rsh", "portmapper", "mount", "nfs", "rpc"])
    func rules(_ name: String) {
        #expect(RuleProtocol.other(name).isSupported)
        #expect(RuleProtocol(eventType: name) == .other(name))
    }
}
