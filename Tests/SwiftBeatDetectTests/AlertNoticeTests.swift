import Foundation
import Testing
import SwiftBeatCore
@testable import SwiftBeatDetect

/// Phase 29: an alert maps to a Zeek-style notice (notice.log from ids).
@Suite("Alert to notice")
struct AlertNoticeTests {
    @Test("An alert becomes a Signature notice carrying its endpoints")
    func alertToNotice() {
        let alert = Alert(
            sid: 1000016, rev: 1, action: "alert",
            message: "TCP SYN+FIN illegal flag combination",
            classtype: "bad-unknown", priority: 2, proto: "tcp",
            sourceAddress: "10.0.0.2", sourcePort: 50000,
            destinationAddress: "203.0.113.5", destinationPort: 80,
            timestampSeconds: 1_700_000_000
        )
        let notice = alert.asNotice()
        #expect(notice.note == "Signature::Sensitive_Signature")
        #expect(notice.message.contains("[1000016:1]"))
        #expect(notice.message.contains("SYN+FIN"))
        #expect(notice.sourceAddress == "10.0.0.2")
        #expect(notice.destinationAddress == "203.0.113.5")
        #expect(notice.ts == 1_700_000_000)
    }
}
