import Foundation
import SwiftFlowCore

// Remote desktops with Zeek's columns.
extension ZeekLayout {
    /// `nil` for a connection of which Zeek would know nothing either.
    static func rdp(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow? {
        let facts = transaction.facts.first ?? ProtocolFacts()
        func number(_ name: String) -> Int? { facts[name].flatMap { Int($0) } }
        func name(_ fact: String, _ names: [Int: String], _ other: String) -> String? {
            number(fact).map { names[$0] ?? "\(other)-\($0)" }
        }
        let result =
            name("failure", ZeekRDPNames.failures, "failure_code")
            ?? name("result", ZeekRDPNames.results, "result") ?? (facts["isTLS"] == "T" ? "encrypted" : nil)
        guard facts["cookie"] != nil || facts["keyboard"] != nil || result != nil else { return nil }
        var row = start("rdp", transaction, time)
        row.set("cookie", facts["cookie"])
        row.set("result", result)
        row.set("security_protocol", name("security", ZeekRDPNames.protocols, "security_protocol"))
        let channels = facts.all("channel")
        if !channels.isEmpty { row.set("client_channels", list: channels) }
        row.set("keyboard_layout", number("keyboard").map(ZeekRDPNames.keyboard))
        row.set("client_build", name("build", ZeekRDPNames.builds, "client_build"))
        row.set("client_name", facts["client"])
        row.set("client_dig_product_id", facts["product"])
        row.set("desktop_width", number("width"))
        row.set("desktop_height", number("height"))
        row.set("requested_color_depth", number("depth").map { [4, 8, 15, 16, 24, 32].contains($0) ? "\($0)bit" : "high_color_depth-\($0)" })
        row.set("cert_type", name("certificateType", [1: "RSA", 2: "X.509"], "cert_type"))
        row.set("cert_count", number("certificates") ?? 0)
        row.set("cert_permanent", facts["isTemporary"].map { $0 == "F" })
        row.set("encryption_level", name("level", ZeekRDPNames.levels, "encryption_level"))
        row.set("encryption_method", name("method", ZeekRDPNames.methods, "encryption_method"))
        return row
    }
}

/// The names in Zeek's `rdp.log`.
enum ZeekRDPNames {
    static let protocols = [0: "RDP", 1: "SSL", 2: "HYBRID", 8: "HYBRID_EX"]
    static let failures = [
        1: "SSL_REQUIRED_BY_SERVER", 2: "SSL_NOT_ALLOWED_BY_SERVER", 3: "SSL_CERT_NOT_ON_SERVER",
        4: "INCONSISTENT_FLAGS", 5: "HYBRID_REQUIRED_BY_SERVER", 6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
    ]
    static let results = [
        0: "Success", 1: "User rejected", 2: "Resources not available", 3: "Rejected for symmetry breaking",
        4: "Locked conference",
    ]
    static let levels = [0: "None", 1: "Low", 2: "Client compatible", 3: "High", 4: "FIPS"]
    /// Zeek has no name for FIPS, whose number is 16.
    static let methods = [0: "None", 1: "40bit", 2: "128bit", 8: "56bit"]
    /// The builds of Windows that came with each version of the client.
    static let builds = [
        419: "RDP 4.0", 2195: "RDP 5.0", 2221: "RDP 5.0", 2600: "RDP 5.1", 3790: "RDP 5.2", 6000: "RDP 6.0",
        6001: "RDP 6.1", 6002: "RDP 6.2", 7600: "RDP 7.0", 7601: "RDP 7.1", 9200: "RDP 8.0", 9600: "RDP 8.1",
        25189: "RDP 8.0 (Mac)", 25282: "RDP 8.0 (Mac)",
    ]

    /// The name of a keyboard. One that only differs in its variant has the name of its language,
    /// and how sure that is.
    static func keyboard(_ number: Int) -> String {
        if let name = keyboards[number] { return name }
        return keyboards[number & 0xFFFF].map { "\($0) (Best Guess for \(number))" } ?? "keyboard-\(number)"
    }

    /// The keyboards of most users, by the language identifiers of Windows.
    private static let keyboards: [Int: String] = [
        0x0401: "Arabic - Saudi Arabia", 0x0801: "Arabic - Iraq", 0x0C01: "Arabic - Egypt",
        0x3801: "Arabic - U.A.E.", 0x0402: "Bulgarian", 0x0403: "Catalan", 0x0404: "Chinese - Taiwan",
        0x0804: "Chinese - People's Republic of China", 0x0C04: "Chinese - Hong Kong SAR",
        0x1004: "Chinese - Singapore", 0x0405: "Czech", 0x0406: "Danish", 0x0407: "German - Germany",
        0x0807: "German - Switzerland", 0x0C07: "German - Austria", 0x1007: "German - Luxembourg", 0x0408: "Greek",
        0x0409: "English - United States", 0x0809: "English - United Kingdom", 0x0C09: "English - Australia",
        0x1009: "English - Canada", 0x1409: "English - New Zealand", 0x1809: "English - Ireland",
        0x1C09: "English - South Africa", 0x4009: "English - India", 0x4809: "English - Singapore",
        0x10409: "English - United States (Dvorak)", 0x20409: "English - United States (International)",
        0x080A: "Spanish - Mexico", 0x0C0A: "Spanish - Spain (Modern Sort)", 0x2C0A: "Spanish - Argentina",
        0x040A: "Spanish - Spain (Traditional Sort)", 0x240A: "Spanish - Colombia", 0x280A: "Spanish - Peru",
        0x340A: "Spanish - Chile", 0x540A: "Spanish - United States", 0x580A: "Spanish - Latin America",
        0x040B: "Finnish", 0x040C: "French - France", 0x080C: "French - Belgium", 0x0C0C: "French - Canada",
        0x100C: "French - Switzerland", 0x040D: "Hebrew", 0x040E: "Hungarian", 0x040F: "Icelandic",
        0x0410: "Italian - Italy", 0x0810: "Italian - Switzerland", 0x0411: "Japanese", 0x0412: "Korean",
        0x0413: "Dutch - Netherlands", 0x0813: "Dutch - Belgium", 0x0414: "Norwegian (Bokmal)",
        0x0814: "Norwegian (Nynorsk)", 0x0415: "Polish", 0x10415: "Polish (214)", 0x0416: "Portuguese - Brazil",
        0x0816: "Portuguese - Portugal", 0x10416: "Portuguese (Brazilian ABNT2)", 0x0418: "Romanian",
        0x0419: "Russian", 0x10419: "Russian (Typewriter)", 0x041A: "Croatian", 0x081A: "Serbian (Latin)",
        0x0C1A: "Serbian (Cyrillic)", 0x041B: "Slovak", 0x1041B: "Slovak (QWERTY)", 0x041C: "Albanian - Albania",
        0x041D: "Swedish", 0x081D: "Swedish - Finland", 0x041E: "Thai", 0x1041E: "Thai Pattachote",
        0x041F: "Turkish", 0x1041F: "Turkish F", 0x0420: "Urdu", 0x0421: "Indonesian", 0x0422: "Ukrainian",
        0x0423: "Belarusian", 0x0424: "Slovenian", 0x0425: "Estonian", 0x0426: "Latvian", 0x0427: "Lithuanian",
        0x0429: "Farsi", 0x042A: "Vietnamese", 0x042B: "Armenian - Armenia", 0x042D: "Basque",
        0x0437: "Georgian", 0x0439: "Hindi", 0x043E: "Malay - Malaysia", 0x043F: "Kazakh", 0x0445: "Bengali (India)",
        0x0449: "Tamil", 0x044A: "Telugu",
    ]
}
