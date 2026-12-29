import Foundation
import SwiftFlowCore

public typealias DNSAnswerInfo = DNSAnswer

enum DNSFields {
    static func queryType(fromQuerySummary summary: String?) -> String? {
        DNSSummaryFields.queryType(fromQuerySummary: summary)
    }
    static func responseCode(fromResponseSummary summary: String?) -> String? {
        DNSSummaryFields.responseCode(fromResponseSummary: summary)
    }

    /// "NOERROR, 1 answer(s)" → 1.
    static func answerCount(fromResponseSummary summary: String?) -> Int? {
        guard let summary else { return nil }
        let parts = summary.components(separatedBy: ", ")
        guard parts.count > 1 else { return nil }
        let digits = parts[1].prefix { $0.isNumber }
        return Int(digits)
    }
}
