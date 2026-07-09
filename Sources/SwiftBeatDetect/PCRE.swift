import Foundation

/// A `pcre` pattern compiled to a Swift `Regex`, held beside the engine
/// rather than on the pure, `Equatable` `Rule`. Construction fails when
/// the pattern doesn't compile, so the engine can defer that rule.
///
/// `@unchecked Sendable`: `Regex` isn't marked `Sendable`, but one built
/// from a string literal captures no transforms and its matching is a
/// pure read, so sharing it across the capture tasks is safe.
struct CompiledPCRE: @unchecked Sendable {
    let regex: Regex<AnyRegexOutput>
    let buffer: BufferKind
    let negated: Bool

    init?(_ pattern: PCREPattern) {
        guard let regex = try? Regex(pattern.compilableSource) else { return nil }
        self.regex = regex
        self.buffer = pattern.buffer
        self.negated = pattern.negated
    }

    /// Whether the pattern's presence requirement holds for the buffer.
    func matches(buffer provider: (BufferKind) -> [UInt8]?) -> Bool {
        guard let bytes = provider(buffer) else {
            // Buffer absent: a required pattern fails, a negated one passes.
            return negated
        }
        let found = (try? regex.firstMatch(in: latin1String(bytes))) != nil
        return negated ? !found : found
    }
}

/// Decodes bytes as Latin-1 — each byte maps to one Unicode scalar — so
/// regex offsets and byte classes stay faithful to the wire. A UTF-8
/// decode would drop or merge invalid sequences and shift positions.
func latin1String(_ bytes: [UInt8]) -> String {
    String(String.UnicodeScalarView(bytes.map(Unicode.Scalar.init)))
}
