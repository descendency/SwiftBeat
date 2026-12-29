import SwiftFlowCore

public typealias FileInfo = FileObject

extension FileObject {
    /// Legacy single-file callers described response bodies only.
    public init(fuid: String, source: String, mimeType: String?, totalBytes: Int, md5: String, sha256: String) {
        self.init(fuid: fuid, source: source, fromClient: false, mimeType: mimeType,
                  totalBytes: totalBytes, md5: md5, sha256: sha256)
    }
}
