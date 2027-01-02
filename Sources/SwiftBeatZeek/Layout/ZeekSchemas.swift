import Foundation

// The columns of Zeek 9, from the logs that its own tests expect.

extension ZeekLayout {
    /// The columns that most logs start with.
    private static let connection = """
        ts:time uid:string id.orig_h:addr id.orig_p:port id.resp_h:addr id.resp_p:port
        """

    /// The logs that have Zeek's columns.
    static let schemas: [String: ZeekSchema] = Dictionary(
        uniqueKeysWithValues: [
            ZeekSchema(
                "conn",
                """
                \(connection) proto:enum service:string duration:interval orig_bytes:count resp_bytes:count
                conn_state:string local_orig:bool local_resp:bool missed_bytes:count history:string
                orig_pkts:count orig_ip_bytes:count resp_pkts:count resp_ip_bytes:count
                tunnel_parents:set[string] ip_proto:count
                """),
            ZeekSchema(
                "http",
                """
                \(connection) trans_depth:count method:string host:string uri:string referrer:string
                version:string user_agent:string origin:string request_body_len:count
                response_body_len:count status_code:count status_msg:string info_code:count info_msg:string
                tags:set[enum] username:string password:string proxied:set[string] orig_fuids:vector[string]
                orig_filenames:vector[string] orig_mime_types:vector[string] resp_fuids:vector[string]
                resp_filenames:vector[string] resp_mime_types:vector[string]
                """),
            ZeekSchema(
                "dns",
                """
                \(connection) proto:enum trans_id:count rtt:interval query:string qclass:count
                qclass_name:string qtype:count qtype_name:string rcode:count rcode_name:string AA:bool
                TC:bool RD:bool RA:bool Z:count answers:vector[string] TTLs:vector[interval] rejected:bool
                opcode:count opcode_name:string
                """),
            ZeekSchema(
                "ssl",
                """
                \(connection) version:string cipher:string curve:string server_name:string resumed:bool
                last_alert:string next_protocol:string established:bool ssl_history:string
                cert_chain_fps:vector[string] client_cert_chain_fps:vector[string] sni_matches_cert:bool
                """),
            ZeekSchema(
                "x509",
                """
                ts:time fingerprint:string certificate.version:count certificate.serial:string
                certificate.subject:string certificate.issuer:string certificate.not_valid_before:time
                certificate.not_valid_after:time certificate.key_alg:string certificate.sig_alg:string
                certificate.key_type:string certificate.key_length:count certificate.exponent:string
                certificate.curve:string san.dns:vector[string] san.uri:vector[string]
                san.email:vector[string] san.ip:vector[addr] basic_constraints.ca:bool
                basic_constraints.path_len:count host_cert:bool client_cert:bool
                """),
            ZeekSchema(
                "ssh",
                """
                \(connection) version:count auth_success:bool auth_attempts:count direction:enum
                client:string server:string cipher_alg:string mac_alg:string compression_alg:string
                kex_alg:string host_key_alg:string host_key_fingerprint:string
                """),
            ZeekSchema(
                "files",
                """
                ts:time fuid:string uid:string id.orig_h:addr id.orig_p:port id.resp_h:addr id.resp_p:port
                source:string depth:count analyzers:set[string] mime_type:string filename:string
                duration:interval local_orig:bool is_orig:bool seen_bytes:count total_bytes:count
                missing_bytes:count overflow_bytes:count timedout:bool parent_fuid:string md5:string
                sha1:string sha256:string extracted:string extracted_cutoff:bool extracted_size:count
                """),
            ZeekSchema("weird", "\(connection) name:string addl:string notice:bool peer:string source:string"),
            ZeekSchema(
                "notice",
                """
                \(connection) fuid:string file_mime_type:string file_desc:string proto:enum note:enum
                msg:string sub:string src:addr dst:addr p:port n:count peer_descr:string actions:set[enum]
                email_dest:set[string] suppress_for:interval remote_location.country_code:string
                remote_location.region:string remote_location.city:string remote_location.latitude:double
                remote_location.longitude:double
                """),
            ZeekSchema(
                "quic",
                """
                \(connection) version:string client_initial_dcid:string client_scid:string
                server_scid:string server_name:string client_protocol:string history:string
                """),
        ].map { ($0.log, $0) })
}
