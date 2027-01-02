import Foundation

// The columns of Zeek 9, from the logs that its own tests expect.

extension ZeekLayout {
    /// The columns that most logs start with.
    private static let connection = """
        ts:time uid:string id.orig_h:addr id.orig_p:port id.resp_h:addr id.resp_p:port
        """

    private static let smbFile = """
        fuid:string action:enum path:string name:string size:count prev_name:string times.modified:time
        times.accessed:time times.created:time times.changed:time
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
            ZeekSchema(
                "pe",
                """
                ts:time id:string machine:string compile_ts:time os:string subsystem:string is_exe:bool
                is_64bit:bool uses_aslr:bool uses_dep:bool uses_code_integrity:bool uses_seh:bool
                has_import_table:bool has_export_table:bool has_cert_table:bool has_debug_data:bool
                section_names:vector[string]
                """),
            ZeekSchema(
                "ocsp",
                """
                ts:time id:string hashAlgorithm:string issuerNameHash:string issuerKeyHash:string
                serialNumber:string certStatus:string revoketime:time revokereason:string thisUpdate:time
                nextUpdate:time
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
            ZeekSchema(
                "smtp",
                """
                \(connection) trans_depth:count helo:string mailfrom:string rcptto:set[string] date:string
                from:string to:set[string] cc:set[string] reply_to:string msg_id:string in_reply_to:string
                subject:string x_originating_ip:addr first_received:string second_received:string
                last_reply:string path:vector[addr] user_agent:string tls:bool fuids:vector[string]
                """),
            ZeekSchema(
                "ftp",
                """
                \(connection) user:string password:string command:string arg:string mime_type:string
                file_size:count reply_code:count reply_msg:string data_channel.passive:bool
                data_channel.orig_h:addr data_channel.resp_h:addr data_channel.resp_p:port fuid:string
                """),
            ZeekSchema(
                "dhcp",
                """
                ts:time uids:set[string] client_addr:addr server_addr:addr mac:string host_name:string
                client_fqdn:string domain:string requested_addr:addr assigned_addr:addr lease_time:interval
                client_message:string server_message:string msg_types:vector[string] duration:interval
                """),
            ZeekSchema(
                "sip",
                """
                \(connection) trans_depth:count method:string uri:string date:string request_from:string
                request_to:string response_from:string response_to:string reply_to:string call_id:string
                seq:string subject:string request_path:vector[string] response_path:vector[string]
                user_agent:string status_code:count status_msg:string warning:string request_body_len:count
                response_body_len:count content_type:string
                """),
            ZeekSchema(
                "kerberos",
                """
                \(connection) request_type:string client:string service:string success:bool error_msg:string
                from:time till:time cipher:string forwardable:bool renewable:bool client_cert_subject:string
                client_cert_fuid:string server_cert_subject:string server_cert_fuid:string
                """),
            ZeekSchema(
                "ldap",
                """
                \(connection) message_id:int version:int opcode:string result:string
                diagnostic_message:string object:string argument:string
                """),
            ZeekSchema(
                "ldap_search",
                """
                \(connection) message_id:int scope:string deref_aliases:string base_object:string
                result_count:count result:string diagnostic_message:string filter:string
                attributes:vector[string]
                """),
            ZeekSchema("mysql", "\(connection) cmd:string arg:string success:bool rows:count response:string"),
            ZeekSchema(
                "postgresql",
                """
                \(connection) user:string database:string application_name:string frontend:string
                frontend_arg:string backend:string backend_arg:string success:bool rows:count
                """),
            ZeekSchema(
                "redis",
                "\(connection) cmd.name:string cmd.key:string cmd.value:string success:bool reply.value:string"),
            ZeekSchema(
                "ntp",
                """
                \(connection) version:count mode:count stratum:count poll:interval precision:interval
                root_delay:interval root_disp:interval ref_id:string ref_time:time org_time:time rec_time:time
                xmt_time:time num_exts:count
                """),
            ZeekSchema(
                "ntp_control",
                """
                \(connection) version:count mode:count op_code:count sequence:count status:count
                association_id:count resp_bit:bool err_bit:bool more_bit:bool data:string key_id:count
                crypto_checksum:string
                """),
            ZeekSchema(
                "ntp_private",
                """
                \(connection) version:count mode:count req_code:count sequence:count implementation:count
                auth_bit:bool err:count data:string
                """),
            ZeekSchema(
                "radius",
                """
                \(connection) username:string mac:string framed_addr:addr tunnel_client:string
                connect_info:string reply_msg:string result:string ttl:interval
                """),
            ZeekSchema(
                "ntlm",
                """
                \(connection) username:string hostname:string domainname:string server_nb_computer_name:string
                server_dns_computer_name:string server_tree_name:string success:bool
                """),
            ZeekSchema(
                "snmp",
                """
                \(connection) duration:interval version:string community:string get_requests:count
                get_bulk_requests:count get_responses:count set_requests:count display_string:string
                up_since:time
                """),
            ZeekSchema(
                "rdp",
                """
                \(connection) cookie:string result:string security_protocol:string
                client_channels:vector[string] keyboard_layout:string client_build:string client_name:string
                client_dig_product_id:string desktop_width:count desktop_height:count
                requested_color_depth:string cert_type:string cert_count:count cert_permanent:bool
                encryption_level:string encryption_method:string
                """),
            ZeekSchema("modbus", "\(connection) tid:count unit:count func:string pdu_type:string exception:string"),
            ZeekSchema("dnp3", "\(connection) fc_request:string fc_reply:string iin:count"),
            ZeekSchema("known_modbus", "ts:time host:addr device_type:enum"),
            ZeekSchema(
                "modbus_register_change", "\(connection) register:count old_val:count new_val:count delta:interval"),
            ZeekSchema("syslog", "\(connection) proto:enum facility:string severity:string message:string"),
            ZeekSchema(
                "websocket",
                """
                \(connection) host:string uri:string user_agent:string subprotocol:string
                client_protocols:vector[string] server_extensions:vector[string]
                client_extensions:vector[string]
                """),
            ZeekSchema(
                "mqtt_connect",
                """
                \(connection) proto_name:string proto_version:string client_id:string connect_status:string
                will_topic:string will_payload:string
                """),
            ZeekSchema(
                "mqtt_publish",
                """
                \(connection) from_client:bool retain:bool qos:string status:string topic:string payload:string
                payload_len:count
                """),
            ZeekSchema(
                "mqtt_subscribe",
                """
                \(connection) action:enum topics:vector[string] qos_levels:vector[count] granted_qos_level:count
                ack:bool
                """),
            ZeekSchema(
                "rfb",
                """
                \(connection) client_major_version:string client_minor_version:string server_major_version:string
                server_minor_version:string authentication_method:string auth:bool share_flag:bool
                desktop_name:string width:count height:count
                """),
            ZeekSchema(
                "irc",
                """
                \(connection) nick:string user:string command:string value:string addl:string dcc_file_name:string
                dcc_file_size:count dcc_mime_type:string fuid:string
                """),
            ZeekSchema("smb_files", "\(connection) \(smbFile)"),
            ZeekSchema(
                "smb_mapping",
                "\(connection) path:string service:string native_file_system:string share_type:string"),
            ZeekSchema(
                "smb_cmd",
                """
                \(connection) command:string sub_command:string argument:string status:string rtt:interval
                version:string username:string tree:string tree_service:string
                \("\(connection) \(smbFile)".split(whereSeparator: \.isWhitespace).map { "referenced_file.\($0)" }.joined(separator: " "))
                """),
        ].map { ($0.log, $0) })
}
