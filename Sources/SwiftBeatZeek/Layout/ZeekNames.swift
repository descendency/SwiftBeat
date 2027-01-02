/// The names that Zeek's logs have for the numbers of protocols.
enum ZeekNames {
    /// Status codes that servers of SMB send.
    static let ntStatus: [Int: String] = [
        0x0: "SUCCESS", 0x102: "TIMEOUT", 0x103: "PENDING", 0x107: "SOME_NOT_MAPPED", 0x10b: "NOTIFY_CLEANUP",
        0x10c: "NOTIFY_ENUM_DIR", 0x80000005: "BUFFER_OVERFLOW", 0x80000006: "NO_MORE_FILES",
        0x8000001a: "NO_MORE_ENTRIES", 0x8000002d: "STOPPED_ON_SYMLINK", 0xc0000001: "UNSUCCESSFUL",
        0xc0000002: "NOT_IMPLEMENTED", 0xc0000003: "INVALID_INFO_CLASS", 0xc0000004: "INFO_LENGTH_MISMATCH",
        0xc0000005: "ACCESS_VIOLATION", 0xc0000008: "INVALID_HANDLE", 0xc000000d: "INVALID_PARAMETER",
        0xc000000e: "NO_SUCH_DEVICE", 0xc000000f: "NO_SUCH_FILE", 0xc0000010: "INVALID_DEVICE_REQUEST",
        0xc0000011: "END_OF_FILE", 0xc0000016: "MORE_PROCESSING_REQUIRED", 0xc0000017: "NO_MEMORY",
        0xc000001e: "INVALID_LOCK_SEQUENCE", 0xc000001f: "INVALID_VIEW_SIZE", 0xc0000022: "ACCESS_DENIED",
        0xc0000023: "BUFFER_TOO_SMALL", 0xc0000024: "OBJECT_TYPE_MISMATCH", 0xc000002a: "NOT_LOCKED",
        0xc0000033: "OBJECT_NAME_INVALID", 0xc0000034: "OBJECT_NAME_NOT_FOUND", 0xc0000035: "OBJECT_NAME_COLLISION",
        0xc0000039: "OBJECT_PATH_INVALID", 0xc000003a: "OBJECT_PATH_NOT_FOUND", 0xc000003b: "OBJECT_PATH_SYNTAX_BAD",
        0xc0000043: "SHARING_VIOLATION", 0xc0000044: "QUOTA_EXCEEDED", 0xc000004f: "EAS_NOT_SUPPORTED",
        0xc0000051: "NONEXISTENT_EA_ENTRY", 0xc0000052: "NO_EAS_ON_FILE", 0xc0000054: "FILE_LOCK_CONFLICT",
        0xc0000055: "LOCK_NOT_GRANTED", 0xc0000056: "DELETE_PENDING", 0xc000005e: "NO_LOGON_SERVERS",
        0xc0000061: "PRIVILEGE_NOT_HELD", 0xc0000064: "NO_SUCH_USER", 0xc000006a: "WRONG_PASSWORD",
        0xc000006d: "LOGON_FAILURE", 0xc000006e: "ACCOUNT_RESTRICTION", 0xc000006f: "INVALID_LOGON_HOURS",
        0xc0000070: "INVALID_WORKSTATION", 0xc0000071: "PASSWORD_EXPIRED", 0xc0000072: "ACCOUNT_DISABLED",
        0xc0000073: "NONE_MAPPED", 0xc0000078: "INVALID_SID", 0xc000007e: "RANGE_NOT_LOCKED", 0xc000007f: "DISK_FULL",
        0xc000009a: "INSUFFICIENT_RESOURCES", 0xc00000a2: "MEDIA_WRITE_PROTECTED",
        0xc00000ab: "INSTANCE_NOT_AVAILABLE", 0xc00000ac: "PIPE_NOT_AVAILABLE", 0xc00000ad: "INVALID_PIPE_STATE",
        0xc00000ae: "PIPE_BUSY", 0xc00000b0: "PIPE_DISCONNECTED", 0xc00000b1: "PIPE_CLOSING",
        0xc00000b2: "PIPE_CONNECTED", 0xc00000b3: "PIPE_LISTENING", 0xc00000b4: "INVALID_READ_MODE",
        0xc00000b5: "IO_TIMEOUT", 0xc00000b6: "FILE_FORCED_CLOSED", 0xc00000ba: "FILE_IS_A_DIRECTORY",
        0xc00000bb: "NOT_SUPPORTED", 0xc00000be: "BAD_NETWORK_PATH", 0xc00000bf: "NETWORK_BUSY",
        0xc00000c0: "DEVICE_DOES_NOT_EXIST", 0xc00000c4: "UNEXPECTED_NETWORK_ERROR",
        0xc00000c9: "NETWORK_NAME_DELETED", 0xc00000ca: "NETWORK_ACCESS_DENIED", 0xc00000cb: "BAD_DEVICE_TYPE",
        0xc00000cc: "BAD_NETWORK_NAME", 0xc00000ce: "TOO_MANY_SESSIONS", 0xc00000d0: "REQUEST_NOT_ACCEPTED",
        0xc00000d4: "NOT_SAME_DEVICE", 0xc00000d5: "FILE_RENAMED", 0xc00000d9: "PIPE_EMPTY",
        0xc00000df: "NO_SUCH_DOMAIN", 0xc00000e5: "INTERNAL_ERROR", 0xc00000e8: "INVALID_USER_BUFFER",
        0xc0000101: "DIRECTORY_NOT_EMPTY", 0xc0000103: "NOT_A_DIRECTORY", 0xc000011f: "TOO_MANY_OPENED_FILES",
        0xc0000120: "CANCELLED", 0xc0000121: "CANNOT_DELETE", 0xc0000123: "FILE_DELETED", 0xc0000128: "FILE_CLOSED",
        0xc0000133: "TIME_DIFFERENCE_AT_DC", 0xc0000141: "INVALID_ADDRESS", 0xc000014b: "PIPE_BROKEN",
        0xc000015b: "LOGON_TYPE_NOT_GRANTED", 0xc000018d: "TRUSTED_RELATIONSHIP_FAILURE", 0xc0000190: "TRUST_FAILURE",
        0xc0000193: "ACCOUNT_EXPIRED", 0xc000019c: "FS_DRIVER_REQUIRED", 0xc0000203: "USER_SESSION_DELETED",
        0xc000020c: "CONNECTION_DISCONNECTED", 0xc000020d: "CONNECTION_RESET", 0xc0000224: "PASSWORD_MUST_CHANGE",
        0xc0000225: "NOT_FOUND", 0xc000022a: "DUPLICATE_OBJECTID", 0xc0000234: "ACCOUNT_LOCKED_OUT",
        0xc0000236: "CONNECTION_REFUSED", 0xc000023a: "CONNECTION_INVALID", 0xc0000257: "PATH_NOT_COVERED",
        0xc0000279: "IO_REPARSE_TAG_NOT_HANDLED", 0xc00002f0: "OBJECTID_NOT_FOUND",
        0xc00002f3: "CRYPTO_SYSTEM_INVALID", 0xc000035c: "NETWORK_SESSION_EXPIRED", 0xc0000467: "FILE_NOT_AVAILABLE",
        0xc000a000: "INVALID_SIGNATURE", 0xc000a100: "HASH_NOT_SUPPORTED", 0xc000a101: "HASH_NOT_PRESENT",
        0xc00a0012: "CTX_LICENSE_CLIENT_INVALID",
    ]

    /// Kerberos errors.
    static let kerberosError: [Int: String] = [
        0: "KDC_ERR_NONE", 1: "KDC_ERR_NAME_EXP", 2: "KDC_ERR_SERVICE_EXP", 3: "KDC_ERR_BAD_PVNO",
        4: "KDC_ERR_C_OLD_MAST_KVNO", 5: "KDC_ERR_S_OLD_MAST_KVNO", 6: "KDC_ERR_C_PRINCIPAL_UNKNOWN",
        7: "KDC_ERR_S_PRINCIPAL_UNKNOWN", 8: "KDC_ERR_PRINCIPAL_NOT_UNIQUE", 9: "KDC_ERR_NULL_KEY",
        10: "KDC_ERR_CANNOT_POSTDATE", 11: "KDC_ERR_NEVER_VALID", 12: "KDC_ERR_POLICY", 13: "KDC_ERR_BADOPTION",
        14: "KDC_ERR_ETYPE_NOSUPP", 15: "KDC_ERR_SUMTYPE_NOSUPP", 16: "KDC_ERR_PADATA_TYPE_NOSUPP",
        17: "KDC_ERR_TRTYPE_NOSUPP", 18: "KDC_ERR_CLIENT_REVOKED", 19: "KDC_ERR_SERVICE_REVOKED",
        20: "KDC_ERR_TGT_REVOKED", 21: "KDC_ERR_CLIENT_NOTYET", 22: "KDC_ERR_SERVICE_NOTYET",
        23: "KDC_ERR_KEY_EXPIRED", 24: "KDC_ERR_PREAUTH_FAILED", 25: "KDC_ERR_PREAUTH_REQUIRED",
        26: "KDC_ERR_SERVER_NOMATCH", 27: "KDC_ERR_MUST_USE_USER2USER", 28: "KDC_ERR_PATH_NOT_ACCEPTED",
        29: "KDC_ERR_SVC_UNAVAILABLE", 31: "KRB_AP_ERR_BAD_INTEGRITY", 32: "KRB_AP_ERR_TKT_EXPIRED",
        33: "KRB_AP_ERR_TKT_NYV", 34: "KRB_AP_ERR_REPEAT", 35: "KRB_AP_ERR_NOT_US", 36: "KRB_AP_ERR_BADMATCH",
        37: "KRB_AP_ERR_SKEW", 38: "KRB_AP_ERR_BADADDR", 39: "KRB_AP_ERR_BADVERSION", 40: "KRB_AP_ERR_MSG_TYPE",
        41: "KRB_AP_ERR_MODIFIED", 42: "KRB_AP_ERR_BADORDER", 44: "KRB_AP_ERR_BADKEYVER", 45: "KRB_AP_ERR_NOKEY",
        46: "KRB_AP_ERR_MUT_FAIL", 47: "KRB_AP_ERR_BADDIRECTION", 48: "KRB_AP_ERR_METHOD", 49: "KRB_AP_ERR_BADSEQ",
        50: "KRB_AP_ERR_INAPP_CKSUM", 51: "KRB_AP_PATH_NOT_ACCEPTED", 52: "KRB_ERR_RESPONSE_TOO_BIG",
        60: "KRB_ERR_GENERIC", 61: "KRB_ERR_FIELD_TOOLONG", 62: "KDC_ERROR_CLIENT_NOT_TRUSTED",
        63: "KDC_ERROR_KDC_NOT_TRUSTED", 64: "KDC_ERROR_INVALID_SIG", 65: "KDC_ERR_KEY_TOO_WEAK",
        66: "KDC_ERR_CERTIFICATE_MISMATCH", 67: "KRB_AP_ERR_NO_TGT", 68: "KDC_ERR_WRONG_REALM",
        69: "KRB_AP_ERR_USER_TO_USER_REQUIRED", 70: "KDC_ERR_CANT_VERIFY_CERTIFICATE",
        71: "KDC_ERR_INVALID_CERTIFICATE", 72: "KDC_ERR_REVOKED_CERTIFICATE", 73: "KDC_ERR_REVOCATION_STATUS_UNKNOWN",
        74: "KDC_ERR_REVOCATION_STATUS_UNAVAILABLE", 75: "KDC_ERR_CLIENT_NAME_MISMATCH",
        76: "KDC_ERR_KDC_NAME_MISMATCH",
    ]

    /// Kinds of Kerberos encryption.
    static let kerberosCipher: [Int: String] = [
        1: "des-cbc-crc", 2: "des-cbc-md4", 3: "des-cbc-md5", 5: "des3-cbc-md5", 7: "des3-cbc-sha1",
        9: "dsaWithSHA1-CmsOID", 10: "md5WithRSAEncryption-CmsOID", 11: "sha1WithRSAEncryption-CmsOID",
        12: "rc2CBC-EnvOID", 13: "rsaEncryption-EnvOID", 14: "rsaES-OAEP-ENV-OID", 15: "des-ede3-cbc-Env-OID",
        16: "des3-cbc-sha1-kd", 17: "aes128-cts-hmac-sha1-96", 18: "aes256-cts-hmac-sha1-96", 23: "rc4-hmac",
        24: "rc4-hmac-exp", 25: "camellia128-cts-cmac", 26: "camellia256-cts-cmac", 65: "subkey-keymaterial",
    ]

    /// Results of LDAP operations.
    static let ldapResult: [Int: String] = [
        0: "success", 1: "operations error", 2: "protocol error", 3: "time limit exceeded", 4: "size limit exceeded",
        5: "compare false", 6: "compare true", 7: "auth method not supported", 8: "stronger auth required",
        9: "partial results", 10: "referral", 11: "admin limit exceeded", 12: "unavailable critical extension",
        13: "confidentiality required", 14: "SASL bind in progress", 16: "no such attribute",
        17: "undefined attribute type", 18: "inappropriate matching", 19: "constraint violation",
        20: "attribute or value exists", 21: "invalid attribute syntax", 32: "no such object", 33: "alias problem",
        34: "invalid DN syntax", 36: "alias dereferencing problem", 48: "inappropriate authentication",
        49: "invalid credentials", 50: "insufficient access rights", 51: "busy", 52: "unavailable",
        53: "unwilling to perform", 54: "loop detect", 60: "sort control missing", 61: "offset range error",
        64: "naming violation", 65: "object class violation", 66: "not allowed on non-leaf", 67: "not allowed on RDN",
        68: "entry already exists", 69: "object class mods prohibited", 70: "results too large",
        71: "affects multiple DSAs", 76: "control error", 80: "other", 118: "canceled", 119: "no such operation",
        120: "too late", 121: "cannot cancel", 122: "assertion failed", 123: "authorization denied",
    ]

    /// Modbus functions.
    static let modbusFunction: [Int: String] = [
        1: "READ_COILS", 2: "READ_DISCRETE_INPUTS", 3: "READ_HOLDING_REGISTERS", 4: "READ_INPUT_REGISTERS",
        5: "WRITE_SINGLE_COIL", 6: "WRITE_SINGLE_REGISTER", 7: "READ_EXCEPTION_STATUS", 8: "DIAGNOSTICS",
        9: "PROGRAM_484", 10: "POLL_484", 11: "GET_COMM_EVENT_COUNTER", 12: "GET_COMM_EVENT_LOG",
        13: "PROGRAM_584_984", 14: "POLL_584_984", 15: "WRITE_MULTIPLE_COILS", 16: "WRITE_MULTIPLE_REGISTERS",
        17: "REPORT_SLAVE_ID", 18: "PROGRAM_884_U84", 19: "RESET_COMM_LINK_884_U84", 20: "READ_FILE_RECORD",
        21: "WRITE_FILE_RECORD", 22: "MASK_WRITE_REGISTER", 23: "READ_WRITE_MULTIPLE_REGISTERS",
        24: "READ_FIFO_QUEUE", 40: "PROGRAM_CONCEPT", 41: "MULTIPLE_FUNCTION_CODES", 43: "ENCAP_INTERFACE_TRANSPORT",
        90: "PROGRAM_UNITY", 91: "OBJECT_MESSAGING", 125: "FIRMWARE_REPLACEMENT", 126: "PROGRAM_584_984_2",
        127: "REPORT_LOCAL_ADDRESS",
    ]

    /// Modbus exceptions.
    static let modbusException: [Int: String] = [
        1: "ILLEGAL_FUNCTION", 2: "ILLEGAL_DATA_ADDRESS", 3: "ILLEGAL_DATA_VALUE", 4: "SLAVE_DEVICE_FAILURE",
        5: "ACKNOWLEDGE", 6: "SLAVE_DEVICE_BUSY", 8: "MEMORY_PARITY_ERROR", 10: "GATEWAY_PATH_UNAVAILABLE",
        11: "GATEWAY_TARGET_DEVICE_FAILED_TO_RESPOND",
    ]

    /// Commands of MySQL.
    static let mysqlCommand: [Int: String] = [
        0: "sleep", 1: "quit", 2: "init_db", 3: "query", 4: "field_list", 5: "create_db", 6: "drop_db", 7: "refresh",
        8: "shutdown", 9: "statistics", 10: "process_info", 11: "connect", 12: "process_kill", 13: "debug",
        14: "ping", 15: "time", 16: "delayed_insert", 17: "change_user", 18: "binlog_dump", 19: "table_dump",
        20: "connect_out", 21: "register_slave", 22: "stmt_prepare", 23: "stmt_execute", 24: "stmt_send_long_data",
        25: "stmt_close", 26: "stmt_reset", 27: "set_option", 28: "stmt_fetch", 29: "daemon", 30: "binlog_dump_gtid",
        31: "reset_connection",
    ]

    /// MQTT: versions, answers to a CONNECT and qualities of service.
    static let mqttVersion = ["3": "3.1", "4": "3.1.1", "5": "5.0"]
    static let mqttReturnCode = [
        "0": "Connection Accepted", "1": "Refused: unacceptable protocol version", "2": "Refused: identifier rejected",
        "3": "Refused: server unavailable", "4": "Refused: bad user name or password", "5": "Refused: not authorized",
    ]
    static let mqttQuality = ["0": "at most once", "1": "at least once", "2": "exactly once"]
    /// Security types of RFB. Zeek calls all others RealVNC.
    static let rfbSecurity = [
        "0": "Invalid", "1": "None", "2": "VNC", "16": "Tight", "17": "Ultra", "18": "TLS", "19": "VeNCrypt",
        "20": "GTK-VNC SASL", "21": "MD5 hash authentication", "22": "Colin Dean xvp", "30": "Apple Remote Desktop",
    ]
}
