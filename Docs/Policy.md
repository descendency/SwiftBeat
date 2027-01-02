# Policy language

A policy says what to do when something happens on the network. `swiftbeat notice`
runs it and writes notices.

```sh
swiftbeat notice -r capture.pcap --policy policy/detect.policy
```

[policy/sample.policy](../policy/sample.policy) shows the language.
[policy/detect.policy](../policy/detect.policy) finds attacks that show only across many
events, such as scans, password guessing, beacons and tunnels. Use it together with
[rules/detect.rules](../rules/detect.rules), which look at the content of one exchange and
run with `swiftbeat ids`. Their limits are starting points: they were set with generated
traffic of [SwiftPacketBench](https://github.com/descendency/SwiftPacketBench), and your
network can differ.

## Statements

```
event login_attempt {
    if !success {
        count @failures[id.orig_h, user] within 300;
        if @failures[id.orig_h, user] >= 10 {
            count @told[id.orig_h] within 3600;
            if @told[id.orig_h] == 1 {
                notice "Login::Password_Guessing" "10 or more refused logins";
            }
        }
    }
}
```

| Statement | Meaning |
| --- | --- |
| `if condition { ... } else { ... }` | A field alone is true if it is set, and not `0` or false. Conditions use `==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `&&`, `\|\|`, `!` and parentheses. |
| `notice "Name" "text";` | Raises a notice with the hosts and the UID of the event. |
| `set @name = value;` | Keeps a value. |
| `count @name;` | Adds 1. |
| `count @name[key] within 60;` | The number of events in the last 60 seconds. |
| `add @name[key] value within 60;` | How many different values there were. |
| `sum @name[key] value within 60;` | The total of the values. |
| `pace @name[key] over 10;` | How many times in a row the event came after about the same wait, within 25% of the average. Events 10 seconds or less after the last one belong to the same burst and are ignored. |

`within` is optional for `add` and `sum`, and `over` for `pace`. A key can have several
parts: `@name[id.orig_h, id.resp_h]`. Read a cell after the statement that changes it. It
does not change by itself when its events become too old.

Time is the time of the traffic, not of the clock, so a capture gives the same notices every
time. A cell looks back at no more than 10,000 events. On live captures each table holds at
most 100,000 keys (`--max-state`), and a new key replaces the oldest one.

## Events

All events have `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h` and `id.resp_p`. `local_orig`
and `local_resp` are true for private and link-local addresses, except in `file_hash`.

| Event | Further fields |
| --- | --- |
| `connection_state_remove` | `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`, `missed_bytes`, `conn_state`, `history` |
| `http_request` | `method`, `host`, `uri`, `user_agent`, `status_code` |
| `dns_request` | `proto`, `query`, `query_length`, `query_parent`, `qtype`, `rcode`, `answers`, `answer_rdata` |
| `ssl_established` | `server_name`, `version`, `cipher`, `next_protocol`, `ja3`, `ja3s`, `ja4`, `ja4s`, and the `cert_` fields |
| `ssh_established` | `client`, `server`, `hassh`, `hassh_server` |
| `login_attempt` | `protocol`, `user`, `success` |
| `file_hash` | `is_orig`, `fuid`, `source`, `mime_type`, `total_bytes`, `missing_bytes`, `md5`, `sha1`, `sha256` |
| `file_pe` | `is_orig` and the columns of `pe.log`. `section_names` is one text with commas. |
| `ocsp_status` | the columns of `ocsp.log`, and `is_expired`: the answer is older than its `next_update` |
| `smtp_request`, `imap_request`, `pop3_request`, `ftp_request`, `smb_request`, `kerberos_request`, `ldap_request`, `mysql_request`, `postgresql_request`, `redis_request`, `sip_request`, `dhcp_request`, `ntp_request`, `syslog_request`, `coap_request`, `modbus_request`, `dnp3_request`, `rdp_request`, `rdpeudp_request`, `bgp_request`, `tacacs_request`, `radius_request`, `snmp_request`, `ntlm_request`, `telnet_request`, `rlogin_request`, `rsh_request`, `portmapper_request`, `mount_request`, `nfs_request`, `rpc_request`, `netbios_request`, `ident_request`, `finger_request`, `bittorrent_request`, `bittorrent_tracker_request`, `gnutella_request`, `ncp_request`, `websocket_request`, `ftp_data_request`, `mqtt_request`, `rfb_request`, `irc_request`, `xmpp_request`, `irc_dcc_data_request`, and with keys `ssh_auth_request`, `ssh_channel_request`, `ssh_forward_request`, `sftp_request` | `request`, `response`, `outcome`, and the columns of the log with the same name. `ldap_request` also has `entries`. |

`service` of `connection_state_remove` lists every protocol of a connection, as in `smtp,ssl`. Use
`service contains "ssl"` to find one of them.

`query_parent` is the last two labels of a name. That is not always the registered domain:
for a name below `co.uk` it is `co.uk`.

`login_attempt` covers HTTP (with an `Authorization` header), Telnet, rlogin, rsh, NCP, FTP, SMTP, IMAP, POP3, Redis,
LDAP, SMB and Kerberos in the clear, SIP, MySQL, PostgreSQL, RADIUS, MQTT, VNC, IRC and XMPP. A login with NTLM over HTTP has
the `protocol` `ntlm`, and counts once for its requests. It covers TACACS+ if the
connection is not obfuscated, or with `--tacacs-secret-file`. SSH encrypts its logins, so it needs
`--key-log`, and so does RDP with CredSSP. Without the keys, count short connections instead.
