# Incident Report — SRV-SALES67 Login Failure / Process Execution

## Summary

| Metric | Value |
|---|---|
| Total log entries | 25 |
| Failed logons | 6 (19:21:57 – 19:24:29) |
| Successful logon | 1 (19:24:37) |
| Process creations | 1 |
| DNS queries | 1 |
| Outbound connection (external) | 1 |
| Internal logon/connection events | 15 (8 logged-in, 7 connection) |
| Distinct internal source IPs | 15 |
| Distinct internal users | 12 |
| Event window | 19:21:57 – 19:31:53 (approx. 10 minutes) |
| Hosts involved | 1 — `SRV-SALES67` |

The logs show a single host (`SRV-SALES67`) experiencing six failed logons from the external IP `203.0.113.196` for the account `svc_mail25`, followed by one successful logon from the same IP and account, then process execution, a DNS query, and an outbound connection to an external IP and port.

## Timeline

| Timestamp (UTC) | Event | Details |
|---|---|---|
| 19:21:57 | logon-failed | source 203.0.113.196, user `svc_mail25` |
| 19:22:27 | logon-failed | source 203.0.113.196, user `svc_mail25` |
| 19:22:46 | logon-failed | source 203.0.113.196, user `svc_mail25` |
| 19:23:34 | logon-failed | source 203.0.113.196, user `svc_mail25` |
| 19:23:50 | logon-failed | source 203.0.113.196, user `svc_mail25` |
| 19:24:29 | logon-failed | source 203.0.113.196, user `svc_mail25` |
| 19:24:37 | logged-in | source 203.0.113.196, user `svc_mail25` |
| 19:24:59 | process-created | `C:\ProgramData\backup\print907.exe`, user `svc_mail25` |
| 19:25:02 | dns-query | `sales767.example.net`, from `print907.exe` |
| 19:25:05 | connection | destination 198.51.100.17:40834, from `print907.exe` |
| 19:25:50 – 19:31:53 | 15 logged-in / connection events | internal source IPs 10.0.x.x, ports 443, 445, 80 |

Note: the successful logon occurred 8 seconds after the last failed attempt, and the process was created 22 seconds after it.

## Indicators

**External / suspicious activity**
- Source IP: `203.0.113.196` (6 failed logons, 1 successful logon)
- Destination IP: `198.51.100.17`, destination port `40834`
- DNS query name: `sales767.example.net`
- Executable path: `C:\ProgramData\backup\print907.exe`
- SHA-256: `6ec9d28663ca828dd5f4b3b2e4b06ce60741c7a87ce42c8218072e8c35bf992d`
- Account: `svc_mail25`

**Internal activity (10.0.x.x)**
- Source IPs: 10.0.0.167, 10.0.1.249, 10.0.3.241, 10.0.1.195, 10.0.0.48, 10.0.3.130, 10.0.3.217, 10.0.3.63, 10.0.2.141, 10.0.0.200, 10.0.0.121, 10.0.3.166, 10.0.0.198, 10.0.2.244, 10.0.0.99
- Destination ports observed: 443 (7 events), 445 (7 events), 80 (1 event)
- Users: `user_34`, `user_27`, `user_31`, `user_29`, `user_18`, `user_12`, `user_32`, `user_25`, `user_23`, `user_10`, `user_2`, `user_36`

## Affected Systems

- **Host:** `SRV-SALES67` — the only host present in all 25 log entries.
- **Account:** `svc_mail25` — targeted by the failed/successful logon sequence and by the process creation event.
- **Process:** `print907.exe` located under `C:\ProgramData\backup\` — performed the DNS query and the outbound connection.
- **Internal source hosts:** 15 distinct 10.0.x.x addresses generating logon/connection events against `SRV-SALES67`.

## Limitations of this report

The logs contain no fields for outcome/authorization of the logons, no command-line arguments, no file writes or registry changes, and no indication of lateral movement or persistence beyond the events listed above. No further conclusions can be drawn from the available data.