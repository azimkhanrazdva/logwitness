# Incident Report — SRV-REPORT41 Login Failure → Suspicious Process Activity

## Summary

- **Host affected:** `SRV-REPORT41` (all 20 events in the log set)
- **Window:** 2026-11-12T10:40:13Z – 10:49:33Z (9 min 20 sec)
- **Failed logons:** 7, all from `203.0.113.33` against account `svc_backup20`
- **Successful logon:** 1, same account and same source IP (`203.0.113.33`) at 10:43:13Z, after the 7 failures
- **Suspicious activity by `print757.exe`:** 1 process creation, 1 DNS query, 1 outbound connection
- **Internal-origin events:** 11 (`logged-in` × 5, `connection` × 6) from 10.0.x.x.x source IPs, spanning ports 80, 445, 443

## Timeline

| Time (UTC) | Event | Details |
|---|---|---|
| 10:40:13Z | logon-failed | `203.0.113.33` → `svc_backup20` |
| 10:40:46Z | logon-failed | `203.0.113.33` → `svc_backup20` |
| 10:41:02Z | logon-failed | `203.0.113.33` → `svc_backup20` |
| 10:41:05Z | logon-failed | `203.0.113.33` → `svc_backup20` |
| 10:41:51Z | logon-failed | `203.0.113.33` → `svc_backup20` |
| 10:42:10Z | logon-failed | `203.0.113.33` → `svc_backup20` |
| 10:42:45Z | logon-failed | `203.0.113.33` → `svc_backup20` |
| 10:43:13Z | **logged-in** | `203.0.113.33` → `svc_backup20` |
| 10:43:45Z | process-created | `C:\ProgramData\print\print757.exe`, user `svc_backup20` |
| 10:44:11Z | dns-query | `store314.example.net` (from `print757.exe`) |
| 10:44:59Z | connection | destination `198.51.100.50`, port `59833` (from `print757.exe`) |
| 10:45:25Z | logged-in | source `10.0.0.170`, user `user_16`, dest port 80 |
| 10:46:11Z | connection | source `10.0.3.28`, user `user_3`, dest port 80 |
| 10:46:22Z | logged-in | source `10.0.0.128`, user `user_33`, dest port 445 |
| 10:46:36Z | connection | source `10.0.0.139`, user `user_2`, dest port 445 |
| 10:47:15Z | connection | source `10.0.1.243`, user `user_37`, dest port 445 |
| 10:47:25Z | connection | source `10.0.3.74`, user `user_35`, dest port 443 |
| 10:48:11Z | logged-in | source `10.0.1.196`, user `user_38`, dest port 445 |
| 10:48:52Z | connection | source `10.0.2.180`, user `user_22`, dest port 445 |
| 10:49:12Z | connection | source `10.0.1.80`, user `user_9`, dest port 445 |
| 10:49:29Z | logged-in | source `10.0.0.207`, user `user_32`, dest port 443 |
| 10:49:33Z | logged-in | source `10.0.0.76`, user `user_21`, dest port 443 |

## Indicators

**External / suspicious (tied to `svc_backup20` and `print757.exe`)**
- Source IP: `203.0.113.33` (7 failed logons, 1 successful logon)
- Executable: `C:\ProgramData\print\print757.exe`
- SHA-256: `31360a4092b850ad7eb72f8263f65da874007cb47cc661e97589ca4a07c15471`
- DNS query name: `store314.example.net`
- Destination IP / port: `198.51.100.50` : `59833`

**Internal (10.0.0.0/16 and 10.0.1/2/3.x source IPs)**
- Source IPs: `10.0.0.170`, `10.0.0.128`, `10.0.0.139`, `10.0.3.28`, `10.0.1.243`, `10.0.3.74`, `10.0.1.196`, `10.0.2.180`, `10.0.1.80`, `10.0.0.207`, `10.0.0.76`
- Users: `user_16`, `user_3`, `user_33`, `user_2`, `user_37`, `user_35`, `user_38`, `user_22`, `user_9`, `user_32`, `user_21`
- Destination ports: 80 (2 events), 445 (6 events), 443 (3 events)

## Affected Systems

- **SRV-REPORT41** — the only host present in the logs; all 20 events were logged against it.
- Accounts involved: `svc_backup20` (failed/successful logon, process creation) and the 11 internal user accounts listed above.

## Notes on log coverage

The provided logs contain no entries for other hosts, no file/registry changes, and no evidence of lateral movement beyond the recorded `logged-in`/`connection` events on SRV-REPORT41. Any conclusions beyond the above would require additional log sources.