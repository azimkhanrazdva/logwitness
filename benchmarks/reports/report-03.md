# Incident Report — SRV-AUDIT18

**Window:** 2026-11-16 13:02:38Z → 13:13:13Z (10 min 35 sec) · **Total events:** 25 · **Affected host:** SRV-AUDIT18 (single host, all events)

## Summary

- 25 log events recorded on `SRV-AUDIT18`: 7 failed logons, 7 successful logons, 1 process creation, 1 DNS query, 10 connections.
- **7 failed logons** against the account `svc_audit70` from the external IP `203.0.113.34` within 2 min 37 sec (13:02:38 → 13:05:15).
- A **successful logon** for the same account and same IP followed at 13:05:41Z — 26 seconds after the last failed attempt.
- 2 seconds later, the process `C:\ProgramData\sales\sales365.exe` was created by `svc_audit70`; it then performed a DNS query and an outbound connection.
- 15 further events from internal `10.0.x.x` addresses (15 distinct source IPs) involving 8 distinct internal accounts, on ports 445 (7 events), 443 (5 events), and 80 (3 events).

## Timeline

| Time (UTC) | Event | Details |
|---|---|---|
| 13:02:38 | logon-failed | 203.0.113.34 → `svc_audit70` |
| 13:03:20 | logon-failed | 203.0.113.34 → `svc_audit70` |
| 13:03:31 | logon-failed | 203.0.113.34 → `svc_audit70` |
| 13:03:47 | logon-failed | 203.0.113.34 → `svc_audit70` |
| 13:04:29 | logon-failed | 203.0.113.34 → `svc_audit70` |
| 13:04:40 | logon-failed | 203.0.113.34 → `svc_audit70` |
| 13:05:15 | logon-failed | 203.0.113.34 → `svc_audit70` |
| 13:05:41 | **logged-in** | 203.0.113.34 → `svc_audit70` |
| 13:06:30 | process-created | `C:\ProgramData\sales\sales365.exe`, user `svc_audit70` |
| 13:06:32 | dns-query | `audit113.example.net`, by `sales365.exe` |
| 13:07:16 | connection | 198.51.100.95:37045, by `sales365.exe` |
| 13:07:19 | logged-in | 10.0.0.41, port 443, `user_37` |
| 13:07:48 | connection | 10.0.2.122, port 445, `user_38` |
| 13:08:13 | connection | 10.0.3.187, port 80, `user_36` |
| 13:08:31 | connection | 10.0.0.10, port 80, `user_8` |
| 13:08:57 | connection | 10.0.3.200, port 445, `user_19` |
| 13:09:13 | connection | 10.0.2.137, port 445, `user_37` |
| 13:09:57 | connection | 10.0.2.175, port 445, `user_1` |
| 13:10:40 | logged-in | 10.0.1.179, port 445, `user_20` |
| 13:10:49 | connection | 10.0.1.163, port 443, `user_36` |
| 13:10:55 | logged-in | 10.0.0.124, port 443, `user_30` |
| 13:11:24 | logged-in | 10.0.3.230, port 443, `user_9` |
| 13:12:05 | logged-in | 10.0.3.224, port 445, `user_7` |
| 13:12:24 | connection | 10.0.0.97, port 445, `user_37` |
| 13:12:32 | logged-in | 10.0.1.10, port 80, `user_19` |
| 13:13:13 | connection | 10.0.0.243, port 443, `user_12` |

## Indicators

**External / suspicious chain**
- Source IP: `203.0.113.34` (7 failed logons, then 1 successful logon)
- Account: `svc_audit70`
- Executable: `C:\ProgramData\sales\sales365.exe`
- SHA256: `d62256758a7d43b578633074b7970386fee29476311624273bfd1d338d0038ec`
- DNS query: `audit113.example.net`
- Outbound connection: `198.51.100.95` port `37045`

**Internal activity (13:07:19 onward)**
- Source IPs (15 distinct): 10.0.0.41, 10.0.2.122, 10.0.3.187, 10.0.0.10, 10.0.3.200, 10.0.2.137, 10.0.2.175, 10.0.1.179, 10.0.1.163, 10.0.0.124, 10.0.3.230, 10.0.3.224, 10.0.0.97, 10.0.1.10, 10.0.0.243
- Ports observed: 445 (7), 443 (5), 80 (3)
- Accounts: `user_37` (3 events), `user_36` (2), `user_19` (2), `user_38`, `user_8`, `user_1`, `user_20`, `user_30`, `user_9`, `user_7`, `user_12` (1 each)

## Affected Systems

- **SRV-AUDIT18** — the only host appearing in the logs; all 25 events occurred there.
- **Account `svc_audit70`** — targeted by the failed/successful logon sequence and the process creation.
- **Internal accounts** listed above, active on SRV-AUDIT18 during the same window.

## Notes / Limitations

- The logs contain no evidence of further `sales365.exe` activity after 13:07:16Z (no additional DNS queries, connections, or process events for that executable).
- No log fields indicate whether the 15 internal events were related to or caused by the `svc_audit70` session; correlation is not supported by the provided data.
- No file, registry, or account-modification events are present in the log set.