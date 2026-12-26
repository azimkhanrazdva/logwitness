# Incident Report — SRV-DEPLOY56

## Summary

- **Host affected:** `SRV-DEPLOY56` (all 21 log events originate from this host).
- **Total events:** 21, spanning 2026-11-12T22:00:42Z to 2026-11-12T22:08:23Z (~4 minutes 41 seconds).
- **Failed logons:** 9, all from `203.0.113.167` against account `svc_deploy78`.
- **Successful logon:** 1, from `203.0.113.167` against `svc_deploy78` at 22:04:59Z, after 9 failed attempts.
- **Post-logon activity:** 1 process creation, 1 DNS query, 1 outbound connection, all tied to `C:\ProgramData\backup\store319.exe`.
- **Internal network activity:** 8 events from internal source IPs (10.0.0.x / 10.0.1.x / 10.0.2.x / 10.0.3.x) on ports 445, 443, and 80, involving accounts `user_26`, `user_11`, `user_6`, `user_34`, `user_19`, `user_36`, `user_28`.

## Timeline

| Time (UTC) | Event | Details |
|---|---|---|
| 22:00:42 | logon-failed | 203.0.113.167 → svc_deploy78 |
| 22:00:51 | logon-failed | 203.0.113.167 → svc_deploy78 |
| 22:01:07 | logon-failed | 203.0.113.167 → svc_deploy78 |
| 22:01:49 | logon-failed | 203.0.113.167 → svc_deploy78 |
| 22:02:31 | logon-failed | 203.0.113.167 → svc_deploy78 |
| 22:03:10 | logon-failed | 203.0.113.167 → svc_deploy78 |
| 22:03:15 | logon-failed | 203.0.113.167 → svc_deploy78 |
| 22:03:53 | logon-failed | 203.0.113.167 → svc_deploy78 |
| 22:04:32 | logon-failed | 203.0.113.167 → svc_deploy78 |
| 22:04:59 | **logged-in** | 203.0.113.167 → svc_deploy78 (first success) |
| 22:05:04 | process-created | `C:\ProgramData\backup\store319.exe`, SHA-256 `8d116ece1738f7d93d9c172411e20b8f6b0d549b6f03675a1600a35a099950d8`, user `svc_deploy78` |
| 22:05:20 | dns-query | `audit159.example.net`, from `store319.exe` |
| 22:05:24 | connection | destination `198.51.100.13` : 28846, from `store319.exe` |
| 22:05:33 | logged-in | 10.0.1.75 → `user_26`, port 445 |
| 22:06:11 | logged-in | 10.0.2.144 → `user_11`, port 445 |
| 22:06:16 | logged-in | 10.0.1.96 → `user_6`, port 445 |
| 22:06:47 | connection | 10.0.1.128 → `user_34`, port 443 |
| 22:07:33 | logged-in | 10.0.3.93 → `user_19`, port 80 |
| 22:08:06 | connection | 10.0.1.21 → `user_36`, port 445 |
| 22:08:12 | connection | 10.0.2.187 → `user_28`, port 445 |
| 22:08:23 | logged-in | 10.0.0.132 → `user_26`, port 443 |

## Indicators

**External / suspicious chain**
- Source IP: `203.0.113.167`
- Account: `svc_deploy78` (9 failed logons, 1 successful)
- Executable: `C:\ProgramData\backup\store319.exe`
- Hash (SHA-256): `8d116ece1738f7d93d9c172411e20b8f6b0d549b6f03675a1600a35a099950d8`
- DNS query: `audit159.example.net`
- Outbound connection: `198.51.100.13` : `28846`

**Internal activity observed**
- Source IPs: `10.0.1.75`, `10.0.2.144`, `10.0.1.96`, `10.0.1.128`, `10.0.3.93`, `10.0.1.21`, `10.0.2.187`, `10.0.0.132`
- Accounts: `user_26`, `user_11`, `user_6`, `user_34`, `user_19`, `user_36`, `user_28`
- Ports: 445 (5 events), 443 (2 events), 80 (1 event)

## Affected Systems

- `SRV-DEPLOY56` — the only host present in the logs; all 21 events are recorded against it.
- No other hosts, processes, or file/path changes appear in the log set.

## Notes / Limitations

- The logs show no evidence of what occurred after the 22:05:24 connection to `198.51.100.13:28846`.
- The internal logon/connection events are recorded as facts only; the logs provide no context for whether they relate to the `svc_deploy78` activity.
- No logon success/failure counts for the internal accounts are present (only `logged-in` and `connection` events).