# Incident Report — SRV-SALES72 Login Failure & Suspicious Execution

**Date:** 2026-11-13 (log window 17:51:13Z – 18:02:03Z)
**Analyst:** SOC — generated from provided log records only

---

## Summary

| Metric | Value |
|---|---|
| Total events in window | 17 |
| Failed logon events | 13 (all `logon-failed`) |
| Successful logon events | 1 (`logged-in`) |
| Failed logon duration | 5 min 21 sec (17:51:13 → 17:56:34) |
| Time from last failure to successful logon | 50 sec |
| Suspicious process creations | 1 (`process-created`) |
| DNS queries | 1 (`dns-query`) |
| Outbound connections | 1 (`connection`) |
| Normal internal activity events | 5 (`connection` / `logged-in` from 10.0.x.x.x) |
| Hosts involved | 1 — `SRV-SALES72` |

---

## Timeline

| Time (UTC) | Event | Details |
|---|---|---|
| 17:51:13 | `logon-failed` | 203.0.113.124 / `svc_backup36` on SRV-SALES72 |
| 17:51:23 | `logon-failed` | same source/user |
| 17:52:03 | `logon-failed` | same source/user |
| 17:52:27 | `logon-failed` | same source/user |
| 17:52:53 | `logon-failed` | same source/user |
| 17:53:21 | `logon-failed` | same source/user |
| 17:53:41 | `logon-failed` | same source/user |
| 17:54:26 | `logon-failed` | same source/user |
| 17:54:44 | `logon-failed` | same source/user |
| 17:55:15 | `logon-failed` | same source/user |
| 17:55:28 | `logon-failed` | same source/user |
| 17:56:13 | `logon-failed` | same source/user |
| 17:56:34 | `logon-failed` | same source/user — last failed attempt |
| 17:57:18 | `logged-in` | 203.0.113.124 / `svc_backup36` — **first success** |
| 17:57:43 | `process-created` | `C:\ProgramData\backup\report135.exe`, user `svc_backup36` |
| 17:57:53 | `dns-query` | `mail769.example.net`, from `report135.exe` |
| 17:58:24 | `connection` | destination 198.51.100.148:24693, from `report135.exe` |
| 17:59:03 | `connection` | port 80, source 10.0.1.249, user `user_28` |
| 17:59:39 | `logged-in` | port 443, source 10.0.0.61, user `user_8` |
| 18:00:16 | `connection` | port 445, source 10.0.2.198, user `user_15` |
| 18:00:55 | `logged-in` | port 445, source 10.0.3.112, user `user_30` |
| 18:01:23 | `logged-in` | port 80, source 10.0.2.217, user `user_32` |
| 18:02:03 | `connection` | port 443, source 10.0.1.10, user `user_2` |

Failed-attempt intervals: 10, 40, 24, 26, 28, 20, 45, 18, 31, 13, 45 seconds.

---

## Indicators

**Network**
- Source IP: `203.0.113.124` (13 failed logons + 1 successful logon)
- Destination IP: `198.51.100.148`, port `24693` (single connection)
- DNS question name: `mail769.example.net`

**Host / account**
- Account: `svc_backup36` (target of all failed and successful logons)
- Executable path: `C:\ProgramData\backup\report135.exe`
- SHA-256: `bedc25e6f3ebcf12f3d06f863fffc830137a977753e8eb437d763fb9854a9657`

**Ports observed**
- 24693 (external destination), 80, 443, 445

---

## Affected Systems

- **SRV-SALES72** — the only host present in all 17 log records; it is the target of the failed logons, the successful logon, the process creation, the DNS query, and the outbound connection.

Other activity on SRV-SALES72 involved internal source addresses `10.0.1.249`, `10.0.0.61`, `10.0.2.198`, `10.0.3.112`, `10.0.2.217`, `10.0.1.10` with accounts `user_28`, `user_8`, `user_15`, `user_30`, `user_32`, `user_2`. No other hostnames appear in the logs.

---

## Notes / Data Gaps

- The logs contain no record of a successful logon prior to the failure burst, so the baseline for `svc_backup36` is unknown.
- No log fields indicate payload, command line, or outcome of the `report135.exe` execution or the connection to 198.51.100.148:24693.
- No events after 18:02:03 are present; activity beyond the log window cannot be assessed.