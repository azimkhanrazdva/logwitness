# Incident Report — SRV-BACKUP53 Logon Failure / Executable Execution

## Summary

- **Total log events:** 30, all recorded on host `SRV-BACKUP53`, spanning `2026-11-12T09:28:59Z` to `2026-11-12T09:39:11Z` (10 min 12 s).
- **Failed logons:** 11 (`logon-failed`), all from source IP `203.0.113.69` for account `svc_report96`, within a 2 min 53 s window (09:28:59–09:31:52).
- **Successful logon:** 1 (`logged-in`) for `svc_report96` from `203.0.113.69` at 09:32:38 — 46 seconds after the last failed attempt.
- **Post-login activity:** 1 `process-created`, 1 `dns-query`, 1 `connection` to an external destination.
- **Internal activity:** 16 events after 09:34:01 — 10 `logged-in`, 6 `connection` — from 14 distinct internal IPs (10.0.0.x, 10.0.1.x, 10.0.2.x, 10.0.3.x) involving 12 distinct users (`user_5`, `user_13`, `user_14`, `user_15`, `user_17`, `user_18`, `user_23`, `user_25`, `user_26`, `user_31`, `user_37`, `user_38`).
- **Destination ports observed:** 80 (7 events), 443 (4), 445 (4), 12127 (1).

## Timeline

| Time (UTC) | Event | Details |
|---|---|---|
| 09:28:59 | logon-failed | `203.0.113.69` → `svc_report96` |
| 09:29:28 / 09:29:40 / 09:29:52 / 09:30:09 / 09:30:14 / 09:30:23 / 09:30:33 / 09:31:07 / 09:31:46 / 09:31:52 | logon-failed (10 more) | Same source IP and account |
| 09:32:38 | logged-in | `203.0.113.69` → `svc_report96` |
| 09:33:04 | process-created | `C:\ProgramData\sales\audit182.exe`, user `svc_report96` |
| 09:33:53 | dns-query | `store574.example.net`, by `audit182.exe` |
| 09:34:01 | connection | destination `198.51.100.36`, port `12127`, by `audit182.exe` |
| 09:34:20 | connection | `10.0.2.53`, port 80, `user_14` |
| 09:34:34 | connection | `10.0.1.102`, port 80, `user_17` |
| 09:35:07 | logged-in | `10.0.0.226`, port 443, `user_26` |
| 09:35:16 | connection | `10.0.1.7`, port 445, `user_15` |
| 09:35:39 | logged-in | `10.0.0.32`, port 80, `user_37` |
| 09:35:42 | logged-in | `10.0.0.229`, port 445, `user_5` |
| 09:35:48 | logged-in | `10.0.0.147`, port 443, `user_31` |
| 09:36:28 | logged-in | `10.0.3.50`, port 80, `user_5` |
| 09:36:47 | logged-in | `10.0.0.14`, port 445, `user_17` |
| 09:37:28 | logged-in | `10.0.0.32`, port 80, `user_25` |
| 09:37:37 | logged-in | `10.0.0.189`, port 443, `user_23` |
| 09:38:15 | connection | `10.0.2.116`, port 80, `user_13` |
| 09:38:44 | connection | `10.0.0.98`, port 80, `user_38` |
| 09:39:06 | connection | `10.0.0.55`, port 443, `user_14` |
| 09:39:11 | logged-in | `10.0.0.79`, port 445, `user_18` |

## Indicators

| Type | Value |
|---|---|
| Source IP (failed/successful logon) | `203.0.113.69` |
| Account | `svc_report96` |
| Executable path | `C:\ProgramData\sales\audit182.exe` |
| SHA256 | `61076dc3ba6ace6c0a78250fb339a4769ddcc6f8efb6fbfe8de4ab47558298e2` |
| DNS query name | `store574.example.net` |
| Outbound destination | `198.51.100.36` : `12127` |

## Affected Systems

- **SRV-BACKUP53** — the only host appearing in all 30 events; it is the target of the failed/successful logons, executed `audit182.exe`, issued the DNS query, and made the outbound connection.
- Internal source IPs observed on SRV-BACKUP53 activity: `10.0.0.14`, `10.0.0.32`, `10.0.0.55`, `10.0.0.79`, `10.0.0.98`, `10.0.0.147`, `10.0.0.189`, `10.0.0.226`, `10.0.0.229`, `10.0.1.7`, `10.0.1.102`, `10.0.2.53`, `10.0.2.116`, `10.0.3.50`.

## Notes / Limitations

- The logs contain no information on file, registry, or network changes; the observed sequence is limited to logon failures, one successful logon, process creation, DNS query, and connections.
- No destination hostname is present in the logs; only `store574.example.net` (DNS query) and `198.51.100.36` (connection destination) are recorded.
- Internal logon/connection events after 09:34:01 are recorded without a `process.executable` field, so their origin cannot be determined from these logs.