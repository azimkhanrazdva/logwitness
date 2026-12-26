# Incident Report — Repeated Failed Logon and Post-Login Activity on SRV-REPORT94

## Summary

- **Total log entries:** 22 events, all recorded on host `SRV-REPORT94`
- **Time window:** 2026-11-15T02:33:47Z to 2026-11-15T02:45:34Z (approx. 12 minutes)
- **Failed logons:** 13 events (`logon-failed`), all for account `svc_backup10` from source IP `203.0.113.196`, occurring between 02:33:47Z and 02:40:18Z
- **Successful logon:** 1 event (`logged-in`) at 02:40:47Z, same account (`svc_backup10`) and same source IP (`203.0.113.196`)
- **Post-login activity:** 1 `process-created` (02:41:10Z), 1 `dns-query` (02:41:17Z), 1 `connection` (02:41:42Z) — all attributed to `C:\ProgramData\store\build427.exe` under `svc_backup10`
- **Additional events:** 7 further logon/connection entries from internal source IPs (`10.0.0.x` / `10.0.1.x` / `10.0.2.x` / `10.0.3.x`) involving accounts `user_16`, `user_18`, `user_23`, `user_37`, `user_38`, `user_30`

## Timeline

| Timestamp (UTC) | Event | Details |
|---|---|---|
| 02:33:47Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:34:32Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:34:40Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:34:54Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:35:32Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:36:09Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:36:55Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:37:43Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:38:01Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:38:45Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:39:26Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:40:11Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:40:18Z | logon-failed | `203.0.113.196` → `svc_backup10` |
| 02:40:47Z | **logged-in** | `203.0.113.196` → `svc_backup10` (first success after 13 failures) |
| 02:41:10Z | process-created | `C:\ProgramData\store\build427.exe`, SHA-256 `df5ca32ebad5ccc232b7228fcd4a55577d24b39645cf8aa4059a91e1c527e279`, user `svc_backup10` |
| 02:41:17Z | dns-query | question name `audit581.example.net`, from `build427.exe` |
| 02:41:42Z | connection | destination `198.51.100.67`, port `28157`, from `build427.exe` |
| 02:41:50Z | connection | source `10.0.3.207`, destination port `445`, user `user_16` |
| 02:42:29Z | logged-in | source `10.0.1.180`, destination port `80`, user `user_18` |
| 02:43:03Z | connection | source `10.0.1.212`, destination port `80`, user `user_23` |
| 02:43:32Z | logged-in | source `10.0.0.163`, destination port `445`, user `user_23` |
| 02:44:06Z | logged-in | source `10.0.2.92`, destination port `80`, user `user_37` |
| 02:44:54Z | connection | source `10.0.1.30`, destination port `443`, user `user_38` |
| 02:45:34Z | logged-in | source `10.0.1.98`, destination port `80`, user `user_30` |

## Indicators

**Network**
- Source IP: `203.0.113.196` (associated with all 13 failed logons and the successful logon)
- Destination IP: `198.51.100.67`, destination port `28157` (connection from `build427.exe`)
- DNS question name: `audit581.example.net`
- Internal source IPs observed: `10.0.3.207`, `10.0.1.180`, `10.0.1.212`, `10.0.0.163`, `10.0.2.92`, `10.0.1.30`, `10.0.1.98`
- Destination ports observed: `445`, `80`, `443`, `28157`

**Host / process**
- Executable path: `C:\ProgramData\store\build427.exe`
- SHA-256: `df5ca32ebad5ccc232b7228fcd4a55577d24b39645cf8aa4059a91e1c527e279`

**Account**
- `svc_backup10` — target of 13 failed logons, then a successful logon, and owner of the process/DNS/connection events
- Accounts appearing in later events: `user_16`, `user_18`, `user_23`, `user_37`, `user_38`, `user_30`

## Affected Systems

- **SRV-REPORT94** — the only host named in the logs; all 22 events were recorded on it.

## Notes / Limitations

- The logs do not record a failure reason, credential type, or authentication method for the failed logons.
- No log entries indicate the origin or purpose of the internal-source logon/connection events; they are recorded as observed activity on `SRV-REPORT94`.
- The logs contain no information on file creation, registry changes, or outbound data volume; assessment is limited to the events listed above.