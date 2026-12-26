# Incident Report — SRV-SALES41

## Summary

- **Total events in logs:** 26, all recorded on host `SRV-SALES41`.
- **Log-on window:** 2026-11-21 from `08:07:48Z` to `08:15:22Z` (approx. 7 min 34 s).
- **Failed log-ons:** 13 events (`logon-failed`) for account `svc_store13`, all from source IP `203.0.113.92`, spanning `08:07:48Z`–`08:11:28Z`.
- **Successful log-on:** 1 event (`logged-in`) for `svc_store13` from `203.0.113.92` at `08:11:30Z`, 48 seconds after the last failed attempt.
- **Post-log-on activity by `svc_store13`:** 1 `process-created`, 1 `dns-query`, 1 `connection`.
- **Other activity:** 10 `logged-in`/`connection` events from internal source IPs (`10.0.x.x`) involving 8 distinct users (`user_1`, `user_10`, `user_12`, `user_19`, `user_20`, `user_22`, `user_24`, `user_30`, `user_38` — `user_12` appears twice).

## Timeline

| Time (UTC) | Event | Details |
|---|---|---|
| 08:07:48Z | logon-failed | `svc_store13` from `203.0.113.92` |
| 08:08:07Z – 08:11:28Z | logon-failed (×12) | `svc_store13` from `203.0.113.92` |
| 08:11:30Z | logged-in | `svc_store13` from `203.0.113.92` |
| 08:11:45Z | process-created | `C:\ProgramData\scan\deploy480.exe`, SHA256 `3fd4235992edcf451a1afe878b33e968617959ce3f1f65a8de5271007814e8a2`, user `svc_store13` |
| 08:12:00Z | dns-query | `backup260.example.net`, from `deploy480.exe` |
| 08:12:12Z | connection | destination `198.51.100.204`, port `1884`, from `deploy480.exe` |
| 08:12:57Z | logged-in | `user_20` from `10.0.1.75`, port `445` |
| 08:13:00Z | connection | `user_12` from `10.0.1.47`, port `443` |
| 08:13:06Z | logged-in | `user_10` from `10.0.2.107`, port `443` |
| 08:13:51Z | logged-in | `user_38` from `10.0.2.78`, port `445` |
| 08:14:23Z | connection | `user_19` from `10.0.2.17`, port `443` |
| 08:14:36Z | connection | `user_30` from `10.0.2.48`, port `445` |
| 08:14:39Z | connection | `user_1` from `10.0.0.66`, port `443` |
| 08:14:43Z | logged-in | `user_24` from `10.0.3.94`, port `443` |
| 08:15:14Z | logged-in | `user_12` from `10.0.1.160`, port `80` |
| 08:15:22Z | connection | `user_22` from `10.0.2.132`, port `443` |

## Indicators

**External / suspicious (from logs):**
- Source IP: `203.0.113.92` (13 failed log-ons, then 1 successful log-on for `svc_store13`)
- Account: `svc_store13`
- Executable path: `C:\ProgramData\scan\deploy480.exe`
- SHA256: `3fd4235992edcf451a1afe878b33e968617959ce3f1f65a8de5271007814e8a2`
- DNS query: `backup260.example.net`
- Destination IP: `198.51.100.204`, port `1884`

**Internal (observed, not flagged by logs):**
- Source IPs: `10.0.1.75`, `10.0.1.47`, `10.0.1.160`, `10.0.2.107`, `10.0.2.78`, `10.0.2.17`, `10.0.2.48`, `10.0.0.66`, `10.0.3.94`, `10.0.2.132`
- Destination ports observed: `445` (3 events), `443` (6 events), `80` (1 event)

## Affected Systems

- **`SRV-SALES41`** — the only host present in the logs; all 26 events occurred on it.
- Account `svc_store13` was used across the failed and successful log-ons, process creation, DNS query, and connection.

No other hosts, users, or indicators appear in the provided logs.