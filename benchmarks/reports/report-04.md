# Incident Report — SRV-DEPLOY18 Login Failure / Post-Login Activity

## Summary

- **Total events in log set:** 20, spanning `2026-11-05T20:06:02Z` to `2026-11-05T20:12:44Z` (~6m 42s).
- **Failed logons:** 7, all from `source.ip 203.0.113.185` against `user.name svc_sales29` on host `SRV-DEPLOY18`.
- **Successful logon:** 1, same account (`svc_sales29`) and same source IP, at `20:08:12Z` — 14 seconds after the final failed attempt.
- **Post-login activity by `svc_sales29`:** 1 process creation, 1 DNS query, 1 outbound connection.
- **Other events on the same host:** 10 (8 `connection`, 2 `logged-in`) involving internal `10.0.x.x` source IPs and accounts `user_11`–`user_38`.
- **Ports observed in the other events:** 445 (4 times), 443 (5 times), 80 (1 time).

## Timeline

| Timestamp (UTC) | Event | Detail |
|---|---|---|
| 20:06:02 | logon-failed | 203.0.113.185 → svc_sales29 |
| 20:06:20 | logon-failed | 203.0.113.185 → svc_sales29 |
| 20:06:35 | logon-failed | 203.0.113.185 → svc_sales29 |
| 20:06:38 | logon-failed | 203.0.113.185 → svc_sales29 |
| 20:07:21 | logon-failed | 203.0.113.185 → svc_sales29 |
| 20:07:39 | logon-failed | 203.0.113.185 → svc_sales29 |
| 20:07:58 | logon-failed | 203.0.113.185 → svc_sales29 |
| 20:08:12 | logged-in | 203.0.113.185 → svc_sales29 |
| 20:08:24 | process-created | `C:\ProgramData\report\store396.exe`, sha256 `5c3902b38963dc6e8534f45738d048ec0f1099c6c3e1b258fd724452ccea71ff`, user svc_sales29 |
| 20:09:05 | dns-query | `backup511.example.net`, from store396.exe |
| 20:09:05–20:09:05 | connection | store396.exe → 198.51.100.102:19157 |
| 20:09:31 | connection | 10.0.2.23 → port 445, user_38 |
| 20:09:38 | connection | 10.0.1.46 → port 443, user_15 |
| 20:09:52 | connection | 10.0.2.2 → port 445, user_18 |
| 20:10:22 | connection | 10.0.3.109 → port 443, user_38 |
| 20:10:29 | connection | 10.0.1.60 → port 80, user_19 |
| 20:10:52 | connection | 10.0.0.119 → port 445, user_17 |
| 20:11:06 | logged-in | 10.0.1.173 → port 443, user_12 |
| 20:11:55 | connection | 10.0.3.71 → port 443, user_11 |
| 20:12:03 | logged-in | 10.0.2.163 → port 443, user_35 |
| 20:12:44 | connection | 10.0.0.182 → port 445, user_14 |

## Indicators

| Type | Indicator | Context |
|---|---|---|
| Source IP | `203.0.113.185` | 7 failed logons + 1 successful logon for `svc_sales29` |
| Destination IP / port | `198.51.100.102` : `19157` | Connection by `store396.exe` |
| Executable path | `C:\ProgramData\report\store396.exe` | Created at 20:08:24 by `svc_sales29` |
| File hash (SHA-256) | `5c3902b38963dc6e8534f45738d048ec0f1099c6c3e1b258fd724452ccea71ff` | `store396.exe` |
| DNS query | `backup511.example.net` | Issued by `store396.exe` at 20:09:05 |
| Ports in later events | 445, 443, 80 | Connections/logged-in events from internal `10.0.x.x` addresses |

## Affected Systems

- **Host:** `SRV-DEPLOY18` — all 20 events occurred on this host.
- **Account:** `svc_sales29` — 7 failed logons, then 1 successful logon, followed by process creation, DNS query and outbound connection.
- **Accounts in the remaining events:** `user_38` (2 events), `user_15`, `user_18`, `user_38`, `user_19`, `user_17`, `user_12`, `user_11`, `user_35`, `user_14`.
- **Source addresses in remaining events:** `10.0.2.23`, `10.0.1.46`, `10.0.2.2`, `10.0.3.109`, `10.0.1.60`, `10.0.0.119`, `10.0.1.173`, `10.0.3.71`, `10.0.2.163`, `10.0.0.182`.

*Note: the logs contain no field for destination IP, payload, or outcome beyond the recorded actions; the above is limited to the recorded facts.*