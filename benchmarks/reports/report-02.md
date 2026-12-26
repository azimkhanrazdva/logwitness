# Incident Report — SRV-MAIL42 Login Failure → Process Execution Sequence

**Date of log window:** 2026-11-05, 09:26:54Z – 09:32:44Z (duration 5 min 50 s)
**Affected host:** SRV-MAIL42 (all 16 events are recorded on this host)

## Summary

| Metric | Value |
|---|---|
| Total events | 16 |
| Hosts involved | 1 (SRV-MAIL42) |
| Failed logons | 4 — user `svc_report95`, source IP 203.0.113.93 |
| Successful logons | 5 (1 from 203.0.113.93 for `svc_report95`; 4 from internal 10.0.x.x addresses) |
| Process creation | 1 (`C:\ProgramData\store\audit136.exe`) |
| DNS queries | 1 (`audit317.example.net`) |
| Outbound connections | 1 to 198.51.100.214:48408 |
| Internal connections/logons | 6, from 6 distinct internal source IPs |

Sequence observed: 4 failed logons for `svc_report95` from 203.0.113.93, then a successful logon for the same user and same IP 19 seconds later, followed by a process launch, a DNS query, and a connection — all attributed to the same executable.

## Timeline

| Time (UTC) | Event | Details |
|---|---|---|
| 09:26:54 | logon-failed | `svc_report95` from 203.0.113.93 |
| 09:27:30 | logon-failed | `svc_report95` from 203.0.113.93 |
| 09:28:00 | logon-failed | `svc_report95` from 203.0.113.93 |
| 09:28:34 | logon-failed | `svc_report95` from 203.0.113.93 |
| 09:28:53 | logged-in | `svc_report95` from 203.0.113.93 |
| 09:28:57 | process-created | `C:\ProgramData\store\audit136.exe`, user `svc_report95` |
| 09:29:00 | dns-query | `audit317.example.net` by `audit136.exe` |
| 09:29:25 | connection | to 198.51.100.214, port 48408, by `audit136.exe` |
| 09:30:00 | connection | 10.0.3.239 → port 443, user `user_20` |
| 09:30:03 | logged-in | 10.0.1.144 → port 80, user `user_11` |
| 09:30:37 | logged-in | 10.0.1.84 → port 445, user `user_11` |
| 09:31:05 | logged-in | 10.0.2.132 → port 443, user `user_35` |
| 09:31:35 | connection | 10.0.2.203 → port 443, user `user_37` |
| 09:32:10 | connection | 10.0.1.245 → port 445, user `user_25` |
| 09:32:44 | connection | 10.0.1.126 → port 445, user `user_17` |

## Indicators

- **Source IP:** 203.0.113.93 (4 failed logons + 1 successful logon)
- **Destination IP:** 198.51.100.214, **port:** 48408
- **Domain:** audit317.example.net
- **Executable:** `C:\ProgramData\store\audit136.exe`
- **SHA256:** `cdbd47d364be8049a372db8f6e405d93ffed9235288bc781ae66267594c9c950`
- **Account:** `svc_report95`

## Affected Systems

- **SRV-MAIL42** — the only host in the logs; it is the target of the failed/successful logons and the source of the process, DNS query, and connection.
- Internal source addresses observed on SRV-MAIL42: 10.0.1.144, 10.0.1.84, 10.0.1.245, 10.0.1.126, 10.0.2.132, 10.0.2.203, 10.0.3.239 (users `user_11`, `user_17`, `user_20`, `user_25`, `user_35`, `user_37`).

## Notes on log coverage

The logs contain no events after 09:32:44Z and no further events tied to `audit136.exe` beyond the process creation, DNS query, and the single connection at 09:29:25. No logoff, file, or registry events are present in the provided data.