# Incident report: SRV-FILE01

On 2026-12-01 at 14:05 UTC an external address, 203.0.113.77, began guessing passwords on `SRV-FILE01`. There were 143
failed logins against 3 accounts. At 14:10:02 the attacker logged in as `svc-backup`.

At 19:12 they started `C:\ProgramData\svc\sync64.exe`. The program resolved files[.]example[.]net and sent about 48 MB
to 198.51.100.32 on port 443.

The same actor used CVE-2025-31324 to get in (T1190).
