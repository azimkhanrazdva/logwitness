# logwitness

[![CI](https://github.com/azimkhanrazdva/logwitness/actions/workflows/ci.yml/badge.svg)](https://github.com/azimkhanrazdva/logwitness/actions/workflows/ci.yml)

Checks an incident report written by an AI against the logs it was written from. Every address, hash, domain, account,
path, CVE, time and number needs a witness in the logs. What has none is shown with the closest thing the logs do have.

No model, no network, no dependencies: the same report gives the same answer. Python 3.11+.
[Кратко по-русски](#кратко-по-русски)

```console
$ pip install git+https://github.com/azimkhanrazdva/logwitness
$ logwitness examples/report.md examples/logs.jsonl
NOT IN THE LOGS
  line 6    time    19:12  (the logs have this time 5 h earlier: is the time zone right?)
  line 7    ip      198.51.100.32  (closest in the logs: 198.51.100.23)
  line 9    cve     CVE-2025-31324

TO CHECK BY HAND
  line 3    number  143  (134 records in the logs have "fail"; 3 different values of user.name)
```

[The report](examples/report.md) reads well. It also has a swapped address, a local time called UTC, a wrong count and a
vulnerability nobody saw.

## What it checks

| In the report | How |
|---|---|
| IPv4, IPv6, networks, `10.0.x.x` | another spelling of the same address counts, `10.0.0.1` in `10.0.0.12` does not |
| Hashes, domains, URLs, e-mails, files, paths, CVEs | also defanged ones: `hxxps://evil[.]com` |
| Accounts and hosts | after a word such as "user" or "host", as `DOMAIN\name`, or in backticks |
| Dates and times | as precise as they are written; ISO, syslog, web server and epoch times in the logs |
| Numbers | "134 failed logins" is compared with the records that have "fail", "3 accounts" with different account values |
| Quotes and code blocks | a quoted log line must be in the logs |

A missing identifier or time is an error. A number or a quote that is not found is only a question, because it may be no
claim about the logs at all. Durations, sizes, percentages and ATT&CK techniques are counted as not checked.

Logs can be JSON, JSON lines, CSV or any text, also `.gz`, and whole folders.

## How well it works

**A real model.** Qwen4-35B-A3B wrote ten reports about random incidents of 15 to 30 log records, with the instruction to
use only facts from the logs ([reports and logs](benchmarks/reports)):

- All identifiers and times were right, and logwitness found all of them: no false error in ten reports.
- **Seven of the ten reports state a wrong total number of events**, for example 17 instead of 23.
- 34 numbers were marked to check by hand. 22 of them are mistakes of the model, 12 are right but too indirect to
  confirm. Some of the ways to read numbers were added after seeing these reports, so expect more noise with yours.
- At least one wrong number passed, because another count happened to be the same. `--markdown` shows what each number
  was matched with.

**Altered facts.** In 100 correct reports all 1,200 facts were found. Of 1,140 altered facts 1,136 were noticed:

```bash
python benchmarks/altered_facts.py
python benchmarks/model_reports.py benchmarks/reports      # add --url and --model to try your model
```

## Use

```bash
logwitness report.md logs/ --report-tz +05:00       # times in the report are local
logwitness report.md logs/ --markdown facts.md      # every fact with its place in the logs
logwitness report.md logs/ --pairs                  # values that are in the logs, but never in one record
logwitness - logs/ < report.md                      # from another program
```

Exit codes: 0 every fact is in the logs, 1 some are not, 2 nothing could be checked. `--strict` counts the questions as
errors too. `--ignore REGEX` or `<!-- logwitness: ignore -->` on a line leaves facts out.

```python
from logwitness import check, load

wrong = [r.fact.text for r in check(report_text, load(["logs/"])) if r.status == "missing"]
```

This is a cheap last step for an AI that writes reports: send `wrong` back to it, or do not send the report out.

## Limits

- It checks facts and not conclusions. "The attacker then deleted the backups" passes if every name in it is real.
- A true value in the wrong place passes too. `--pairs` finds some of these.
- Names in plain prose are not recognized unless they look like names (`svc_backup`, `CORP\anna`) or are in backticks.
- Paths with spaces in the file name need backticks.

## Related tools

- [clockwitness](https://github.com/azimkhanrazdva/clockwitness): which log has a wrong clock, and why
- [logtheater](https://github.com/azimkhanrazdva/logtheater): Windows logs with one attack inside and the exact answer key
- [triagetwins](https://github.com/azimkhanrazdva/triagetwins): tests whether unimportant details change the verdict
- [logbait](https://github.com/azimkhanrazdva/logbait): tests whether an attacker's text in a log can close an alert

## Кратко по-русски

Инструмент сверяет отчёт об инциденте, написанный нейросетью, с исходными логами. Каждый IP, хеш, домен, учётная запись,
путь, время и число ищется в логах. Для ненайденного показывается ближайшее похожее значение или подсказка: «в логах это
время на 5 часов раньше, верен ли часовой пояс?» Отчёт может быть и на русском. Для местного времени в отчёте укажите
`--report-tz +05:00`. В проверке на десяти отчётах локальной модели семь содержали неверное общее число событий.

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check . && ruff format --check . && mypy
```

Apache-2.0
