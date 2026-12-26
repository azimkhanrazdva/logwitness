from __future__ import annotations

import gzip
import json
import subprocess
import sys
from pathlib import Path

import pytest

from logwitness import check, extract, load
from logwitness.check import Result
from logwitness.cli import main
from logwitness.evidence import Evidence, EvidenceError

EXAMPLES = Path(__file__).parents[1] / "examples"
SSH = """\
Dec  1 14:05:33 web-01 sshd[811]: Failed password for root from 203.0.113.7 port 52144 ssh2
Dec  1 14:05:35 web-01 sshd[811]: Failed password for root from 203.0.113.7 port 52146 ssh2
Dec  1 14:06:01 web-01 sshd[812]: Accepted password for deploy_bot from 10.0.0.12 port 40022 ssh2
"""


def text_logs(text: str = SSH, offset: int = 0) -> Evidence:
    return Evidence(((f"log:{n}", line) for n, line in enumerate(text.splitlines(), 1)), offset)


def one(report: str, logs: Evidence | None = None, **options: int) -> Result:
    results = check(report, logs or text_logs(), **options)  # type: ignore[arg-type]
    assert len(results) == 1, results
    return results[0]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("from 203.0.113.7.", [("ip", "203.0.113.7")]),
        ("from 203[.]0[.]113[.]7 now", [("ip", "203.0.113.7")]),
        ("from 203.0.113.298", [("quoted", "203.0.113.298")]),
        ("range 10.0.0.0/8", [("ip", "10.0.0.0/8")]),
        ("from 10.0.x.x", [("ip", "10.0.0.0/16")]),
        ("peer 2001:DB8:0::1 seen", [("ip", "2001:db8::1")]),
        ("hxxps://evil[.]example/a.php?x=1", [("url", "https://evil.example/a.php?x=1")]),
        ("Evil.example.net resolved", [("domain", "evil.example.net")]),
        ("It ended.Next we looked, e.g. here", []),
        ("mail a.b@example.org", [("email", "a.b@example.org")]),
        ("CVE-2026-12345 was used", [("cve", "cve-2026-12345")]),
        (r"ran `C:\Program Files\App\run me.exe`", [("path", r"c:\program files\app\run me.exe")]),
        (r"ran `C:\\Temp\\a.exe`", [("path", r"c:\temp\a.exe")]),
        ("read /etc/passwd, then", [("path", "/etc/passwd")]),
        ("dropped invoice.pdf.exe there", [("file", "invoice.pdf.exe")]),
        ("d41d8cd98f00b204e9800998ecf8427e", [("hash", "d41d8cd98f00b204e9800998ecf8427e")]),
        (r"by CORP\j.smith today", [("name", r"corp\j.smith")]),
        ("the user svc_backup and the user logged in", [("name", "svc_backup")]),
        ("пользователь a.petrova вошёл", [("name", "a.petrova")]),
        ("## 2. Timeline\n1. First\n2) Second", []),
        ("with 1,204 events and 1 host", [("number", "1204")]),
        ("in 5 minutes, 48 MB", [("measure", "5 minutes"), ("measure", "48 mb")]),
        ("gaps of 10, 40 and 24 seconds", [("measure", "10, 40 and 24 seconds")]),
        ("12% or 3.5", [("measure", "12%"), ("measure", "3.5")]),
        ("за 15 минут", [("measure", "15 минут")]),
        ("T1110.001", [("technique", "t1110.001")]),
        ("see `net user x`", [("quoted", "net user x")]),
    ],
)  # fmt: skip
def test_extract(text: str, expected: list[tuple[str, str]]) -> None:
    assert [(f.kind, f.value) for f in extract(text)] == expected


def test_extract_gives_lines_of_the_report() -> None:
    assert [f.line for f in extract("a\r\n\r\n10.0.0.1\r\n10.0.0.2")] == [3, 4]


def test_a_longer_value_is_not_a_witness() -> None:
    assert one("from 10.0.0.1").status == "missing"
    assert one("from 10.0.0.12").status == "found"
    logs = text_logs("GET cdn.evil.example\nGET notgood.example\nGET good.example.net")
    assert one("host evil.example", logs).status == "found"
    assert one("host good.example", logs).status == "missing"


def test_a_missing_value_shows_the_closest_one() -> None:
    result = one("from 203.0.113.9")
    assert (result.status, result.note) == ("missing", "closest in the logs: 203.0.113.7")


def test_networks_and_short_hashes() -> None:
    assert one("range 203.0.113.0/24").status == "found"
    assert one("range 198.51.100.0/24").status == "missing"
    logs = text_logs("sha256=" + "9f2c" * 16)
    assert one("hash 9f2c9f2c… was seen", logs).status == "found"
    assert one("hash 9f2d9f2c… was seen", logs).status == "missing"


def test_ipv6_in_another_spelling() -> None:
    assert one("peer 2001:db8::1", text_logs("peer 2001:0DB8:0:0:0:0:0:1 up")).status == "found"


@pytest.mark.parametrize(
    ("report", "status", "note"),
    [
        ("at 2026-12-01 14:05 UTC", "found", "the logs have no year"),
        ("at 14:05:33", "found", ""),
        ("at 14:05:34", "missing", "no such time in the logs"),
        ("on 1 December 2026", "found", "the logs have no year"),
        ("on 02.12.2026", "missing", "no such date in the logs"),
    ],
)
def test_syslog_times(report: str, status: str, note: str) -> None:
    result = one(report)
    assert (result.status, result.note) == (status, note)


@pytest.mark.parametrize(
    ("report", "offset", "status", "note"),
    [
        ("2026-12-01T14:05:33Z", 0, "found", ""),
        ("2026-12-01 14:05", 0, "found", ""),
        ("2026-12-01 19:05", 300, "found", ""),
        ("2026-12-01 19:05 +05:00", 0, "found", ""),
        ("19:05", 300, "found", ""),
        ("2026-12-01 19:05", 0, "missing", "the logs have this time 5 h earlier: is the time zone right?"),
        ("09:05", 0, "missing", "the logs have this time 5 h later: is the time zone right?"),
        ("2026-12-01 14:06", 0, "missing", "closest in the logs: 2026-12-01 14:05:33 UTC"),
        ("December 1, 2026", 0, "found", ""),
        ("2026-12-03", 0, "missing", "the logs cover 2026-12-01 to 2026-12-01"),
    ],
)
@pytest.mark.parametrize(
    "log", ["2026-12-01T14:05:33.120Z x", "[01/Dec/2026:19:05:33 +0500] GET /", "ts=1796133933", "t=1796133933120"]
)
def test_full_times(log: str, report: str, offset: int, status: str, note: str) -> None:
    result = one(report, text_logs(log), report_offset=offset)
    assert (result.status, result.note) == (status, note)


def test_log_times_without_a_zone() -> None:
    assert one("2026-12-01 14:05 UTC", text_logs("2026-12-01 19:05:33 x", offset=300)).status == "found"


@pytest.mark.parametrize(
    ("report", "status", "note"),
    [
        ("There were 2 failed logins", "found", '2 records in the logs have "fail"'),
        ("There were 20 failed logins", "unsure", '2 records in the logs have "fail"'),
        ("203.0.113.7 tried 2 passwords", "found", '2 records with 203.0.113.7 have "password"'),
        ("on port 52144", "found", ""),
        ("on port 52199", "unsure", '3 records in the logs have "port"'),
    ],
)
def test_numbers(report: str, status: str, note: str) -> None:
    result = check(report, text_logs())[-1]
    assert (result.status, result.note) == (status, note)


def test_number_of_different_values() -> None:
    logs = Evidence((str(n), f"user.name=user{n % 3}\nhost.name=pc{n}\nid={n + 100}") for n in range(9))
    assert one("against 3 accounts", logs).note == "3 different values of user.name"
    assert one("against 4 accounts", logs).status == "unsure"


ROWS = [("logon-failed", "203.0.113.7", 22)] * 4 + [("logged-in", "10.0.1.1", 443), ("logged-in", "10.0.2.2", 443)]


@pytest.mark.parametrize(
    ("report", "note"),
    [
        ("| Total events | 6 |", "6 records in the logs"),
        ("**Failed logons:** 4", '4 records in the logs have "fail"'),
        ("Seen in order: 4 failed logons", '4 records in the logs have "fail"'),
        ("4 неудачные попытки входа", '4 records in the logs have "fail"'),
        ("after 4 failures", '4 records in the logs have "fail"'),
        ("logon-failed (×4)", '4 records in the logs have "logon"'),
        ("Port 443 (2 events)", "2 records with 443"),
        ("2 internal addresses", "2 internal values of source.ip"),
        ("- Distinct external IPs: 1, distinct IPs: 3", "3 different values of source.ip"),
        ("From 10.0.x.x came 2 logins", "2 records with 10.0.x.x"),
    ],
)
def test_numbers_in_the_forms_that_models_write(report: str, note: str) -> None:
    logs = Evidence((str(n), f"event.action={a}\nsource.ip={ip}\nport={port}") for n, (a, ip, port) in enumerate(ROWS))
    result = check(report, logs)[-1]
    assert (result.fact.kind, result.status, result.note) == ("number", "found", note)


def test_address_and_port() -> None:
    logs = Evidence([("1", "ip=203.0.113.7\nport=443"), ("2", "ip=203.0.113.8\nport=80")])
    assert {r.status for r in check("`203.0.113.7:443`", logs)} == {"found"}
    assert "unsure" in {r.status for r in check("`203.0.113.7:80`", logs)}


def test_quoted_field_and_value() -> None:
    logs = Evidence([("1", "user.name=o_o\nport=443"), ("2", "user.name=x_x\nport=80")])
    assert [r.status for r in check("`user.name o_o` `user.name: x_x` `port=81`", logs)] == ["found", "found", "unsure"]
    assert {r.status for r in check("ports 443, 80", logs)} == {"found"}


def test_a_wrong_total_shows_the_right_one() -> None:
    logs = Evidence((str(n), f"event.action={a}") for n, (a, _, _) in enumerate(ROWS))
    result = one("Total events: 7", logs)
    assert (result.status, result.note.split(";")[0]) == ("unsure", "6 records in the logs")


def test_code_blocks_are_quotes_and_commands_are_not() -> None:
    log = "Accepted password for deploy_bot from 10.0.0.12 port 40022 ssh2"
    good = check(f"```\n{log}\n```", text_logs())
    assert {r.status for r in good} == {"found"}
    bad = check(f"```\n{log.replace('Accepted', 'Failed')}\n```", text_logs())
    assert [r.status for r in bad if r.fact.kind == "quoted"] == ["unsure"]
    assert not check("```bash\nsystemctl restart sshd\n```", text_logs())


def test_reference_sites_and_ignored_facts() -> None:
    assert one("https://attack.mitre.org/techniques/T1110/").status == "unchecked"
    assert one("https://evilmitre.org/x").status == "missing"
    assert one("made by bot.example <!-- logwitness: ignore -->").status == "unchecked"
    assert check("bot.example", text_logs(), ignore=[r"^bot\."])[0].status == "unchecked"


def test_pairs() -> None:
    report = "The user deploy_bot came from 203.0.113.7."
    assert {r.status for r in check(report, text_logs())} == {"found"}
    pair = check(report, text_logs(), pairs=True)[-1]
    assert (pair.fact.kind, pair.status) == ("pair", "unsure")
    assert len(check("The user deploy_bot came from 10.0.0.12.", text_logs(), pairs=True)) == 2


def test_load_formats(tmp_path: Path) -> None:
    (tmp_path / "a.jsonl").write_text(
        '{"process": {"path": "C:\\\\Temp\\\\a.exe"}}\n{broken 10.9.9.9\n', encoding="utf-8"
    )
    (tmp_path / "b.json").write_text(
        json.dumps({"Records": [{"ip": "10.1.1.1"}, {"ip": "10.1.1.2"}]}), encoding="utf-8"
    )
    (tmp_path / "c.csv").write_text("ip,user\n10.2.2.2,o_o\n", encoding="utf-8")
    (tmp_path / "d.log.gz").write_bytes(gzip.compress(b"from 10.3.3.3"))
    (tmp_path / "e.txt").write_text("from 10.4.4.4", encoding="utf-16")
    report = r"`C:\Temp\a.exe` 10.9.9.9 10.1.1.2 10.2.2.2 10.3.3.3 10.4.4.4"
    places = [Path(r.place or "").name for r in check(report, load([tmp_path]))]
    assert places == ["a.jsonl:1", "a.jsonl:2", "b.json#2", "c.csv:2", "d.log.gz:1", "e.txt:1"]


def test_empty_or_missing_logs(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("\n")
    for path in (tmp_path, tmp_path / "none.log"):
        with pytest.raises(EvidenceError):
            load([path])


def test_example(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    saved, table = tmp_path / "out.json", tmp_path / "out.md"
    args = [str(EXAMPLES / "report.md"), str(EXAMPLES / "logs.jsonl"), "--json", str(saved), "--markdown", str(table)]
    assert main(args) == 1
    facts = json.loads(saved.read_text(encoding="utf-8"))["facts"]
    assert [f["text"] for f in facts if f["status"] == "missing"] == ["19:12", "198.51.100.32", "CVE-2025-31324"]
    assert [f["text"] for f in facts if f["status"] == "unsure"] == ["143"]
    assert '134 records in the logs have "fail"' in capsys.readouterr().out
    assert "**not in the logs**" in table.read_text(encoding="utf-8")


def test_exit_codes(tmp_path: Path) -> None:
    log, report = tmp_path / "a.log", tmp_path / "r.md"
    log.write_text(SSH, encoding="utf-8")
    report.write_text("From 203.0.113.7, 20 failed logins", encoding="utf-8")
    assert main([str(report), str(log)]) == 0
    assert main([str(report), str(log), "--strict"]) == 1
    report.write_text("Nothing happened", encoding="utf-8")
    assert main([str(report), str(log)]) == 2
    assert main([str(tmp_path / "none.md"), str(log)]) == 2


def test_standard_input_on_a_narrow_console(tmp_path: Path) -> None:
    log = tmp_path / "a.log"
    log.write_text(SSH, encoding="utf-8")
    command = [sys.executable, "-m", "logwitness", "-", str(log)]
    done = subprocess.run(
        command, input="узел `қала-01`".encode(), capture_output=True, env={"PYTHONIOENCODING": "ascii"}
    )
    assert done.returncode == 0, done.stderr
    assert b"quoted" in done.stdout
