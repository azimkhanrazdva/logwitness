"""Alter one fact at a time in correct reports and count how often logwitness notices.

Every incident is random. The report repeats facts from the logs: all of them must be found, and no altered one may be.
"""

from __future__ import annotations

import argparse
import json
import random
import re
from collections import Counter
from datetime import UTC, datetime, timedelta

from logwitness import check
from logwitness.evidence import Evidence, _parse

NAMES = "backup deploy report scan mail build print sales store audit".split()
START = datetime(2026, 11, 3, 8, 0, 0, tzinfo=UTC)


def incident(rng: random.Random, tries: int = 0, other: int = 300) -> tuple[str, str]:
    """The logs as JSON lines and a correct report."""
    at = START + timedelta(seconds=rng.randrange(86400 * 20))
    ip, target = f"203.0.113.{rng.randrange(1, 255)}", f"198.51.100.{rng.randrange(1, 255)}"
    user, host = (
        f"svc_{rng.choice(NAMES)}{rng.randrange(10, 99)}",
        f"SRV-{rng.choice(NAMES).upper()}{rng.randrange(10, 99)}",
    )
    site, name = (
        f"{rng.choice(NAMES)}{rng.randrange(100, 999)}.example.net",
        f"{rng.choice(NAMES)}{rng.randrange(100, 999)}.exe",
    )
    digest, port, tries = f"{rng.getrandbits(256):064x}", rng.randrange(1025, 65535), tries or rng.randrange(12, 400)
    path = f"C:\\ProgramData\\{rng.choice(NAMES)}\\{name}"
    rows: list[dict[str, object]] = []

    def log(**fields: object) -> datetime:
        nonlocal at
        at += timedelta(seconds=rng.randrange(2, 50))
        rows.append({"@timestamp": f"{at:%Y-%m-%dT%H:%M:%SZ}", "host.name": host, **fields})
        return at

    first = log(**{"event.action": "logon-failed", "source.ip": ip, "user.name": user})
    for _ in range(tries - 1):
        log(**{"event.action": "logon-failed", "source.ip": ip, "user.name": user})
    entered = log(**{"event.action": "logged-in", "source.ip": ip, "user.name": user})
    started = log(
        **{
            "event.action": "process-created",
            "process.executable": path,
            "process.hash.sha256": digest,
            "user.name": user,
        }
    )
    log(**{"event.action": "dns-query", "dns.question.name": site, "process.executable": path})
    log(
        **{"event.action": "connection", "destination.ip": target, "destination.port": port, "process.executable": path}
    )
    for _ in range(other):  # other activity of the same kind
        extra = {
            "source.ip": f"10.0.{rng.randrange(4)}.{rng.randrange(1, 255)}",
            "user.name": f"user_{rng.randrange(40)}",
        }
        log(
            **{
                "event.action": rng.choice(["logged-in", "connection"]),
                "destination.port": rng.choice([80, 443, 445]),
                **extra,
            }
        )
    report = (
        f"On {first:%Y-%m-%d} at {first:%H:%M:%S} UTC the address {ip} made {tries} failed logins to `{host}`. "
        f"At {entered:%H:%M:%S} it logged in as `{user}`. At {started:%Y-%m-%dT%H:%M:%SZ} the file `{path}` started, "
        f"SHA-256 {digest}. It resolved {site} and connected to {target} on port {port}."
    )
    return "\n".join(json.dumps(row) for row in rows), report


def alter(text: str, kind: str, rng: random.Random) -> str:
    """A believable mistake: other digits, swapped digits, an hour or a day off."""
    if kind == "time":
        fields = re.findall(r"\d+", text)
        spot = text.rindex(fields[-1])
        return (
            text[:spot]
            + f"{(int(fields[-1]) + rng.randrange(7, 25)) % (28 if len(fields) == 3 and '-' in text else 60):02}"
            + text[spot + 2 :]
        )
    digits = [i for i, c in enumerate(text) if c.isdigit()]
    spot = rng.choice(digits[-2:] if kind in ("ip", "number") else digits)
    return text[:spot] + rng.choice([d for d in "123456789" if d != text[spot]]) + text[spot + 1 :]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--incidents", type=int, default=100)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    correct: Counter[tuple[str, str]] = Counter()
    altered: Counter[tuple[str, str]] = Counter()
    for _ in range(args.incidents):
        logs, report = incident(rng)
        evidence = Evidence(_parse("logs.jsonl", logs))
        for result in check(report, evidence):
            fact = result.fact
            correct[fact.kind, result.status] += 1
            wrong = alter(fact.text, fact.kind, rng)
            if wrong.lower() in logs.lower().replace("\\\\", "\\"):
                continue  # the mistake made another true value
            answers = [r for r in check(report.replace(fact.text, wrong, 1), evidence) if r.fact.text == wrong]
            altered[fact.kind, answers[0].status if answers else "not extracted"] += 1
    for title, counts in (("Correct facts", correct), ("Altered facts", altered)):
        print(title)
        for kind in sorted({kind for kind, _ in counts}):
            print(f"  {kind:<8}", ", ".join(f"{status} {n}" for (k, status), n in sorted(counts.items()) if k == kind))
        print("  total   ", dict(sum((Counter({s: n}) for (_, s), n in counts.items()), Counter())))


if __name__ == "__main__":
    main()
