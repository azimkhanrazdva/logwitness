"""Show the results."""

from __future__ import annotations

import json
from collections import Counter

from logwitness.check import FOUND, MISSING, UNCHECKED, UNSURE, Result

TITLES = {MISSING: "NOT IN THE LOGS", UNSURE: "TO CHECK BY HAND"}


def _summary(results: list[Result]) -> str:
    count = Counter(r.status for r in results)
    wrong = f"{count[MISSING]} not in the logs, {count[UNSURE]} to check by hand"
    return f"{count[FOUND]} found, {wrong}, {count[UNCHECKED]} not checked"


def to_text(results: list[Result]) -> str:
    lines = []
    for status, title in TITLES.items():
        chosen = [r for r in results if r.status == status]
        if chosen:
            lines += [title, *(_line(r) for r in chosen), ""]
    skipped = Counter(r.note for r in results if r.status == UNCHECKED)
    if skipped:
        lines += ["NOT CHECKED", *(f"  {count} x {note}" for note, count in skipped.items()), ""]
    return "\n".join([*lines, _summary(results)])


def _line(result: Result) -> str:
    fact = result.fact
    text = fact.text if len(fact.text) <= 90 else fact.text[:87] + "..."
    note = f"  ({result.note})" if result.note else ""
    place = f"  [{result.place}]" if result.place else ""
    return f"  line {fact.line:<4} {fact.kind:<7} {text}{note}{place}"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _code(text: str) -> str:
    return f"`{_cell(text).replace('`', chr(39))}`"


def to_markdown(results: list[Result]) -> str:
    lines = ["# Facts in the report and in the logs", "", _summary(results) + ".", ""]
    lines += ["| Line | Kind | Fact | Result | Where in the logs |", "|---|---|---|---|---|"]
    order = {MISSING: 0, UNSURE: 1, FOUND: 2, UNCHECKED: 3}
    words = {MISSING: "**not in the logs**", UNSURE: "check by hand", FOUND: "found", UNCHECKED: "not checked"}
    for r in sorted(results, key=lambda r: (order[r.status], r.fact.line)):
        status = words[r.status] + (f": {_cell(r.note)}" if r.note else "")
        place = _code(r.place) if r.place else ""
        lines.append(f"| {r.fact.line} | {r.fact.kind} | {_code(r.fact.text)} | {status} | {place} |")
    return "\n".join(lines) + "\n"


def to_json(results: list[Result]) -> str:
    facts = [
        {
            "line": r.fact.line,
            "kind": r.fact.kind,
            "text": r.fact.text,
            "status": r.status,
            "note": r.note,
            "place": r.place,
        }
        for r in results
    ]
    summary = {status: sum(r.status == status for r in results) for status in (FOUND, MISSING, UNSURE, UNCHECKED)}
    return json.dumps({"summary": summary, "facts": facts}, ensure_ascii=False, indent=2) + "\n"
