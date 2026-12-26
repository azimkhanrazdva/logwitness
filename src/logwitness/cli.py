"""The logwitness command."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from logwitness import __version__
from logwitness.check import FOUND, MISSING, UNSURE, check
from logwitness.evidence import EvidenceError, load
from logwitness.moments import parse_offset
from logwitness.output import to_json, to_markdown, to_text

EXIT_CODES = "exit codes: 0 every fact is in the logs, 1 some are not, 2 nothing could be checked"


def _offset(text: str) -> int:
    try:
        return parse_offset(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"{error}, use for example +05:00") from error


def _pattern(text: str) -> str:
    try:
        re.compile(text)
    except re.error as error:
        raise argparse.ArgumentTypeError(f"not a regular expression: {error}") from error
    return text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logwitness", description="Check the facts of an incident report against the logs.", epilog=EXIT_CODES
    )
    parser.add_argument("report", help="the report, Markdown or plain text, or - for standard input")
    parser.add_argument("logs", nargs="+", type=Path, help="log files or folders: JSON, JSON lines, CSV, text, .gz")
    parser.add_argument(
        "--report-tz", type=_offset, default=0, metavar="OFFSET", help="zone of times in the report (UTC)"
    )
    parser.add_argument(
        "--log-tz", type=_offset, default=0, metavar="OFFSET", help="zone of log times without one (UTC)"
    )
    parser.add_argument(
        "--ignore", type=_pattern, action="append", default=[], metavar="REGEX", help="facts to leave out"
    )
    parser.add_argument("--pairs", action="store_true", help="also show values that never occur in one record")
    parser.add_argument("--strict", action="store_true", help="exit with 1 for facts to check by hand too")
    parser.add_argument("--json", type=Path, metavar="FILE", help="save every fact as JSON")
    parser.add_argument("--markdown", type=Path, metavar="FILE", help="save a table with the place of every fact")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    try:
        if args.report == "-":
            report = sys.stdin.buffer.read().decode("utf-8-sig", errors="replace")
        else:
            report = Path(args.report).read_text(encoding="utf-8-sig", errors="replace")
        evidence = load(args.logs, args.log_tz)
    except (OSError, EvidenceError) as error:
        print(f"logwitness: {error}", file=sys.stderr)
        return 2
    results = check(report, evidence, report_offset=args.report_tz, ignore=args.ignore, pairs=args.pairs)
    print(to_text(results))
    try:
        if args.json:
            args.json.write_text(to_json(results), encoding="utf-8")
        if args.markdown:
            args.markdown.write_text(to_markdown(results), encoding="utf-8")
    except OSError as error:
        print(f"logwitness: {error}", file=sys.stderr)
        return 2
    statuses = {result.status for result in results}
    if not statuses & {FOUND, MISSING, UNSURE}:
        print("logwitness: the report has no facts to check", file=sys.stderr)
        return 2
    return int(MISSING in statuses or (args.strict and UNSURE in statuses))
