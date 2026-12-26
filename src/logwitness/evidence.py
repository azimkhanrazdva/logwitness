"""Read logs and look values up in them."""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator
from functools import cached_property
from pathlib import Path
from typing import Any

from logwitness.moments import times_in, yearless_in

SEPARATOR = "\x1e"
# Characters that join a value with its neighbour into another, longer value: 10.0.0.1 is not in 10.0.0.12 or 110.0.0.1.
_LEFT = {"domain": "-", "ip": ".", "number": ".:/-", "name": "-", "file": "-", "email": ".-+", "quoted": "-"}
_RIGHT = {
    "domain": "-.",
    "ip": ".",
    "number": ".:/-",
    "name": "-",
    "file": "-.",
    "email": "-.",
    "path": "-.",
    "quoted": "-",
}


class EvidenceError(ValueError):
    """The logs cannot be read."""


def _flatten(value: Any, key: str = "") -> Iterator[str]:
    if isinstance(value, dict):
        for name, inner in value.items():
            yield from _flatten(inner, f"{key}.{name}" if key else str(name))
    elif isinstance(value, list):
        for inner in value:
            yield from _flatten(inner, key)
    elif value is not None:
        yield f"{key}={str(value).lower() if isinstance(value, bool) else value}"


def _parse(name: str, text: str) -> Iterator[tuple[str, str]]:
    """The records of one file as (place, text)."""
    suffix = Path(name.removesuffix(".gz")).suffix.lower()
    if suffix == ".csv":
        rows = csv.DictReader(io.StringIO(text))
        for row in rows:
            row.pop(None, None)
            yield f"{name}:{rows.line_num}", "\n".join(_flatten(row))
        return
    if suffix == ".json":
        try:
            data = json.loads(text)
        except ValueError:
            pass  # one object per line in spite of the name
        else:
            lists = [v for v in data.values() if isinstance(v, list)] if isinstance(data, dict) else [data]
            if len(lists) == 1 and isinstance(lists[0], list) and all(isinstance(item, dict) for item in lists[0]):
                for number, item in enumerate(lists[0], 1):
                    yield f"{name}#{number}", "\n".join(_flatten(item))
            else:
                yield f"{name}#1", "\n".join(_flatten(data))
            return
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        record = line
        if line.lstrip().startswith("{"):
            try:
                record = "\n".join(_flatten(json.loads(line)))
            except ValueError:
                pass  # a plain text line that starts with a brace
        yield f"{name}:{number}", record


class Evidence:
    """All records in one lower-case text, because substring search in a single string is fast."""

    def __init__(self, records: Iterable[tuple[str, str]], log_offset: int = 0) -> None:
        self.places: list[str] = []
        self.log_offset = log_offset
        self._starts: list[int] = []
        parts, position = [], 0
        for place, text in records:
            clean = re.sub(r"\\\\+", r"\\", text).lower().replace(SEPARATOR, " ")
            self.places.append(place)
            self._starts.append(position)
            parts.append(clean)
            position += len(clean) + 1
        self.text = SEPARATOR.join(parts)

    def __len__(self) -> int:
        return len(self.places)

    def record_at(self, position: int) -> int:
        return bisect_right(self._starts, position) - 1

    def record(self, index: int) -> str:
        end = self._starts[index + 1] - 1 if index + 1 < len(self) else len(self.text)
        return self.text[self._starts[index] : end]

    def _joined(self, position: int, step: int, joints: str) -> bool:
        """Whether the character at this position continues the value next to it."""
        if not 0 <= position < len(self.text):
            return False
        char = self.text[position]
        if char.isalnum() or char == "_":
            return True
        beyond = position + step
        return char in joints and 0 <= beyond < len(self.text) and self.text[beyond].isalnum()

    def find(self, value: str, kind: str = "") -> Iterator[int]:
        """The records that contain a value, each once and in order. Longer values around it do not count."""
        if not value:
            return
        start = self.text.find(value)
        while start != -1:
            end = start + len(value)
            left = value[0].isalnum() and self._joined(start - 1, -1, _LEFT.get(kind, ""))
            if value[0] == "/":
                left = start > 0 and self.text[start - 1].isalnum()
            right = kind != "prefix" and value[-1].isalnum() and self._joined(end, 1, _RIGHT.get(kind, ""))
            if left or right:
                start = self.text.find(value, start + 1)
                continue
            index = self.record_at(start)
            yield index
            if index + 1 == len(self):
                return
            start = self.text.find(value, self._starts[index + 1])

    def with_word(self, stem: str) -> set[int]:
        """The records with a word that starts like this in a value. Field names do not count."""
        found = set()
        for index in self.find(stem, "prefix"):
            for line in self.record(index).split("\n"):
                key, equals, value = line.partition("=")
                if stem in (value if equals and " " not in key else line):
                    found.add(index)
                    break
        return found

    @cached_property
    def times(self) -> list[tuple[float, int]]:
        """Every full time in the logs with its record, sorted."""
        found = [(t, i) for i in range(len(self)) for t in times_in(self.record(i), self.log_offset)]
        return sorted(set(found))

    @cached_property
    def yearless(self) -> dict[tuple[int, int, int, int, int], int]:
        found: dict[tuple[int, int, int, int, int], int] = {}
        for index in range(len(self)):
            for moment in yearless_in(self.record(index)):
                found.setdefault(moment, index)
        return found


def load(paths: Iterable[str | Path], log_offset: int = 0) -> Evidence:
    """Read log files and folders: JSON, JSON lines, CSV and any text, also with .gz."""

    def records() -> Iterator[tuple[str, str]]:
        for path in map(Path, paths):
            files = sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]
            for file in files:
                try:
                    raw = file.read_bytes()
                    if file.suffix.lower() == ".gz":
                        raw = gzip.decompress(raw)
                except (OSError, EOFError) as error:
                    raise EvidenceError(f"cannot read {file}: {error}") from error
                utf16 = raw[:2] in (b"\xff\xfe", b"\xfe\xff")
                yield from _parse(file.as_posix(), raw.decode("utf-16" if utf16 else "utf-8-sig", errors="replace"))

    evidence = Evidence(records(), log_offset)
    if not len(evidence):
        raise EvidenceError("the logs are empty")
    return evidence
