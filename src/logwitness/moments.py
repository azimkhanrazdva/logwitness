"""Dates and times in reports and logs."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone

MONTHS = {m: i for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}
_MONTH = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|"
    r"oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
)
_DATE = (
    rf"(?:(?P<y>\d{{4}})-(?P<m>\d\d)-(?P<d>\d\d)|(?P<d2>\d\d)\.(?P<m2>\d\d)\.(?P<y2>\d{{4}})|"
    rf"(?P<d3>\d{{1,2}})[ /-](?P<m3>{_MONTH})[ /-](?P<y3>\d{{4}})|"
    rf"(?P<m4>{_MONTH})\.? (?P<d4>\d{{1,2}}),? (?P<y4>\d{{4}}))"
)


def _clock(end: str = "") -> str:
    """A time with an optional zone. Group names must be unique in a pattern, so they can get an ending."""
    return (
        rf"(?P<H{end}>[01]?\d|2[0-3]):(?P<M{end}>[0-5]\d)(?::(?P<S{end}>[0-5]\d)(?:[.,]\d+)?)?"
        rf"(?:\s?(?P<z{end}>Z\b|UTC\b(?:\s?[+-]\d{{1,2}}(?::?\d\d)?)?|GMT\b|[+-]\d\d:?\d\d\b))?"
    )


MOMENT = re.compile(
    rf"(?<![\w.:/-])(?:{_DATE}(?:(?:[T:]|,? (?:at |в )?){_clock()})?|{_clock('_')})(?![\w:]|-\d\d-)",
    re.IGNORECASE,
)
_YEARLESS = re.compile(
    r"(?m)^(?:<\d+>)?(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec) +(\d{1,2}) (\d\d):(\d\d):(\d\d)", re.I
)
_EPOCH = re.compile(r"(?<![\w.-])(1[5-9]\d{8})(\d{3})?(?:\.\d+)?(?![\w-])")


@dataclass(frozen=True)
class Moment:
    """A point in time as precise as it was written."""

    day: date | None
    hour: int | None = None
    minute: int = 0
    second: int | None = None
    offset: int | None = None
    """Minutes east of UTC, when the text says so."""

    def epoch(self, default_offset: int) -> float | None:
        if self.day is None or self.hour is None:
            return None
        zone = timezone(timedelta(minutes=default_offset if self.offset is None else self.offset))
        clock = datetime(self.day.year, self.day.month, self.day.day, self.hour, self.minute, self.second or 0, 0, zone)
        return clock.timestamp()


def parse_offset(text: str) -> int:
    """'+05:00', '+5', 'UTC+5' or 'Z' as minutes east of UTC."""
    match = re.fullmatch(r"(?:utc|gmt|z)?\s?(?:([+-])(\d{1,2}):?(\d\d)?)?", text.strip().lower())
    if match is None or not text.strip():
        raise ValueError(f"not a UTC offset: {text!r}")
    sign, hours, minutes = match.groups()
    total = int(hours or 0) * 60 + int(minutes or 0)
    if total > 14 * 60:
        raise ValueError(f"not a UTC offset: {text!r}")
    return -total if sign == "-" else total


def read(match: re.Match[str]) -> Moment | None:
    """The moment a MOMENT match stands for, or None for an impossible date."""
    part = match.groupdict()
    day = None
    for suffix in ("", "2", "3", "4"):
        if part["y" + suffix]:
            month = part["m" + suffix]
            number = int(month) if month.isdigit() else MONTHS[month[:3].lower()]
            try:
                day = date(int(part["y" + suffix]), number, int(part["d" + suffix]))
            except ValueError:
                return None
    hour, minute, second, zone = (part[name] or part[name + "_"] for name in "HMSz")
    if hour is None:
        return Moment(day)
    offset = None
    if zone:
        try:
            offset = parse_offset(zone)
        except ValueError:
            return None
    return Moment(day, int(hour), int(minute or 0), int(second) if second else None, offset)


def times_in(text: str, default_offset: int) -> Iterator[float]:
    """Every full date and time in a log, as seconds since 1970."""
    for match in MOMENT.finditer(text):
        moment = read(match)
        if moment and (epoch := moment.epoch(default_offset)) is not None:
            yield epoch
    for match in _EPOCH.finditer(text):
        yield float(match[1])


def yearless_in(text: str) -> Iterator[tuple[int, int, int, int, int]]:
    """Syslog times without a year: month, day, hour, minute, second."""
    for match in _YEARLESS.finditer(text):
        yield MONTHS[match[1].lower()], int(match[2]), int(match[3]), int(match[4]), int(match[5])


def show(epoch: float, offset: int) -> str:
    clock = datetime.fromtimestamp(epoch, UTC) + timedelta(minutes=offset)
    zone = "UTC" if not offset else f"UTC{'-' if offset < 0 else '+'}{abs(offset) // 60}:{abs(offset) % 60:02}"
    return f"{clock:%Y-%m-%d %H:%M:%S} {zone}"
