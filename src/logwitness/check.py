"""Compare the facts of a report with the logs."""

from __future__ import annotations

import ipaddress
import re
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from difflib import get_close_matches
from itertools import islice

from logwitness.evidence import Evidence
from logwitness.facts import REFERENCE_SITES, Fact, _is_ip, candidates, extract
from logwitness.moments import Moment, show

FOUND, MISSING, UNSURE, UNCHECKED = "found", "missing", "unsure", "unchecked"
ENTITIES = {"ip", "name", "domain", "hash", "file", "path", "email", "quoted", "url"}
_NOUNS = {  # "5 accounts" can be the number of different values in a field with such a name
    r"accounts?|users?|usernames?|учётн|учетн|пользоват": ("user", "account"),
    r"hosts?|servers?|systems?|machines?|workstations?|endpoints?|хост|сервер|машин": ("host", "computer", "agent"),
    r"ips?\b|(?:ip )?address|адрес": ("ip", "address", "src", "dst"),
    r"files?|файл": ("file", "path"),
    r"domains?|домен": ("domain", "query", "dns"),
}


_RUSSIAN = {  # a Russian report about English logs
    "ошиб": "fail",
    "неуда": "fail",
    "безусп": "fail",
    "отказ": "den",
    "соедин": "connect",
    "подключ": "connect",
    "запрос": "quer",
    "загруз": "download",
}
_ALL = r"\b(?:total|events?|records?|entries|lines|всего|событи|запис)"
_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


@dataclass(frozen=True)
class Result:
    fact: Fact
    status: str
    note: str = ""
    place: str | None = None


class _Checker:
    def __init__(self, evidence: Evidence, report_offset: int) -> None:
        self.logs = evidence
        self.offset = report_offset
        self._known: dict[str, list[str]] = {}

    def check(self, fact: Fact, sentence: list[Fact]) -> Result:
        if fact.kind == "measure":
            return Result(fact, UNCHECKED, "durations, sizes, percentages and decimals are not checked")
        if fact.kind == "technique":
            return Result(fact, UNCHECKED, "a technique is an interpretation, not a fact from the logs")
        if fact.kind == "time":
            return self.time(fact)
        if fact.kind == "number":
            return self.number(fact, sentence)
        place, note = self.look_up(fact)
        if place is not None:
            return Result(fact, FOUND, note, self.logs.places[place])
        host = re.sub(r"^https?://", "", fact.value).split("/")[0]
        if fact.kind in ("url", "domain") and any(host == s or host.endswith("." + s) for s in REFERENCE_SITES):
            return Result(fact, UNCHECKED, "a reference site")
        return Result(fact, UNSURE if fact.weak else MISSING, self.hint(fact))

    def look_up(self, fact: Fact) -> tuple[int | None, str]:
        value, kind = fact.value, fact.kind
        if kind == "hash" and len(value) not in (32, 40, 64):
            kind = "prefix"
        if kind == "ip" and "/" in value:
            for other in self.inside(value):
                return next(self.logs.find(other, "ip"), None), f"{other} is in this network"
        if kind == "url":
            value = re.sub(r"^https?://", "", value).rstrip("/")
        index = next(self.logs.find(value, kind), None)
        if index is not None:
            return index, ""
        if kind == "ip" and ":" in value:
            for index in range(len(self.logs)):
                if value in candidates("ip", self.logs.record(index)):
                    return index, ""
        parts: list[str] = []
        if kind == "name" and "\\" in value:
            parts = value.split("\\", 1)
        elif kind == "url" and "/" in value:
            host, path = value.split("/", 1)
            parts = [host, "/" + path]
        elif kind == "quoted" and (socket := re.fullmatch(r"([\d.]{7,}):(\d{1,5})", value)):
            parts = [socket[1], socket[2]]
        elif kind == "quoted" and (pair := re.fullmatch(r"([\w.@-]+)\s?[=: ]\s?[\"']?(.+?)[\"']?", value)):
            index = next(self.logs.find(f"{pair[1]}={pair[2]}", kind), None)  # `user.name: root` for a JSON field
            if index is not None:
                return index, ""
            parts = [pair[1], pair[2]] if "=" in value else []
        if len(parts) == 2 and all(parts):
            common = self.records_with(parts)
            if common:
                return min(common), "both parts are in one record"
        return None, ""

    def inside(self, network: str) -> Iterator[str]:
        """The addresses of a network that are in the logs."""
        wanted = ipaddress.ip_network(network)
        for other in self.known("ip"):
            address = ipaddress.ip_network(other)
            if address.version == wanted.version and address.subnet_of(wanted):  # type: ignore[arg-type]
                yield other

    def records_of(self, fact: Fact) -> set[int]:
        if fact.kind == "ip" and "/" in fact.value:
            return {index for address in self.inside(fact.value) for index in self.logs.find(address, "ip")}
        return set(self.logs.find(fact.value, fact.kind))

    def records_with(self, values: Iterable[str]) -> set[int]:
        sets = [set(self.logs.find(value)) for value in values]
        return set.intersection(*sets) if sets else set()

    def known(self, kind: str) -> list[str]:
        if kind not in self._known:
            self._known[kind] = list(dict.fromkeys(islice(candidates(kind, self.logs.text), 500_000)))
        return self._known[kind]

    def hint(self, fact: Fact) -> str:
        known = self.known(fact.kind)[:20_000]
        close = get_close_matches(fact.value, known, n=1, cutoff=0.75)
        return f"closest in the logs: {close[0]}" if close else ""

    def time(self, fact: Fact) -> Result:
        moment = fact.moment
        assert moment is not None  # noqa: S101
        times = self.logs.times
        if moment.hour is None:
            assert moment.day is not None  # noqa: S101
            for offset in {self.offset, 0, self.logs.log_offset}:
                start = Moment(moment.day, 0).epoch(offset)
                index = self.within(start or 0.0, 86400)
                if index is not None:
                    return Result(fact, FOUND, "", self.logs.places[index])
            for (month, day, *_), index in self.logs.yearless.items():
                if (month, day) == (moment.day.month, moment.day.day):
                    return Result(fact, FOUND, "the logs have no year", self.logs.places[index])
            return Result(fact, MISSING, self.range_note())
        width = 60 if moment.second is None else 1
        offset = self.offset if moment.offset is None else moment.offset
        if moment.day is None:
            return self.time_of_day(fact, moment, offset, width)
        epoch = moment.epoch(self.offset)
        assert epoch is not None  # noqa: S101
        index = self.within(epoch, width)
        if index is not None:
            return Result(fact, FOUND, "", self.logs.places[index])
        local = Moment(moment.day, moment.hour, moment.minute, moment.second)
        clock = local.epoch(offset - self.logs.log_offset)
        wall = datetime.fromtimestamp(clock or 0.0, UTC)
        for (month, day, hour, minute, second), place in self.logs.yearless.items():
            same = (month, day, hour, minute) == (wall.month, wall.day, wall.hour, wall.minute)
            if same and moment.second in (None, second):
                return Result(fact, FOUND, "the logs have no year", self.logs.places[place])
        for half_hours in sorted((h for h in range(-28, 29) if h), key=abs):
            if (index := self.within(epoch + half_hours * 1800, width)) is not None:
                shift = f"{abs(half_hours) / 2:g} h {'later' if half_hours > 0 else 'earlier'}"
                return Result(
                    fact, MISSING, f"the logs have this time {shift}: is the time zone right?", self.logs.places[index]
                )
        if times:
            near = min(self.around(epoch), key=lambda t: abs(t - epoch))
            return Result(fact, MISSING, f"closest in the logs: {show(near, offset)}")
        return Result(fact, MISSING, "no such time in the logs")

    def time_of_day(self, fact: Fact, moment: Moment, offset: int, width: int) -> Result:
        wanted = (moment.hour or 0) * 3600 + moment.minute * 60 + (moment.second or 0)
        shifts = Counter[int]()
        for epoch, index in self.logs.times:
            gap = (int(epoch) + offset * 60 - wanted) % 86400
            if gap < width:
                return Result(fact, FOUND, "", self.logs.places[index])
            if gap % 1800 < width:
                shifts[gap // 1800] += 1
        for (_, _, hour, minute, second), index in self.logs.yearless.items():
            clock = hour * 3600 + minute * 60 + second - self.logs.log_offset * 60 + offset * 60
            if (clock - wanted) % 86400 < width:
                return Result(fact, FOUND, "", self.logs.places[index])
        if shifts:
            half_hours = min(shifts, key=lambda h: min(h, 48 - h))
            later = half_hours <= 24
            hours = (half_hours if later else 48 - half_hours) / 2
            return Result(
                fact,
                MISSING,
                f"the logs have this time {hours:g} h {'later' if later else 'earlier'}: is the time zone right?",
            )
        return Result(fact, MISSING, "no such time in the logs")

    def within(self, start: float, width: int) -> int | None:
        times = self.logs.times
        i = bisect_left(times, (start, -1))
        return times[i][1] if i < len(times) and times[i][0] < start + width else None

    def around(self, epoch: float) -> list[float]:
        i = bisect_left(self.logs.times, (epoch, -1))
        return [t for t, _ in self.logs.times[max(i - 1, 0) : i + 1]]

    def range_note(self) -> str:
        if not self.logs.times:
            return "no such date in the logs"
        first, last = self.logs.times[0][0], self.logs.times[-1][0]
        return f"the logs cover {show(first, self.offset)[:10]} to {show(last, self.offset)[:10]}"

    def number(self, fact: Fact, sentence: list[Fact]) -> Result:
        value = int(fact.value)
        everything = set(range(len(self.logs)))
        named = [f for f in sentence if f.kind in ENTITIES or (f.kind == "number" and f != fact and len(f.value) > 1)]
        sets = {f.text: found for f in named if (found := self.records_of(f))}
        scopes = [(found, f"with {name}") for name, found in sets.items()]
        entities = {f.text: sets[f.text] for f in named if f.text in sets and f.kind in ENTITIES}
        if len(entities) > 1 and (common := set.intersection(*entities.values())):
            scopes.insert(0, (common, "with " + " and ".join(entities)))
        related = set.union(*entities.values()) if entities else everything
        scopes.append((everything, "in the logs"))
        labelled = re.search(r"[:|][\s*]*$", fact.before) is not None  # "Failed logins: 7" and "| Failed logins | 7 |"
        before, after = " ".join(re.findall(r"[\w-]+", fact.before)[-5:]), re.split(r"[|)]", fact.after)[0]
        contexts = [after, before] if labelled or not re.search(r"\w", after) else [after]
        words = {stem: found for text in contexts for stem in _stems(text) if (found := self.logs.with_word(stem))}
        counts = [
            (len(found & scope), f'records {where} have "{stem}"')
            for scope, where in scopes
            for stem, found in words.items()
        ]
        counts += [(len(scope), f"records {where}") for scope, where in scopes]
        for text in contexts:
            counts += self.different(everything if text == before else related, text)
        for count, what in counts:
            if count == value:
                return Result(fact, FOUND, f"{count} {what}")
        place = self.labelled(fact)
        if place is not None:
            return Result(fact, FOUND, "", self.logs.places[place])
        elsewhere = None
        for index in self.logs.find(fact.value, "number"):
            if index in related:
                return Result(fact, FOUND, "", self.logs.places[index])
            elsewhere = index if elsewhere is None else elsewhere
        notes = [f"{count} {what}" for count, what in counts if count and what != "records in the logs"][:2]
        if re.search(_ALL, f"{fact.before[-25:]} {fact.after[:25]}", re.I):
            notes.insert(0, f"{len(self.logs)} records in the logs")
        if elsewhere is not None:
            notes.append(f"{fact.value} is only in other records")
        return Result(fact, UNSURE, "; ".join(notes), None if elsewhere is None else self.logs.places[elsewhere])

    def labelled(self, fact: Fact) -> int | None:
        """The record with 'port 443', 'port=443' or 'destination.port=443' for 'port 443' in the report."""
        for word in reversed(re.findall(r"[^\W\d_]{3,}", fact.before.lower())[-2:]):
            pattern = rf"{re.escape(word)}[\w.]*(?:=|: ?| ){fact.value}(?![\w]|[.:/-]\w)"
            if match := re.search(pattern, self.logs.text):
                return self.logs.record_at(match.start())
        return None

    def different(self, scope: set[int], context: str) -> list[tuple[int, str]]:
        """How many different values the fields named in the text have: '14 hosts' -> host.name."""
        for pattern, names in _NOUNS.items():
            if not re.search(rf"\b(?:{pattern})", " ".join(context.split()[:5]), re.I):
                continue
            values: dict[str, set[str]] = {}
            for index in scope:
                for line in self.logs.record(index).split("\n"):
                    key, equals, value = line.partition("=")
                    if equals and " " not in key and any(name in key for name in names):
                        values.setdefault(key, set()).add(value)
            counts = [(len(found), f"different values of {key}") for key, found in values.items()]
            for word, inner in (("internal|private|внутр", True), ("external|public|внешн", False)):
                if re.search(rf"\b(?:{word})", context, re.I):
                    for key, found in values.items():
                        chosen = [value for value in found if _is_ip(value) and _internal(value) == inner]
                        counts.append((len(chosen), f"{'internal' if inner else 'external'} values of {key}"))
            return counts
        return []


def _internal(address: str) -> bool:
    ip = ipaddress.ip_network(address, strict=False)
    return any(ip.version == net.version and ip.subnet_of(net) for net in _INTERNAL)  # type: ignore[arg-type]


def _stems(text: str) -> list[str]:
    """The words next to a number without their endings: 'failed logins' -> fail, login."""
    words = re.findall(r"[^\W\d_]{4,}", text.lower())[:3]
    stems = [stem for word in words if len(stem := re.sub(r"(?:ures?|ed|ing|es|s)$", "", word)) >= 4]
    return stems + [english for word in words for russian, english in _RUSSIAN.items() if word.startswith(russian)]


def check(
    report: str, evidence: Evidence, *, report_offset: int = 0, ignore: Iterable[str] = (), pairs: bool = False
) -> list[Result]:
    """Look every fact of the report up in the logs. Offsets are minutes east of UTC for times without a zone."""
    facts = extract(report)
    skip = [re.compile(pattern, re.IGNORECASE) for pattern in ignore]
    lines = report.replace("\r\n", "\n").split("\n")
    sentences: dict[int, list[Fact]] = {}
    for fact in facts:
        sentences.setdefault(fact.sentence, []).append(fact)
    checker = _Checker(evidence, report_offset)
    results = []
    for fact in facts:
        if any(p.search(fact.text) for p in skip) or "logwitness: ignore" in lines[fact.line - 1]:
            results.append(Result(fact, UNCHECKED, "ignored"))
            continue
        results.append(checker.check(fact, sentences[fact.sentence]))
    if pairs:
        results += _pairs(results, checker)
    return results


def _pairs(results: list[Result], checker: _Checker) -> list[Result]:
    """Two values that the report puts in one sentence and no record has together."""
    found: list[Result] = []
    seen: set[tuple[str, str]] = set()
    sure = [r.fact for r in results if r.status == FOUND and r.fact.kind in ENTITIES - {"quoted"}]
    for i, one in enumerate(sure):
        for two in sure[i + 1 :]:
            key = (one.value, two.value)
            if two.sentence != one.sentence or one.value == two.value or key in seen:
                continue
            seen.add(key)
            if checker.records_of(one).isdisjoint(checker.records_of(two)):
                fact = Fact(
                    "pair", f"{one.value} + {two.value}", f"{one.text} + {two.text}", one.line, one.sentence, True
                )
                found.append(Result(fact, UNSURE, "both are in the logs, but never in one record"))
    return found
