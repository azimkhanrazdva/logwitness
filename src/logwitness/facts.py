"""Find the checkable facts in a report."""

from __future__ import annotations

import ipaddress
import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field

from logwitness.moments import MOMENT, Moment, read

FILE_TYPES = (
    "exe dll sys ps1 psm1 bat cmd vbs js jse hta msi scr lnk py sh pl php jsp jspx asp aspx war jar class docm docx "
    "doc xlsm xlsx xls pptx pdf rtf zip rar 7z gz tgz tar iso img bin dat tmp log txt csv json xml yml yaml conf cfg "
    "ini md html htm db sqlite bak key pem crt service so elf ko evtx pcap reg inf locked encrypted"
).split()
UNITS = (
    r"%|per ?cent|milliseconds?|ms\b|[sh]\b|"
    r"seconds?|secs?\b|minutes?|mins?\b|hours?|hrs?\b|days?|weeks?|months?|years?|"
    r"bytes?|[kmgt]i?b\b|секунд|сек\b|минут|мин\b|час|дн[яе]|день|недел|месяц|лет\b|год|процент|байт|[кмгт]б\b"
)
_PERSON = r"(?:user(?:name)?|account|пользовател[ьяюе]м?|уч[её]тн\w+ запис\w+)"
_HOST = r"(?:host(?:name)?|server|workstation|machine|хост\w?|сервер\w?)"
_NAME = r"\s+[\"'«]?(?P<name>[A-Za-z][\w.$-]*[\w$])"
_PART = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("url", re.compile(r"\bhttps?://[^\s<>\"'`|)\]]+", re.I)),
    ("email", re.compile(r"(?<![\w.+-])[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)),
    ("cve", re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)),
    ("technique", re.compile(r"\bTA?\d{4}(?:\.\d{3})?\b")),
    ("hash", re.compile(r"\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b", re.I)),
    ("hash", re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{6,}(?=…|\.\.\.)", re.I)),
    ("ip", re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w]|\.\d)")),
    ("ip", re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){0,2}(?:\.[x*]){1,3}(?![\w.]*\w)", re.I)),
    ("ip", re.compile(r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:/\d{1,3})?(?![\w:])", re.I)),
    ("time", MOMENT),
    ("path", re.compile(r"(?<!\w)(?:HKLM|HKCU|HKU|HKCR|HKEY_\w+)\\[^\s\"'`<>|]+", re.I)),
    ("path", re.compile(r"(?<![\w\\])[a-z]:\\(?:[^\\/:*?\"<>|\r\n`]+\\)*[^\\/:*?\"<>|\s`,;)]+", re.I)),
    (
        "path",
        re.compile(
            r"(?<![\w./<])/(?:[\w.@+-]+/)+[\w.@+-]*[\w@+-]|(?<![\w./<])/(?:etc|tmp|var|root|home|opt)/[\w.-]*\w"
        ),
    ),
    ("name", re.compile(r"(?<![\w\\.:/])[A-Z][A-Z0-9-]{1,14}\\[A-Za-z][\w.$-]*[\w$]")),
    ("name", re.compile(rf"(?i:\b{_PERSON}){_NAME}")),
    ("file", re.compile(rf"(?<![\w.\\/-])[\w-]+(?:\.[\w-]+)*\.(?:{'|'.join(FILE_TYPES)})\b(?![.-]\w)", re.I)),
    (
        "domain",
        re.compile(
            r"(?<![\w.@-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]+)\b(?![.-]\w)", re.I
        ),
    ),
    ("name", re.compile(rf"(?i:\b{_HOST}){_NAME}")),
]
_FIELD = re.compile(  # names of fields look like domains
    r"(?:agent|client|destination|dns|event|file|host|http|log|network|observer|process|registry|rule|server|source|threat|url|"
    r"user|user_agent|winlog)\.(?!(?:com|net|org|kz|ru)$)[a-z0-9_.]+"
)
_CODE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
_FENCE = re.compile(r"^```(\w*)[^\n]*\n(.*?)^```", re.M | re.S)
_NUMBER = re.compile(r"(?<![\w.:/#+,-])(?:\d{1,3}(?:[, \u00a0]\d{3})+|\d+)(?![\w:/]|[.,-]\d|-\w)")
_DECIMAL = re.compile(r"(?<![\w.:/#+-])\d+[.,]\d+(?![\w.])")
_UNIT = re.compile(rf"(?:(?:, ?|,? (?:and|or|to) | ?[–-] ?)\d+)*[\s-]?(?:{UNITS})", re.I)
_MARKER = re.compile(r"^\s*(?:#+\s*|[-*+]\s+)?(?:\*\*)?\d+[.)]\s", re.M)
_BREAK = re.compile(r"(?<=[.!?])\s+(?=[A-ZА-ЯЁӘҒҚҢӨҰҮҺІ`*\"])|\n\s*\n|\n(?=\s*(?:[-*+|#]|\d+[.)])\s?)")
_DEFANGED = [
    (re.compile(r"\bhxxp", re.I), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)|\{\.\}", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]|\[at\]", re.I), "@"),
    (re.compile(r"\[(://)\]"), "://"),
]
REFERENCE_SITES = (
    *("mitre.org", "nist.gov", "cve.org", "cisa.gov", "owasp.org", "virustotal.com"),
    *("learn.microsoft.com", "docs.microsoft.com"),
)


@dataclass(frozen=True)
class Fact:
    kind: str
    value: str
    """Lower case, without defanging."""
    text: str
    line: int
    sentence: int = 0
    weak: bool = False
    """The text may not be a claim about the logs, so a miss is a question and not an error."""
    moment: Moment | None = field(default=None, compare=False)
    before: str = field(default="", compare=False)
    after: str = field(default="", compare=False)
    """The words around a number."""


def refang(text: str) -> str:
    """hxxp://evil[.]com -> http://evil.com; doubled backslashes become single ones."""
    for pattern, plain in _DEFANGED:
        text = pattern.sub(plain, text)
    return re.sub(r"\\\\+", r"\\", text)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


def ip_key(text: str) -> str:
    """One spelling for every form of an address or network."""
    network = ipaddress.ip_network(text, strict=False)
    return str(network) if "/" in text else str(network.network_address)


class _Reader:
    def __init__(self, report: str) -> None:
        self.text = refang(report.replace("\r\n", "\n"))
        self.taken = bytearray(len(self.text))
        self.lines = [m.end() for m in re.finditer(r"\n", self.text)]
        self.breaks = [m.start() for m in _BREAK.finditer(self.text)]
        self.facts: list[tuple[int, Fact]] = []

    def free(self, start: int, end: int) -> bool:
        return not any(self.taken[start:end])

    def add(self, kind: str, start: int, end: int, value: str | None = None, *, weak: bool = False) -> None:
        text = self.text[start:end]
        self.taken[start:end] = b"\1" * (end - start)
        line, sentence = bisect_right(self.lines, start) + 1, bisect_right(self.breaks, start)
        before, after = "", ""
        if kind == "number":
            before = " ".join(self.text[max(start - 60, 0) : start].rsplit("\n", 1)[-1].split())
            after = " ".join(re.split(r"[.!?;](?:\s|$)|\n\s*\n", self.text[end : end + 80])[0].split())
        fact = Fact(kind, (value or text).lower(), text, line, sentence, weak, None, before, after)
        self.facts.append((start, fact))

    def patterns(self) -> None:
        for kind, pattern in _PATTERNS:
            for match in pattern.finditer(self.text):
                start, end = match.span("name") if "name" in pattern.groupindex else match.span()
                while end > start and self.text[end - 1] in ".,;:!?*" and kind in ("url", "path"):
                    end -= 1
                if not self.free(start, end):
                    continue
                self.pattern_match(kind, start, end, match)

    def pattern_match(self, kind: str, start: int, end: int, match: re.Match[str]) -> None:
        text = self.text[start:end]
        if kind == "ip":
            if octets := re.fullmatch(r"([\d.]+?)((?:\.[x*])+)", text, re.I):  # 10.0.x.x
                known = octets[1].split(".")
                if len(known) + len(octets[2]) // 2 == 4 and all(int(octet) < 256 for octet in known):
                    network = ".".join(known + ["0"] * (4 - len(known)))
                    self.add(kind, start, end, f"{network}/{8 * len(known)}")
            elif _is_ip(text) and any(c.isdigit() for c in text):
                self.add(kind, start, end, ip_key(text))
            elif "." in text:
                self.add("quoted", start, end, weak=True)  # a mistyped address or a version number
        elif kind == "time":
            if moment := read(match):
                self.add(kind, start, end)
                place, fact = self.facts.pop()
                self.facts.append((place, Fact(kind, fact.value, text, fact.line, fact.sentence, moment=moment)))
        elif kind == "name":
            if not re.search(r"[\d_.$\\-]", text):
                return  # an ordinary word: "the user logged in"
            self.add(kind, start, end, weak=re.search(r"[\d_$\\]", text) is None)
        elif kind == "domain":
            field = _FIELD.fullmatch(text)
            if not field and (text.rsplit(".", 1)[1].islower() or text.isupper()):  # not "It ended.Next"
                self.add(kind, start, end)
        else:
            self.add(kind, start, end)

    def quotes(self) -> None:
        """Code spans and lines of code blocks: usually copied from the logs, sometimes a command to run."""
        for match in _CODE.finditer(self.text):
            start, end = match.span(1)
            text = self.text[start:end].strip()
            if re.fullmatch(r"[A-Za-z]:\\[^:*?\"<>|]+\.\w{1,8}", text):
                self.add("path", start, end, text)  # may have spaces in the file name
        self.patterns()
        spans = [match.span(1) for match in _CODE.finditer(self.text)]
        for block in _FENCE.finditer(self.text):
            if block[1].lower() in ("", "text", "log", "json", "csv", "xml"):
                lines = re.finditer(r"\S[^\n]*", block[2])
                spans += [(block.start(2) + line.start(), block.start(2) + line.end()) for line in lines]
        whole = {(start, start + len(fact.text)) for start, fact in self.facts}
        for start, end in spans:
            text = " ".join(self.text[start:end].split())
            if (start, end) not in whole and re.search(r"\w\w", text) and not text.isdigit():
                self.add("quoted", start, end, text, weak=True)

    def numbers(self) -> None:
        for match in _MARKER.finditer(self.text):
            start, end = match.span()
            self.taken[start:end] = b"\1" * (end - start)
        for pattern in (_DECIMAL, _NUMBER):
            for match in pattern.finditer(self.text):
                start, end = match.span()
                if not self.free(start, end):
                    continue
                if pattern is _DECIMAL and not re.fullmatch(r"\d{1,3}(?:,\d{3})+", match[0]):
                    self.add("measure", start, end)
                elif unit := _UNIT.match(self.text, end):
                    self.add("measure", start, unit.end())
                else:
                    value = re.sub(r"\D", "", match[0])
                    if int(value) > 1:
                        self.add("number", start, end, value.lstrip("0"), weak=True)


def extract(report: str) -> list[Fact]:
    """The facts of a report in reading order."""
    reader = _Reader(report)
    reader.quotes()
    reader.numbers()
    return [fact for _, fact in sorted(reader.facts, key=lambda item: item[0])]


def candidates(kind: str, text: str) -> Iterator[str]:
    """Everything of one kind in the logs, for "did you mean"."""
    for name, pattern in _PATTERNS:
        if name == kind and "name" not in pattern.groupindex:
            for match in pattern.finditer(text):
                value = match[0].lower().rstrip(".,;:") if kind != "ip" else match[0]
                if kind != "ip":
                    yield value
                elif _is_ip(value):
                    yield ip_key(value)
