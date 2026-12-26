"""Check the facts of an incident report against the logs it was written from."""

from logwitness.check import Result, check
from logwitness.evidence import Evidence, load
from logwitness.facts import Fact, extract

__version__ = "0.1.0"
__all__ = ["Evidence", "Fact", "Result", "check", "extract", "load"]
