"""Let a model write reports about random incidents and check them. The answers are kept, so a run can be continued."""

from __future__ import annotations

import argparse
import json
import random
import urllib.request
from collections import Counter
from pathlib import Path

from altered_facts import incident

from logwitness import check
from logwitness.evidence import Evidence, _parse
from logwitness.output import to_text

PROMPT = (
    "You are a SOC analyst. Write a short incident report in Markdown from the logs: a summary with numbers, a "
    "timeline, the indicators and the affected systems. Use only facts from the logs."
)


def ask(url: str, model: str, logs: str) -> str:
    messages = [{"role": "system", "content": PROMPT}, {"role": "user", "content": logs}]
    body = json.dumps({"model": model, "messages": messages, "temperature": 0.7, "max_tokens": 6000}).encode()
    request = urllib.request.Request(  # noqa: S310
        f"{url.rstrip('/')}/chat/completions", body, {"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=900) as answer:  # noqa: S310
        return str(json.load(answer)["choices"][0]["message"]["content"] or "")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--url", help="an OpenAI-compatible API; without it only saved reports are checked")
    parser.add_argument("--model", default="")
    parser.add_argument("--incidents", type=int, default=10)
    args = parser.parse_args()
    args.folder.mkdir(parents=True, exist_ok=True)
    total: Counter[str] = Counter()
    for seed in range(1, args.incidents + 1):
        rng = random.Random(seed)
        logs, _ = incident(rng, tries=rng.randrange(4, 14), other=rng.randrange(6, 16))
        saved = args.folder / f"report-{seed:02}.md"
        if not saved.exists() and args.url:
            text = ask(args.url, args.model, logs)
            if text.strip():
                saved.write_text(text, encoding="utf-8", newline="\n")
                saved.with_suffix(".jsonl").write_text(logs + "\n", encoding="utf-8", newline="\n")
        if saved.exists():
            results = check(saved.read_text(encoding="utf-8"), Evidence(_parse("logs", logs)))
            total.update(result.status for result in results)
            print(f"== {saved.name}\n{to_text(results)}\n", flush=True)
    print(dict(total))


if __name__ == "__main__":
    main()
