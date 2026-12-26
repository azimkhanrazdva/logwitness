# Plan

**Goal:** find the invented and mistyped facts in an AI-written incident report without another AI.

- [x] **1. Facts** (`facts.py`, `moments.py`): identifiers, times, numbers and quotes with their line and sentence.
- [x] **2. Evidence** (`evidence.py`): all records in one text, with exact borders around a value.
- [x] **3. Check** (`check.py`): found, missing, to check by hand, not checked. Hints for near misses and time zones.
- [x] **4. Command** (`cli.py`, `output.py`): text, Markdown, JSON, exit codes.
- [x] **5. Measurement**: altered facts, and ten reports of a local model read against the logs.

## Later

- Names in prose that no pattern recognizes.
- EVTX files.
- Durations: "9 minutes" between two times of the same sentence.
