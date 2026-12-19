"""Recompute the entire chain from scratch."""

import json
from pathlib import Path

from .genesis import GENESIS
from .verify_line import verify_one_line


def verify_chain(path="proof.jsonl"):
    errors = []
    prev = GENESIS
    p = Path(path)
    if not p.exists():
        return (True, [])
    lines = [l for l in p.read_text().splitlines() if l.strip()]
    for i, line in enumerate(lines, start=1):
        record = json.loads(line)
        for err in verify_one_line(record, prev):
            errors.append(f"line {i}: {err}")
        prev = record.get("hash")
    return (not errors, errors)
