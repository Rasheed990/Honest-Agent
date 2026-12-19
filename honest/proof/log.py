"""Append-only, hash-chained proof log. Anchored, optionally HMAC-signed."""

import json
import time
from pathlib import Path

from .anchor import anchor_path_for, read_anchor, write_anchor
from .canonical import canonical
from .genesis import GENESIS
from .hashing import sha256
from .signing import is_enabled, sign
from .verify_line import verify_one_line


class ProofLog:
    def __init__(self, path="proof.jsonl", anchor_path=None, verify=True):
        self.path = Path(path)
        self.anchor_path = anchor_path or anchor_path_for(path)
        self.path.touch(exist_ok=True)

        lines = [l for l in self.path.read_text().splitlines() if l.strip()]
        prev = GENESIS
        for i, line in enumerate(lines, 1):
            record = json.loads(line)
            if verify:
                errors = verify_one_line(record, prev)
                if errors:
                    raise RuntimeError(
                        f"proof chain broken at line {i}: {errors}"
                    )
            prev = record.get("hash")
        self._last_hash = prev

        if verify:
            anchor = read_anchor(self.anchor_path)
            if anchor is not None:
                hashes = [json.loads(l).get("hash") for l in lines]
                if anchor not in hashes:
                    raise RuntimeError(
                        f"proof anchor {anchor[:12]}... not in chain — "
                        f"truncation suspected"
                    )

    def append(self, record: dict) -> dict:
        record = dict(record)
        record.setdefault("ts", time.time())
        record["prev_hash"] = self._last_hash

        body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
        record["hash"] = sha256(self._last_hash + canonical(body))

        if is_enabled():
            to_sign = {k: v for k, v in record.items() if k != "sig"}
            record["sig"] = sign(canonical(to_sign))

        with self.path.open("a", encoding="utf-8") as f:
            f.write(canonical(record) + "\n")
        self._last_hash = record["hash"]
        write_anchor(self._last_hash, self.anchor_path)
        return record
