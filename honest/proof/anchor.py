"""Anchor file: remembers the last hash ever written.
Lets the next startup detect truncation.

If the anchor points to a hash that no longer exists in the chain,
someone deleted lines. Refuse to run."""

import json
from pathlib import Path


def anchor_path_for(proof_path) -> Path:
    return Path(proof_path).with_suffix(".head")


def read_anchor(path):
    p = Path(path)
    if not p.exists():
        return None
    content = p.read_text().strip()
    return content or None


def write_anchor(last_hash, path):
    Path(path).write_text(last_hash)


def verify_anchor(proof_path, anchor_path=None):
    """Return (ok, errors). ok=False if the anchor points to a hash not in chain."""
    anchor_path = anchor_path or anchor_path_for(proof_path)
    anchor = read_anchor(anchor_path)
    if anchor is None:
        return (True, [])

    p = Path(proof_path)
    if not p.exists():
        return (False, ["anchor exists but proof file missing — log deleted?"])

    hashes = []
    for line in p.read_text().splitlines():
        if line.strip():
            try:
                hashes.append(json.loads(line)["hash"])
            except (json.JSONDecodeError, KeyError):
                hashes.append(None)

    if anchor not in hashes:
        return (False, [
            f"anchor {anchor[:12]}... not in chain — truncation suspected"
        ])
    return (True, [])
