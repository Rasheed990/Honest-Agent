"""Check one proof line: prev_hash, hash, and (if enabled) signature."""

from .canonical import canonical
from .hashing import sha256
from .signing import is_enabled, verify_sig


def verify_one_line(record: dict, expected_prev: str):
    errors = []

    if record.get("prev_hash") != expected_prev:
        errors.append("prev_hash mismatch")

    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    if record.get("hash") != sha256(expected_prev + canonical(body)):
        errors.append("hash mismatch")

    if is_enabled():
        sig = record.get("sig")
        if not sig:
            errors.append("missing signature")
        else:
            to_sign = {k: v for k, v in record.items() if k != "sig"}
            if not verify_sig(canonical(to_sign), sig):
                errors.append("signature invalid")

    return errors
