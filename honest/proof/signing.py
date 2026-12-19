"""HMAC signing for proof records.

Zero-config by default: if HONEST_HMAC_KEY is not set, no signing.
When set, every proof line is signed and verify_chain/executor refuse
any unsigned or invalid record."""

import hashlib
import hmac
import os

ENV_VAR = "HONEST_HMAC_KEY"


def get_key():
    raw = os.environ.get(ENV_VAR, "").strip()
    if not raw:
        return None
    try:
        return bytes.fromhex(raw)
    except ValueError:
        return raw.encode("utf-8")


def is_enabled() -> bool:
    return get_key() is not None


def sign(canonical_str: str, key=None):
    key = key if key is not None else get_key()
    if key is None:
        return None
    return hmac.new(key, canonical_str.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_sig(canonical_str: str, sig: str, key=None) -> bool:
    expected = sign(canonical_str, key=key)
    if expected is None:
        return True     # signing disabled → trust the chain
    if not sig:
        return False
    return hmac.compare_digest(expected, sig)
