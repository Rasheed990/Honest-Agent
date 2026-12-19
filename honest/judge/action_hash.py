"""Hash of the exact action being proposed.

The executor will re-check this hash before acting, so a proposal cannot
be swapped between Judge and Executor."""

from ..proof.canonical import canonical
from ..proof.hashing import sha256


def hash_action(action: str, target: str, params: dict) -> str:
    return sha256(canonical({
        "action": action,
        "target": str(target),
        "params": params,
    }))
