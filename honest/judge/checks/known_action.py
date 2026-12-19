"""Reject any action the system doesn't recognize."""

from ...constants import ALLOWED_ACTIONS


def check(action: str):
    if action not in ALLOWED_ACTIONS:
        return f"unknown action: {action!r}"
    return None
