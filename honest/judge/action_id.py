"""Unique id per action attempt. Random suffix prevents collisions under load."""

import secrets
import time


def make_action_id(target: str) -> str:
    return f"act_{time.time_ns()}_{secrets.token_hex(6)}_{target}"
