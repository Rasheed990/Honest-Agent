"""Hash of world.json bytes — used to detect TOCTOU changes."""

import hashlib
from pathlib import Path


def world_hash(path="world.json") -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
