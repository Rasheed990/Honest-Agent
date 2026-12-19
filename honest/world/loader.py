"""Read the world.json file from disk."""

import json
from pathlib import Path


def load_world(path="world.json") -> dict:
    return json.loads(Path(path).read_text())
