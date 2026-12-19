"""Write world.json back to disk. Only called by the executor."""

import json
from pathlib import Path


def save_world(data: dict, path="world.json") -> None:
    Path(path).write_text(json.dumps(data, indent=2))
