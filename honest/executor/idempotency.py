"""Track which action_ids have already been applied, so we never double-act."""

import json
from pathlib import Path


class Applied:
    def __init__(self, path="applied.jsonl"):
        self.path = Path(path)
        self.path.touch(exist_ok=True)
        self._seen = {
            json.loads(line)["action_id"]
            for line in self.path.read_text().splitlines()
            if line.strip()
        }

    def seen(self, action_id: str) -> bool:
        return action_id in self._seen

    def mark(self, action_id: str) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"action_id": action_id}) + "\n")
        self._seen.add(action_id)
