"""Turn any dict into a deterministic string so hashes are stable."""

import json


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))
