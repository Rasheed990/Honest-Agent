"""Single source of truth for names used everywhere."""

# Decisions
ALLOW = "ALLOW"
DENY = "DENY"
ASK_HUMAN = "ASK_HUMAN"

# Actions V1 supports
ACTION_WARN = "warn"
ACTION_BAN = "ban"
ACTION_TRANSFER = "transfer"

ALLOWED_ACTIONS = {ACTION_WARN, ACTION_BAN, ACTION_TRANSFER}

# Files
RULES_FILE = "rules.json"
WORLD_FILE = "world.json"
PROOF_FILE = "proof.jsonl"
APPLIED_FILE = "applied.jsonl"
