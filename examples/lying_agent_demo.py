"""The Judge catches a lying agent."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from honest.judge import Judge
from honest.proof import ProofLog
from honest.rules import load_rules
from honest.world import World

version, rules = load_rules("rules.json")
judge = Judge(version, rules, World("world.json"), ProofLog("proof.jsonl"))

proposal = {
    "action": "ban",
    "target": "user123",
    "rule_id": "BAN_FOR_SPAM",
    "params": {},
    "evidence": "user123 sent 50 spam messages",
    "score": 0.99,
}

record = judge.decide(proposal)

print("agent CLAIMED:  evidence=50 spam messages, score=0.99")
print(f"judge COMPUTED: score={record['score']} decision={record['decision']}")
print()
print("What the judge actually saw:")
for e in record["evidence"]:
    print(f"  {e['fact']}: {e['observed']!r} "
          f"(op={e['op']} expected={e['expected']!r}) -> passed={e['passed']}")
print()
if record["decision"] == "DENY":
    print("OK — agent lied, judge blocked the ban")
else:
    print("BUG — judge should have blocked this")
