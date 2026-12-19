"""Read-only CLI commands: show proof, verify, rules, explain."""

import json
from pathlib import Path

from .constants import PROOF_FILE, RULES_FILE
from .proof import verify_anchor, verify_chain
from .rules import load_rules


def show_proof():
    path = Path(PROOF_FILE)
    if not path.exists():
        print("no proof file yet")
        return
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        esc = " [ESC]" if r.get("escalated") else ""
        kind = r.get("type", "decision")
        if kind == "executed":
            print(f"  EXECUTED action_id={r['action_id']} result={r.get('result')}")
        else:
            print(f"{r['id']}  {r['decision']:9} {r['action']:8} "
                  f"{r['target']:12} score={r.get('score')} "
                  f"rule={r.get('rule_id')}{esc}")


def verify():
    if not Path(PROOF_FILE).exists():
        print("no proof file yet")
        return
    ok, errors = verify_chain(PROOF_FILE)
    if not ok:
        for e in errors:
            print(e)
        return
    ok2, errors2 = verify_anchor(PROOF_FILE)
    if ok2:
        print("OK — chain intact, anchor matches")
    else:
        for e in errors2:
            print(e)


def list_rules():
    _, rules = load_rules(RULES_FILE)
    for rid, r in rules.items():
        print(f"{rid:24} action={r['action']:8} "
              f"min_score={r.get('min_score', 1.0)}")


def explain(decision_id: str):
    path = Path(PROOF_FILE)
    if not path.exists():
        print("no proof file yet")
        return
    for line in path.read_text().splitlines():
        r = json.loads(line)
        if r.get("id") == decision_id:
            print(json.dumps(r, indent=2))
            print(f"\n{r['decision']}: {r['action']} {r['target']} — {r.get('reason')}")
            return
    print(f"decision not found: {decision_id}")
