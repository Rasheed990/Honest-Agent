"""The referee. Never touches the world. Only says ALLOW / DENY / ASK_HUMAN."""

import time

from ..constants import DENY
from ..proof.canonical import canonical
from ..proof.hashing import sha256
from ..rules.evaluator import evaluate_rule
from .action_hash import hash_action
from .action_id import make_action_id
from .checks import run_pre_checks
from .decide_from_score import decide
from .escalator import escalate
from .input_guard import validate_proposal
from .rules_guard import RulesGuard


class Judge:
    def __init__(self, rules_version, rules, world, proof,
                 ask_human=None, rules_path=None):
        self.rules_version = rules_version
        self.rules = rules
        self.world = world
        self.proof = proof
        self.ask_human = ask_human
        self.rules_guard = RulesGuard(rules, path=rules_path)

    def _reject(self, proposal, reason, action_id=None):
        """Log a DENY for a malformed/blocked proposal without crashing."""
        safe = proposal if isinstance(proposal, dict) else {}
        action = safe.get("action") if isinstance(safe.get("action"), str) else "?"
        target = safe.get("target") if isinstance(safe.get("target"), str) else "?"
        params = safe.get("params") if isinstance(safe.get("params"), dict) else {}
        rule_id = safe.get("rule_id") if isinstance(safe.get("rule_id"), str) else None
        try:
            ah = hash_action(action, target, params)
        except (TypeError, ValueError):
            ah = "0" * 64
        record = {
            "id": f"dec_{time.time_ns()}",
            "action_id": action_id or make_action_id(target),
            "action": action,
            "target": target,
            "rule_id": rule_id,
            "rule_version": self.rules_version,
            "action_hash": ah,
            "world_hash": self.world.snapshot_hash(),
            "params": params,
            "decision": DENY,
            "score": 0.0,
            "reason": reason,
            "evidence": [],
            "escalated": False,
        }
        return self.proof.append(record)

    def decide(self, proposal, action_id=None):
        # 1. Universal input validation — must come first so we never crash
        err = validate_proposal(proposal)
        if err:
            return self._reject(proposal, err, action_id)

        # 2. Rules integrity — refuse if rules.json changed or dict mutated
        err = self.rules_guard.check(self.rules)
        if err:
            return self._reject(proposal, err, action_id)

        action = proposal.get("action")
        target = str(proposal.get("target"))
        rule_id = proposal.get("rule_id")
        params = proposal.get("params", {})
        action_id = action_id or make_action_id(target)

        record = {
            "id": f"dec_{time.time_ns()}",
            "action_id": action_id,
            "action": action,
            "target": target,
            "rule_id": rule_id,
            "rule_version": self.rules_version,
            "action_hash": hash_action(action, target, params),
            "world_hash": self.world.snapshot_hash(),
            "params": params,
        }

        err = run_pre_checks(action, rule_id, self.rules, params)
        if err:
            record.update(decision=DENY, score=0.0, reason=err, evidence=[])
            return self.proof.append(record)

        rule = self.rules[rule_id]
        record["rule_hash"] = sha256(canonical(rule))

        score, evidence = evaluate_rule(rule, self.world, target, params)
        record.update(score=score, evidence=evidence,
                      rule_reason=rule.get("reason", ""))

        decision = decide(score, float(rule.get("min_score", 1.0)))

        if decision == "ASK_HUMAN":
            record["escalated"] = True
            decision, approved = escalate(self.ask_human, proposal, score, evidence)
            record["human_approved"] = approved
        else:
            record["escalated"] = False

        record["decision"] = decision
        record["reason"] = rule.get("reason", "")
        return self.proof.append(record)
