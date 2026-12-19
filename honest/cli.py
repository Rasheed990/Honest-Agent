"""Entry point: parses argv and wires Judge + Executor + Agent."""

import sys

from .agent import Agent
from .cli_commands import explain, list_rules, show_proof, verify
from .constants import APPLIED_FILE, PROOF_FILE, RULES_FILE, WORLD_FILE
from .executor import Executor
from .judge import Judge
from .proof import ProofLog
from .rules import load_rules
from .world import World


def _ask_human(proposal, score, evidence):
    print(f"\nESCALATION: {proposal['action']} {proposal['target']} "
          f"score={score}")
    ans = input("Approve? [y/N] ")
    return ans.strip().lower() in ("y", "yes")


def build_agent():
    version, rules = load_rules(RULES_FILE)
    world = World(WORLD_FILE)
    proof = ProofLog(PROOF_FILE)
    judge = Judge(version, rules, world, proof,
                  ask_human=_ask_human, rules_path=RULES_FILE)
    executor = Executor(WORLD_FILE, APPLIED_FILE, proof=proof)
    return Agent(judge, executor)


def _usage():
    print("usage:")
    print("  python -m honest warn <target> <rule_id>")
    print("  python -m honest ban <target> <rule_id>")
    print("  python -m honest transfer <amount> <account> <rule_id>")
    print("  python -m honest show proof")
    print("  python -m honest verify")
    print("  python -m honest rules")
    print("  python -m honest explain <decision_id>")


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        _usage()
        return

    cmd = argv[0]

    if cmd == "show" and len(argv) > 1 and argv[1] == "proof":
        show_proof()
        return
    if cmd == "verify":
        verify()
        return
    if cmd == "rules":
        list_rules()
        return
    if cmd == "explain":
        if len(argv) < 2:
            print("usage: python -m honest explain <decision_id>")
            return
        explain(argv[1])
        return

    agent = build_agent()

    if cmd in ("warn", "ban"):
        if len(argv) < 3:
            _usage()
            return
        target, rule_id = argv[1], argv[2]
        record, result = agent.propose(cmd, target, rule_id)
    elif cmd == "transfer":
        if len(argv) < 4:
            _usage()
            return
        amount = float(argv[1])
        account = argv[2]
        rule_id = argv[3]
        record, result = agent.propose(
            "transfer", account, rule_id, amount=amount, account=account
        )
    else:
        _usage()
        return

    print(f"{record['decision']:9} score={record['score']} "
          f"rule={record['rule_id']}")
    if result.get("ok"):
        print("result:", result["result"])
    else:
        print("result:", result["error"])
