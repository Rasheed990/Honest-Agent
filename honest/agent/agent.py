"""The dumb worker. Proposes actions, hands them to Judge, then Executor."""

from .proposal import make_proposal


class Agent:
    def __init__(self, judge, executor):
        self.judge = judge
        self.executor = executor

    def propose(self, action, target, rule_id, **params):
        proposal = make_proposal(action, target, rule_id, **params)
        record = self.judge.decide(proposal)
        if record["decision"] == "ALLOW":
            result = self.executor.execute(proposal, record)
            return record, result
        return record, {"ok": False, "error": "blocked by judge"}
