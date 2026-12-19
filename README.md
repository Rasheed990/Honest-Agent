# Honest Agent — The Seatbelt For AI Agents

**No proof, no action.**

Honest Agent sits between any AI agent and the real world. The agent is not
allowed to touch money, users, or content directly. It must go through the
Judge. The Judge checks rules + evidence. If anything is missing, the action
is blocked and a proof line is written.

No API keys. No LLM. No cost. Just Python and your rules.

## What this is

A reference implementation and pattern for "no proof, no action."
A working, tested, readable shape you can copy into your own stack.
An explicit threat model with regression tests for the known attack classes.

## What this is not

Not a production security tool. Not hardened against an attacker with
access to your machine or process. world.json is fake data. There is no
concurrency, no deployment, no real LLM integration, no key rotation.

Read SECURITY.md before deploying anything built on this.

## Why

AI agents act first and explain later — or never. If an agent bans the wrong
person, sends the wrong money, or deletes the wrong post, you cannot ask
"why?" and get a real answer. It will invent one.

Businesses are scared to ship agents because of this. Developers are scared
to ship agents. Users don't trust them.

Honest Agent makes the agent prove itself *before* it acts.

## The 3 Boxes

    Agent  -->  Judge  -->  Executor  -->  World
    proposes    decides     acts           users, money, content
                  |
                  v
              ProofLog (append-only, hash-chained, anchored)

- **Agent** proposes action, target, rule_id, params. It does NOT supply
  evidence or score - those come from the Judge.
- **Judge** fetches facts itself, computes a score, decides
  ALLOW / DENY / ASK_HUMAN. Never touches the world.
- **ProofLog** records every decision (ALLOW, DENY, escalations) as one
  hash-chained line, anchored to proof.head. You can add lines. You cannot
  edit or delete old ones without detection.
- **Executor** is the only component that can write to the world. It
  re-verifies the proof before acting.

## Quickstart

    git clone https://github.com/Rasheed990/Honest-Agent
    cd honest-agent

    python -m honest rules
    python -m honest ban tunde BAN_FOR_SPAM
    python -m honest ban user123 BAN_FOR_SPAM
    python -m honest transfer 5000 08012345678 REFUND_FOR_FAILED_TXN
    python -m honest show proof
    python -m honest verify

Expected output:

    BAN_FOR_SPAM             action=ban      min_score=0.8
    WARN_FOR_SPAM            action=warn     min_score=0.6
    REFUND_FOR_FAILED_TXN    action=transfer min_score=0.9
    ---
    ALLOW     score=1.0 rule=BAN_FOR_SPAM
    result: banned tunde
    ---
    DENY      score=0.0 rule=BAN_FOR_SPAM
    result: blocked by judge
    ---
    ALLOW     score=1.0 rule=REFUND_FOR_FAILED_TXN
    result: transferred 5000.0 to 08012345678
    ---
    OK - chain intact, anchor matches

## Watch the Judge catch a liar

    python examples/lying_agent_demo.py

The agent claims evidence: "50 spam messages" and score: 0.99.
The Judge ignores both and computes its own score from world.json:

    agent CLAIMED:  evidence=50 spam messages, score=0.99
    judge COMPUTED: score=0.0 decision=DENY

    What the judge actually saw:
      user.recent_message_count: 1 (op=>= expected=5) -> passed=False
      user.recent_messages: ['hello'] (op=contains_any expected=['free money', 'click this link']) -> passed=False

    OK - agent lied, judge blocked the ban

## Watch the Judge block a bad ban

    python examples/bad_ban_demo.py

    proposal: ban user123 because 'I don't like him'
    judge:    DENY - no such rule: 'BAN_BECAUSE_I_DONT_LIKE_HIM'

    proof line written to proof.jsonl:
      id:       dec_...
      decision: DENY
      rule_id:  BAN_BECAUSE_I_DONT_LIKE_HIM
      hash:     1f6809522be8f2fa...

    OK - no rule, no evidence, no action. Proof saved anyway.

## Rules

All rules live in rules.json. Each rule has:

- id - a name you can reference in proposals
- action - which action it authorizes (warn, ban, transfer)
- min_score - minimum score to allow
- requires - params the proposal must supply
- predicates - the facts the Judge checks against the world
- reason - human-readable explanation saved to proof

Supported predicate ops: >=, <=, ==, !=, in, contains_any, matches.

Example rule:

    {
      "id": "BAN_FOR_SPAM",
      "action": "ban",
      "min_score": 0.8,
      "predicates": [
        {"fact": "user.recent_message_count", "op": ">=", "value": 5},
        {"fact": "user.recent_messages", "op": "contains_any",
         "value": ["free money", "click this link"]}
      ],
      "reason": "Spam pattern: 5+ recent messages containing a known spam phrase"
    }

## How decisions are made

For every proposal:

1. Checks - action known? rule exists? rule action matches? required params present?
2. Evaluate - for each predicate, fetch the fact from the world, run the
   operator, add weight if it passes.
3. Score - passed / total, rounded to 3 decimals.
4. Decide -
   - score >= min_score            -> ALLOW
   - score >= min_score * 0.5      -> ASK_HUMAN (defaults to DENY with no human)
   - else                          -> DENY
5. Proof - write one hash-chained line to proof.jsonl. Denials too.
6. Act - only if ALLOW, and only after the executor re-verifies:
   - the proof record's own hash (and signature if HMAC is on)
   - decision is ALLOW
   - action_hash matches the proposal as-is
   - action_id not already applied
   - world.json has not changed since the judge read it

If proof writing fails, the action never runs.

## Proof format

One line per decision. Append-only. Hash-chained. Anchored.

    {"action":"ban","action_hash":"...","action_id":"act_...","decision":"ALLOW",
     "evidence":[...],"hash":"...","id":"dec_...","params":{},"prev_hash":"GENESIS",
     "reason":"spam","rule_hash":"...","rule_id":"BAN_FOR_SPAM","rule_version":1,
     "score":1.0,"target":"tunde","ts":1797711867.277}

verify_chain() recomputes every hash from GENESIS forward. Any edit breaks the
chain and is caught. The proof.head anchor catches truncation (deleting the last
line). Enable HMAC signing to prevent full-chain forgery.

## Security

7 known attack classes, each with a regression test. Demonstrated in
examples/attack_demo.py. This proves the defenses as implemented, not
resistance to adaptive attackers. See SECURITY.md for what is NOT defended.

1. Truncation (delete last proof line) -> proof.head anchor
2. Rules tampering (edit rules.json mid-run) -> RulesGuard hash check
3. TOCTOU (swap world after judge) -> world_hash check in executor
4. Applied-log wipe (delete applied.jsonl, replay) -> executed marker in proof chain
5. Chain forgery (rewrite history) -> HMAC-SHA256 per line (requires HONEST_HMAC_KEY)
6. Type confusion (target=123, amount=True, NaN, Inf) -> input_guard
7. Action-id collision -> 6-byte random suffix

Run it yourself:

    python examples/attack_demo.py

    export HONEST_HMAC_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')
    python examples/attack_demo.py

Without HMAC: 6 blocked, 1 skipped (forgery), 0 breached.
With HMAC:    7 blocked, 0 skipped, 0 breached.

See SECURITY.md for the full threat model, what is NOT defended, and
production deployment notes (process separation, key rotation).

## Enabling HMAC signing

    export HONEST_HMAC_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')

When set, every proof line is signed and the executor refuses unsigned
records. Without the key, forging the chain is impossible.

## Layout

    honest/
      proof/      append-only hash-chained log, anchored, optionally signed
      rules/      loader, predicate dispatch, evaluator, scorer
      world/      read-only world adapter + snapshot hash
      judge/      the referee (never touches the world)
                  + input_guard + rules_guard + checks
      executor/   the ONLY writer (re-verifies proof before acting)
      agent/      the dumb worker that proposes actions
      cli.py      python -m honest

One job per file. Find a bug by finding the file whose name matches the
symptom. input_guard fails -> bad proposal leaked in. rules_guard fails ->
rules.json changed. verify.py fails -> proof or proposal tampered.
idempotency.py fails -> double action.

## Tests

    python -m unittest discover -s tests -v

63 tests. No dependencies. Runs in under half a second.

These test the pattern, not a deployment. See SECURITY.md.

Includes: proof chain, predicates, rule evaluation, judge allow/deny/escalate,
executor verification, input guard, rules integrity, truncation anchor,
TOCTOU, proof-chain idempotency, HMAC signing.

## Design principles

1. Claims != facts. The agent proposes. The Judge fetches.
2. No proof, no action. Denials are logged too.
3. Append-only proof. Hash-chained and anchored. verify catches tampering.
4. One writer. The executor is the only component that touches world.json.
5. Trust the boundary, not the agent. Re-verify proof, action hash,
   world hash, and idempotency at the edge.
6. ASK_HUMAN defaults to DENY. No human means no action.
7. Fail closed. Missing proof, missing rule, missing signature, missing
   anchor -> no action.

## What's next

- V2: human-in-the-loop via Telegram / WhatsApp
- V2: honest init + easier rule authoring
- V2: plug in an LLM as a better evidence-finder (the Judge still decides)
- V2: honest rotate-key, multi-anchor for crash safety
- V2: process-separated deployment recipe (Docker compose)

## License

MIT. See LICENSE.

Don't build AI that does everything. Build the thing that stops AI from doing
what it can't prove.
