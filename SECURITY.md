# Security

## Threat model

Honest Agent assumes:

- **The agent process is untrusted.** It proposes actions. It is not trusted
  with evidence or scores.
- **The Judge and Executor are trusted.** They run in a process the attacker
  cannot modify.
- **`rules.json` and `world.json` are on disk.** Attacker may try to modify
  either mid-run.
- **`proof.jsonl` is on disk.** Attacker may try to edit, delete, or rewrite
  it.

## What is defended

These tests prove the defenses as implemented. They do not prove
resistance to adaptive attackers, and they do not cover concurrency,
deployment, or process separation. See "What is NOT defended" below.

| # | Attack | Defense |
|---|--------|---------|
| 1 | **Truncation** — delete last proof line | `proof.head` anchor; ProofLog refuses to load if anchor is not in chain |
| 2 | **Rules tampering** — edit `rules.json` mid-run | `RulesGuard` hashes `rules.json` at startup and re-checks each decision |
| 3 | **TOCTOU** — swap `world.json` between Judge and Executor | Judge records `world_hash`; Executor re-hashes before acting |
| 4 | **Applied-log wipe** — delete `applied.jsonl`, replay | Executor also checks `executed` marker inside the proof chain |
| 5 | **Chain forgery** — rewrite whole proof | HMAC-SHA256 per line (`HONEST_HMAC_KEY`). No key, no forgery |
| 6 | **Type confusion** — `target=123`, `amount=True`, `NaN` | `input_guard` rejects at Judge entry; failure logged to proof |
| 7 | **Action-id collision** under load | 6-byte random suffix via `secrets.token_hex` |

All 7 are shown blocked in `examples/attack_demo.py`.

## What is NOT defended (out of scope for V1)

### In-process attacker

If the attacker runs Python in the same process as the Judge, they can
monkey-patch `Judge.decide`, `ProofLog.append`, or unset the HMAC env var.
No in-process code defends against in-process tampering.

**Real defense: process separation.** Run Judge and Executor in a separate
process or container with:

- Read access to `rules.json` and `world.json`
- Write access to `world.json` — only by Executor, never by Judge
- Write access to `proof.jsonl` and `proof.head` — only by ProofLog
- Agent process has no filesystem access to proof or world
- Agent has no ability to change env vars of the Judge process

### Key compromise

If `HONEST_HMAC_KEY` leaks, attacker can forge signatures. Rotate the key.
Key rotation is V2.

### File access with HMAC disabled

Without `HONEST_HMAC_KEY`, an attacker with write access to both
`proof.jsonl` and `proof.head` can rewrite history. Hash chains are
tamper-**evident**, not tamper-**proof**, when there's no secret.

**Enable `HONEST_HMAC_KEY` before production.** With it, forging is
impossible without the key.

## Enabling HMAC signing

    export HONEST_HMAC_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')

When set:

- Every proof line is signed with HMAC-SHA256 over the canonical record
- `verify_chain` recomputes each signature
- `executor.verify` refuses unsigned records
- `ProofLog` refuses to load if any line is missing or has invalid signature

When unset (default):

- No signing. Zero-config. Suitable for local dev and testing.
- Attack 5 is possible if attacker has file access to proof and anchor.

## Limits worth knowing

- **Anchor + HMAC together** are strong. Either alone is weak:
  - Anchor without HMAC: attacker can rewrite chain and anchor.
  - HMAC without anchor: attacker can truncate the log — the truncated
    prefix still has valid signatures. Anchor prevents this.
- **Signature covers the record content.** Any field change invalidates it.
- **Chains are per-file.** Each `proof.jsonl` starts at `GENESIS`.

## Reporting a vulnerability

Open a GitHub issue or contact the maintainers privately.
