# AUDIT-APPLICATION — failclosed (sec-005)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## Code changes in this pass
- Module docstring corrected (R-3): "so the decision log is tamper-evident"
  → honest bound (process-scoped chain; not tamper-evident across restarts or
  against the machine owner without an out-of-band head).
- `examples/publish_head.rs`: R-3 head publisher (canary decision → head JSON).

## R-1 (instance-only fix claims; one book)
N/A — no fix-verification claims exist in this repo.

## R-2 (honest bounds)
**Applied.** `BOUNDS.md` written: catches (deny-by-default, no implicit
allow, in-memory receipt tampering) vs residuals (wrong policy in = wrong
decisions out; cross-restart tampering; confused deputy at caller; rule
conflicts deny silently).

## R-3 (out-of-band head)
**Applied as far as honestly possible.** Published a point-in-time head to
`~/workspace/dogfood/audit/oob-heads/failclosed.json` (seq 0, head_hash
`69e0f966…`, canary verdict Deny) — a store this repo never writes to.
Documented limitation: process-scoped receipt log; the head is a
point-in-time attestation, not tamper-evidence. The doc claim was corrected
in the same motion.

## R-4 (backlog triage)
**Applied.** No standing findings against this crate. Backlog empty.

## R-5 (signature games best-effort)
N/A — no signature/denylist/strip logic. (Exact-match rules are policy, not
a denylist game.)

## R-6 (detector + consumer + gate)
**Applied (verified, not changed).** The policy engine is not a detector —
but its consumer+gate wiring is the R-6 positive example: consumer = the IPC
dispatcher, gate = `Verdict::Deny` → error reply before handler dispatch.
`verify_chain()` returns `Result`; callers gate on it.

## R-7 (property vs change-detection tests)
**Partially applied.** Policy in `TEST-POLICY.md`. This repo's 9 tests are
property tests over `decide()`/`verify_chain()` (deny-by-default, receipt
chaining, tamper detection). Individual `// PROPERTY:` annotation is a LOW
backlog item; no expectation rewritten.

## R-8 (honest signing / unsigned provenance)
N/A — receipts are hash-chained, never claimed signed.

## R-9 (frozen schemas)
**Applied (verified, not changed).** `Verdict` is already a closed enum
(Allow/Deny) — the R-9 positive example. No free-text verdicts anywhere.

## R-10 (record in the same motion)
**Applied (verified).** `decide()` appends the chained receipt in the same
call that computes the verdict — the record cannot lag the event.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: per-deployment rule-set completeness unverified by this crate.

## R-12 (no unsourced footnotes)
**Applied.** The one unsourced-sounding claim ("tamper-evident") was the
R-3 fix above. No remaining oral footnotes.

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10)
`cargo test -p failclosed`: 12 passed, 0 failed (9 lib + 3 organelle)

## Wont-fix list (R-4)
None. No standing findings.

## Re-attack wave, lane 2 (2026-10-10)
Mutated re-attack (redteam/tests/reattack_wave2.rs): A9 name-confusion HELD — 7/7 confusable principals (case/space/zero-width/empty) denied; exact-match control allowed.

## BRUTAL-AUDIT ROLLOUT ROUND 3 — LANE 6 (2026-10-10)

**Scope:** CallOk migration for the 6 security crates round 2 deliberately left
for their owners (in-flight WIP).

**This repo:**
- Commit(s): 371b9d7
- Tests: 12/12
- Change: CallOk API: X[".."] => X.output[".."], X.as_array() => X.output.as_array() (6 sites, test-only).
- Method: mechanical, test-only, zero behavior change. Selective staging;
  the other lane's WIP (lib.rs docs, examples/) left unstaged and untouched.
