# BOUNDS — failclosed (sec-005)

**Date:** 2026-10-10 (brutal-audit R-2).

## What this crate catches

- Deny-by-default: unknown principals, unknown actions, unlisted
  principal/action/resource triples all deny. There is no allow path that
  isn't an explicit rule match (attack A9: no name-confusion, no inheritance).
- Every decision emits a BLAKE3-chained receipt; `verify_chain()` detects
  in-memory edit/deletion/reorder of the receipt log.

## What it does NOT catch (documented residuals)

- **Wrong policy:** garbage rules in = garbage decisions out. Rule authoring,
  review, and least-privilege design are out of scope; the engine enforces
  the policy it's given, it doesn't judge it.
- **Receipt log across restarts:** the chain is process-scoped. Without an
  out-of-band head copy it is NOT tamper-evident against the machine owner
  (R-3 — the old "tamper-evident" doc claim has been corrected).
- **Confused deputy at the caller layer:** the engine answers "may X do Y";
  if the caller asks the wrong question, the right answer doesn't help.
- **Rule conflicts:** deny wins (documented), but conflicting rules indicate
  a policy bug the engine won't flag.

## Enforcement (R-6)

- Consumer + gate: the IPC dispatcher (`ipc` crate) denies the call and
  returns an error reply on `Verdict::Deny`. The policy decision is enforced
  at the dispatch boundary, not merely logged.

## UNKNOWN (R-11)

- Policy completeness for any real deployment: the crate ships zero rules;
  every deployment's rule set is unverified by this crate.
