# failclosed — organelle mapping decisions

Migration reviewed 2026-10-10 under the corrected doctrine (decompose ACTUAL
capabilities; map-or-design per unit, justified here).

## Capability units found (from src/lib.rs — the whole crate is one unit)

| Unit | Source | Organelle op | Decision |
|---|---|---|---|
| Deny-by-default policy decision | `Policy::decide` (lib.rs:121-150) — first matching allow-rule allows, everything else denies; every decision appends a BLAKE3-chained receipt | `decide` | **Bespoke** (`fd`). Justification: the computation IS the fail-closed decision semantics (no allow-default constructor exists; unknown principals/actions deny; rule conflicts resolve to first-match). No reference organelle does policy decisions. `ref-hash-seal` could seal decision bytes, but the unit is the *decision + chain*, not generic sealing — adopting hash-seal would reduce failclosed to a hash wrapper and lose the deny-by-default semantics. |
| Receipt chain verification | `Policy::verify_chain` (lib.rs:156-180) — replays GENESIS→head, fails closed on first bad seq | `verify` | **Bespoke** (`fd`). Justification: verification is the mirror of `decide`'s chain (BLAKE3 over `seq\|principal\|action\|resource\|verdict\|prev_hash`). It shares the policy's chain format; splitting it into a separate organelle would duplicate the hash contract. Same organelle, ReadOnly. |
| Receipt listing | `Policy::receipts` (lib.rs:152-154) | `receipts` | **Bespoke** (`fd`). Justification: checkpoint payload for kill/suspend semantics (the in-memory chain is declared ephemeral across host restarts; `receipts` is the checkpoint export). Not a KV read — the chain is append-only and ordered, which `ref-kv-store` does not model. |

## Why one organelle, not three

`decide`, `verify`, and `receipts` share one indivisible core: the
`Policy` struct (rules + chained receipts behind a Mutex). Splitting them
would duplicate the BLAKE3 chain contract or force an artificial shared-state
organelle. One organelle (`fd`), three ops: one Write (`decide`, requires
`fd.write`), two ReadOnly. The decomposition follows the code's actual seam
(mutate vs. observe the same chain), not an arbitrary file split.

## Codon note

The earlier draft used codon `fc` — that codon belongs to reference organelle
`ref-file-cas` (`put`/`get` content-addressed file store). Codons route on the
host, so a collision is a defect, not a style issue. Changed to `fd`
(failclosed/deny) 2026-10-10. Capability renamed `fc.write` → `fd.write` in
lockstep (capability *names*, never values — no secrets involved).

## Reference-organelle check (all 12 considered, none adopted)

- `ref-hash-seal`: seals arbitrary JSON with SHA-256 and verifies seals. We
  chain *policy decisions* with BLAKE3 over a domain-specific body; adopting
  hash-seal would cover only the hash primitive, not the decision semantics —
  and swapping BLAKE3→SHA-256 would change the crate's existing, tested hash
  contract. Rejected: wrong layer.
- `ref-kv-store`: in-memory key-value store. Our receipts are append-only,
  ordered, and hash-chained — KV semantics don't fit; `verify_chain` has no
  KV analog. Rejected: wrong data model.
- `ref-ledger-append`: appends canonical-JSON lines to a JSONL file. Our chain
  is in-memory with BLAKE3 links and a replay verifier; persisting to a file is
  a deployment choice, not the unit's computation. Rejected: different
  computation (file persistence vs. decision chain).
- `ref-text-transform`, `ref-json-validate`, `ref-time-oracle`, `ref-geo-point`,
  `ref-http-fetch`, `ref-notify`, `ref-scrape-extract`, `ref-model-call`,
  `ref-file-cas`: no overlap with policy decisions.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Execution facts

- `decide`: Write, requires `fd.write`; `verify`/`receipts`: ReadOnly.
- Proven valence: decisions are deterministic (pure function of rules +
  request); the chain is cryptographically verifiable (tamper tests in
  `src/lib.rs` prove forgery detection).
- fs: none. network: none. secrets: none (rules/requests are call inputs).
- Stateful (in-memory rules + receipts in a Mutex): suspend exports via
  `receipts` (checkpoint); kill drops (declared ephemeral across restarts);
  kill always emits the host's final receipt.
- Envelope: 1 cpu / 128 MB / 10 s wall-time. No IO.
