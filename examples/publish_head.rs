//! Publish a point-in-time out-of-band head for the failclosed receipt chain (R-3).
//!
//! Makes one canary decision on a fresh deny-by-default policy and prints a
//! head JSON: {repo, seq, head_hash, ...}. The caller copies this to
//! ~/workspace/dogfood/audit/oob-heads/failclosed.json — a store the repo's
//! own machinery never writes to.
//!
//! Honest bound: the receipt log is process-scoped, so this head is a
//! point-in-time attestation of the implementation's behavior, NOT
//! tamper-evidence of a persistent ledger (see BOUNDS.md).

fn main() {
    let mut policy = failclosed::Policy::deny_by_default();
    let (verdict, receipt) = policy.decide(failclosed::Request {
        principal: "brutal-audit-2026-10-10".into(),
        action: "publish-head".into(),
        resource: "oob-heads/failclosed".into(),
    });
    assert!(policy.verify_chain().is_ok());

    let out = serde_json::json!({
        "repo": "failclosed",
        "seq": receipt.seq,
        "head_hash": receipt.hash,
        "verdict": format!("{:?}", verdict),
        "note": "point-in-time head; receipt log is process-scoped (BOUNDS.md); same-VM limitation documented",
    });
    // audit-allow: panic-path to_string_pretty is infallible for derived Serialize types
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
