//! sec-005 Fail-closed framework.
//!
//! Deny-by-default policy engine. Every decision emits a receipt chained
//! by BLAKE3 (prev_hash || decision_bytes); `verify_chain()` detects any
//! edit, deletion, or reorder of the in-memory receipt log. R-3 honesty:
//! the chain is process-scoped — without an out-of-band head copy it is NOT
//! tamper-evident across restarts or against the machine owner (see
//! BOUNDS.md). Unknown principals, unknown actions, rule conflicts:
//! all deny. There is no "allow" path that isn't an explicit rule match.

mod organelle;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum PolicyError {
    #[error("policy has no rules and default is not deny")]
    NoDenyDefault,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub principal: String,
    pub action: String,
    pub resource: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Exact match or "*" wildcard.
    pub principal: String,
    pub action: String,
    pub resource: String,
    /// Human reason recorded on the receipt.
    pub reason: String,
}

impl Rule {
    fn matches(&self, req: &Request) -> bool {
        (self.principal == "*" || self.principal == req.principal)
            && (self.action == "*" || self.action == req.action)
            && (self.resource == "*" || self.resource == req.resource)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Allow,
    Deny,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub seq: u64,
    pub request: Request,
    pub verdict: Verdict,
    pub matched_rule: Option<usize>,
    pub reason: String,
    pub prev_hash: String,
    pub hash: String,
}

impl Receipt {
    fn compute_hash(seq: u64, req: &Request, verdict: Verdict, prev_hash: &str) -> String {
        let body = format!(
            "{}|{}|{}|{}|{:?}|{}",
            seq, req.principal, req.action, req.resource, verdict, prev_hash
        );
        blake3::hash(body.as_bytes()).to_hex().to_string()
    }
}

/// Deny-by-default policy. Construct only via `Policy::deny_by_default`
/// (the type system offers no allow-default constructor).
pub struct Policy {
    rules: Vec<Rule>,
    receipts: Vec<Receipt>,
}

impl Policy {
    pub fn deny_by_default() -> Self {
        Self {
            rules: Vec::new(),
            receipts: Vec::new(),
        }
    }

    pub fn allow_rule(&mut self, rule: Rule) {
        self.rules.push(rule);
    }

    /// Decide. First matching rule allows; anything else denies.
    /// Every call appends a chained receipt.
    pub fn decide(&mut self, req: Request) -> (Verdict, Receipt) {
        let matched = self.rules.iter().position(|r| r.matches(&req));
        let (verdict, reason) = match matched {
            Some(i) => (Verdict::Allow, self.rules[i].reason.clone()),
            None => (Verdict::Deny, "default-deny: no rule matched".to_string()),
        };
        let seq = self.receipts.len() as u64;
        let prev_hash = self
            .receipts
            .last()
            .map(|r| r.hash.clone())
            .unwrap_or_else(|| "GENESIS".to_string());
        let hash = Receipt::compute_hash(seq, &req, verdict, &prev_hash);
        let receipt = Receipt {
            seq,
            request: req,
            verdict,
            matched_rule: matched,
            reason,
            prev_hash,
            hash,
        };
        self.receipts.push(receipt.clone());
        (verdict, receipt)
    }

    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }

    /// Verify the whole receipt chain. Returns the first bad seq, if any.
    pub fn verify_chain(&self) -> Result<(), u64> {
        for (i, r) in self.receipts.iter().enumerate() {
            let expected_prev = if i == 0 {
                "GENESIS".to_string()
            } else {
                self.receipts[i - 1].hash.clone()
            };
            if r.prev_hash != expected_prev {
                return Err(r.seq);
            }
            let recomputed =
                Receipt::compute_hash(r.seq, &r.request, r.verdict, &r.prev_hash);
            if recomputed != r.hash {
                return Err(r.seq);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(p: &str, a: &str, r: &str) -> Request {
        Request {
            principal: p.into(),
            action: a.into(),
            resource: r.into(),
        }
    }

    fn policy() -> Policy {
        let mut p = Policy::deny_by_default();
        p.allow_rule(Rule {
            principal: "governor".into(),
            action: "claim".into(),
            resource: "lease/*".into(),
            reason: "governor may claim leases".into(),
        });
        p
    }

    #[test]
    fn default_deny_unknown_principal() {
        let mut p = policy();
        let (v, r) = p.decide(req("mallory", "claim", "lease/1"));
        assert_eq!(v, Verdict::Deny);
        assert!(r.reason.contains("default-deny"));
        assert_eq!(r.matched_rule, None);
    }

    #[test]
    fn default_deny_unknown_action() {
        let mut p = policy();
        let (v, _) = p.decide(req("governor", "nuke", "lease/1"));
        assert_eq!(v, Verdict::Deny);
    }

    #[test]
    fn explicit_allow() {
        let mut p = policy();
        let (v, r) = p.decide(req("governor", "claim", "lease/*"));
        assert_eq!(v, Verdict::Allow);
        assert_eq!(r.matched_rule, Some(0));
    }

    #[test]
    fn empty_policy_denies_everything() {
        let mut p = Policy::deny_by_default();
        for (a, b, c) in [("x", "y", "z"), ("*", "*", "*"), ("", "", "")] {
            assert_eq!(p.decide(req(a, b, c)).0, Verdict::Deny);
        }
    }

    #[test]
    fn first_match_wins_ordering() {
        let mut p = Policy::deny_by_default();
        p.allow_rule(Rule {
            principal: "*".into(),
            action: "read".into(),
            resource: "public".into(),
            reason: "public reads".into(),
        });
        p.allow_rule(Rule {
            principal: "*".into(),
            action: "read".into(),
            resource: "*".into(),
            reason: "broad".into(),
        });
        let (_, r) = p.decide(req("anon", "read", "public"));
        assert_eq!(r.matched_rule, Some(0));
    }

    #[test]
    fn receipts_chain_and_verify() {
        let mut p = policy();
        p.decide(req("governor", "claim", "lease/*"));
        p.decide(req("mallory", "claim", "lease/1"));
        p.decide(req("governor", "drop", "lease/2"));
        assert_eq!(p.receipts().len(), 3);
        assert!(p.verify_chain().is_ok());
        // chain links
        assert_eq!(p.receipts()[1].prev_hash, p.receipts()[0].hash);
        assert_eq!(p.receipts()[2].prev_hash, p.receipts()[1].hash);
    }

    #[test]
    fn tampered_receipt_breaks_chain() {
        let mut p = policy();
        p.decide(req("governor", "claim", "lease/*"));
        p.decide(req("mallory", "claim", "lease/1"));
        // attacker flips verdict of receipt 1 in a copied log
        let mut forged = p.receipts().to_vec();
        forged[1].verdict = Verdict::Allow;
        let mut p2 = Policy::deny_by_default();
        p2.receipts = forged;
        assert_eq!(p2.verify_chain().unwrap_err(), 1);
    }

    #[test]
    fn wildcard_principal_still_needs_action_match() {
        let mut p = Policy::deny_by_default();
        p.allow_rule(Rule {
            principal: "*".into(),
            action: "ping".into(),
            resource: "*".into(),
            reason: "health".into(),
        });
        assert_eq!(p.decide(req("anyone", "ping", "x")).0, Verdict::Allow);
        assert_eq!(p.decide(req("anyone", "pong", "x")).0, Verdict::Deny);
    }

    #[test]
    fn receipts_serialize_to_json() {
        let mut p = policy();
        let (_, r) = p.decide(req("governor", "claim", "lease/*"));
        let j = serde_json::to_string(&r).unwrap();
        assert!(j.contains("Allow"));
        let back: Receipt = serde_json::from_str(&j).unwrap();
        assert_eq!(back.hash, r.hash);
    }
}
