//! failclosed as an organelle (Tier A native migration).
//!
//! Deny-by-default policy decisions through the host:
//!   decide {request:{principal,action,resource}, rules?:[{principal,action,resource,reason}]}
//!       -> {verdict, receipt}  (Write: appends a chained receipt)
//!   verify {}     -> {ok, receipts}      (ReadOnly)
//!   receipts {}   -> [receipt...]        (ReadOnly)
//!
//! Execution personality: pure in-memory computation, no fs, no network, no
//! secrets. Stateful: policy rules + chained receipts live in a Mutex; a
//! suspend checkpoints them via `receipts`, kill drops them (declared
//! ephemeral across host restarts). Resource envelope: 1 cpu, 128 MB, 10 s.
//!
//! Private module by design: the host registers the organelle; the crate's
//! own API is unchanged (no behavior change to existing callers).
#![allow(dead_code)]

use crate::{Policy, Receipt, Request, Rule};
use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::sync::{Arc, Mutex};

fn parse_rule(v: &Value) -> Result<Rule, OrganelleError> {
    let s = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|x| x.to_string())
            .ok_or_else(|| OrganelleError::failed(format!("rule missing string field '{k}'")))
    };
    Ok(Rule {
        principal: s("principal")?,
        action: s("action")?,
        resource: s("resource")?,
        reason: s("reason")?,
    })
}

fn parse_request(v: &Value) -> Result<Request, OrganelleError> {
    let s = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|x| x.to_string())
            .ok_or_else(|| OrganelleError::failed(format!("request missing string field '{k}'")))
    };
    Ok(Request {
        principal: s("principal")?,
        action: s("action")?,
        resource: s("resource")?,
    })
}

fn receipt_json(r: &Receipt) -> Value {
    serde_json::json!({
        "seq": r.seq,
        "request": {"principal": r.request.principal, "action": r.request.action, "resource": r.request.resource},
        "verdict": format!("{:?}", r.verdict),
        "matched_rule": r.matched_rule,
        "reason": r.reason,
        "prev_hash": r.prev_hash,
        "hash": r.hash,
    })
}

fn manifest() -> OrganelleManifest {
    let req_schema = serde_json::json!({"type": "string"});
    let rule_schema = serde_json::json!({
        "type": "object",
        "required": ["principal", "action", "resource", "reason"],
        "properties": {
            "principal": req_schema, "action": req_schema,
            "resource": req_schema, "reason": req_schema
        }
    });
    let decide_schema = serde_json::json!({
        "type": "object",
        "required": ["request"],
        "properties": {
            "request": {
                "type": "object",
                "required": ["principal", "action", "resource"],
                "properties": {
                    "principal": req_schema, "action": req_schema, "resource": req_schema
                }
            },
            "rules": {"type": "array", "items": rule_schema}
        }
    });
    let empty_schema = serde_json::json!({"type": "object"});
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "failclosed".to_string(),
        codon: "fd".to_string(),
        version: "0.1.0".to_string(),
        description: "deny-by-default policy engine with chained decision receipts (organelle)"
            .to_string(),
        contracts: vec![
            Contract {
                op: "decide".to_string(),
                description: "decide a request; appends a chained receipt".to_string(),
                input_schema: decide_schema,
                mutation_class: Some(MutationClass::Write),
                required_capability: Some("fd.write".to_string()),
            },
            Contract {
                op: "verify".to_string(),
                description: "verify the organelle's receipt chain".to_string(),
                input_schema: empty_schema.clone(),
                mutation_class: None,
                required_capability: None,
            },
            Contract {
                op: "receipts".to_string(),
                description: "list the organelle's decision receipts".to_string(),
                input_schema: empty_schema,
                mutation_class: None,
                required_capability: None,
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::Write,
            declared_valence: Valence::Proven, // deterministic decision + verifiable chain
            required_capability: Some("fd.write".to_string()),
            granted_capabilities: vec!["fd.write".to_string()],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct Failclosed {
    manifest: OrganelleManifest,
    policy: Mutex<Policy>,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(Failclosed {
        manifest: manifest(),
        policy: Mutex::new(Policy::deny_by_default()),
    })
}

impl Organelle for Failclosed {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "decide" => {
                let req_v = input
                    .get("request")
                    .ok_or_else(|| OrganelleError::failed("missing required input: request"))?;
                let request = parse_request(req_v)?;
                let mut policy = self.policy.lock().map_err(|_| {
                    OrganelleError::failed("policy lock poisoned")
                })?;
                if let Some(rules) = input.get("rules").and_then(|v| v.as_array()) {
                    for rv in rules {
                        policy.allow_rule(parse_rule(rv)?);
                    }
                }
                let (verdict, receipt) = policy.decide(request);
                Ok(serde_json::json!({
                    "verdict": format!("{:?}", verdict),
                    "receipt": receipt_json(&receipt),
                }))
            }
            "verify" => {
                let policy = self.policy.lock().map_err(|_| {
                    OrganelleError::failed("policy lock poisoned")
                })?;
                match policy.verify_chain() {
                    Ok(()) => Ok(serde_json::json!({
                        "ok": true,
                        "receipts": policy.receipts().len()
                    })),
                    Err(seq) => Err(OrganelleError::failed(format!(
                        "receipt chain broken at seq {seq}"
                    ))),
                }
            }
            "receipts" => {
                let policy = self.policy.lock().map_err(|_| {
                    OrganelleError::failed("policy lock poisoned")
                })?;
                let rs: Vec<Value> = policy.receipts().iter().map(receipt_json).collect();
                Ok(Value::Array(rs))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/failclosed.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "failclosed");
        assert_eq!(m.codon, "fd");
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let ctx = CallContext::new("fc-test", vec!["fd.write".to_string()]);

        let req = |p: &str, a: &str, r: &str| {
            serde_json::json!({
                "request": {"principal": p, "action": a, "resource": r},
                "rules": [{"principal": "governor", "action": "claim", "resource": "lease/*",
                           "reason": "governor may claim leases"}]
            })
        };

        // governed allow
        let out = host.call(&ctx, "fd", "decide", req("governor", "claim", "lease/*"))
            .expect("decide call");
        assert_eq!(out.output["verdict"], "Allow");
        // default deny on unknown
        let out = host.call(&ctx, "fd", "decide", req("mallory", "claim", "lease/1"))
            .expect("decide call");
        assert_eq!(out.output["verdict"], "Deny");
        assert!(out.output["receipt"]["hash"].as_str().unwrap().len() >= 32);

        // chain verifies across both decisions
        let v = host.call(&ctx, "fd", "verify", serde_json::json!({})).expect("verify");
        assert_eq!(v.output["ok"], true);
        assert_eq!(v.output["receipts"], 2);

        // receipts list = checkpoint payload
        let rs = host.call(&ctx, "fd", "receipts", serde_json::json!({})).expect("receipts");
        assert_eq!(rs.output.as_array().unwrap().len(), 2);

        // missing capability -> fail-closed at the host gate
        let ctx_nocap = CallContext::new("fc-test-nocap", vec![]);
        assert!(host.call(&ctx_nocap, "fd", "decide", req("x", "y", "z")).is_err());

        // host-level receipts: register + calls all chained
        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 5, "register + 4 calls + denial = >=5 receipts, got {n}");
    }
}
