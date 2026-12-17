//! A2A verification context types (v1.4).
//!
//! SchemaPin verifies tool schemas. When a tool invocation crosses an A2A
//! (Agent-to-Agent) trust boundary, the verifier needs to scope the result
//! to the intersection of *caller-trusted* domains and the *tool provider's*
//! domain. This module defines [`A2aVerificationContext`] and the
//! [`AllowedDomains`] helpers used to compute that intersection.
//!
//! ## AllowedDomains convention
//!
//! The allow-list is a tri-state, mirroring AgentPin v0.4 (§4.11 of the
//! AgentPin technical specification):
//!
//! - **`None`** (field absent on the wire) means *unrestricted*: all
//!   domains are trusted.
//! - **`Some(list)`** means *restricted to the listed entries*. An empty
//!   list therefore allows **nothing**.
//!
//! Keeping "no restriction" and "restricted to nothing" distinct is what
//! makes [`intersect`] safe: two disjoint allow-lists intersect to
//! `Some(vec![])`, which denies every domain.
//!
//! SchemaPin defines these helpers locally rather than depending on the
//! AgentPin crate — keeping SchemaPin self-contained for users who only
//! consume tool-integrity, and avoiding a circular trust-stack dependency.
//! Callers who *do* link both SDKs can convert the result of
//! `agentpin::AllowedDomains::intersect(...)` to `Option<Vec<String>>` and
//! pass it as [`A2aVerificationContext::trusted_domains`] — the wire shapes
//! are identical.

use serde::{Deserialize, Serialize};

/// Information that scopes a schema verification to an A2A interaction.
///
/// Pair with [`crate::verification::verify_schema_for_a2a`] to run the
/// standard 7-step verification flow with the additional A2A scope check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A2aVerificationContext {
    /// Caller's agent identity (URN-style, matching AgentPin).
    ///
    /// Informational only — SchemaPin does not validate the URN shape or
    /// check it against an external identity provider. The field exists so
    /// downstream policy engines (Symbiont) can correlate verification
    /// results with the originating caller.
    pub caller_agent_id: String,

    /// Depth in the A2A delegation chain. `0` means direct caller.
    ///
    /// Verifiers SHOULD reject `delegation_depth > 3` to match the AgentPin
    /// `max_delegation_depth` cap (AgentPin spec §4.3). The check is
    /// performed inside [`crate::verification::verify_schema_for_a2a`].
    pub delegation_depth: u8,

    /// Originating domain of the A2A request. Informational; the scope check
    /// uses `trusted_domains` ∩ {tool provider domain}, not this field.
    pub originating_domain: String,

    /// Caller-trusted domains.
    ///
    /// `None` (absent on the wire) means *unrestricted*; `Some(list)`
    /// restricts verification to the listed entries, so `Some(vec![])`
    /// allows **nothing**. See module-level docs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_domains: Option<Vec<String>>,
}

impl A2aVerificationContext {
    /// Construct a context that places no restriction on which provider
    /// domains may be verified through.
    pub fn unrestricted(caller_agent_id: impl Into<String>) -> Self {
        Self {
            caller_agent_id: caller_agent_id.into(),
            delegation_depth: 0,
            originating_domain: String::new(),
            trusted_domains: None,
        }
    }
}

// ---------------------------------------------------------------------------
// AllowedDomains helpers
// ---------------------------------------------------------------------------
//
// Spec source of truth: AgentPin technical specification §4.11. This module
// re-implements the helpers locally rather than linking the AgentPin crate
// (see module-level docs for rationale). Update both projects in lockstep if
// the convention ever changes.

/// Returns `true` when `list` is an unrestricted allow-list (`None`).
///
/// `Some(&[])` is **not** unrestricted: it allows nothing.
pub fn is_unrestricted(list: Option<&[String]>) -> bool {
    list.is_none()
}

/// Returns `true` when `domain` is permitted under `list`.
///
/// `None` allows everything. `Some(list)` allows the domain when it exactly
/// matches an entry OR matches one of the entry's wildcard patterns; an
/// empty list allows nothing. Pattern matching follows AgentPin spec §5.5:
/// a leading `*.` matches any subdomain (e.g. `*.client.com` matches
/// `api.client.com` but not `client.com` itself).
pub fn allows(list: Option<&[String]>, domain: &str) -> bool {
    match list {
        None => true,
        Some(list) => list.iter().any(|pattern| pattern_matches(pattern, domain)),
    }
}

/// Intersection of two allow-lists.
///
/// - `unrestricted ∩ X = X`
/// - `X ∩ unrestricted = X`
/// - Otherwise: every entry of either side that the other side allows
///   (pattern-aware, so `*.a.com ∩ api.a.com = api.a.com`), entries of `lhs`
///   first, without duplicates.
///
/// Two restricted lists with no overlap intersect to `Some(vec![])`, which
/// allows nothing. It is never re-interpreted as unrestricted.
pub fn intersect(lhs: Option<&[String]>, rhs: Option<&[String]>) -> Option<Vec<String>> {
    let (a, b) = match (lhs, rhs) {
        (None, x) | (x, None) => return x.map(<[String]>::to_vec),
        (Some(a), Some(b)) => (a, b),
    };
    let mut out: Vec<String> = Vec::new();
    let narrowed = a
        .iter()
        .filter(|d| allows(rhs, d))
        .chain(b.iter().filter(|d| allows(lhs, d)));
    for d in narrowed {
        if !out.contains(d) {
            out.push(d.clone());
        }
    }
    Some(out)
}

/// Wildcard-aware domain pattern matcher.
///
/// `*.example.com` matches `api.example.com` and `a.b.example.com` but NOT
/// `example.com` itself. Anything without a leading `*.` is a literal
/// equality check.
fn pattern_matches(pattern: &str, domain: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Match {anything}.suffix but not bare suffix.
        if domain.len() <= suffix.len() {
            return false;
        }
        let dot_position = domain.len() - suffix.len() - 1;
        return domain.ends_with(suffix) && domain.as_bytes().get(dot_position) == Some(&b'.');
    }
    pattern == domain
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn unrestricted_helpers_round_trip() {
        assert!(is_unrestricted(None));
        assert!(allows(None, "anything.example.com"));
        assert!(allows(None, "literally-anything"));
    }

    #[test]
    fn empty_list_allows_nothing() {
        let empty: Vec<String> = Vec::new();
        assert!(!is_unrestricted(Some(&empty)));
        assert!(!allows(Some(&empty), "example.com"));
    }

    #[test]
    fn restricted_allows_only_listed_domains() {
        let ad = list(&["api.client.com", "*.partner.com"]);
        let ad = Some(ad.as_slice());
        assert!(allows(ad, "api.client.com"));
        assert!(allows(ad, "tools.partner.com"));
        assert!(allows(ad, "deep.nested.partner.com"));
        assert!(!allows(ad, "partner.com")); // *.partner.com does not match bare partner.com
        assert!(!allows(ad, "evil.example.com"));
    }

    #[test]
    fn intersect_with_unrestricted_returns_other() {
        let restricted = list(&["a.com", "b.com"]);
        assert_eq!(intersect(None, Some(&restricted)), Some(restricted.clone()));
        assert_eq!(intersect(Some(&restricted), None), Some(restricted.clone()));
        assert_eq!(intersect(None, None), None);
    }

    #[test]
    fn intersect_returns_overlap() {
        let lhs = list(&["a.com", "b.com", "c.com"]);
        let rhs = list(&["b.com", "c.com", "d.com"]);
        assert_eq!(
            intersect(Some(&lhs), Some(&rhs)),
            Some(list(&["b.com", "c.com"]))
        );
    }

    #[test]
    fn intersect_disjoint_lists_allows_nothing() {
        let lhs = list(&["a.com"]);
        let rhs = list(&["b.com"]);
        let result = intersect(Some(&lhs), Some(&rhs));
        assert_eq!(result, Some(Vec::new()));
        assert!(!is_unrestricted(result.as_deref()));
        assert!(!allows(result.as_deref(), "a.com"));
        assert!(!allows(result.as_deref(), "b.com"));
        assert!(!allows(result.as_deref(), "anything.example"));
    }

    #[test]
    fn intersect_is_wildcard_aware() {
        let wild = list(&["*.a.com"]);
        let literal = list(&["api.a.com", "other.com"]);
        let expected = Some(list(&["api.a.com"]));
        assert_eq!(intersect(Some(&wild), Some(&literal)), expected);
        assert_eq!(intersect(Some(&literal), Some(&wild)), expected);
        let narrower = list(&["*.b.a.com"]);
        assert_eq!(
            intersect(Some(&wild), Some(&narrower)),
            Some(list(&["*.b.a.com"]))
        );
    }

    #[test]
    fn context_wire_form_distinguishes_absent_from_empty() {
        let absent: A2aVerificationContext = serde_json::from_str(
            r#"{"caller_agent_id":"a","delegation_depth":0,"originating_domain":""}"#,
        )
        .unwrap();
        assert_eq!(absent.trusted_domains, None);
        let empty: A2aVerificationContext = serde_json::from_str(
            r#"{"caller_agent_id":"a","delegation_depth":0,"originating_domain":"","trusted_domains":[]}"#,
        )
        .unwrap();
        assert_eq!(empty.trusted_domains, Some(Vec::new()));
    }

    #[test]
    fn pattern_wildcard_does_not_match_bare_domain() {
        assert!(pattern_matches("*.partner.com", "api.partner.com"));
        assert!(!pattern_matches("*.partner.com", "partner.com"));
        assert!(!pattern_matches("*.partner.com", "partnercom"));
    }
}
