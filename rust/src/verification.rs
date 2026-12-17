use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonicalize::canonicalize_and_hash;
use crate::crypto;
use crate::discovery::validate_well_known_response;
use crate::dns::{verify_dns_match, DnsTxtRecord};
use crate::domain::validate_domain;
use crate::error::ErrorCode;
use crate::pinning::{check_pinning_no_write, KeyPinStore, PinningResult};
use crate::resolver::SchemaResolver;
use crate::revocation::check_revocation_combined;
use crate::types::discovery::WellKnownResponse;
use crate::types::revocation::RevocationDocument;

/// Clock-skew tolerance applied to `expires_at` comparisons (seconds).
pub const EXPIRATION_SKEW_SECONDS: i64 = 300;

/// Parse a strict RFC 3339 timestamp (`T` separator, mandatory offset).
///
/// chrono's `parse_from_rfc3339` also accepts a space separator and a
/// lowercase `t`; the other SDKs do not, so they are rejected here.
pub fn parse_rfc3339_strict(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let bytes = raw.as_bytes();
    if bytes.len() < 20 || bytes[10] != b'T' {
        return None;
    }
    if !(raw.ends_with('Z')
        || raw.as_bytes().get(raw.len() - 6) == Some(&b'+')
        || raw.as_bytes().get(raw.len() - 6) == Some(&b'-'))
    {
        return None;
    }
    chrono::DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|ts| ts.with_timezone(&chrono::Utc))
}

/// Structured verification result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub developer_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_pinning: Option<KeyPinningStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// `true` when the signature carried an `expires_at` that has passed.
    /// `valid` remains `true` (degraded, not failed) — callers should consult
    /// this flag for confidence scoring or policy gating.
    #[serde(default, skip_serializing_if = "is_false")]
    pub expired: bool,
    /// Mirrors the `expires_at` from the signature when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Mirrors the `schema_version` from the signature when present (v1.4 alpha.2).
    /// Caller-supplied semver string identifying *this* version of the artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
    /// Mirrors the `previous_hash` from the signature when present (v1.4 alpha.2).
    /// `sha256:<hex>` of the prior signed version's `skill_hash`. Pair with
    /// [`crate::skill::verify_chain`] to confirm lineage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_hash: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPinningStatus {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
}

impl VerificationResult {
    pub fn success(
        domain: &str,
        developer_name: Option<&str>,
        pin_status: KeyPinningStatus,
    ) -> Self {
        Self {
            valid: true,
            domain: Some(domain.to_string()),
            developer_name: developer_name.map(|s| s.to_string()),
            key_pinning: Some(pin_status),
            error_code: None,
            error_message: None,
            warnings: vec![],
            expired: false,
            expires_at: None,
            schema_version: None,
            previous_hash: None,
        }
    }

    pub fn failure(code: ErrorCode, message: &str) -> Self {
        Self {
            valid: false,
            domain: None,
            developer_name: None,
            key_pinning: None,
            error_code: Some(code),
            error_message: Some(message.to_string()),
            warnings: vec![],
            expired: false,
            expires_at: None,
            schema_version: None,
            previous_hash: None,
        }
    }

    /// Copy `schema_version` and `previous_hash` from the signature onto the result.
    /// No semantic enforcement — these are informational fields callers use for
    /// version policy and chain verification (see [`crate::skill::verify_chain`]).
    pub fn with_lineage_metadata(
        mut self,
        schema_version: Option<&str>,
        previous_hash: Option<&str>,
    ) -> Self {
        self.schema_version = schema_version.map(str::to_string);
        self.previous_hash = previous_hash.map(str::to_string);
        self
    }

    /// Apply a signature `expires_at` check to a successful result
    /// (fail-closed). Equivalent to `with_expiration_policy(expires_at, false)`.
    pub fn with_expiration_check(self, expires_at: Option<&str>) -> Self {
        self.with_expiration_policy(expires_at, false)
    }

    /// Apply a signature `expires_at` check:
    ///
    /// - `None` leaves the result unchanged.
    /// - A value that is not strict RFC 3339 fails with
    ///   [`ErrorCode::SignatureExpired`] (`allow_expired` downgrades this to a
    ///   `signature_expires_at_unparseable` warning).
    /// - A timestamp more than [`EXPIRATION_SKEW_SECONDS`] in the past fails
    ///   with [`ErrorCode::SignatureExpired`] and sets `expired`. With
    ///   `allow_expired` the result stays valid but is marked `expired` and
    ///   carries a `signature_expired` warning (the 1.4.0 alphas' "degraded, not
    ///   failed" behavior).
    /// - A future timestamp just records `expires_at`.
    pub fn with_expiration_policy(mut self, expires_at: Option<&str>, allow_expired: bool) -> Self {
        let Some(raw) = expires_at else {
            return self;
        };
        match parse_rfc3339_strict(raw) {
            Some(ts) => {
                self.expires_at = Some(raw.to_string());
                let deadline = ts + chrono::Duration::seconds(EXPIRATION_SKEW_SECONDS);
                if chrono::Utc::now() > deadline {
                    self.expired = true;
                    if allow_expired {
                        self.warnings.push("signature_expired".to_string());
                    } else {
                        self.valid = false;
                        self.error_code = Some(ErrorCode::SignatureExpired);
                        self.error_message = Some(format!("signature expired at {}", raw));
                    }
                }
            }
            None => {
                if allow_expired {
                    self.warnings
                        .push("signature_expires_at_unparseable".to_string());
                } else {
                    self.valid = false;
                    self.error_code = Some(ErrorCode::SignatureExpired);
                    self.error_message = Some(format!(
                        "expires_at is not a valid RFC 3339 timestamp: {:?}",
                        raw
                    ));
                }
            }
        }
        self
    }
}

/// Verify a schema offline using caller-provided documents.
///
/// Implements a 7-step verification flow:
/// 1. Validate discovery document
/// 2. Extract public key and compute fingerprint
/// 3. Check revocation (simple list + standalone document)
/// 4. TOFU key pinning
/// 5. Canonicalize schema and compute hash
/// 6. Verify ECDSA signature against hash
/// 7. Return result
pub fn verify_schema_offline(
    schema: &Value,
    signature_b64: &str,
    domain: &str,
    tool_id: &str,
    discovery: &WellKnownResponse,
    revocation: Option<&RevocationDocument>,
    pin_store: &mut KeyPinStore,
) -> VerificationResult {
    verify_schema_offline_with_canonicalization(
        schema,
        signature_b64,
        domain,
        tool_id,
        discovery,
        revocation,
        pin_store,
        None,
    )
}

/// Verify a schema offline, declaring the canonicalization algorithm used
/// to produce the signing input (v1.4).
///
/// `canonicalization` mirrors the optional `canonicalization` field on
/// `.schemapin.sig` documents. `None` or `Some("schemapin-v1")` are
/// equivalent and accepted; any other value fails with
/// `CANONICALIZATION_UNSUPPORTED`.
///
/// Verification flow:
/// 1. Validate the canonicalization identifier and the domain syntax
/// 2. Validate discovery document
/// 3. Extract public key and compute fingerprint
/// 4. Check revocation (simple list + standalone document)
/// 5. TOFU pin check (read-only)
/// 6. Canonicalize schema, compute hash, verify ECDSA signature
/// 7. Pin the key on first use (only after a successful verification)
/// 8. Return result
#[allow(clippy::too_many_arguments)]
pub fn verify_schema_offline_with_canonicalization(
    schema: &Value,
    signature_b64: &str,
    domain: &str,
    tool_id: &str,
    discovery: &WellKnownResponse,
    revocation: Option<&RevocationDocument>,
    pin_store: &mut KeyPinStore,
    canonicalization: Option<&str>,
) -> VerificationResult {
    // Step 1: canonicalization identifier + domain syntax.
    if let Err(declared) = crate::canonicalize::check_canonicalization(canonicalization) {
        return VerificationResult::failure(
            ErrorCode::CanonicalizationUnsupported,
            &format!("Unsupported canonicalization algorithm: {}", declared),
        );
    }
    let domain = match validate_domain(domain) {
        Ok(d) => d,
        Err(e) => return VerificationResult::failure(ErrorCode::DomainInvalid, &e.to_string()),
    };
    let domain = domain.as_str();

    // Step 2: Validate discovery document
    if let Err(e) = validate_well_known_response(discovery) {
        return VerificationResult::failure(
            ErrorCode::DiscoveryInvalid,
            &format!("Discovery validation failed: {}", e),
        );
    }

    // Step 3: Extract public key and compute fingerprint
    let fingerprint = match crypto::calculate_key_id(&discovery.public_key_pem) {
        Ok(fp) => fp,
        Err(e) => {
            return VerificationResult::failure(
                ErrorCode::KeyNotFound,
                &format!("Failed to compute key fingerprint: {}", e),
            )
        }
    };

    // Step 4: Check revocation (both simple list and standalone doc)
    if let Err(e) = check_revocation_combined(&discovery.revoked_keys, revocation, &fingerprint) {
        let code = match &e {
            crate::error::Error::Verification { code, .. } => *code,
            _ => ErrorCode::KeyRevoked,
        };
        return VerificationResult::failure(code, &e.to_string());
    }

    // Step 5: TOFU pin check (no write yet)
    let pin_result = match check_pinning_no_write(pin_store, tool_id, domain, &fingerprint) {
        Ok(r) => r,
        Err(e) => {
            return VerificationResult::failure(ErrorCode::KeyPinMismatch, &e.to_string());
        }
    };

    // Step 6: Canonicalize, hash, verify
    let schema_hash = match canonicalize_and_hash(schema) {
        Ok(h) => h,
        Err(e) => {
            return VerificationResult::failure(
                ErrorCode::SchemaCanonicalizationFailed,
                &format!("Failed to canonicalize schema: {}", e),
            );
        }
    };

    let valid =
        match crypto::verify_signature(&discovery.public_key_pem, &schema_hash, signature_b64) {
            Ok(v) => v,
            Err(e) => {
                return VerificationResult::failure(
                    ErrorCode::SignatureInvalid,
                    &format!("Signature verification error: {}", e),
                );
            }
        };

    if !valid {
        return VerificationResult::failure(
            ErrorCode::SignatureInvalid,
            "Schema signature is invalid",
        );
    }

    // Step 7: Pin only after the signature verified
    if pin_result == PinningResult::FirstUse {
        pin_store.pin(tool_id, domain, &fingerprint);
    }

    // Step 8: Build success result
    let pin_status = match pin_result {
        PinningResult::FirstUse => KeyPinningStatus {
            status: "first_use".to_string(),
            first_seen: Some(chrono::Utc::now().to_rfc3339()),
        },
        PinningResult::Matched => {
            let first_seen = pin_store
                .get_tool(tool_id, domain)
                .and_then(|t| t.pinned_keys.first())
                .map(|pk| pk.first_seen.clone());
            KeyPinningStatus {
                status: "pinned".to_string(),
                first_seen,
            }
        }
        PinningResult::Changed => unreachable!("Changed case handled above"),
    };

    VerificationResult::success(domain, discovery.developer_name.as_deref(), pin_status)
}

/// [`verify_schema_offline`] plus a DNS TXT second-channel check.
///
/// When `dns_txt` is `Some`, the discovery key's fingerprint must match the
/// TXT record or the result is a hard [`ErrorCode::DomainMismatch`] failure.
/// The DNS check runs before anything is pinned.
#[allow(clippy::too_many_arguments)]
pub fn verify_schema_offline_with_dns(
    schema: &Value,
    signature_b64: &str,
    domain: &str,
    tool_id: &str,
    discovery: &WellKnownResponse,
    revocation: Option<&RevocationDocument>,
    pin_store: &mut KeyPinStore,
    dns_txt: Option<&DnsTxtRecord>,
    canonicalization: Option<&str>,
) -> VerificationResult {
    if let Some(txt) = dns_txt {
        match verify_dns_match(discovery, txt) {
            Ok(()) => {}
            Err(crate::error::Error::Verification { code, message }) => {
                return VerificationResult::failure(code, &message)
            }
            Err(e) => {
                return VerificationResult::failure(ErrorCode::DomainMismatch, &e.to_string())
            }
        }
    }
    verify_schema_offline_with_canonicalization(
        schema,
        signature_b64,
        domain,
        tool_id,
        discovery,
        revocation,
        pin_store,
        canonicalization,
    )
}

/// Policy knobs for the resolver-based verification flows.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResolverOptions {
    /// Treat a revocation fetch failure as "no revocations" instead of failing
    /// closed with `DISCOVERY_FETCH_FAILED`.
    pub allow_unreachable_revocation: bool,
    /// Accept expired skill signatures (degraded) instead of failing with
    /// `SIGNATURE_EXPIRED`. Ignored for schema signatures.
    pub allow_expired: bool,
    /// Accept legacy `schemapin_version: "1.3"` skill signatures (see
    /// [`crate::skill::VerifyOptions::allow_legacy_signatures`]). Ignored for
    /// schema signatures.
    pub allow_legacy_signatures: bool,
}

/// Verify a schema using a sync [`SchemaResolver`].
///
/// Resolves discovery and revocation documents from the resolver, then
/// delegates to [`verify_schema_offline`]. Revocation is fail-closed: a
/// declared `revocation_endpoint` that cannot be fetched fails with
/// `DISCOVERY_FETCH_FAILED` (see [`verify_schema_with_resolver_opts`]).
pub fn verify_schema_with_resolver(
    schema: &Value,
    signature_b64: &str,
    domain: &str,
    tool_id: &str,
    resolver: &dyn SchemaResolver,
    pin_store: &mut KeyPinStore,
) -> VerificationResult {
    verify_schema_with_resolver_opts(
        schema,
        signature_b64,
        domain,
        tool_id,
        resolver,
        pin_store,
        ResolverOptions::default(),
    )
}

/// [`verify_schema_with_resolver`] with explicit policy knobs.
pub fn verify_schema_with_resolver_opts(
    schema: &Value,
    signature_b64: &str,
    domain: &str,
    tool_id: &str,
    resolver: &dyn SchemaResolver,
    pin_store: &mut KeyPinStore,
    opts: ResolverOptions,
) -> VerificationResult {
    let domain = match validate_domain(domain) {
        Ok(d) => d,
        Err(e) => return VerificationResult::failure(ErrorCode::DomainInvalid, &e.to_string()),
    };

    let discovery = match resolver.resolve_discovery(&domain) {
        Ok(doc) => doc,
        Err(e) => {
            return VerificationResult::failure(
                ErrorCode::DiscoveryFetchFailed,
                &format!("Failed to resolve discovery document: {}", e),
            )
        }
    };

    let revocation = match resolver.resolve_revocation(&domain, &discovery) {
        Ok(doc) => doc,
        Err(e) => {
            if !opts.allow_unreachable_revocation {
                return VerificationResult::failure(
                    ErrorCode::DiscoveryFetchFailed,
                    &format!("Revocation document unreachable (fail-closed): {}", e),
                );
            }
            None
        }
    };

    verify_schema_offline(
        schema,
        signature_b64,
        &domain,
        tool_id,
        &discovery,
        revocation.as_ref(),
        pin_store,
    )
}

/// Online verification that fetches discovery/revocation documents.
///
/// Uses [`WellKnownResolver`](crate::resolver::WellKnownResolver) to fetch
/// documents from standard `.well-known` HTTPS endpoints.
#[cfg(feature = "fetch")]
pub async fn verify_schema(
    schema: &Value,
    signature_b64: &str,
    domain: &str,
    tool_id: &str,
    pin_store: &mut KeyPinStore,
) -> VerificationResult {
    // Fetch discovery document
    let discovery = match crate::discovery::fetch_well_known(domain).await {
        Ok(doc) => doc,
        Err(e) => {
            return VerificationResult::failure(
                ErrorCode::DiscoveryFetchFailed,
                &format!("Failed to fetch discovery document: {}", e),
            )
        }
    };

    // Fetch revocation document
    let revocation = if let Some(ref endpoint) = discovery.revocation_endpoint {
        // The endpoint comes from the discovery document: only fetch it when
        // it is on the discovery domain (or a subdomain).
        if let Err(e) = crate::domain::validate_revocation_endpoint(endpoint, domain) {
            return VerificationResult::failure(ErrorCode::DiscoveryInvalid, &e.to_string());
        }
        match crate::revocation::fetch_revocation_document(endpoint).await {
            Ok(doc) => Some(doc),
            Err(_) => {
                // Fail closed: if revocation endpoint is unreachable, reject
                return VerificationResult::failure(
                    ErrorCode::DiscoveryFetchFailed,
                    "Revocation endpoint unreachable (fail-closed)",
                );
            }
        }
    } else {
        None
    };

    verify_schema_offline(
        schema,
        signature_b64,
        domain,
        tool_id,
        &discovery,
        revocation.as_ref(),
        pin_store,
    )
}

/// Maximum A2A delegation depth allowed by this verifier (v1.4).
///
/// Mirrors the AgentPin `max_delegation_depth` cap (AgentPin spec §4.3).
/// Bumping this on the SchemaPin side without a matching bump on AgentPin
/// would let SchemaPin accept chains AgentPin would reject — keep in lockstep.
pub const A2A_MAX_DELEGATION_DEPTH: u8 = 3;

/// Verify a schema in the context of an A2A interaction (v1.4).
///
/// Wraps [`verify_schema_offline_with_canonicalization`] with an A2A scope
/// check:
///
/// 1. Reject when `context.delegation_depth > A2A_MAX_DELEGATION_DEPTH`.
///    Surfaces as `A2A_SCOPE_VIOLATION`.
/// 2. Reject when `context.trusted_domains` does not allow `domain`. `None`
///    is unrestricted; `Some(list)` allows only matching entries, so an
///    empty list rejects every provider (see [`crate::types::a2a`]).
///    Surfaces as `A2A_SCOPE_VIOLATION`.
/// 3. Run the standard 7-step verification and return its result unchanged.
///
/// Both scope checks run before verification, so a provider outside the
/// caller's scope is never pinned. A2A context does not modify the
/// cryptographic outcome, only the policy outcome. Callers wanting to record
/// the A2A context in audit logs should pair this result with the
/// [`A2aVerificationContext`] they passed in.
#[allow(clippy::too_many_arguments)]
pub fn verify_schema_for_a2a(
    schema: &Value,
    signature_b64: &str,
    domain: &str,
    tool_id: &str,
    discovery: &WellKnownResponse,
    revocation: Option<&RevocationDocument>,
    pin_store: &mut KeyPinStore,
    context: &crate::types::a2a::A2aVerificationContext,
    canonicalization: Option<&str>,
) -> VerificationResult {
    // Pre-check: enforce delegation-depth cap before any crypto / I/O work.
    if context.delegation_depth > A2A_MAX_DELEGATION_DEPTH {
        return VerificationResult::failure(
            ErrorCode::A2aScopeViolation,
            &format!(
                "A2A delegation_depth {} exceeds cap of {}",
                context.delegation_depth, A2A_MAX_DELEGATION_DEPTH
            ),
        );
    }

    // Scope check: does the caller's trusted_domains list permit this
    // provider? `None` is unrestricted; `Some(vec![])` (for example the
    // intersection of two disjoint allow-lists) allows nothing.
    if !crate::types::a2a::allows(context.trusted_domains.as_deref(), domain) {
        return VerificationResult::failure(
            ErrorCode::A2aScopeViolation,
            &format!(
                "Provider domain '{}' not in caller's A2A trusted_domains scope",
                domain
            ),
        );
    }

    // Standard offline verification. It runs only after both scope checks so
    // that an out-of-scope provider is never pinned.
    verify_schema_offline_with_canonicalization(
        schema,
        signature_b64,
        domain,
        tool_id,
        discovery,
        revocation,
        pin_store,
        canonicalization,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonicalize::canonicalize_and_hash;
    use crate::crypto::{generate_key_pair, sign_data};
    use crate::discovery::build_well_known_response;
    use crate::pinning::KeyPinStore;
    use crate::resolver::TrustBundleResolver;
    use crate::revocation::{add_revoked_key, build_revocation_document};
    use crate::types::bundle::{BundledDiscovery, SchemaPinTrustBundle};
    use crate::types::revocation::RevocationReason;
    use serde_json::json;

    struct TestFixture {
        schema: Value,
        signature: String,
        discovery: WellKnownResponse,
        pin_store: KeyPinStore,
    }

    fn setup() -> TestFixture {
        let kp = generate_key_pair().unwrap();
        let schema = json!({
            "name": "calculate_sum",
            "description": "Calculates the sum of two numbers",
            "parameters": { "a": "integer", "b": "integer" }
        });
        let hash = canonicalize_and_hash(&schema).unwrap();
        let signature = sign_data(&kp.private_key_pem, &hash).unwrap();
        let discovery =
            build_well_known_response(&kp.public_key_pem, Some("Test Developer"), vec![], "1.2");

        TestFixture {
            schema,
            signature,
            discovery,
            pin_store: KeyPinStore::new(),
        }
    }

    #[test]
    fn test_happy_path_verification() {
        let mut f = setup();
        let result = verify_schema_offline(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
        );
        assert!(result.valid, "Expected valid, got: {:?}", result);
        assert_eq!(result.domain, Some("example.com".to_string()));
        assert_eq!(result.developer_name, Some("Test Developer".to_string()));
    }

    #[test]
    fn test_invalid_signature() {
        let mut f = setup();
        let result = verify_schema_offline(
            &f.schema,
            "bm90LWEtdmFsaWQtc2lnbmF0dXJl",
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
        );
        assert!(!result.valid);
        assert_eq!(result.error_code, Some(ErrorCode::SignatureInvalid));
    }

    #[test]
    fn test_tampered_schema() {
        let mut f = setup();
        let tampered = json!({
            "name": "calculate_sum",
            "description": "TAMPERED description",
            "parameters": { "a": "integer", "b": "integer" }
        });
        let result = verify_schema_offline(
            &tampered,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
        );
        assert!(!result.valid);
        assert_eq!(result.error_code, Some(ErrorCode::SignatureInvalid));
    }

    #[test]
    fn test_revoked_key() {
        let mut f = setup();
        let fingerprint = crypto::calculate_key_id(&f.discovery.public_key_pem).unwrap();
        f.discovery.revoked_keys = vec![fingerprint];

        let result = verify_schema_offline(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
        );
        assert!(!result.valid);
        assert_eq!(result.error_code, Some(ErrorCode::KeyRevoked));
    }

    #[test]
    fn test_revoked_key_in_doc() {
        let mut f = setup();
        let fingerprint = crypto::calculate_key_id(&f.discovery.public_key_pem).unwrap();
        let mut rev_doc = build_revocation_document("example.com");
        add_revoked_key(&mut rev_doc, &fingerprint, RevocationReason::KeyCompromise);

        let result = verify_schema_offline(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            Some(&rev_doc),
            &mut f.pin_store,
        );
        assert!(!result.valid);
        assert_eq!(result.error_code, Some(ErrorCode::KeyRevoked));
    }

    #[test]
    fn test_key_pin_change_rejected() {
        let mut f = setup();
        // First verification pins the key
        let result1 = verify_schema_offline(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
        );
        assert!(result1.valid);

        // Now change the key
        let kp2 = generate_key_pair().unwrap();
        let hash = canonicalize_and_hash(&f.schema).unwrap();
        let sig2 = sign_data(&kp2.private_key_pem, &hash).unwrap();
        let disc2 = build_well_known_response(
            &kp2.public_key_pem,
            Some("Different Developer"),
            vec![],
            "1.2",
        );

        let result2 = verify_schema_offline(
            &f.schema,
            &sig2,
            "example.com",
            "calculate_sum",
            &disc2,
            None,
            &mut f.pin_store,
        );
        assert!(!result2.valid);
        assert_eq!(result2.error_code, Some(ErrorCode::KeyPinMismatch));
    }

    #[test]
    fn test_first_use_pinning_status() {
        let mut f = setup();
        let result = verify_schema_offline(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
        );
        assert!(result.valid);
        let pin = result.key_pinning.unwrap();
        assert_eq!(pin.status, "first_use");
        assert!(pin.first_seen.is_some());
    }

    #[test]
    fn test_matched_pinning_status() {
        let mut f = setup();
        // First verification
        verify_schema_offline(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
        );
        // Second verification
        let result = verify_schema_offline(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
        );
        assert!(result.valid);
        let pin = result.key_pinning.unwrap();
        assert_eq!(pin.status, "pinned");
    }

    #[test]
    fn test_verify_with_trust_bundle_resolver() {
        let f = setup();
        let bundle = SchemaPinTrustBundle {
            schemapin_bundle_version: "1.2".to_string(),
            created_at: "2026-02-10T00:00:00Z".to_string(),
            documents: vec![BundledDiscovery {
                domain: "example.com".to_string(),
                well_known: f.discovery.clone(),
            }],
            revocations: vec![],
            ..Default::default()
        };
        let resolver = TrustBundleResolver::new(&bundle);
        let mut pin_store = KeyPinStore::new();

        let result = verify_schema_with_resolver(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &resolver,
            &mut pin_store,
        );
        assert!(result.valid, "Expected valid, got: {:?}", result);
        assert_eq!(result.domain, Some("example.com".to_string()));
    }

    #[test]
    fn test_verify_with_resolver_missing_domain() {
        let f = setup();
        let bundle = SchemaPinTrustBundle::new("2026-02-10T00:00:00Z");
        let resolver = TrustBundleResolver::new(&bundle);
        let mut pin_store = KeyPinStore::new();

        let result = verify_schema_with_resolver(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &resolver,
            &mut pin_store,
        );
        assert!(!result.valid);
        assert_eq!(result.error_code, Some(ErrorCode::DiscoveryFetchFailed));
    }

    #[test]
    fn test_invalid_discovery_document() {
        let mut f = setup();
        f.discovery.public_key_pem = "".to_string();

        let result = verify_schema_offline(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
        );
        assert!(!result.valid);
        assert_eq!(result.error_code, Some(ErrorCode::DiscoveryInvalid));
    }

    // ─────────────────────────────────────────────────────────────────────
    // v1.4 alpha.3: canonicalization algorithm identifier
    // ─────────────────────────────────────────────────────────────────────

    #[test]
    fn test_v14_canonicalization_absent_accepted() {
        let mut f = setup();
        let result = verify_schema_offline_with_canonicalization(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            None,
        );
        assert!(result.valid);
    }

    #[test]
    fn test_v14_canonicalization_v1_accepted() {
        let mut f = setup();
        let result = verify_schema_offline_with_canonicalization(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            Some(crate::canonicalize::CANONICALIZATION_V1),
        );
        assert!(result.valid);
    }

    #[test]
    fn test_v14_canonicalization_unknown_rejected() {
        let mut f = setup();
        let result = verify_schema_offline_with_canonicalization(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            Some("schemapin-v999"),
        );
        assert!(!result.valid);
        assert_eq!(
            result.error_code,
            Some(ErrorCode::CanonicalizationUnsupported)
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // v1.4 alpha.3: A2A verification context
    // ─────────────────────────────────────────────────────────────────────

    /// An empty `trusted` slice builds an unrestricted context (`None`).
    fn a2a_ctx(trusted: &[&str], depth: u8) -> crate::types::a2a::A2aVerificationContext {
        crate::types::a2a::A2aVerificationContext {
            caller_agent_id: "urn:agentpin:caller.com:test".to_string(),
            delegation_depth: depth,
            originating_domain: "caller.com".to_string(),
            trusted_domains: if trusted.is_empty() {
                None
            } else {
                Some(trusted.iter().map(|s| s.to_string()).collect())
            },
        }
    }

    #[test]
    fn test_a2a_disjoint_intersection_rejects_every_provider() {
        let mut f = setup();
        let caller = vec!["a.com".to_string()];
        let provider = vec!["example.com".to_string()];
        let mut ctx = a2a_ctx(&[], 0);
        ctx.trusted_domains = crate::types::a2a::intersect(Some(&caller), Some(&provider));
        assert_eq!(ctx.trusted_domains, Some(Vec::new()));
        let result = verify_schema_for_a2a(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            &ctx,
            None,
        );
        assert!(!result.valid);
        assert_eq!(result.error_code, Some(ErrorCode::A2aScopeViolation));
    }

    #[test]
    fn test_a2a_unrestricted_caller_allows_any_provider() {
        let mut f = setup();
        let result = verify_schema_for_a2a(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            &a2a_ctx(&[], 0),
            None,
        );
        assert!(result.valid, "Expected valid, got: {:?}", result);
    }

    #[test]
    fn test_a2a_caller_allow_list_includes_provider() {
        let mut f = setup();
        let result = verify_schema_for_a2a(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            &a2a_ctx(&["example.com", "other.com"], 1),
            None,
        );
        assert!(result.valid);
    }

    #[test]
    fn test_a2a_provider_outside_caller_scope_rejected() {
        let mut f = setup();
        let result = verify_schema_for_a2a(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            &a2a_ctx(&["other.com"], 0),
            None,
        );
        assert!(!result.valid);
        assert_eq!(result.error_code, Some(ErrorCode::A2aScopeViolation));
        // The scope check runs before pinning: nothing was recorded.
        assert!(f
            .pin_store
            .get_tool("calculate_sum", "example.com")
            .is_none());
    }

    #[test]
    fn test_a2a_delegation_depth_cap_enforced() {
        let mut f = setup();
        let result = verify_schema_for_a2a(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            &a2a_ctx(&[], 4),
            None,
        );
        assert!(!result.valid);
        assert_eq!(result.error_code, Some(ErrorCode::A2aScopeViolation));
    }

    #[test]
    fn test_a2a_underlying_signature_failure_passes_through() {
        let mut f = setup();
        let result = verify_schema_for_a2a(
            &f.schema,
            "bm90LWEtdmFsaWQtc2lnbmF0dXJl",
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            &a2a_ctx(&[], 0),
            None,
        );
        assert!(!result.valid);
        // Underlying failure surfaces, not A2aScopeViolation.
        assert_eq!(result.error_code, Some(ErrorCode::SignatureInvalid));
    }

    #[test]
    fn test_a2a_canonicalization_unknown_rejected_through_a2a() {
        let mut f = setup();
        let result = verify_schema_for_a2a(
            &f.schema,
            &f.signature,
            "example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            &a2a_ctx(&[], 0),
            Some("schemapin-v999"),
        );
        assert!(!result.valid);
        assert_eq!(
            result.error_code,
            Some(ErrorCode::CanonicalizationUnsupported)
        );
    }

    #[test]
    fn test_a2a_wildcard_provider_in_caller_trusted_list() {
        let mut f = setup();
        let result = verify_schema_for_a2a(
            &f.schema,
            &f.signature,
            "api.example.com",
            "calculate_sum",
            &f.discovery,
            None,
            &mut f.pin_store,
            &a2a_ctx(&["*.example.com"], 0),
            None,
        );
        // `allows` applies the `*.` wildcard rule directly.
        assert!(result.valid, "got: {:?}", result);
    }
}
