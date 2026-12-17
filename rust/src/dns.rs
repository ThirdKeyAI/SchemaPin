//! DNS TXT cross-verification (v1.4).
//!
//! A tool provider MAY publish a TXT record at `_schemapin.{domain}` containing
//! the public-key fingerprint advertised in `.well-known/schemapin.json`. When
//! present, clients use it as a *second-channel* verification: the DNS
//! credential chain is independent of the HTTPS hosting credential chain, so
//! compromising one doesn't compromise the other.
//!
//! ## TXT record format
//!
//! ```text
//! _schemapin.example.com. IN TXT "v=schemapin1; kid=acme-2026-01; fp=sha256:a1b2c3..."
//! ```
//!
//! Fields:
//! - `v` — version tag (`schemapin1`); required
//! - `fp` — key fingerprint (`sha256:<hex>`); required, lowercase hex
//! - `kid` — optional key id, used for disambiguating multi-key endpoints
//!
//! ## Verification semantics
//!
//! - **Absent record** → no effect (DNS TXT is optional)
//! - **Present and matching** → confidence boost (recorded in result warnings is *not* used; absence of mismatch is the signal)
//! - **Present and mismatching** → hard failure with [`crate::error::ErrorCode::DomainMismatch`]
//!
//! Use [`parse_txt_record`] to parse a raw TXT string and [`verify_dns_match`]
//! to cross-check it against a discovery document. With the `dns` feature
//! enabled, [`fetch_dns_txt`] performs the actual DNS lookup.

use crate::crypto;
use crate::error::{Error, ErrorCode};
use crate::types::discovery::WellKnownResponse;

/// Parsed `_schemapin.{domain}` TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsTxtRecord {
    pub version: String,
    pub kid: Option<String>,
    /// Lowercase fingerprint string, including the `sha256:` prefix.
    pub fingerprint: String,
}

/// Parse a raw TXT record value (e.g. `"v=schemapin1; kid=acme-2026-01; fp=sha256:..."`).
///
/// Whitespace around `;` and `=` is tolerated. Field order is not significant.
/// Returns an error if the record is missing the required `v` or `fp` fields,
/// or if the version isn't `schemapin1`.
pub fn parse_txt_record(value: &str) -> Result<DnsTxtRecord, Error> {
    let mut version: Option<String> = None;
    let mut kid: Option<String> = None;
    let mut fp: Option<String> = None;

    for raw_part in value.split(';') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').ok_or_else(|| Error::Verification {
            code: ErrorCode::DiscoveryInvalid,
            message: format!("DNS TXT field missing '=': {}", part),
        })?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        match k.as_str() {
            "v" => version = Some(v.to_string()),
            "kid" => kid = Some(v.to_string()),
            "fp" => fp = Some(v.to_ascii_lowercase()),
            // Forward-compat: ignore unknown fields rather than reject.
            _ => {}
        }
    }

    let version = version.ok_or_else(|| Error::Verification {
        code: ErrorCode::DiscoveryInvalid,
        message: "DNS TXT record missing required 'v' field".to_string(),
    })?;
    if version != "schemapin1" {
        return Err(Error::Verification {
            code: ErrorCode::DiscoveryInvalid,
            message: format!("DNS TXT unsupported version: {}", version),
        });
    }
    let fingerprint = fp.ok_or_else(|| Error::Verification {
        code: ErrorCode::DiscoveryInvalid,
        message: "DNS TXT record missing required 'fp' field".to_string(),
    })?;
    if !fingerprint.starts_with("sha256:") {
        return Err(Error::Verification {
            code: ErrorCode::DiscoveryInvalid,
            message: format!("DNS TXT 'fp' must be sha256:<hex>: {}", fingerprint),
        });
    }

    Ok(DnsTxtRecord {
        version,
        kid,
        fingerprint,
    })
}

/// Cross-check the DNS TXT record's fingerprint against the discovery document.
///
/// Returns `Ok(())` when the fingerprint matches the SHA-256 fingerprint of
/// the public key in `discovery.public_key_pem`. Returns
/// [`ErrorCode::DomainMismatch`] otherwise.
pub fn verify_dns_match(discovery: &WellKnownResponse, txt: &DnsTxtRecord) -> Result<(), Error> {
    let computed = crypto::calculate_key_id(&discovery.public_key_pem)?.to_ascii_lowercase();
    if computed == txt.fingerprint {
        Ok(())
    } else {
        Err(Error::Verification {
            code: ErrorCode::DomainMismatch,
            message: format!(
                "DNS TXT fingerprint mismatch: discovery={}, dns={}",
                computed, txt.fingerprint
            ),
        })
    }
}

/// Construct the DNS lookup name for a given tool domain.
pub fn txt_record_name(domain: &str) -> String {
    format!("_schemapin.{}", domain.trim_end_matches('.'))
}

/// Fetch and parse the `_schemapin.{domain}` TXT record. Behind the `dns` feature.
///
/// Returns:
/// - `Ok(Some(record))` — record present and parseable
/// - `Ok(None)` — no `_schemapin` TXT record exists for the domain
/// - `Err(_)` — DNS resolution error or the record exists but is malformed
///
/// Multiple TXT chunks are joined per RFC 1464 (concatenation in emit
/// order). When several TXT records exist at the same name, the first one
/// that [`parse_txt_record`] accepts wins.
///
/// `Ok(None)` means the cross-check **did not run**, not that it passed: an
/// attacker who can suppress or strip the TXT answer gets the same result.
/// Callers that require DNS anchoring MUST treat `Ok(None)` as a
/// verification failure. Nothing in this crate calls `fetch_dns_txt`
/// implicitly.
#[cfg(feature = "dns")]
pub async fn fetch_dns_txt(domain: &str) -> Result<Option<DnsTxtRecord>, Error> {
    use hickory_resolver::proto::rr::RData;
    use hickory_resolver::Resolver;

    let init_err = |e: hickory_resolver::net::NetError| Error::Verification {
        code: ErrorCode::DiscoveryFetchFailed,
        message: format!("DNS resolver init failed: {}", e),
    };

    let name = txt_record_name(domain);
    let resolver = Resolver::builder_tokio()
        .map_err(init_err)?
        .build()
        .map_err(init_err)?;
    let lookup = match resolver.txt_lookup(&name).await {
        Ok(l) => l,
        Err(e) => {
            if e.is_no_records_found() {
                return Ok(None);
            }
            return Err(Error::Verification {
                code: ErrorCode::DiscoveryFetchFailed,
                message: format!("DNS TXT lookup failed for {}: {}", name, e),
            });
        }
    };

    let mut values: Vec<String> = Vec::new();
    for record in lookup.answers() {
        let RData::TXT(txt) = &record.data else {
            continue;
        };
        // hickory yields TxtData as Box<[Box<[u8]>]>; concatenate chunks per RFC 1464.
        let joined: String = txt
            .txt_data
            .iter()
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect::<Vec<_>>()
            .join("");
        values.push(joined);
    }
    select_txt_record(&values)
}

/// Return the first record that [`parse_txt_record`] accepts.
///
/// Every record is offered to the parser, so the selection accepts exactly
/// what the parser accepts (`v = schemapin1`, `V=schemapin1`, ...). When no
/// record parses, the parse error of the first record that mentions
/// `schemapin` is returned (a malformed SchemaPin record is an error, not an
/// absent one); unrelated TXT records are ignored.
#[cfg(any(feature = "dns", test))]
fn select_txt_record(values: &[String]) -> Result<Option<DnsTxtRecord>, Error> {
    let mut first_err: Option<Error> = None;
    for value in values {
        match parse_txt_record(value) {
            Ok(record) => return Ok(Some(record)),
            Err(e) => {
                if first_err.is_none() && value.to_lowercase().contains("schemapin") {
                    first_err = Some(e);
                }
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_key_pair;
    use crate::discovery::build_well_known_response;

    #[test]
    fn test_select_accepts_everything_the_parser_accepts() {
        let other = "google-site-verification=abc".to_string();
        for form in [
            "v = schemapin1; fp = sha256:abc",
            "V=schemapin1; FP=sha256:abc",
            "fp=sha256:abc;v=schemapin1",
        ] {
            assert!(parse_txt_record(form).is_ok(), "parser rejects {form}");
            let selected = select_txt_record(&[other.clone(), form.to_string()]).unwrap();
            assert_eq!(selected.unwrap().fingerprint, "sha256:abc", "{form}");
        }
        // Unrelated records only: absent.
        assert!(select_txt_record(std::slice::from_ref(&other))
            .unwrap()
            .is_none());
        assert!(select_txt_record(&[]).unwrap().is_none());
        // A malformed SchemaPin record is an error, not an absent record.
        assert!(select_txt_record(&[other, "v=schemapin1; kid=x".to_string()]).is_err());
        // A later valid record wins over an earlier malformed one.
        let selected = select_txt_record(&[
            "v=schemapin9; fp=sha256:abc".to_string(),
            "v=schemapin1; fp=sha256:def".to_string(),
        ])
        .unwrap();
        assert_eq!(selected.unwrap().fingerprint, "sha256:def");
    }

    #[test]
    fn test_parse_full_record() {
        let r = parse_txt_record("v=schemapin1; kid=acme-2026-01; fp=sha256:abcd1234").unwrap();
        assert_eq!(r.version, "schemapin1");
        assert_eq!(r.kid.as_deref(), Some("acme-2026-01"));
        assert_eq!(r.fingerprint, "sha256:abcd1234");
    }

    #[test]
    fn test_parse_minimal_record() {
        let r = parse_txt_record("v=schemapin1;fp=sha256:abc").unwrap();
        assert_eq!(r.version, "schemapin1");
        assert_eq!(r.kid, None);
        assert_eq!(r.fingerprint, "sha256:abc");
    }

    #[test]
    fn test_parse_lowercases_fingerprint() {
        let r = parse_txt_record("v=schemapin1; fp=SHA256:ABCDEF").unwrap();
        assert_eq!(r.fingerprint, "sha256:abcdef");
    }

    #[test]
    fn test_parse_tolerates_whitespace_and_order() {
        let r = parse_txt_record("  fp = sha256:beef ;  v = schemapin1  ").unwrap();
        assert_eq!(r.version, "schemapin1");
        assert_eq!(r.fingerprint, "sha256:beef");
    }

    #[test]
    fn test_parse_ignores_unknown_fields() {
        let r = parse_txt_record("v=schemapin1; fp=sha256:abc; future=ignoreme").unwrap();
        assert_eq!(r.fingerprint, "sha256:abc");
    }

    #[test]
    fn test_parse_missing_v_fails() {
        let e = parse_txt_record("fp=sha256:abc").unwrap_err();
        assert!(matches!(
            e,
            Error::Verification {
                code: ErrorCode::DiscoveryInvalid,
                ..
            }
        ));
    }

    #[test]
    fn test_parse_missing_fp_fails() {
        let e = parse_txt_record("v=schemapin1").unwrap_err();
        assert!(matches!(
            e,
            Error::Verification {
                code: ErrorCode::DiscoveryInvalid,
                ..
            }
        ));
    }

    #[test]
    fn test_parse_unsupported_version_fails() {
        assert!(parse_txt_record("v=schemapin99; fp=sha256:abc").is_err());
    }

    #[test]
    fn test_parse_fp_without_sha256_prefix_fails() {
        assert!(parse_txt_record("v=schemapin1; fp=abc").is_err());
    }

    #[test]
    fn test_parse_field_without_equals_fails() {
        assert!(parse_txt_record("v=schemapin1; broken").is_err());
    }

    #[test]
    fn test_verify_match() {
        let kp = generate_key_pair().unwrap();
        let fp = crypto::calculate_key_id(&kp.public_key_pem).unwrap();
        let discovery = build_well_known_response(&kp.public_key_pem, None, vec![], "1.4");
        let txt = DnsTxtRecord {
            version: "schemapin1".to_string(),
            kid: None,
            fingerprint: fp.to_ascii_lowercase(),
        };
        verify_dns_match(&discovery, &txt).unwrap();
    }

    #[test]
    fn test_verify_mismatch_returns_domain_mismatch() {
        let kp = generate_key_pair().unwrap();
        let discovery = build_well_known_response(&kp.public_key_pem, None, vec![], "1.4");
        let txt = DnsTxtRecord {
            version: "schemapin1".to_string(),
            kid: None,
            fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
        };
        let err = verify_dns_match(&discovery, &txt).unwrap_err();
        match err {
            Error::Verification { code, .. } => assert_eq!(code, ErrorCode::DomainMismatch),
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn test_txt_record_name_strips_trailing_dot() {
        assert_eq!(txt_record_name("example.com"), "_schemapin.example.com");
        assert_eq!(txt_record_name("example.com."), "_schemapin.example.com");
    }
}
