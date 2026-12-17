// Package domain provides the shared domain-name validator.
//
// Every place that turns a domain string into something security-relevant --
// a .well-known URL, a pin-store key, a local file path, a DNS lookup name --
// MUST pass it through ValidateDomain first. The grammar is the RFC 1123
// hostname grammar, restricted further so the value cannot be confused with a
// URL, a path, an IP literal or an IDN U-label:
//
//   - ASCII only (internationalized names must be given as punycode A-labels)
//   - at least two labels, each 1-63 characters of [a-z0-9-] that neither start
//     nor end with "-"
//   - total length at most 253 characters
//   - the last label is not purely numeric (rejects IPv4 literals)
//   - no scheme, path, port, userinfo or trailing dot
//
// The returned value is lowercased so pin keys and file names are consistent
// regardless of how the caller spelled the domain.
package domain

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// MaxDomainLength is the maximum total length of a domain name.
const MaxDomainLength = 253

// ErrInvalidDomain wraps every validation failure so callers can test for it
// with errors.Is.
var ErrInvalidDomain = errors.New("invalid domain")

var labelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var digitsRe = regexp.MustCompile(`^[0-9]+$`)

// ValidateDomain validates domain and returns its normalized (lowercase) form.
func ValidateDomain(domain string) (string, error) {
	if domain == "" {
		return "", fmt.Errorf("%w: domain must be a non-empty string", ErrInvalidDomain)
	}
	if len(domain) > MaxDomainLength {
		return "", fmt.Errorf("%w: domain exceeds %d characters", ErrInvalidDomain, MaxDomainLength)
	}
	for i := 0; i < len(domain); i++ {
		if domain[i] > 0x7f {
			return "", fmt.Errorf("%w: domain must be ASCII; encode internationalized names as punycode", ErrInvalidDomain)
		}
	}
	normalized := strings.ToLower(domain)
	labels := strings.Split(normalized, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: domain %q must contain at least two labels", ErrInvalidDomain, domain)
	}
	for _, label := range labels {
		if !labelRe.MatchString(label) {
			return "", fmt.Errorf("%w: domain %q has an invalid label %q", ErrInvalidDomain, domain, label)
		}
	}
	if digitsRe.MatchString(labels[len(labels)-1]) {
		return "", fmt.Errorf("%w: domain %q looks like an IP literal", ErrInvalidDomain, domain)
	}
	return normalized, nil
}

// IsValidDomain reports whether ValidateDomain would accept domain.
func IsValidDomain(domain string) bool {
	_, err := ValidateDomain(domain)
	return err == nil
}

var endpointAuthorityRe = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)

// ValidateRevocationEndpoint checks that a discovery document's
// revocation_endpoint may be fetched on behalf of domain. The endpoint must
//
//   - start with exactly "https://"
//   - contain no ASCII control characters, spaces or backslashes
//   - have an authority (the text up to the first "/", "?" or "#") of the
//     form host or host:port with no userinfo
//   - name a host that passes ValidateDomain and is domain itself or a
//     subdomain of it
//
// Callers MUST NOT fetch an endpoint that fails this check: an unconstrained
// endpoint lets a discovery document steer the verifier at arbitrary hosts.
func ValidateRevocationEndpoint(endpoint, domain string) error {
	normalizedDomain, err := ValidateDomain(domain)
	if err != nil {
		return err
	}
	const scheme = "https://"
	if !strings.HasPrefix(endpoint, scheme) {
		return fmt.Errorf("%w: revocation_endpoint must be an https:// URL", ErrInvalidDomain)
	}
	for i := 0; i < len(endpoint); i++ {
		c := endpoint[i]
		if c <= 0x20 || c == 0x7f || c == '\\' {
			return fmt.Errorf("%w: revocation_endpoint contains a control character, space or backslash", ErrInvalidDomain)
		}
	}
	authority := endpoint[len(scheme):]
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	if !endpointAuthorityRe.MatchString(authority) {
		return fmt.Errorf("%w: revocation_endpoint has an invalid authority %q", ErrInvalidDomain, authority)
	}
	host := authority
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	host, err = ValidateDomain(host)
	if err != nil {
		return fmt.Errorf("revocation_endpoint host: %w", err)
	}
	if host != normalizedDomain && !strings.HasSuffix(host, "."+normalizedDomain) {
		return fmt.Errorf("%w: revocation_endpoint host %q is not %q or a subdomain of it", ErrInvalidDomain, host, normalizedDomain)
	}
	return nil
}
