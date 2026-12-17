package verification

// A2A verification context for SchemaPin (v1.4 alpha.3).
//
// Mirrors the Rust schemapin::types::a2a module and the AgentPin v0.3
// AllowedDomains semantics (AgentPin technical specification §4.11).
//
// When a SchemaPin verification crosses an A2A (Agent-to-Agent) trust
// boundary, the verifier needs to scope the result to the intersection of
// caller-trusted domains and the tool provider's domain. A2AVerificationContext
// carries that scoping data; pair it with VerifySchemaForA2A.
//
// AllowedDomains convention
//
// The allow-list is a tri-state, mirroring AgentPin v0.4 (§4.11):
//
//   - A nil slice (field absent on the wire) means UNRESTRICTED: all
//     domains trusted.
//   - A non-nil slice means RESTRICTED to the listed entries, so a non-nil
//     empty slice ([]string{}) allows NOTHING.
//
// Keeping the two apart is what makes A2AIntersect safe: two disjoint
// allow-lists intersect to a non-nil empty slice, which denies every
// domain. Code that builds a list with append on a nil slice and adds no
// entries produces nil (unrestricted); start from []string{} when the list
// is meant to be a restriction.
//
// SchemaPin re-implements these helpers locally rather than depending on
// the agentpin Go module — keeping SchemaPin self-contained and avoiding a
// circular trust-stack dependency. Callers who *do* depend on both modules
// can pass the wire form of agentpin's intersection (nil or a list)
// directly into TrustedDomains.

// A2AMaxDelegationDepth is the maximum A2A delegation depth allowed by
// this verifier (v1.4 alpha.3).
//
// Mirrors the AgentPin max_delegation_depth cap (AgentPin spec §4.3).
// Bumping this on the SchemaPin side without a matching bump on AgentPin
// would let SchemaPin accept chains AgentPin would reject — keep in lockstep.
const A2AMaxDelegationDepth uint8 = 3

// A2AVerificationContext scopes a schema verification to an A2A interaction.
//
// Pair with VerifySchemaForA2A to run the standard 7-step verification flow
// with the additional A2A scope check.
type A2AVerificationContext struct {
	// CallerAgentID is the caller's agent identity (URN-style, matching
	// AgentPin). Informational only — SchemaPin does not validate the URN
	// shape.
	CallerAgentID string

	// DelegationDepth is the depth in the A2A delegation chain. 0 = direct
	// caller. Verifiers SHOULD reject DelegationDepth > A2AMaxDelegationDepth.
	DelegationDepth uint8

	// OriginatingDomain is the originating domain of the A2A request.
	// Informational; the scope check uses TrustedDomains vs. provider domain.
	OriginatingDomain string

	// TrustedDomains is the caller-trusted domain allow-list. nil means
	// UNRESTRICTED (all domains trusted); a non-nil slice restricts to its
	// entries, so a non-nil empty slice allows nothing.
	TrustedDomains []string
}

// NewUnrestrictedA2AContext constructs a context that places no restriction
// on which provider domains may be verified through.
func NewUnrestrictedA2AContext(callerAgentID string) *A2AVerificationContext {
	return &A2AVerificationContext{
		CallerAgentID:   callerAgentID,
		DelegationDepth: 0,
	}
}

// AllowedDomains helpers
//
// Spec source of truth: AgentPin technical specification §4.11. This file
// re-implements the helpers locally rather than linking the agentpin Go
// module. Update both projects in lockstep if the convention ever changes.

// A2AIsUnrestricted returns true when list is nil (no restriction). A
// non-nil empty slice is NOT unrestricted: it allows nothing.
func A2AIsUnrestricted(list []string) bool {
	return list == nil
}

// A2AAllows returns true when domain is permitted under list.
//
// A nil list allows everything. A non-nil list allows domain when it
// exactly matches an entry OR matches one of the entry's wildcard
// patterns; a non-nil empty list allows nothing. Pattern matching follows
// AgentPin spec §5.5: a leading "*." matches any subdomain (e.g.
// "*.client.com" matches "api.client.com" but NOT "client.com" itself).
func A2AAllows(list []string, domain string) bool {
	if A2AIsUnrestricted(list) {
		return true
	}
	for _, p := range list {
		if patternMatches(p, domain) {
			return true
		}
	}
	return false
}

// A2AIntersect returns the intersection of two allow-lists.
//
//   - unrestricted ∩ X = X
//   - X ∩ unrestricted = X
//   - Otherwise: every entry of either side that the other side allows
//     (pattern-aware, so "*.a.com" ∩ "api.a.com" = "api.a.com"), entries
//     of lhs first, without duplicates.
//
// Two restricted lists with no overlap intersect to a non-nil empty slice,
// which allows nothing. It is never re-interpreted as unrestricted; nil is
// returned only when both inputs are nil.
func A2AIntersect(lhs, rhs []string) []string {
	if A2AIsUnrestricted(lhs) {
		if A2AIsUnrestricted(rhs) {
			return nil
		}
		return append([]string{}, rhs...)
	}
	if A2AIsUnrestricted(rhs) {
		return append([]string{}, lhs...)
	}
	out := make([]string, 0)
	seen := make(map[string]struct{})
	add := func(entries, other []string) {
		for _, d := range entries {
			if _, dup := seen[d]; !dup && A2AAllows(other, d) {
				seen[d] = struct{}{}
				out = append(out, d)
			}
		}
	}
	add(lhs, rhs)
	add(rhs, lhs)
	return out
}

// patternMatches is a wildcard-aware domain pattern matcher.
//
// "*.example.com" matches "api.example.com" and "a.b.example.com" but NOT
// "example.com" itself. Anything without a leading "*." is a literal
// equality check.
func patternMatches(pattern, domain string) bool {
	if len(pattern) > 2 && pattern[0] == '*' && pattern[1] == '.' {
		suffix := pattern[2:]
		if len(domain) <= len(suffix) {
			return false
		}
		if domain[len(domain)-len(suffix):] != suffix {
			return false
		}
		return domain[len(domain)-len(suffix)-1] == '.'
	}
	return pattern == domain
}
