/**
 * @file A2A verification context for SchemaPin (v1.4 alpha.3).
 *
 * Mirrors the Rust `schemapin::types::a2a` module and the AgentPin v0.3
 * `AllowedDomains` semantics (AgentPin technical specification §4.11).
 *
 * When a SchemaPin verification crosses an A2A (Agent-to-Agent) trust
 * boundary, the verifier needs to scope the result to the intersection of
 * *caller-trusted* domains and the *tool provider's* domain.
 * {@link A2aVerificationContext} carries that scoping data; pair it with
 * {@link verifySchemaForA2A}.
 *
 * ## AllowedDomains convention
 *
 * The allow-list is a tri-state, mirroring AgentPin v0.4 (§4.11):
 *
 * - `null` / `undefined` (field absent on the wire) means **unrestricted**:
 *   all domains trusted.
 * - An array means **restricted to the listed entries**, so an empty array
 *   allows **nothing**.
 *
 * Keeping the two apart is what makes {@link a2aIntersect} safe: two
 * disjoint allow-lists intersect to `[]`, which denies every domain.
 *
 * SchemaPin defines these helpers locally rather than depending on the
 * `agentpin` npm package — keeping SchemaPin self-contained and avoiding a
 * circular trust-stack dependency. Callers who *do* install both packages
 * can pass the wire form of `agentpin.AllowedDomains.intersect(...)` (absent
 * or an array) into `trustedDomains` directly.
 */

/**
 * Scope a schema verification to an A2A interaction.
 *
 * Pair with {@link verifySchemaForA2A} (re-exported from `./verification.js`)
 * to run the standard 7-step verification flow with the additional A2A
 * scope check.
 */
export class A2aVerificationContext {
    /**
     * @param {Object} init
     * @param {string} init.callerAgentId - Caller's agent identity (URN-style,
     *   matching AgentPin). Informational only.
     * @param {number} [init.delegationDepth=0] - Depth in the A2A delegation
     *   chain (0 = direct caller). Verifiers SHOULD reject `> 3` to match
     *   AgentPin's `max_delegation_depth` cap.
     * @param {string} [init.originatingDomain=''] - Originating domain of the
     *   A2A request. Informational.
     * @param {string[]|null} [init.trustedDomains=null] - Caller-trusted
     *   domains. `null` / omitted = unrestricted (all domains trusted); an
     *   array restricts to its entries, so `[]` allows nothing.
     */
    constructor({ callerAgentId, delegationDepth = 0, originatingDomain = '', trustedDomains = null }) {
        this.callerAgentId = callerAgentId;
        this.delegationDepth = delegationDepth;
        this.originatingDomain = originatingDomain;
        this.trustedDomains = trustedDomains == null ? null : [...trustedDomains];
    }

    /** Build a context placing no restriction on provider domains. */
    static unrestricted(callerAgentId) {
        return new A2aVerificationContext({ callerAgentId });
    }
}

// ─────────────────────────────────────────────────────────────────────────
// AllowedDomains helpers
// ─────────────────────────────────────────────────────────────────────────
//
// Spec source of truth: AgentPin technical specification §4.11. This module
// re-implements the helpers locally rather than linking the agentpin npm
// package (see module docs above for rationale). Update both projects in
// lockstep if the convention ever changes.

/**
 * `true` when `list` is `null` / `undefined` (no restriction). An empty
 * array is NOT unrestricted: it allows nothing.
 *
 * @param {string[]|null|undefined} list
 * @returns {boolean}
 */
export function a2aIsUnrestricted(list) {
    return list === null || list === undefined;
}

/**
 * `true` when `domain` is permitted under `list`.
 *
 * `null` / `undefined` allows everything. An array allows `domain` when it
 * exactly matches an entry OR matches one of the entry's wildcard patterns;
 * an empty array allows nothing. Pattern matching follows AgentPin spec
 * §5.5: a leading `*.` matches any subdomain (e.g. `*.client.com` matches
 * `api.client.com` but NOT `client.com` itself).
 *
 * @param {string[]|null|undefined} list
 * @param {string} domain
 * @returns {boolean}
 */
export function a2aAllows(list, domain) {
    if (a2aIsUnrestricted(list)) {
        return true;
    }
    if (!Array.isArray(list)) {
        return false;
    }
    return list.some((pattern) => patternMatches(pattern, domain));
}

/**
 * Intersection of two allow-lists.
 *
 * - `unrestricted ∩ X = X`
 * - `X ∩ unrestricted = X`
 * - Otherwise: every entry of either side that the other side allows
 *   (pattern-aware, so `*.a.com ∩ api.a.com = api.a.com`), entries of `lhs`
 *   first, without duplicates.
 *
 * Two restricted lists with no overlap intersect to `[]`, which allows
 * nothing. It is never re-interpreted as unrestricted (`null`).
 *
 * @param {string[]|null|undefined} lhs
 * @param {string[]|null|undefined} rhs
 * @returns {string[]|null} `null` only when both inputs are unrestricted.
 */
export function a2aIntersect(lhs, rhs) {
    if (a2aIsUnrestricted(lhs)) return a2aIsUnrestricted(rhs) ? null : [...rhs];
    if (a2aIsUnrestricted(rhs)) return [...lhs];
    const narrowed = [
        ...lhs.filter((d) => a2aAllows(rhs, d)),
        ...rhs.filter((d) => a2aAllows(lhs, d))
    ];
    return [...new Set(narrowed)];
}

/**
 * Wildcard-aware domain pattern matcher.
 *
 * `*.example.com` matches `api.example.com` and `a.b.example.com` but NOT
 * `example.com` itself. Anything without a leading `*.` is a literal
 * equality check.
 */
function patternMatches(pattern, domain) {
    if (typeof pattern !== 'string' || typeof domain !== 'string') return false;
    if (pattern.startsWith('*.')) {
        const suffix = pattern.slice(2);
        if (domain.length <= suffix.length) return false;
        if (!domain.endsWith(suffix)) return false;
        return domain[domain.length - suffix.length - 1] === '.';
    }
    return pattern === domain;
}
