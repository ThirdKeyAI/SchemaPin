# A2A Verification Context

> **Status:** stable since v2.0.0 — implemented in **Rust, Python, JavaScript, and Go**. Mirrors the AgentPin v0.4 `AllowedDomains` convention so the two trust stacks compose.

When agents collaborate over A2A (Agent-to-Agent), a tool schema verified by one agent crosses a trust boundary into another. The standard offline verification answers *"is this schema authentically signed by its provider?"* — but in an A2A flow you also need to answer *"is this provider's domain one the calling agent is allowed to trust?"*

`verify_schema_for_a2a` runs two A2A-aware checks and then the standard verification:

1. **Delegation-depth cap** — reject when `delegation_depth` exceeds `A2A_MAX_DELEGATION_DEPTH` (3), matching AgentPin's `max_delegation_depth`.
2. **Scope check** — reject when the tool provider's domain is not allowed by the caller's trusted-domains allow-list.

Both checks run before the standard verification, so a key is never pinned for a provider outside the caller's scope. The cryptographic outcome is unchanged — A2A context only adds a *policy* gate. A failure surfaces as the `A2A_SCOPE_VIOLATION` error code.

---

## AllowedDomains convention

The `trusted_domains` allow-list is a tri-state, following AgentPin v0.4's `AllowedDomains` semantics:

- **Absent means *unrestricted*** (all domains trusted): `None` in Rust and Python, `null` / omitted in JavaScript, a `nil` slice in Go.
- **A list means *restricted to its entries***, so **an empty list allows nothing**. Earlier alphas treated an empty list as unrestricted; pass the absent value instead.
- A list allows a domain when it matches an entry literally, or via a leading `*.` wildcard (`*.client.com` matches `api.client.com` but not `client.com` itself).
- Intersection: `unrestricted ∩ X = X`; otherwise every entry of either list that the other allows (`*.a.com ∩ api.a.com = api.a.com`). Two disjoint lists intersect to an empty list, which denies every provider — it is never re-interpreted as unrestricted.

In Go, take care that a list built by `append` onto a `nil` slice with no entries stays `nil` (unrestricted); start from `[]string{}` when the list is meant to restrict.

SchemaPin re-implements these helpers (`is_unrestricted` / `allows` / `intersect`) locally rather than depending on the AgentPin package, keeping the tool-integrity library self-contained. The wire shapes are identical (absent field or an array), so callers who *do* link AgentPin can pass the wire form of `agentpin.AllowedDomains.intersect(...)` into `trusted_domains`.

See [Technical specification §20](https://github.com/ThirdKeyAI/SchemaPin/blob/main/TECHNICAL_SPECIFICATION.md) for the normative definition.

---

## `A2aVerificationContext`

| Field | Meaning |
|-------|---------|
| `caller_agent_id` | Caller's agent identity (URN-style, matching AgentPin). Informational. |
| `delegation_depth` | Depth in the A2A delegation chain; `0` = direct caller. Rejected above 3. |
| `originating_domain` | Originating domain of the A2A request. Informational. |
| `trusted_domains` | Caller-trusted domains. **Absent = unrestricted; a list restricts to its entries; an empty list allows nothing.** |

(Field names are camel/Pascal-cased per language — e.g. `delegationDepth` in JS, `DelegationDepth` in Go.)

---

## Usage

### Rust

```rust
use schemapin::A2aVerificationContext;
use schemapin::verification::verify_schema_for_a2a;
use schemapin::pinning::KeyPinStore;

let context = A2aVerificationContext {
    caller_agent_id: "urn:agent:coordinator".to_string(),
    delegation_depth: 1,
    originating_domain: "coordinator.example".to_string(),
    trusted_domains: Some(vec!["*.thirdkey.ai".to_string()]),
};

let result = verify_schema_for_a2a(
    &schema,
    &signature_b64,
    "api.thirdkey.ai",   // tool provider domain
    "calculate_sum",     // tool_id
    &discovery,
    None,                // revocation
    &mut KeyPinStore::new(),
    &context,
    None,                // canonicalization (default schemapin-v1)
);
assert!(result.valid);
```

Use `A2aVerificationContext::unrestricted("urn:agent:...")` to verify with no domain restriction.

### Python

```python
from schemapin.a2a import A2aVerificationContext
from schemapin.verification import verify_schema_for_a2a, KeyPinStore

context = A2aVerificationContext(
    caller_agent_id="urn:agent:coordinator",
    delegation_depth=1,
    originating_domain="coordinator.example",
    trusted_domains=["*.thirdkey.ai"],
)

result = verify_schema_for_a2a(
    schema, signature_b64, "api.thirdkey.ai", "calculate_sum",
    discovery, None, KeyPinStore(), context,
)
assert result.valid
```

### JavaScript

```javascript
import { A2aVerificationContext } from "schemapin";
import { verifySchemaForA2a, KeyPinStore } from "schemapin";

const context = new A2aVerificationContext({
  callerAgentId: "urn:agent:coordinator",
  delegationDepth: 1,
  originatingDomain: "coordinator.example",
  trustedDomains: ["*.thirdkey.ai"],
});

const result = verifySchemaForA2a(
  schema, signatureB64, "api.thirdkey.ai", "calculate_sum",
  discovery, null, new KeyPinStore(), context,
);
```

### Go

```go
ctx := &verification.A2AVerificationContext{
    CallerAgentID:     "urn:agent:coordinator",
    DelegationDepth:   1,
    OriginatingDomain: "coordinator.example",
    TrustedDomains:    []string{"*.thirdkey.ai"},
}

result := verification.VerifySchemaForA2A(
    schema, signatureB64, "api.thirdkey.ai", "calculate_sum",
    discovery, nil, pinStore, ctx,
)
```

---

## Failure modes

| Condition | Result |
|-----------|--------|
| `delegation_depth > 3` | `A2A_SCOPE_VIOLATION` (checked before any crypto) |
| Provider domain not allowed by a present `trusted_domains` (always the case for an empty list) | `A2A_SCOPE_VIOLATION` (checked before any crypto or pinning) |
| Standard verification fails (bad signature, revoked key, pin mismatch, …) | the underlying error, unchanged |

A2A context never makes a cryptographically invalid schema pass — it can only add a restriction.

---

## Related

- [Trust Bundle Distribution](trust-bundle-distribution.md) — sign and exchange trust bundles between agents over A2A.
