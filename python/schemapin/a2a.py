"""A2A verification context for SchemaPin (v1.4 alpha.3).

Mirrors the Rust ``schemapin::types::a2a`` module and the AgentPin v0.3
``AllowedDomains`` semantics (AgentPin technical specification §4.11).

When a SchemaPin verification crosses an A2A (Agent-to-Agent) trust boundary,
the verifier needs to scope the result to the intersection of *caller-trusted*
domains and the *tool provider's* domain. ``A2aVerificationContext`` carries
that scoping data; pair it with :func:`schemapin.verification.verify_schema_for_a2a`.

AllowedDomains convention
-------------------------

The allow-list is a tri-state, mirroring AgentPin v0.4 (§4.11):

- ``None`` (field absent on the wire) means *unrestricted*: all domains
  trusted.
- A list means *restricted to the listed entries*, so an empty list allows
  **nothing**.

Keeping the two apart is what makes :func:`intersect` safe: two disjoint
allow-lists intersect to ``[]``, which denies every domain.

SchemaPin defines these helpers locally rather than depending on the
``agentpin`` Python package — keeping SchemaPin self-contained for users
who only consume tool-integrity, and avoiding a circular trust-stack
dependency. Callers who *do* install both packages can pass the wire form
of ``agentpin.AllowedDomains.intersect(...)`` (``None`` or a list) directly
into ``A2aVerificationContext(trusted_domains=...)``.
"""

from dataclasses import dataclass
from typing import Iterable, List, Optional


@dataclass
class A2aVerificationContext:
    """Scope a schema verification to an A2A interaction.

    Pair with :func:`schemapin.verification.verify_schema_for_a2a` to run
    the standard 7-step verification flow with the additional A2A scope
    check.
    """

    #: Caller's agent identity (URN-style, matching AgentPin). Informational
    #: only — SchemaPin does not validate the URN shape.
    caller_agent_id: str

    #: Depth in the A2A delegation chain. ``0`` = direct caller.
    #: Verifiers SHOULD reject ``delegation_depth > 3`` to match the AgentPin
    #: ``max_delegation_depth`` cap (AgentPin spec §4.3).
    delegation_depth: int = 0

    #: Originating domain of the A2A request. Informational; the scope check
    #: uses ``trusted_domains`` vs. tool provider domain.
    originating_domain: str = ""

    #: Caller-trusted domains. ``None`` means *unrestricted* (all domains
    #: trusted); a list restricts to its entries, so ``[]`` allows nothing.
    trusted_domains: Optional[List[str]] = None

    @classmethod
    def unrestricted(cls, caller_agent_id: str) -> "A2aVerificationContext":
        """Build a context placing no restriction on provider domains."""
        return cls(
            caller_agent_id=caller_agent_id,
            delegation_depth=0,
            originating_domain="",
            trusted_domains=None,
        )


# ---------------------------------------------------------------------------
# AllowedDomains helpers
# ---------------------------------------------------------------------------
#
# Spec source of truth: AgentPin technical specification §4.11. This module
# re-implements the helpers locally rather than depending on the agentpin
# package (see module-level docs for rationale). Update both projects in
# lockstep if the convention ever changes.


def is_unrestricted(list_: Optional[Iterable[str]]) -> bool:
    """``True`` when ``list_`` is ``None`` (no restriction).

    An empty list is NOT unrestricted: it allows nothing.
    """
    return list_ is None


def allows(list_: Optional[Iterable[str]], domain: str) -> bool:
    """``True`` when ``domain`` is permitted under ``list_``.

    ``None`` allows everything. A list allows ``domain`` when it exactly
    matches an entry OR matches one of the entry's wildcard patterns; an
    empty list allows nothing. Pattern matching follows AgentPin spec §5.5:
    a leading ``*.`` matches any subdomain (e.g. ``*.client.com`` matches
    ``api.client.com`` but not ``client.com`` itself).
    """
    if list_ is None:
        return True
    return any(_pattern_matches(p, domain) for p in list_)


def intersect(
    lhs: Optional[Iterable[str]], rhs: Optional[Iterable[str]]
) -> Optional[List[str]]:
    """Intersection of two allow-lists.

    - ``unrestricted ∩ X = X``
    - ``X ∩ unrestricted = X``
    - Otherwise: every entry of either side that the other side allows
      (pattern-aware, so ``*.a.com ∩ api.a.com = api.a.com``), entries of
      ``lhs`` first, without duplicates.

    Two restricted lists with no overlap intersect to ``[]``, which allows
    nothing. It is never re-interpreted as unrestricted; ``None`` is
    returned only when both inputs are ``None``.
    """
    if lhs is None:
        return None if rhs is None else list(rhs)
    if rhs is None:
        return list(lhs)
    lhs_list = list(lhs)
    rhs_list = list(rhs)
    narrowed = [d for d in lhs_list if allows(rhs_list, d)]
    narrowed += [d for d in rhs_list if allows(lhs_list, d)]
    return list(dict.fromkeys(narrowed))


def _pattern_matches(pattern: str, domain: str) -> bool:
    """Wildcard-aware domain pattern matcher.

    ``*.example.com`` matches ``api.example.com`` and ``a.b.example.com`` but
    NOT ``example.com`` itself. Anything without a leading ``*.`` is a
    literal equality check.
    """
    if not isinstance(pattern, str) or not isinstance(domain, str):
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if len(domain) <= len(suffix):
            return False
        if not domain.endswith(suffix):
            return False
        # Char before the suffix must be a literal '.'
        return domain[-(len(suffix) + 1)] == "."
    return pattern == domain
