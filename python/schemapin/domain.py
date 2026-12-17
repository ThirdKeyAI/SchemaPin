"""Shared domain-name validation.

Every place that turns a domain string into something security-relevant --
a ``.well-known`` URL, a pin-store key, a local file path, a DNS lookup name
-- MUST pass it through :func:`validate_domain` first. The grammar is the
RFC 1123 hostname grammar, restricted further so that the value cannot be
confused with a URL, a path, an IP literal or an IDN U-label:

* ASCII only (internationalized names must be given as punycode A-labels)
* at least two labels, each 1-63 characters of ``[a-z0-9-]`` that neither
  start nor end with ``-``
* total length at most 253 characters
* the last label is not purely numeric (rejects IPv4 literals)
* no scheme, path, port, userinfo or trailing dot

The returned value is lowercased so that pin keys and file names are
consistent regardless of how the caller spelled the domain.
"""

import re

#: Maximum total length of a domain name.
MAX_DOMAIN_LENGTH = 253

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_AUTHORITY_RE = re.compile(r"([A-Za-z0-9.-]+)(?::[0-9]{1,5})?")
_ENDPOINT_FORBIDDEN_RE = re.compile(r"[\x00-\x20\x7f\\]")


class InvalidDomainError(ValueError):
    """Raised when a string is not an acceptable SchemaPin domain."""


def validate_domain(domain: str) -> str:
    """Validate ``domain`` and return its normalized (lowercase) form.

    Raises:
        InvalidDomainError: if the value is not a bare RFC 1123 hostname with
            at least two labels.
    """
    if not isinstance(domain, str) or not domain:
        raise InvalidDomainError("domain must be a non-empty string")
    if len(domain) > MAX_DOMAIN_LENGTH:
        raise InvalidDomainError(f"domain exceeds {MAX_DOMAIN_LENGTH} characters")
    if not domain.isascii():
        raise InvalidDomainError(
            "domain must be ASCII; encode internationalized names as punycode"
        )
    normalized = domain.lower()
    labels = normalized.split(".")
    if len(labels) < 2:
        raise InvalidDomainError(f"domain {domain!r} must contain at least two labels")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise InvalidDomainError(
                f"domain {domain!r} has an invalid label {label!r}"
            )
    if labels[-1].isdigit():
        raise InvalidDomainError(f"domain {domain!r} looks like an IP literal")
    return normalized


def is_valid_domain(domain: str) -> bool:
    """Return ``True`` when :func:`validate_domain` would accept ``domain``."""
    try:
        validate_domain(domain)
    except InvalidDomainError:
        return False
    return True


def validate_revocation_endpoint(endpoint: str, domain: str) -> str:
    """Validate a discovery document's ``revocation_endpoint`` for ``domain``.

    The endpoint must be an ``https://`` URL without userinfo whose host is
    the discovery domain or a subdomain of it. Control characters, spaces and
    backslashes are rejected anywhere in the URL so every URL parser agrees
    on the host. Returns the endpoint unchanged.

    Raises:
        InvalidDomainError: if the endpoint or the domain is not acceptable.
            Callers MUST NOT fetch the endpoint in that case.
    """
    expected = validate_domain(domain)
    if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
        raise InvalidDomainError("revocation_endpoint must be an https:// URL")
    if _ENDPOINT_FORBIDDEN_RE.search(endpoint):
        raise InvalidDomainError(
            "revocation_endpoint contains control characters, spaces or backslashes"
        )
    authority = re.split(r"[/?#]", endpoint[len("https://"):], maxsplit=1)[0]
    m = _AUTHORITY_RE.fullmatch(authority)
    if m is None:
        raise InvalidDomainError(
            f"revocation_endpoint has an invalid authority {authority!r}"
        )
    host = validate_domain(m.group(1))
    if host != expected and not host.endswith("." + expected):
        raise InvalidDomainError(
            f"revocation_endpoint host {host!r} is not {expected!r} or a subdomain of it"
        )
    return endpoint
