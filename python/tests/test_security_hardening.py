"""Regression tests for the 2026-12 security hardening pass."""

import json
import os
import warnings
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from schemapin.a2a import A2aVerificationContext
from schemapin.bundle import SchemaPinTrustBundle, create_bundled_discovery
from schemapin.bundle_distribution import (
    BundleVerificationError,
    merge_trust_bundles,
    seed_bundle_authority,
    sign_trust_bundle,
    verify_trust_bundle,
)
from schemapin.core import SchemaPinCore
from schemapin.crypto import KeyManager, SignatureManager
from schemapin.discovery import PublicKeyDiscovery
from schemapin.domain import (
    InvalidDomainError,
    is_valid_domain,
    validate_revocation_endpoint,
)
from schemapin.interactive import (
    CallbackInteractiveHandler,
    ConsoleInteractiveHandler,
    KeyInfo,
    PromptContext,
    PromptType,
    UserDecision,
    sanitize_for_display,
)
from schemapin.pinning import KeyPinning, PinningMode, PinningPolicy
from schemapin.resolver import LocalFileResolver, WellKnownResolver
from schemapin.revocation import (
    RevocationDocument,
    RevocationFetchError,
    RevocationReason,
    RevokedKey,
)
from schemapin.skill import SkillSigner
from schemapin.verification import (
    ErrorCode,
    KeyPinStore,
    _parse_rfc3339,
    verify_schema_for_a2a,
    verify_schema_offline,
    verify_schema_with_resolver,
)


def _keypair():
    priv, pub = KeyManager.generate_keypair()
    return (
        KeyManager.export_private_key_pem(priv),
        KeyManager.export_public_key_pem(pub),
    )


def _signed_schema(priv_pem):
    schema = {"name": "tool", "description": "d"}
    priv = KeyManager.load_private_key_pem(priv_pem)
    sig = SignatureManager.sign_schema_hash(
        SchemaPinCore.canonicalize_and_hash(schema), priv
    )
    return schema, sig


def _now(delta_seconds=0):
    ts = datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def _legacy_pinning(tmp_path, **kwargs):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        return KeyPinning(db_path=str(tmp_path / "pins.db"), **kwargs)


# --- trailing-newline regexes ------------------------------------------------


def test_domain_with_trailing_newline_is_rejected():
    assert is_valid_domain("example.com")
    assert not is_valid_domain("example.com\n")
    assert not is_valid_domain("example\n.com")


def test_rfc3339_with_trailing_newline_is_rejected():
    assert _parse_rfc3339("2026-01-01T00:00:00Z") is not None
    assert _parse_rfc3339("2026-01-01T00:00:00Z\n") is None


# --- revocation_endpoint constraint -----------------------------------------


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://example.com/revocations.json",
        "https://EXAMPLE.com/r.json",
        "https://revoke.example.com:8443/r.json?x=1#f",
        "https://a.b.example.com",
    ],
)
def test_revocation_endpoint_on_domain_is_accepted(endpoint):
    assert validate_revocation_endpoint(endpoint, "example.com") == endpoint


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://example.com/r.json",
        "HTTPS://example.com/r.json",
        "https://evil.test/r.json",
        "https://notexample.com/r.json",
        "https://example.com.evil.test/r.json",
        "https://example.com@evil.test/r.json",
        "https://evil.test\\@example.com/r.json",
        "https://example.com:999999/r.json",
        "https://example.com:/r.json",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/r.json",
        "https://localhost/r.json",
        "https://example.com/r.json\n",
        "https://example.com/a b",
        "https://example.com/\x7f",
        "https:///r.json",
        "",
        None,
        42,
    ],
)
def test_revocation_endpoint_off_domain_is_rejected(endpoint):
    with pytest.raises(InvalidDomainError):
        validate_revocation_endpoint(endpoint, "example.com")


def test_well_known_resolver_never_fetches_an_off_domain_endpoint():
    resolver = WellKnownResolver()
    discovery = {"revocation_endpoint": "https://169.254.169.254/latest"}
    with patch("schemapin.resolver.fetch_revocation_document") as fetch:
        with pytest.raises(RevocationFetchError):
            resolver.resolve_revocation("example.com", discovery)
        fetch.assert_not_called()
        discovery = {"revocation_endpoint": "https://example.com/r.json"}
        resolver.resolve_revocation("example.com", discovery)
        fetch.assert_called_once()


def test_validate_key_not_revoked_rejects_an_off_domain_endpoint():
    _, pub_pem = _keypair()
    well_known = {
        "schema_version": "1.4",
        "public_key_pem": pub_pem,
        "revocation_endpoint": "https://evil.test/r.json",
    }
    with patch.object(
        PublicKeyDiscovery, "fetch_well_known", return_value=well_known
    ), patch("schemapin.discovery.fetch_revocation_document") as fetch:
        for allow in (False, True):
            assert (
                PublicKeyDiscovery.validate_key_not_revoked(
                    pub_pem, "example.com", allow_unreachable=allow
                )
                is False
            )
        fetch.assert_not_called()


# --- LocalFileResolver fails closed -----------------------------------------


def test_local_resolver_missing_revocation_file_is_none(tmp_path):
    resolver = LocalFileResolver(str(tmp_path), str(tmp_path))
    assert resolver.resolve_revocation("example.com", {}) is None


@pytest.mark.parametrize("content", ["{not json", "[]", '{"domain": "example.com"}', "7"])
def test_local_resolver_malformed_revocation_file_raises(tmp_path, content):
    (tmp_path / "example.com.revocations.json").write_text(content)
    resolver = LocalFileResolver(str(tmp_path), str(tmp_path))
    with pytest.raises(RevocationFetchError):
        resolver.resolve_revocation("example.com", {})


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file modes")
def test_local_resolver_unreadable_revocation_file_fails_verification(tmp_path):
    priv_pem, pub_pem = _keypair()
    schema, sig = _signed_schema(priv_pem)
    (tmp_path / "example.com.json").write_text(
        json.dumps({"schema_version": "1.4", "public_key_pem": pub_pem})
    )
    rev = tmp_path / "example.com.revocations.json"
    rev.write_text("{}")
    rev.chmod(0o000)
    resolver = LocalFileResolver(str(tmp_path), str(tmp_path))
    try:
        with pytest.raises(RevocationFetchError):
            resolver.resolve_revocation("example.com", {})
        result = verify_schema_with_resolver(
            schema, sig, "example.com", "tool", resolver, KeyPinStore()
        )
    finally:
        rev.chmod(0o644)
    assert result.valid is False
    assert result.error_code == ErrorCode.DISCOVERY_FETCH_FAILED


# --- non-string public_key_pem ----------------------------------------------


@pytest.mark.parametrize("bad", [12345, ["x"], {"a": 1}, True, None, b"bytes"])
def test_verify_schema_offline_non_string_key_is_structured_failure(bad):
    result = verify_schema_offline(
        {"name": "t"},
        "AAAA",
        "example.com",
        "tool",
        {"schema_version": "1.4", "public_key_pem": bad},
        None,
        KeyPinStore(),
    )
    assert result.valid is False
    assert result.error_code == ErrorCode.DISCOVERY_INVALID


# --- A2A scope before pinning -----------------------------------------------


def test_a2a_out_of_scope_domain_is_not_pinned():
    priv_pem, pub_pem = _keypair()
    schema, sig = _signed_schema(priv_pem)
    store = KeyPinStore()
    context = A2aVerificationContext(
        caller_agent_id="agent", trusted_domains=["other.example"], delegation_depth=0
    )
    result = verify_schema_for_a2a(
        schema,
        sig,
        "example.com",
        "tool",
        {"schema_version": "1.4", "public_key_pem": pub_pem},
        None,
        store,
        context,
    )
    assert result.valid is False
    assert result.error_code == ErrorCode.A2A_SCOPE_VIOLATION
    assert store.get_pinned("tool", "example.com") is None

    context.trusted_domains = ["example.com"]
    ok = verify_schema_for_a2a(
        schema,
        sig,
        "example.com",
        "tool",
        {"schema_version": "1.4", "public_key_pem": pub_pem},
        None,
        store,
        context,
    )
    assert ok.valid is True
    assert store.get_pinned("tool", "example.com") is not None


# --- trust bundles -----------------------------------------------------------


def _bundle(pub_pem, created_at, revoked):
    return SchemaPinTrustBundle(
        schemapin_bundle_version="1.4",
        created_at=created_at,
        documents=[
            create_bundled_discovery(
                "example.com", {"schema_version": "1.4", "public_key_pem": pub_pem}
            )
        ],
        revocations=[
            RevocationDocument(
                schemapin_version="1.4",
                domain="example.com",
                updated_at=created_at,
                revoked_keys=[
                    RevokedKey(
                        fingerprint=fp,
                        revoked_at=created_at,
                        reason=RevocationReason.KEY_COMPROMISE,
                    )
                    for fp in revoked
                ],
            )
        ],
    )


def test_merge_takes_union_of_revocations():
    _, pub_pem = _keypair()
    old = _bundle(pub_pem, "2026-01-01T00:00:00Z", ["sha256:aa", "sha256:bb"])
    new = _bundle(pub_pem, "2026-06-01T00:00:00Z", ["sha256:cc", "sha256:aa"])
    for order in ([old, new], [new, old]):
        merged = merge_trust_bundles(order)
        assert len(merged.revocations) == 1
        doc = merged.revocations[0]
        # Winner (newest) metadata and entries first, then the remainder.
        assert doc.updated_at == "2026-06-01T00:00:00Z"
        assert [k.fingerprint for k in doc.revoked_keys] == [
            "sha256:cc",
            "sha256:aa",
            "sha256:bb",
        ]
        assert doc.revoked_keys[1].revoked_at == "2026-06-01T00:00:00Z"
    # Inputs are not mutated.
    assert [k.fingerprint for k in new.revocations[0].revoked_keys] == [
        "sha256:cc",
        "sha256:aa",
    ]


def _signed_bundle(signed_at):
    priv_pem, pub_pem = _keypair()
    bundle = _bundle(pub_pem, "2026-01-01T00:00:00Z", [])
    signed = sign_trust_bundle(bundle, priv_pem, "authority-1", signed_at)
    store = KeyPinStore()
    seed_bundle_authority(
        store, "authority-1", KeyManager.calculate_key_fingerprint_from_pem(pub_pem)
    )
    return signed, store


def test_bundle_max_age():
    fresh, store = _signed_bundle(_now(-60))
    assert verify_trust_bundle(fresh, store, max_age_seconds=3600)

    stale, store = _signed_bundle(_now(-7200))
    assert verify_trust_bundle(stale, store)  # no max age: still accepted
    with pytest.raises(BundleVerificationError) as exc:
        verify_trust_bundle(stale, store, max_age_seconds=3600)
    assert exc.value.code == ErrorCode.BUNDLE_EXPIRED

    future, store = _signed_bundle(_now(3600))
    with pytest.raises(BundleVerificationError) as exc:
        verify_trust_bundle(future, store, max_age_seconds=86400)
    assert exc.value.code == ErrorCode.BUNDLE_EXPIRED

    skewed, store = _signed_bundle(_now(120))
    assert verify_trust_bundle(skewed, store, max_age_seconds=3600)

    bogus, store = _signed_bundle("yesterday")
    with pytest.raises(BundleVerificationError) as exc:
        verify_trust_bundle(bogus, store, max_age_seconds=3600)
    assert exc.value.code == ErrorCode.BUNDLE_EXPIRED


# --- always_trust ------------------------------------------------------------


def test_always_trust_policy_does_not_override_a_pinned_key(tmp_path):
    _, key_a = _keypair()
    _, key_b = _keypair()
    prompts = []

    def never_called(context):
        prompts.append(context)
        return UserDecision.ACCEPT

    pinning = _legacy_pinning(
        tmp_path,
        mode=PinningMode.INTERACTIVE,
        interactive_handler=CallbackInteractiveHandler(never_called),
    )
    pinning.set_domain_policy("example.com", PinningPolicy.ALWAYS_TRUST)

    # No pin: pinned and accepted without a prompt.
    assert pinning.interactive_pin_key("tool", key_a, "example.com") is True
    # Same key: accepted.
    assert pinning.interactive_pin_key("tool", key_a, "example.com") is True
    # Different key: still a mismatch, nothing overwritten, no prompt.
    assert pinning.interactive_pin_key("tool", key_b, "example.com") is False
    assert pinning.get_pinned_key("tool", "example.com") == key_a
    assert prompts == []


# --- prompt sanitization -----------------------------------------------------


def test_sanitize_for_display_escapes_control_characters():
    assert sanitize_for_display("ok-tool_1.0") == "ok-tool_1.0"
    assert sanitize_for_display("a\x1b[31mb") == "a\\x1b[31mb"
    assert sanitize_for_display("a\r\nb\x7f\x9b") == "a\\x0d\\x0ab\\x7f\\x9b"
    assert sanitize_for_display("a\u2028b\u2029") == "a\\u2028b\\u2029"
    assert sanitize_for_display("café") == "café"


def test_console_prompt_does_not_emit_raw_control_characters(capsys):
    evil = "tool\x1b[2J\r\nChoice [a]: accepted"
    context = PromptContext(
        prompt_type=PromptType.FIRST_TIME_KEY,
        tool_id=evil,
        domain="example.com\x1b[0m",
        new_key=KeyInfo(
            fingerprint="sha256:aa\x07",
            pem_data="",
            domain="example.com\n",
            developer_name="Dev\x1b]0;title\x07",
        ),
        developer_info={"developer_name": "Dev\x1b[5m"},
    )
    with patch("builtins.input", return_value="r"):
        decision = ConsoleInteractiveHandler().prompt_user(context)
    assert decision == UserDecision.REJECT
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\r" not in out and "\x07" not in out
    assert "\\x1b[2J\\x0d\\x0aChoice [a]: accepted" in out
    assert "\nChoice [a]: accepted" not in out


# --- CLI ---------------------------------------------------------------------


@pytest.fixture
def cli(tmp_path):
    from tools import verify_schema as cli_mod

    priv_pem, pub_pem = _keypair()
    schema, sig = _signed_schema(priv_pem)
    well_known = {
        "schema_version": "1.4",
        "developer_name": "Dev",
        "public_key_pem": pub_pem,
    }
    return {
        "mod": cli_mod,
        "schema": schema,
        "sig": sig,
        "pub": pub_pem,
        "priv": priv_pem,
        "well_known": well_known,
        "db": str(tmp_path / "pins.db"),
        "tmp": tmp_path,
    }


def _run_interactive(cli, decision, auto_pin=True, well_known=None, signature=None):
    fetches = []

    def fetch(domain, timeout=10):
        fetches.append(domain)
        return well_known if well_known is not None else cli["well_known"]

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        with patch.object(
            PublicKeyDiscovery, "fetch_well_known", side_effect=fetch
        ), patch(
            "schemapin.interactive.InteractivePinningManager.prompt_first_time_key",
            return_value=decision,
        ) as prompt:
            result = cli["mod"].verify_with_discovery(
                cli["schema"],
                signature or cli["sig"],
                "example.com",
                "tool",
                cli["db"],
                interactive=True,
                auto_pin=auto_pin,
            )
        pinned = KeyPinning(cli["db"]).get_pinned_key("tool", "example.com")
        policy = KeyPinning(cli["db"]).get_domain_policy("example.com")
    return result, pinned, policy, fetches, prompt


def test_cli_prompt_accept_pins_the_displayed_key_with_one_fetch(cli):
    result, pinned, _, fetches, prompt = _run_interactive(cli, UserDecision.ACCEPT)
    assert result["valid"] is True and result["pinned"] is True
    assert pinned == cli["pub"]
    assert len(fetches) == 1
    assert prompt.call_args[0][2] == cli["pub"]


def test_cli_prompt_never_trust_rejects_even_with_auto_pin(cli):
    result, pinned, policy, _, _ = _run_interactive(cli, UserDecision.NEVER_TRUST)
    assert result["valid"] is False
    assert pinned is None
    assert policy == PinningPolicy.NEVER_TRUST
    # The stored policy now rejects without prompting or fetching.
    result, pinned, _, fetches, prompt = _run_interactive(cli, UserDecision.ACCEPT)
    assert result["valid"] is False and pinned is None
    assert fetches == [] and prompt.call_count == 0


def test_cli_prompt_accept_once_does_not_pin_even_with_auto_pin(cli):
    result, pinned, _, _, _ = _run_interactive(cli, UserDecision.TEMPORARY_ACCEPT)
    assert result["valid"] is True and result["pinned"] is False
    assert pinned is None


def test_cli_prompt_reject_rejects(cli):
    result, pinned, _, _, _ = _run_interactive(cli, UserDecision.REJECT)
    assert result["valid"] is False and pinned is None


def test_cli_prompt_always_trust_pins_and_sets_policy(cli):
    result, pinned, policy, _, _ = _run_interactive(cli, UserDecision.ALWAYS_TRUST)
    assert result["valid"] is True and pinned == cli["pub"]
    assert policy == PinningPolicy.ALWAYS_TRUST


def test_cli_prompt_accept_does_not_pin_on_bad_signature(cli):
    other_priv, _ = _keypair()
    _, bad_sig = _signed_schema(other_priv)
    result, pinned, _, _, _ = _run_interactive(
        cli, UserDecision.ACCEPT, signature=bad_sig
    )
    assert result["valid"] is False and pinned is None


def test_cli_prompt_revoked_key_is_rejected(cli):
    revoked = dict(cli["well_known"])
    revoked["revoked_keys"] = [
        KeyManager.calculate_key_fingerprint_from_pem(cli["pub"])
    ]
    result, pinned, _, _, _ = _run_interactive(
        cli, UserDecision.ACCEPT, well_known=revoked
    )
    assert result["valid"] is False and pinned is None


class _StaticResolver(WellKnownResolver):
    def __init__(self, discovery):
        super().__init__()
        self._discovery = discovery

    def resolve_discovery(self, domain):
        return self._discovery

    def resolve_revocation(self, domain, discovery):
        return None


def test_cli_skill_verification_uses_the_persistent_pin_store(cli):
    skill = cli["tmp"] / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# hi")
    SkillSigner.sign_skill(skill, cli["priv"], "example.com")
    verify = cli["mod"].verify_skill_with_discovery

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        first = verify(
            skill,
            "example.com",
            tool_id="tool",
            pinning_db=cli["db"],
            resolver=_StaticResolver(cli["well_known"]),
        )
        assert first["valid"] is True
        assert first["key_pinning"]["status"] == "first_use"
        assert KeyPinning(cli["db"]).get_pinned_key("tool", "example.com") == cli["pub"]

        again = verify(
            skill,
            "example.com",
            tool_id="tool",
            pinning_db=cli["db"],
            resolver=_StaticResolver(cli["well_known"]),
        )
        assert again["valid"] is True
        assert again["key_pinning"]["status"] == "pinned"

        # A later run that is served a different key is a pin mismatch.
        other_priv, other_pub = _keypair()
        SkillSigner.sign_skill(skill, other_priv, "example.com")
        swapped = dict(cli["well_known"], public_key_pem=other_pub)
        changed = verify(
            skill,
            "example.com",
            tool_id="tool",
            pinning_db=cli["db"],
            resolver=_StaticResolver(swapped),
        )
        assert changed["valid"] is False
        assert changed["error_code"] == ErrorCode.KEY_PIN_MISMATCH.value
        assert KeyPinning(cli["db"]).get_pinned_key("tool", "example.com") == cli["pub"]


def test_cli_rejects_duplicate_keys(cli):
    dup = '{"schema": {"name": "a"}, "schema": {"name": "b"}, "signature": "x"}'
    with pytest.raises(ValueError):
        cli["mod"].parse_signed_schema(dup)
    path = Path(cli["tmp"]) / "signed.json"
    path.write_text(dup)
    with pytest.raises(ValueError):
        cli["mod"].load_signed_schema(path)

    from tools import schema_signer

    schema_path = Path(cli["tmp"]) / "schema.json"
    schema_path.write_text('{"name": "a", "name": "b"}')
    with pytest.raises(ValueError):
        schema_signer.load_schema(schema_path)


# ---------------------------------------------------------------------------
# keygen: exclusive, symlink-safe private key creation
# ---------------------------------------------------------------------------


def _run_keygen(monkeypatch, out_dir, *extra):
    from tools import keygen

    monkeypatch.setattr("sys.argv", ["keygen", "--output-dir", str(out_dir), "--quiet", *extra])
    keygen.main()


def test_keygen_creates_private_key_0600(tmp_path, monkeypatch):
    _run_keygen(monkeypatch, tmp_path)
    key = tmp_path / "schemapin_private.pem"
    assert "BEGIN PRIVATE KEY" in key.read_text()
    if os.name == "posix":
        assert key.stat().st_mode & 0o777 == 0o600


def test_keygen_refuses_to_overwrite_without_force(tmp_path, monkeypatch, capsys):
    key = tmp_path / "schemapin_private.pem"
    key.write_text("existing key")
    with pytest.raises(SystemExit) as excinfo:
        _run_keygen(monkeypatch, tmp_path)
    assert excinfo.value.code == 1
    assert "--force" in capsys.readouterr().err
    assert key.read_text() == "existing key"

    _run_keygen(monkeypatch, tmp_path, "--force")
    assert "BEGIN PRIVATE KEY" in key.read_text()
    if os.name == "posix":
        assert key.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(os.name != "posix", reason="symlink semantics")
def test_keygen_never_writes_through_a_symlink(tmp_path, monkeypatch):
    out_dir = tmp_path / "keys"
    out_dir.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("do not touch")
    link = out_dir / "schemapin_private.pem"
    link.symlink_to(victim)

    with pytest.raises(SystemExit):
        _run_keygen(monkeypatch, out_dir)
    assert victim.read_text() == "do not touch"

    # A dangling link is not followed either.
    link.unlink()
    link.symlink_to(tmp_path / "missing.txt")
    with pytest.raises(SystemExit):
        _run_keygen(monkeypatch, out_dir)
    assert not (tmp_path / "missing.txt").exists()

    # --force replaces the link itself with a regular file.
    _run_keygen(monkeypatch, out_dir, "--force")
    assert not link.is_symlink()
    assert "BEGIN PRIVATE KEY" in link.read_text()
    assert not (tmp_path / "missing.txt").exists()


# ---------------------------------------------------------------------------
# Release script: the PyPI token never reaches argv or the log
# ---------------------------------------------------------------------------


def test_publish_script_keeps_token_out_of_argv_and_output(tmp_path, monkeypatch, capsys):
    import importlib.util
    import subprocess

    script = Path(__file__).resolve().parents[2] / "scripts" / "publish_python.py"
    if not script.exists():
        pytest.skip("release scripts are not part of this checkout")
    spec = importlib.util.spec_from_file_location("publish_python", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "schemapin-0.0.0-py3-none-any.whl").write_bytes(b"")
    publisher = module.PythonPublisher(root_dir=tmp_path)
    # Dummy token, checked for redaction.
    secret = "pypi-SECRET-TOKEN-VALUE"  # nosec B105
    monkeypatch.setattr(publisher, "get_pypi_credentials", lambda test_pypi=False: ("__token__", secret))
    monkeypatch.setattr("builtins.input", lambda *_: "yes")

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    assert publisher.publish_to_test_pypi() is True
    assert publisher.publish_to_pypi() is True

    assert len(calls) == 2
    for cmd, kwargs in calls:
        assert secret not in cmd
        assert "--password" not in cmd
        assert kwargs["env"]["TWINE_PASSWORD"] == secret
        assert kwargs["env"]["TWINE_USERNAME"] == "__token__"
    assert secret not in capsys.readouterr().out
