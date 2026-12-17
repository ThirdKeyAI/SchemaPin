"""Tests for skill folder signing and verification."""

import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

from schemapin.crypto import KeyManager, SignatureManager
from schemapin.resolver import SchemaResolver
from schemapin.revocation import (
    RevocationReason,
    add_revoked_key,
    build_revocation_document,
)
from schemapin.skill import (
    SIGNATURE_FILENAME,
    ChainError,
    SignOptions,
    SkillCanonicalizationError,
    SkillSigner,
    verify_chain,
)
from schemapin.verification import ErrorCode, KeyPinStore

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_keypair() -> Tuple[str, str]:
    """Generate an ECDSA P-256 keypair and return (private_pem, public_pem)."""
    priv, pub = KeyManager.generate_keypair()
    return (
        KeyManager.export_private_key_pem(priv),
        KeyManager.export_public_key_pem(pub),
    )


def _create_skill_dir(
    base_path: Path, files: Dict[str, str]
) -> Path:
    """Create a temporary skill directory with the given file contents.

    ``files`` maps relative paths (forward-slash separated) to text content.
    """
    for rel, content in files.items():
        p = base_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return base_path


def _discovery(pub_pem: str) -> Dict[str, Any]:
    """Build a minimal valid discovery document."""
    return {
        "schema_version": "1.3",
        "developer_name": "Test Dev",
        "public_key_pem": pub_pem,
    }


# ---------------------------------------------------------------------------
# TestCanonicalization
# ---------------------------------------------------------------------------


class TestCanonicalization:
    """Tests for SkillSigner.canonicalize_skill."""

    def test_sorted_deterministic(self, tmp_path: Path) -> None:
        """Files are always processed in sorted order."""
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"b.txt": "B", "a.txt": "A", "c.txt": "C"},
        )
        hash1, m1 = SkillSigner.canonicalize_skill(skill)
        hash2, m2 = SkillSigner.canonicalize_skill(skill)
        assert hash1 == hash2
        assert m1 == m2

    def test_skip_schemapin_sig(self, tmp_path: Path) -> None:
        """The .schemapin.sig file is excluded from canonicalization."""
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi", SIGNATURE_FILENAME: "ignored"},
        )
        _hash, manifest = SkillSigner.canonicalize_skill(skill)
        assert SIGNATURE_FILENAME not in manifest
        assert "SKILL.md" in manifest

    def test_nested_dirs(self, tmp_path: Path) -> None:
        """Nested directories are included with forward-slash paths."""
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi", "sub/nested.txt": "deep"},
        )
        _hash, manifest = SkillSigner.canonicalize_skill(skill)
        assert "sub/nested.txt" in manifest

    def test_forward_slashes(self, tmp_path: Path) -> None:
        """All manifest keys use forward slashes."""
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"a/b/c.txt": "content"},
        )
        _hash, manifest = SkillSigner.canonicalize_skill(skill)
        for key in manifest:
            assert "\\" not in key

    def test_empty_dir_raises(self, tmp_path: Path) -> None:
        """Empty directory raises ValueError."""
        skill = tmp_path / "empty_skill"
        skill.mkdir()
        with pytest.raises(ValueError, match="empty"):
            SkillSigner.canonicalize_skill(skill)

    def test_binary_files(self, tmp_path: Path) -> None:
        """Binary files are hashed correctly."""
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "data.bin").write_bytes(b"\x00\x01\x02\xff")
        (skill / "SKILL.md").write_text("# ok")
        _hash, manifest = SkillSigner.canonicalize_skill(skill)
        assert "data.bin" in manifest
        assert manifest["data.bin"].startswith("sha256:")

    def test_content_affects_hash(self, tmp_path: Path) -> None:
        """Different content produces a different root hash."""
        s1 = _create_skill_dir(tmp_path / "s1", {"a.txt": "v1"})
        s2 = _create_skill_dir(tmp_path / "s2", {"a.txt": "v2"})
        h1, _ = SkillSigner.canonicalize_skill(s1)
        h2, _ = SkillSigner.canonicalize_skill(s2)
        assert h1 != h2


# ---------------------------------------------------------------------------
# TestFileManifest
# ---------------------------------------------------------------------------


class TestFileManifest:
    """Tests for file manifest format."""

    def test_all_files_included(self, tmp_path: Path) -> None:
        """All non-sig files appear in the manifest."""
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi", "index.py": "pass", "lib/util.py": "x=1"},
        )
        _hash, manifest = SkillSigner.canonicalize_skill(skill)
        assert set(manifest.keys()) == {"SKILL.md", "index.py", "lib/util.py"}

    def test_sha256_format(self, tmp_path: Path) -> None:
        """Every manifest value starts with 'sha256:'."""
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"a.txt": "hello", "b.txt": "world"},
        )
        _hash, manifest = SkillSigner.canonicalize_skill(skill)
        for val in manifest.values():
            assert val.startswith("sha256:")
            # Hex digest after prefix
            assert len(val.split(":")[1]) == 64

    def test_excludes_sig_file(self, tmp_path: Path) -> None:
        """Manifest never includes .schemapin.sig."""
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi", SIGNATURE_FILENAME: '{"sig": true}'},
        )
        _hash, manifest = SkillSigner.canonicalize_skill(skill)
        assert SIGNATURE_FILENAME not in manifest


# ---------------------------------------------------------------------------
# TestParseSkillName
# ---------------------------------------------------------------------------


class TestParseSkillName:
    """Tests for SkillSigner.parse_skill_name."""

    def test_from_frontmatter(self, tmp_path: Path) -> None:
        """Extracts name from YAML frontmatter."""
        skill = _create_skill_dir(
            tmp_path / "my-skill",
            {"SKILL.md": "---\nname: cool-skill\n---\n# Hello"},
        )
        assert SkillSigner.parse_skill_name(skill) == "cool-skill"

    def test_quoted_name(self, tmp_path: Path) -> None:
        """Handles single-quoted name values."""
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: 'quoted-name'\n---\n# Hello"},
        )
        assert SkillSigner.parse_skill_name(skill) == "quoted-name"

    def test_double_quoted_name(self, tmp_path: Path) -> None:
        """Handles double-quoted name values."""
        skill = _create_skill_dir(
            tmp_path / "skill",
            {'SKILL.md': '---\nname: "dq-name"\n---\n# Hello'},
        )
        assert SkillSigner.parse_skill_name(skill) == "dq-name"

    def test_no_frontmatter_fallback(self, tmp_path: Path) -> None:
        """Falls back to dirname when SKILL.md has no frontmatter."""
        skill = _create_skill_dir(
            tmp_path / "fallback-dir",
            {"SKILL.md": "# Just markdown, no frontmatter"},
        )
        assert SkillSigner.parse_skill_name(skill) == "fallback-dir"

    def test_no_skill_md_fallback(self, tmp_path: Path) -> None:
        """Falls back to dirname when no SKILL.md exists."""
        skill = _create_skill_dir(
            tmp_path / "dirname-skill",
            {"index.py": "pass"},
        )
        assert SkillSigner.parse_skill_name(skill) == "dirname-skill"

    def test_frontmatter_without_name(self, tmp_path: Path) -> None:
        """Falls back to dirname when frontmatter has no name field."""
        skill = _create_skill_dir(
            tmp_path / "noname-skill",
            {"SKILL.md": "---\ndescription: stuff\n---\n# Hello"},
        )
        assert SkillSigner.parse_skill_name(skill) == "noname-skill"


# ---------------------------------------------------------------------------
# TestSignAndVerify
# ---------------------------------------------------------------------------


class TestSignAndVerify:
    """Tests for sign_skill and roundtrip verification."""

    def test_creates_sig_file(self, tmp_path: Path) -> None:
        """sign_skill writes .schemapin.sig."""
        priv_pem, _pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: test-skill\n---\n# Hello"},
        )
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        assert (skill / SIGNATURE_FILENAME).is_file()

    def test_sig_structure(self, tmp_path: Path) -> None:
        """Signature document has all expected fields."""
        priv_pem, _pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: test-skill\n---\n# Hello"},
        )
        sig = SkillSigner.sign_skill(skill, priv_pem, "example.com")
        assert sig["schemapin_version"] == "1.4"
        assert sig["skill_name"] == "test-skill"
        assert sig["skill_hash"].startswith("sha256:")
        assert isinstance(sig["signature"], str)
        assert sig["domain"] == "example.com"
        assert sig["signer_kid"].startswith("sha256:")
        assert "file_manifest" in sig
        assert "SKILL.md" in sig["file_manifest"]

    def test_roundtrip(self, tmp_path: Path) -> None:
        """Sign and then verify the same skill directory succeeds."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: roundtrip\n---\n# ok", "lib.py": "x=1"},
        )
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem)
        )
        assert result.valid is True
        assert result.domain == "example.com"

    def test_wrong_key_fails(self, tmp_path: Path) -> None:
        """Verification with a different key fails."""
        priv1, _pub1 = _make_keypair()
        _priv2, pub2 = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi"},
        )
        SkillSigner.sign_skill(skill, priv1, "example.com")
        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub2)
        )
        assert result.valid is False
        assert result.error_code == ErrorCode.SIGNATURE_INVALID

    def test_tampered_file_fails(self, tmp_path: Path) -> None:
        """Modifying a file after signing causes verification failure."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# original"},
        )
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        (skill / "SKILL.md").write_text("# TAMPERED")
        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem)
        )
        assert result.valid is False
        assert result.error_code == ErrorCode.SIGNATURE_INVALID

    def test_added_file_fails(self, tmp_path: Path) -> None:
        """Adding a new file after signing causes verification failure."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi"},
        )
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        (skill / "extra.txt").write_text("injected")
        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem)
        )
        assert result.valid is False
        assert result.error_code == ErrorCode.SIGNATURE_INVALID

    def test_removed_file_fails(self, tmp_path: Path) -> None:
        """Removing a file after signing causes verification failure."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi", "lib.py": "x=1"},
        )
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        (skill / "lib.py").unlink()
        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem)
        )
        assert result.valid is False
        assert result.error_code == ErrorCode.SIGNATURE_INVALID

    def test_custom_skill_name(self, tmp_path: Path) -> None:
        """skill_name override is used in the signature."""
        priv_pem, _pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: original\n---\n# hi"},
        )
        sig = SkillSigner.sign_skill(
            skill, priv_pem, "example.com", skill_name="override"
        )
        assert sig["skill_name"] == "override"

    def test_custom_kid(self, tmp_path: Path) -> None:
        """signer_kid override is used in the signature."""
        priv_pem, _pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi"},
        )
        sig = SkillSigner.sign_skill(
            skill, priv_pem, "example.com", signer_kid="sha256:custom"
        )
        assert sig["signer_kid"] == "sha256:custom"


# ---------------------------------------------------------------------------
# TestVerifyOffline
# ---------------------------------------------------------------------------


class TestVerifyOffline:
    """Tests for verify_skill_offline edge cases."""

    def test_happy_path(self, tmp_path: Path) -> None:
        """Full offline verification succeeds with correct inputs."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: test\n---\n# ok"},
        )
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        store = KeyPinStore()
        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), pin_store=store, tool_id="test"
        )
        assert result.valid is True
        assert result.key_pinning is not None
        assert result.key_pinning.status == "first_use"

    def test_revoked_key(self, tmp_path: Path) -> None:
        """Revoked key fails verification."""
        priv_pem, pub_pem = _make_keypair()
        pub_key = KeyManager.load_public_key_pem(pub_pem)
        fp = KeyManager.calculate_key_fingerprint(pub_key)
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi"},
        )
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        rev = build_revocation_document("example.com")
        add_revoked_key(rev, fp, RevocationReason.KEY_COMPROMISE)
        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), revocation_doc=rev
        )
        assert result.valid is False
        assert result.error_code == ErrorCode.KEY_REVOKED

    def test_pin_mismatch(self, tmp_path: Path) -> None:
        """Key pin change is rejected."""
        priv1, pub1 = _make_keypair()
        priv2, pub2 = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi"},
        )
        # Sign with key 1, pin it
        SkillSigner.sign_skill(skill, priv1, "example.com")
        store = KeyPinStore()
        r1 = SkillSigner.verify_skill_offline(
            skill, _discovery(pub1), pin_store=store, tool_id="t"
        )
        assert r1.valid is True

        # Re-sign with key 2
        SkillSigner.sign_skill(skill, priv2, "example.com")
        r2 = SkillSigner.verify_skill_offline(
            skill, _discovery(pub2), pin_store=store, tool_id="t"
        )
        assert r2.valid is False
        assert r2.error_code == ErrorCode.KEY_PIN_MISMATCH

    def test_invalid_discovery(self, tmp_path: Path) -> None:
        """Invalid discovery document fails."""
        priv_pem, _pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi"},
        )
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        result = SkillSigner.verify_skill_offline(
            skill, {"schema_version": "1.3"}
        )
        assert result.valid is False
        assert result.error_code == ErrorCode.DISCOVERY_INVALID

    def test_missing_sig(self, tmp_path: Path) -> None:
        """Missing .schemapin.sig fails gracefully."""
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# no signature here"},
        )
        result = SkillSigner.verify_skill_offline(
            skill, {"public_key_pem": "dummy"}
        )
        assert result.valid is False
        assert result.error_code == ErrorCode.SIGNATURE_INVALID


# ---------------------------------------------------------------------------
# TestDetectTamperedFiles
# ---------------------------------------------------------------------------


class TestDetectTamperedFiles:
    """Tests for SkillSigner.detect_tampered_files."""

    def test_modified(self) -> None:
        """Detects modified files."""
        signed = {"a.txt": "sha256:aaa", "b.txt": "sha256:bbb"}
        current = {"a.txt": "sha256:aaa", "b.txt": "sha256:ccc"}
        diff = SkillSigner.detect_tampered_files(current, signed)
        assert diff["modified"] == ["b.txt"]
        assert diff["added"] == []
        assert diff["removed"] == []

    def test_added(self) -> None:
        """Detects added files."""
        signed = {"a.txt": "sha256:aaa"}
        current = {"a.txt": "sha256:aaa", "new.txt": "sha256:nnn"}
        diff = SkillSigner.detect_tampered_files(current, signed)
        assert diff["added"] == ["new.txt"]
        assert diff["modified"] == []
        assert diff["removed"] == []

    def test_removed(self) -> None:
        """Detects removed files."""
        signed = {"a.txt": "sha256:aaa", "b.txt": "sha256:bbb"}
        current = {"a.txt": "sha256:aaa"}
        diff = SkillSigner.detect_tampered_files(current, signed)
        assert diff["removed"] == ["b.txt"]
        assert diff["modified"] == []
        assert diff["added"] == []

    def test_combined(self) -> None:
        """Detects all categories at once."""
        signed = {"keep.txt": "sha256:k", "mod.txt": "sha256:old", "gone.txt": "sha256:g"}
        current = {"keep.txt": "sha256:k", "mod.txt": "sha256:new", "extra.txt": "sha256:e"}
        diff = SkillSigner.detect_tampered_files(current, signed)
        assert diff["modified"] == ["mod.txt"]
        assert diff["added"] == ["extra.txt"]
        assert diff["removed"] == ["gone.txt"]

    def test_no_changes(self) -> None:
        """No changes returns empty lists."""
        m = {"a.txt": "sha256:aaa", "b.txt": "sha256:bbb"}
        diff = SkillSigner.detect_tampered_files(m, m)
        assert diff == {"modified": [], "added": [], "removed": []}


# ---------------------------------------------------------------------------
# TestLoadSignature
# ---------------------------------------------------------------------------


class TestLoadSignature:
    """Tests for SkillSigner.load_signature."""

    def test_load_existing(self, tmp_path: Path) -> None:
        """Loads an existing .schemapin.sig file."""
        skill = tmp_path / "skill"
        skill.mkdir()
        sig_data = {"schemapin_version": "1.3", "skill_name": "test"}
        (skill / SIGNATURE_FILENAME).write_text(json.dumps(sig_data))
        loaded = SkillSigner.load_signature(skill)
        assert loaded == sig_data

    def test_missing_raises(self, tmp_path: Path) -> None:
        """Missing file raises FileNotFoundError."""
        skill = tmp_path / "nosig"
        skill.mkdir()
        with pytest.raises(FileNotFoundError):
            SkillSigner.load_signature(skill)


# ---------------------------------------------------------------------------
# TestSkillCLI
# ---------------------------------------------------------------------------


class TestSkillCLI:
    """Integration tests for CLI --skill flag."""

    def test_sign_and_verify_roundtrip(self, tmp_path: Path) -> None:
        """sign --skill + verify --skill --public-key roundtrip."""
        priv_pem, pub_pem = _make_keypair()

        # Write keys
        priv_path = tmp_path / "private.pem"
        pub_path = tmp_path / "public.pem"
        priv_path.write_text(priv_pem)
        pub_path.write_text(pub_pem)

        # Create skill
        skill = _create_skill_dir(
            tmp_path / "my-skill",
            {"SKILL.md": "---\nname: cli-test\n---\n# CLI test skill"},
        )

        # Sign via library (CLI delegates here)
        sig_doc = SkillSigner.sign_skill(
            skill, priv_pem, "example.com"
        )
        assert sig_doc["skill_name"] == "cli-test"

        # Verify with public key: the signature covers the whole document,
        # so verification goes through verify_skill_offline with a synthetic
        # discovery document (exactly what the CLI --public-key path does).
        root_hash, _manifest = SkillSigner.canonicalize_skill(skill)
        assert sig_doc["skill_hash"] == f"sha256:{root_hash.hex()}"
        pub_key = KeyManager.load_public_key_pem(pub_pem)
        valid = SignatureManager.verify_signature(
            SkillSigner.signing_input(sig_doc), sig_doc["signature"], pub_key
        )
        assert valid is True
        result = SkillSigner.verify_skill_offline(
            skill, {"schema_version": "1.4", "public_key_pem": pub_pem}, domain="example.com"
        )
        assert result.valid is True

    def test_sign_requires_domain(self, tmp_path: Path) -> None:
        """sign_skill requires a domain argument."""
        priv_pem, _ = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "# hi"},
        )
        # Domain is a required positional; calling without it would be a
        # TypeError at the Python level.
        with pytest.raises(TypeError):
            SkillSigner.sign_skill(skill, priv_pem)  # type: ignore[call-arg]


# ---------------------------------------------------------------------------
# TestSignatureExpiration (v1.4)
# ---------------------------------------------------------------------------


class TestSignatureExpiration:
    """Tests for the v1.4 ``expires_at`` additive field."""

    def test_sign_with_ttl_writes_expires_at(self, tmp_path: Path) -> None:
        """``SignOptions.expires_in`` writes ``expires_at`` and bumps the version."""
        priv_pem, _pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: ttl\n---\n# hi"},
        )
        opts = SignOptions(expires_in=timedelta(days=30))
        sig = SkillSigner.sign_with_options(
            skill, priv_pem, "example.com", opts
        )
        assert "expires_at" in sig
        assert sig["expires_at"].endswith("Z")
        assert sig["schemapin_version"] == "1.4"
        # Round-trip through disk to ensure the JSON contains the field.
        on_disk = SkillSigner.load_signature(skill)
        assert on_disk["expires_at"] == sig["expires_at"]

    def test_sign_without_ttl_omits_expires_at(self, tmp_path: Path) -> None:
        """Default ``sign_skill`` writes no ``expires_at`` (signed-document format)."""
        priv_pem, _pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: no-ttl\n---\n# hi"},
        )
        sig = SkillSigner.sign_skill(skill, priv_pem, "example.com")
        assert "expires_at" not in sig
        assert sig["schemapin_version"] == "1.4"
        raw = (skill / SIGNATURE_FILENAME).read_text(encoding="utf-8")
        assert "expires_at" not in raw

    def test_verify_with_future_ttl_passes_no_warning(self, tmp_path: Path) -> None:
        """Future-dated expiration verifies cleanly with no warning."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: future\n---\n# hi"},
        )
        opts = SignOptions(expires_in=timedelta(days=30))
        SkillSigner.sign_with_options(skill, priv_pem, "example.com", opts)
        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), tool_id="future"
        )
        assert result.valid is True
        assert result.expired is False
        assert result.expires_at is not None
        assert "signature_expired" not in result.warnings

    def test_verify_with_past_ttl_fails_closed(self, tmp_path: Path) -> None:
        """Past expiration is a hard SIGNATURE_EXPIRED failure by default."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: past\n---\n# hi"},
        )
        # Sign with a TTL that is already in the past (allowed at sign time).
        opts = SignOptions(expires_in=timedelta(days=-30))
        SkillSigner.sign_with_options(skill, priv_pem, "example.com", opts)

        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), tool_id="past"
        )
        assert result.valid is False
        assert result.error_code == ErrorCode.SIGNATURE_EXPIRED
        assert result.expired is True
        assert result.expires_at is not None

    def test_verify_with_past_ttl_allow_expired_degrades(self, tmp_path: Path) -> None:
        """``allow_expired=True`` restores the degraded-not-failed behavior."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: past\n---\n# hi"},
        )
        opts = SignOptions(expires_in=timedelta(days=-30))
        SkillSigner.sign_with_options(skill, priv_pem, "example.com", opts)

        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), tool_id="past", allow_expired=True
        )
        assert result.valid is True
        assert result.expired is True
        assert "signature_expired" in result.warnings

    def test_expiration_skew_window(self) -> None:
        """A timestamp inside the skew window is not expired."""
        from datetime import datetime, timezone

        from schemapin.verification import VerificationResult

        just_now = (datetime.now(timezone.utc) - timedelta(seconds=60)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        r = VerificationResult(valid=True).with_expiration_check(just_now)
        assert r.valid is True and r.expired is False
        long_ago = "2020-01-01T00:00:00Z"
        r = VerificationResult(valid=True).with_expiration_check(long_ago)
        assert r.valid is False and r.error_code == ErrorCode.SIGNATURE_EXPIRED

    def test_unparseable_expires_at_fails_closed(self) -> None:
        """Unparseable / non-RFC-3339 expires_at is rejected unless allow_expired."""
        from schemapin.verification import VerificationResult

        for bad in ("not-a-timestamp", "2020-01-01", "2020-01-01T00:00:00", "2020-01-01 00:00:00Z"):
            r = VerificationResult(valid=True).with_expiration_check(bad)
            assert r.valid is False, bad
            assert r.error_code == ErrorCode.SIGNATURE_EXPIRED
            r = VerificationResult(valid=True).with_expiration_check(bad, allow_expired=True)
            assert r.valid is True
            assert "signature_expires_at_unparseable" in r.warnings

    def test_expires_at_is_covered_by_signature(self, tmp_path: Path) -> None:
        """SP-1 regression: editing expires_at after signing invalidates the signature."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: strip\n---\n# hi"},
        )
        opts = SignOptions(expires_in=timedelta(days=-30))
        SkillSigner.sign_with_options(skill, priv_pem, "example.com", opts)
        sig = SkillSigner.load_signature(skill)
        # Expiry stripping: delete expires_at (and try the v1.3 downgrade).
        del sig["expires_at"]
        (skill / SIGNATURE_FILENAME).write_text(json.dumps(sig), encoding="utf-8")
        r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem), tool_id="strip")
        assert r.valid is False and r.error_code == ErrorCode.SIGNATURE_INVALID
        sig["schemapin_version"] = "1.3"
        (skill / SIGNATURE_FILENAME).write_text(json.dumps(sig), encoding="utf-8")
        r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem), tool_id="strip")
        assert r.valid is False and r.error_code == ErrorCode.SIGNATURE_INVALID

    def test_to_dict_includes_v1_4_fields(self, tmp_path: Path) -> None:
        """Serialized result surfaces ``expired`` / ``expires_at`` only when set."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill",
            {"SKILL.md": "---\nname: tod\n---\n# hi"},
        )
        opts = SignOptions(expires_in=timedelta(days=30))
        SkillSigner.sign_with_options(skill, priv_pem, "example.com", opts)
        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), tool_id="tod"
        )
        d = result.to_dict()
        assert "expires_at" in d
        # Future TTL: ``expired`` False is the default and should be omitted.
        assert "expired" not in d


class TestSchemaVersionBinding:
    """v1.4 alpha.2: schema_version + previous_hash lineage chain."""

    def test_sign_with_schema_version_writes_field(self, tmp_path: Path) -> None:
        priv_pem, _ = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill", {"SKILL.md": "---\nname: ver\n---\n"}
        )
        opts = SignOptions(schema_version="2.1.0")
        sig = SkillSigner.sign_with_options(skill, priv_pem, "example.com", opts)
        assert sig["schema_version"] == "2.1.0"
        assert sig["schemapin_version"] == "1.4"
        on_disk = SkillSigner.load_signature(skill)
        assert on_disk["schema_version"] == "2.1.0"

    def test_sign_without_lineage_omits_fields(self, tmp_path: Path) -> None:
        priv_pem, _ = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill", {"SKILL.md": "---\nname: nv\n---\n"}
        )
        sig = SkillSigner.sign_skill(skill, priv_pem, "example.com")
        assert "schema_version" not in sig
        assert "previous_hash" not in sig
        raw = (skill / SIGNATURE_FILENAME).read_text(encoding="utf-8")
        assert "schema_version" not in raw
        assert "previous_hash" not in raw

    def test_sign_with_previous_hash_writes_field(self, tmp_path: Path) -> None:
        priv_pem, _ = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill", {"SKILL.md": "---\nname: ch\n---\n"}
        )
        opts = SignOptions(previous_hash="sha256:abcdef")
        sig = SkillSigner.sign_with_options(skill, priv_pem, "example.com", opts)
        assert sig["previous_hash"] == "sha256:abcdef"
        assert sig["schemapin_version"] == "1.4"

    def test_verify_chain_matches(self, tmp_path: Path) -> None:
        priv_pem, _ = _make_keypair()
        s1 = _create_skill_dir(tmp_path / "v1", {"SKILL.md": "---\nname: v1\n---\n"})
        v1 = SkillSigner.sign_skill(s1, priv_pem, "example.com")

        s2 = _create_skill_dir(tmp_path / "v2", {"SKILL.md": "---\nname: v2\n---\n"})
        opts = SignOptions(previous_hash=v1["skill_hash"])
        v2 = SkillSigner.sign_with_options(s2, priv_pem, "example.com", opts)

        # Returns None on success
        assert verify_chain(v2, v1) is None

    def test_verify_chain_no_previous_hash_errors(self, tmp_path: Path) -> None:
        priv_pem, _ = _make_keypair()
        s1 = _create_skill_dir(tmp_path / "v1", {"SKILL.md": "---\nname: v1\n---\n"})
        s2 = _create_skill_dir(tmp_path / "v2", {"SKILL.md": "---\nname: v2\n---\n"})
        v1 = SkillSigner.sign_skill(s1, priv_pem, "example.com")
        v2 = SkillSigner.sign_skill(s2, priv_pem, "example.com")
        with pytest.raises(ChainError, match="no previous_hash"):
            verify_chain(v2, v1)

    def test_verify_chain_mismatch_errors(self, tmp_path: Path) -> None:
        priv_pem, _ = _make_keypair()
        s1 = _create_skill_dir(tmp_path / "v1", {"SKILL.md": "---\nname: v1\n---\n"})
        s2 = _create_skill_dir(tmp_path / "v2", {"SKILL.md": "---\nname: v2\n---\n"})
        v1 = SkillSigner.sign_skill(s1, priv_pem, "example.com")
        opts = SignOptions(previous_hash="sha256:not-the-real-prior-hash")
        v2 = SkillSigner.sign_with_options(s2, priv_pem, "example.com", opts)
        with pytest.raises(ChainError, match="mismatch"):
            verify_chain(v2, v1)

    def test_verify_skill_offline_surfaces_lineage(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "s", {"SKILL.md": "---\nname: lin\n---\n"}
        )
        opts = SignOptions(
            schema_version="3.2.1", previous_hash="sha256:deadbeef"
        )
        SkillSigner.sign_with_options(skill, priv_pem, "example.com", opts)
        result = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), tool_id="lin"
        )
        assert result.valid
        assert result.schema_version == "3.2.1"
        assert result.previous_hash == "sha256:deadbeef"
        d = result.to_dict()
        assert d["schema_version"] == "3.2.1"
        assert d["previous_hash"] == "sha256:deadbeef"

    def test_combined_v1_4_fields_round_trip(self, tmp_path: Path) -> None:
        priv_pem, _ = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "s", {"SKILL.md": "---\nname: combo\n---\n"}
        )
        opts = SignOptions(
            expires_in=timedelta(days=180),
            schema_version="1.0.0",
            previous_hash="sha256:cafebabe",
        )
        sig = SkillSigner.sign_with_options(skill, priv_pem, "example.com", opts)
        assert sig["schemapin_version"] == "1.4"
        assert "expires_at" in sig
        assert sig["schema_version"] == "1.0.0"
        assert sig["previous_hash"] == "sha256:cafebabe"
        on_disk = SkillSigner.load_signature(skill)
        assert on_disk["expires_at"] == sig["expires_at"]
        assert on_disk["schema_version"] == "1.0.0"
        assert on_disk["previous_hash"] == "sha256:cafebabe"


# ---------------------------------------------------------------------------
# Signed signature document, domain binding, hashing v2 (SP-1, 8, 12, 13, 14)
# ---------------------------------------------------------------------------


def _sign_legacy_v13(skill: Path, priv_pem: str, domain: str) -> Dict[str, Any]:
    """Produce a pre-1.4 root-hash-only signature document for compatibility tests."""
    root_hash, manifest = SkillSigner.canonicalize_skill_v1(skill)
    priv = KeyManager.load_private_key_pem(priv_pem)
    sig = {
        "schemapin_version": "1.3",
        "skill_name": "legacy",
        "skill_hash": f"sha256:{root_hash.hex()}",
        "signature": SignatureManager.sign_hash(root_hash, priv),
        "signed_at": "2026-01-01T00:00:00Z",
        "domain": domain,
        "signer_kid": KeyManager.calculate_key_fingerprint(priv.public_key()),
        "file_manifest": manifest,
    }
    (skill / SIGNATURE_FILENAME).write_text(json.dumps(sig), encoding="utf-8")
    return sig


class TestSignedSignatureDocument:
    """SP-1: every metadata field is covered by the signature."""

    @pytest.mark.parametrize(
        "field,value",
        [
            ("schema_version", "9.9.9"),
            ("previous_hash", "sha256:" + "ab" * 32),
            ("skill_name", "payments-tool"),
            ("domain", "good.example.com"),
            ("signer_kid", "sha256:" + "00" * 32),
            ("signed_at", "2030-01-01T00:00:00Z"),
            ("canonicalization", "schemapin-v1"),
        ],
    )
    def test_metadata_tamper_invalidates(self, tmp_path: Path, field: str, value: str) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "---\nname: s\n---\n# hi"})
        SkillSigner.sign_with_options(
            skill, priv_pem, "example.com", SignOptions(schema_version="1.0.0")
        )
        sig = SkillSigner.load_signature(skill)
        sig[field] = value
        (skill / SIGNATURE_FILENAME).write_text(json.dumps(sig), encoding="utf-8")
        r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem))
        assert r.valid is False
        assert r.error_code in (ErrorCode.SIGNATURE_INVALID, ErrorCode.DOMAIN_INVALID)

    def test_manifest_tamper_invalidates(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi", "a.txt": "A"})
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        sig = SkillSigner.load_signature(skill)
        sig["file_manifest"]["extra.txt"] = "sha256:" + "00" * 32
        (skill / SIGNATURE_FILENAME).write_text(json.dumps(sig), encoding="utf-8")
        r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem))
        assert r.valid is False and r.error_code == ErrorCode.SIGNATURE_INVALID

    def test_skill_hash_is_verified(self, tmp_path: Path) -> None:
        """SP-14: skill_hash must equal the recomputed root hash."""
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        sig = SkillSigner.sign_skill(skill, priv_pem, "example.com")
        root_hash, _ = SkillSigner.canonicalize_skill(skill)
        assert sig["skill_hash"] == f"sha256:{root_hash.hex()}"
        # Lineage splice attempt: a different (validly signed) artifact
        # whose doc claims to be this skill fails on skill_hash.
        other = _create_skill_dir(tmp_path / "other", {"SKILL.md": "# other"})
        SkillSigner.sign_skill(other, priv_pem, "example.com")
        other_sig = SkillSigner.load_signature(other)
        (skill / SIGNATURE_FILENAME).write_text(json.dumps(other_sig), encoding="utf-8")
        r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem))
        assert r.valid is False and r.error_code == ErrorCode.SIGNATURE_INVALID
        assert "skill_hash" in (r.error_message or "")

    def test_unknown_fields_are_ignored_not_signed(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        sig = SkillSigner.load_signature(skill)
        sig["x-extra"] = "ignored"
        (skill / SIGNATURE_FILENAME).write_text(json.dumps(sig), encoding="utf-8")
        assert SkillSigner.verify_skill_offline(skill, _discovery(pub_pem)).valid is True

    def test_legacy_v13_document_still_verifies_with_warning(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi", "sub/x.txt": "x"})
        _sign_legacy_v13(skill, priv_pem, "example.com")
        r = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), domain="example.com", allow_legacy_signatures=True
        )
        assert r.valid is True
        assert "legacy_signature_format" in r.warnings

    def test_legacy_v13_document_is_rejected_by_default(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        _sign_legacy_v13(skill, priv_pem, "example.com")
        disc = _discovery(pub_pem)
        for r in (
            SkillSigner.verify_skill_offline(skill, disc, domain="example.com"),
            SkillSigner.verify_skill_offline_with_dns(skill, disc, domain="example.com"),
        ):
            assert r.valid is False
            assert r.error_code == ErrorCode.SIGNATURE_INVALID
            assert "allow_legacy_signatures" in (r.error_message or "")
            assert 'schemapin_version "1.3"' in (r.error_message or "")

    def test_legacy_walk_enforces_caps(self, tmp_path: Path, monkeypatch) -> None:
        import schemapin.skill as skill_mod

        skill = _create_skill_dir(
            tmp_path / "skill", {"a.txt": "aaaa", "b.txt": "bbbb", "c.txt": "cccc"}
        )
        monkeypatch.setattr(skill_mod, "MAX_SKILL_FILES", 2)
        with pytest.raises(SkillCanonicalizationError, match="files"):
            SkillSigner.canonicalize_skill_v1(skill)
        monkeypatch.setattr(skill_mod, "MAX_SKILL_FILES", 10_000)
        monkeypatch.setattr(skill_mod, "MAX_SKILL_TOTAL_BYTES", 10)
        with pytest.raises(SkillCanonicalizationError, match="bytes"):
            SkillSigner.canonicalize_skill_v1(skill)

    def test_size_cap_is_checked_before_reading(self, tmp_path: Path, monkeypatch) -> None:
        import builtins

        import schemapin.skill as skill_mod

        skill = _create_skill_dir(tmp_path / "skill", {"big.bin": "x" * 64})
        monkeypatch.setattr(skill_mod, "MAX_SKILL_TOTAL_BYTES", 16)
        real_open = builtins.open

        def guarded_open(path, *args, **kwargs):
            assert not str(path).endswith("big.bin"), "oversized file was opened"
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", guarded_open)
        with pytest.raises(SkillCanonicalizationError, match="bytes"):
            SkillSigner.canonicalize_skill(skill)

    def test_read_is_bounded_when_file_grows_after_stat(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import schemapin.skill as skill_mod

        skill = _create_skill_dir(tmp_path / "skill", {"grow.bin": "x" * 64})
        monkeypatch.setattr(skill_mod, "MAX_SKILL_TOTAL_BYTES", 16)

        class FakeStat:
            st_size = 1

        monkeypatch.setattr(Path, "lstat", lambda self: FakeStat())
        with pytest.raises(SkillCanonicalizationError, match="bytes"):
            skill_mod._read_capped(skill / "grow.bin", 0, 0)

    def test_oversized_signature_file_is_rejected(self, tmp_path: Path, monkeypatch) -> None:
        import schemapin.skill as skill_mod

        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        monkeypatch.setattr(skill_mod, "MAX_SIGNATURE_FILE_BYTES", 32)
        with pytest.raises(ValueError, match="exceeds"):
            SkillSigner.load_signature(skill)
        r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem))
        assert r.valid is False and r.error_code == ErrorCode.SIGNATURE_INVALID

    @pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory modes")
    def test_unreadable_directory_aborts_hashing(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(
            tmp_path / "skill", {"SKILL.md": "# hi", "hidden/payload.sh": "rm -rf /"}
        )
        hidden = skill / "hidden"
        hidden.chmod(0o000)
        try:
            with pytest.raises(SkillCanonicalizationError, match="cannot read directory"):
                SkillSigner.canonicalize_skill(skill)
            with pytest.raises(SkillCanonicalizationError, match="cannot read directory"):
                SkillSigner.canonicalize_skill_v1(skill)
        finally:
            hidden.chmod(0o755)

    def test_version_with_trailing_newline_is_rejected(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        sig = SkillSigner.sign_skill(skill, priv_pem, "example.com")
        sig["schemapin_version"] = "1.4\n"
        r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem), signature_data=sig)
        assert r.valid is False and r.error_code == ErrorCode.SIGNATURE_INVALID
        assert "unsupported schemapin_version" in (r.error_message or "")

    def test_non_string_public_key_pem_is_a_structured_failure(self, tmp_path: Path) -> None:
        priv_pem, _ = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        for bad in (12345, ["-----BEGIN PUBLIC KEY-----"], {"a": 1}, True, None):
            r = SkillSigner.verify_skill_offline(
                skill, {"schema_version": "1.4", "public_key_pem": bad}
            )
            assert r.valid is False and r.error_code == ErrorCode.DISCOVERY_INVALID

    def test_legacy_signature_cannot_be_upgraded_to_v14(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        sig = _sign_legacy_v13(skill, priv_pem, "example.com")
        sig["schemapin_version"] = "1.4"
        (skill / SIGNATURE_FILENAME).write_text(json.dumps(sig), encoding="utf-8")
        r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem))
        assert r.valid is False

    def test_verify_chain_rejects_legacy_documents(self) -> None:
        with pytest.raises(ChainError):
            verify_chain(
                {"schemapin_version": "1.4", "previous_hash": "sha256:aa"},
                {"schemapin_version": "1.3", "skill_hash": "sha256:aa"},
            )


class TestDomainBinding:
    """SP-8: the signature's domain is display-only; the caller binds the domain."""

    def test_offline_domain_mismatch(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        SkillSigner.sign_skill(skill, priv_pem, "evil.example.com")
        store = KeyPinStore()
        r = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), pin_store=store, tool_id="calc", domain="good.example.com"
        )
        assert r.valid is False and r.error_code == ErrorCode.DOMAIN_MISMATCH
        assert store.get_pinned("calc", "good.example.com") is None
        assert store.get_pinned("calc", "evil.example.com") is None

    def test_offline_domain_bound_reports_bound_domain(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        SkillSigner.sign_skill(skill, priv_pem, "Example.COM")
        r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem), domain="example.com")
        assert r.valid is True and r.domain == "example.com"
        assert "domain_unbound" not in r.warnings
        r2 = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem))
        assert r2.valid is True and "domain_unbound" in r2.warnings

    def test_resolver_path_binds_domain_before_network(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        SkillSigner.sign_skill(skill, priv_pem, "good.example.com")

        class Exploding(SchemaResolver):
            def resolve_discovery(self, domain):  # pragma: no cover - must not run
                raise AssertionError("network must not be touched on domain mismatch")

            def resolve_revocation(self, domain, discovery):  # pragma: no cover
                raise AssertionError("unreachable")

        r = SkillSigner.verify_skill_with_resolver(skill, "evil.example.com", resolver=Exploding())
        assert r.valid is False and r.error_code == ErrorCode.DOMAIN_MISMATCH

    def test_invalid_domain_rejected(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        for bad in ("../skills/evil/key", "localhost", "http://example.com", "10.0.0.1"):
            r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem), domain=bad)
            assert r.valid is False and r.error_code == ErrorCode.DOMAIN_INVALID, bad


class TestPinAfterVerify:
    """A failed verification must never leave a pin behind."""

    def test_failed_signature_does_not_pin(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        _other_priv, other_pub = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        store = KeyPinStore()
        r = SkillSigner.verify_skill_offline(
            skill, _discovery(other_pub), pin_store=store, tool_id="t", domain="example.com"
        )
        assert r.valid is False and r.error_code == ErrorCode.SIGNATURE_INVALID
        assert store.get_pinned("t", "example.com") is None
        r = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), pin_store=store, tool_id="t", domain="example.com"
        )
        assert r.valid is True and r.key_pinning.status == "first_use"
        assert store.get_pinned("t", "example.com") is not None

    def test_expired_does_not_pin(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        SkillSigner.sign_with_options(
            skill, priv_pem, "example.com", SignOptions(expires_in=timedelta(days=-1))
        )
        store = KeyPinStore()
        r = SkillSigner.verify_skill_offline(
            skill, _discovery(pub_pem), pin_store=store, tool_id="t", domain="example.com"
        )
        assert r.valid is False and store.get_pinned("t", "example.com") is None


class TestSkillHashingV2:
    """SP-12 / SP-13: symlink policy and length-prefixed hashing."""

    def test_symlink_file_rejected(self, tmp_path: Path) -> None:
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        (tmp_path / "outside.txt").write_text("unsigned")
        (skill / "link.txt").symlink_to(tmp_path / "outside.txt")
        with pytest.raises(SkillCanonicalizationError):
            SkillSigner.canonicalize_skill(skill)

    def test_symlink_dir_rejected(self, tmp_path: Path) -> None:
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        (tmp_path / "other").mkdir()
        (tmp_path / "other" / "x.txt").write_text("x")
        (skill / "examples").symlink_to(tmp_path / "other", target_is_directory=True)
        with pytest.raises(SkillCanonicalizationError):
            SkillSigner.canonicalize_skill(skill)

    def test_symlink_added_after_signing_fails_verification(self, tmp_path: Path) -> None:
        priv_pem, pub_pem = _make_keypair()
        skill = _create_skill_dir(tmp_path / "skill", {"SKILL.md": "# hi"})
        SkillSigner.sign_skill(skill, priv_pem, "example.com")
        (tmp_path / "outside.txt").write_text("unsigned")
        (skill / "helper.sh").symlink_to(tmp_path / "outside.txt")
        r = SkillSigner.verify_skill_offline(skill, _discovery(pub_pem))
        assert r.valid is False
        assert r.error_code == ErrorCode.SCHEMA_CANONICALIZATION_FAILED

    def test_path_content_boundary_is_not_malleable(self, tmp_path: Path) -> None:
        a = _create_skill_dir(tmp_path / "a", {"run.sh.disabled": "\necho hi"})
        b = _create_skill_dir(tmp_path / "b", {"run.sh": ".disabled\necho hi"})
        ha, _ = SkillSigner.canonicalize_skill(a)
        hb, _ = SkillSigner.canonicalize_skill(b)
        assert ha != hb
        # The legacy algorithm collides on exactly this re-split (SP-13).
        la, _ = SkillSigner.canonicalize_skill_v1(a)
        lb, _ = SkillSigner.canonicalize_skill_v1(b)
        assert la == lb

    def test_nested_sig_file_is_content(self, tmp_path: Path) -> None:
        skill = _create_skill_dir(
            tmp_path / "skill", {"SKILL.md": "# hi", "nested/.schemapin.sig": "{}"}
        )
        _, manifest = SkillSigner.canonicalize_skill(skill)
        assert "nested/.schemapin.sig" in manifest
        assert ".schemapin.sig" not in manifest

    def test_file_count_cap(self, tmp_path: Path, monkeypatch) -> None:
        import schemapin.skill as skill_mod

        skill = _create_skill_dir(tmp_path / "skill", {"a": "1", "b": "2", "c": "3"})
        monkeypatch.setattr(skill_mod, "MAX_SKILL_FILES", 2)
        with pytest.raises(SkillCanonicalizationError):
            SkillSigner.canonicalize_skill(skill)
