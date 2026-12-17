"""Cross-language conformance: canonicalization corpus shared by all SDKs.

Every vector under ``tests/cross-language/canonicalization/`` is asserted by
the Python, JavaScript, Go and Rust suites. A vector with ``reject: true``
must fail to parse or canonicalize; otherwise the canonical bytes and their
SHA-256 must match exactly.
"""

import glob
import hashlib
import json
import os

import pytest

from schemapin.core import CanonicalizationError, SchemaPinCore
from schemapin.crypto import KeyManager, SignatureManager
from schemapin.verification import ErrorCode

FIXTURES = os.path.join(
    os.path.dirname(__file__), "..", "..", "tests", "cross-language"
)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CORPUS = os.path.join(ROOT, "tests", "cross-language", "canonicalization")


def _vectors():
    paths = sorted(glob.glob(os.path.join(CORPUS, "*.json")))
    assert paths, f"no canonicalization vectors found under {CORPUS}"
    for path in paths:
        with open(path, encoding="utf-8") as f:
            yield pytest.param(json.load(f), id=os.path.basename(path))


@pytest.mark.parametrize("vector", list(_vectors()))
def test_canonicalization_vector(vector):
    if vector["reject"]:
        with pytest.raises(CanonicalizationError):
            SchemaPinCore.canonicalize_schema(
                SchemaPinCore.parse_schema_json(vector["input"])
            )
        return
    parsed = SchemaPinCore.parse_schema_json(vector["input"])
    canonical = SchemaPinCore.canonicalize_schema(parsed)
    assert canonical == vector["expected_canonical"]
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert digest == vector["expected_sha256"]
    # Idempotence: canonical output re-parses and re-canonicalizes identically.
    assert (
        SchemaPinCore.canonicalize_schema(SchemaPinCore.parse_schema_json(canonical))
        == canonical
    )


# ---------------------------------------------------------------------------
# Fixed ECDSA signature vector (SP-2) and key-policy fixtures (SP-10, SP-19)
# ---------------------------------------------------------------------------

SIGNATURES = os.path.join(ROOT, "tests", "cross-language", "signatures")
KEYS = os.path.join(ROOT, "tests", "cross-language", "keys")


def _load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def test_schema_signature_vector_verifies():
    from schemapin.crypto import KeyManager, SignatureManager

    v = _load_json(os.path.join(SIGNATURES, "schema-signature.json"))
    canonical = SchemaPinCore.canonicalize_schema(v["schema"])
    assert canonical == v["canonical"]
    digest = SchemaPinCore.hash_canonical(canonical)
    assert digest.hex() == v["sha256"]
    public_key = KeyManager.load_public_key_pem(v["public_key_pem"])
    assert KeyManager.calculate_key_fingerprint(public_key) == v["key_fingerprint"]
    assert SignatureManager.verify_schema_signature(digest, v["signature"], public_key)
    # Tampered schema must fail.
    tampered = SchemaPinCore.canonicalize_and_hash(v["tampered_schema"])
    assert not SignatureManager.verify_schema_signature(tampered, v["signature"], public_key)
    # DER trailing bytes must fail.
    assert not SignatureManager.verify_schema_signature(
        digest, v["signature_with_trailing_byte"], public_key
    )


@pytest.mark.parametrize("name", ["reject-p384-public.pem", "reject-rsa2048-public.pem"])
def test_non_p256_public_keys_rejected(name):
    from schemapin.crypto import KeyManager

    with open(os.path.join(KEYS, name), encoding="utf-8") as f:
        pem = f.read()
    with pytest.raises(ValueError):
        KeyManager.load_public_key_pem(pem)
    with pytest.raises(ValueError):
        KeyManager.calculate_key_fingerprint_from_pem(pem)


# ---------------------------------------------------------------------------
# Skill-directory fixtures (SP-1, SP-12, SP-13, SP-14)
# ---------------------------------------------------------------------------

SKILL_FIXTURES = os.path.join(ROOT, "tests", "cross-language", "skill")


@pytest.fixture
def skill_expected():
    return _load_json(os.path.join(SKILL_FIXTURES, "expected.json"))


def test_skill_fixture_v14_hashes_and_verifies(skill_expected):
    from schemapin.skill import SkillSigner

    skill_dir = os.path.join(SKILL_FIXTURES, skill_expected["v14"]["skill_dir"])
    root_hash, manifest = SkillSigner.canonicalize_skill(skill_dir)
    assert f"sha256:{root_hash.hex()}" == skill_expected["v14"]["skill_hash"]
    assert manifest == skill_expected["v14"]["file_manifest"]
    result = SkillSigner.verify_skill_offline(
        skill_dir, skill_expected["discovery"], domain=skill_expected["domain"]
    )
    assert result.valid is True, result
    assert "legacy_signature_format" not in result.warnings
    assert result.schema_version == "1.0.0"


def test_skill_fixture_v14_tampered_fields_fail(skill_expected, tmp_path):
    import shutil

    from schemapin.skill import SIGNATURE_FILENAME, SkillSigner

    src = os.path.join(SKILL_FIXTURES, skill_expected["v14"]["skill_dir"])
    for field in skill_expected["v14"]["signed_fields_tamper_must_fail"]:
        dst = tmp_path / field
        shutil.copytree(src, dst)
        sig = SkillSigner.load_signature(dst)
        sig[field] = "tampered" if field != "skill_hash" else "sha256:" + "00" * 32
        (dst / SIGNATURE_FILENAME).write_text(json.dumps(sig), encoding="utf-8")
        result = SkillSigner.verify_skill_offline(dst, skill_expected["discovery"])
        assert result.valid is False, field
    # Content tamper
    dst = tmp_path / "content"
    shutil.copytree(src, dst)
    (dst / "scripts" / "run.sh").write_text("#!/bin/sh\nrm -rf /\n")
    assert SkillSigner.verify_skill_offline(dst, skill_expected["discovery"]).valid is False


def test_skill_fixture_legacy_v13_verifies(skill_expected):
    from schemapin.skill import SkillSigner

    skill_dir = os.path.join(SKILL_FIXTURES, skill_expected["legacy_v13"]["skill_dir"])
    root_hash, manifest = SkillSigner.canonicalize_skill_v1(skill_dir)
    assert f"sha256:{root_hash.hex()}" == skill_expected["legacy_v13"]["skill_hash"]
    assert manifest == skill_expected["legacy_v13"]["file_manifest"]
    # Legacy signatures are rejected unless the caller opts in.
    rejected = SkillSigner.verify_skill_offline(
        skill_dir, skill_expected["discovery"], domain=skill_expected["domain"]
    )
    assert rejected.valid is False
    assert rejected.error_code == ErrorCode.SIGNATURE_INVALID
    assert "allow_legacy_signatures" in (rejected.error_message or "")
    result = SkillSigner.verify_skill_offline(
        skill_dir,
        skill_expected["discovery"],
        domain=skill_expected["domain"],
        allow_legacy_signatures=True,
    )
    assert result.valid is True, result
    assert "legacy_signature_format" in result.warnings


def test_compressed_point_key_has_the_same_fingerprint():
    """A compressed-point SPKI must fingerprint as its uncompressed form."""
    with open(
        os.path.join(FIXTURES, "signatures", "compressed-key.json"), encoding="utf-8"
    ) as f:
        vec = json.load(f)
    for pem in (vec["public_key_pem_compressed"], vec["public_key_pem_uncompressed"]):
        assert KeyManager.calculate_key_fingerprint_from_pem(pem) == vec["fingerprint"]
    assert vec["fingerprint"] != "sha256:" + vec["compressed_spki_sha256"]

    with open(
        os.path.join(FIXTURES, "signatures", "schema-signature.json"), encoding="utf-8"
    ) as f:
        sig_vec = json.load(f)
    key = KeyManager.load_public_key_pem(vec["public_key_pem_compressed"])
    digest = SchemaPinCore.canonicalize_and_hash(sig_vec["schema"])
    assert SignatureManager.verify_schema_signature(digest, sig_vec["signature"], key)
