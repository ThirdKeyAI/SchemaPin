#!/usr/bin/env python3
"""SchemaPin schema verification tool."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from schemapin.core import SchemaPinCore
from schemapin.crypto import KeyManager, SignatureManager
from schemapin.discovery import PublicKeyDiscovery
from schemapin.domain import (
    InvalidDomainError,
    validate_domain,
    validate_revocation_endpoint,
)
from schemapin.pinning import KeyPinning, PinningPolicy
from schemapin.resolver import SchemaResolver, WellKnownResolver
from schemapin.revocation import (
    RevocationFetchError,
    check_revocation,
    fetch_revocation_document,
)
from schemapin.skill import SkillSigner
from schemapin.utils import SchemaVerificationWorkflow


def parse_signed_schema(text: str) -> Dict[str, Any]:
    """Parse a signed-schema envelope, rejecting duplicate object keys.

    A lenient parser keeps the last of two duplicate keys, so the schema
    that is verified could differ from the one another parser reads.
    """
    signed_schema = SchemaPinCore.parse_schema_json(text)
    if not isinstance(signed_schema, dict) or not all(
        field in signed_schema for field in ('schema', 'signature')
    ):
        raise ValueError("Invalid signed schema format - missing required fields")
    return signed_schema


def load_signed_schema(schema_path: Path) -> Dict[str, Any]:
    """Load and validate signed schema from file."""
    try:
        return parse_signed_schema(schema_path.read_text())
    except Exception as e:
        raise ValueError(f"Failed to load signed schema from {schema_path}: {e}")


def load_public_key(key_path: Path) -> Any:
    """Load public key from file."""
    try:
        key_data = key_path.read_text()
        return KeyManager.load_public_key_pem(key_data)
    except Exception as e:
        raise ValueError(f"Failed to load public key from {key_path}: {e}")


def verify_with_public_key(
    schema: Dict[str, Any],
    signature: str,
    public_key_path: Path
) -> Dict[str, Any]:
    """Verify schema with provided public key."""
    public_key = load_public_key(public_key_path)
    schema_hash = SchemaPinCore.canonicalize_and_hash(schema)

    is_valid = SignatureManager.verify_schema_signature(
        schema_hash, signature, public_key
    )

    fingerprint = KeyManager.calculate_key_fingerprint(public_key)

    return {
        'valid': is_valid,
        'verification_method': 'public_key',
        'key_fingerprint': fingerprint,
        'key_source': str(public_key_path)
    }


def _key_not_revoked(public_key_pem: str, domain: str, well_known: Dict[str, Any]) -> bool:
    """Fail-closed revocation check against an already fetched discovery document."""
    if PublicKeyDiscovery.check_key_revocation(
        public_key_pem, well_known.get('revoked_keys', [])
    ):
        return False
    endpoint = well_known.get('revocation_endpoint')
    if endpoint is None or endpoint == "":
        return True
    try:
        validate_revocation_endpoint(endpoint, domain)
        doc = fetch_revocation_document(endpoint)
        check_revocation(
            doc, KeyManager.calculate_key_fingerprint_from_pem(public_key_pem)
        )
    except (RevocationFetchError, ValueError):
        return False
    return True


def _verify_first_use_interactive(
    workflow: SchemaVerificationWorkflow,
    schema: Dict[str, Any],
    signature: str,
    domain: str,
    tool_id: str,
) -> Dict[str, Any]:
    """Prompt for a first-use key, then verify with (and pin) that same key.

    The discovery document is fetched once: the key shown in the prompt is
    the key the signature is checked against and the key that is pinned.
    """
    from schemapin.interactive import InteractivePinningManager, UserDecision

    def failure(error: str) -> Dict[str, Any]:
        return {
            'valid': False,
            'pinned': False,
            'first_use': True,
            'error': error,
            'verification_method': 'discovery_interactive',
        }

    well_known = PublicKeyDiscovery.fetch_well_known(domain)
    public_key_pem = well_known.get('public_key_pem') if well_known else None
    if not isinstance(public_key_pem, str) or not public_key_pem:
        return failure('Could not discover public key')

    developer_info = {
        'developer_name': well_known.get('developer_name', 'Unknown'),
        'schema_version': well_known.get('schema_version', '1.0'),
        'contact': well_known.get('contact', ''),
    }

    if workflow.pinning.get_domain_policy(domain) == PinningPolicy.ALWAYS_TRUST:
        decision = UserDecision.ACCEPT
    else:
        decision = InteractivePinningManager().prompt_first_time_key(
            tool_id, domain, public_key_pem, developer_info
        )

    if decision == UserDecision.NEVER_TRUST:
        workflow.pinning.set_domain_policy(domain, PinningPolicy.NEVER_TRUST)
        return failure('User chose to never trust this domain')
    if decision == UserDecision.ALWAYS_TRUST:
        workflow.pinning.set_domain_policy(domain, PinningPolicy.ALWAYS_TRUST)
        should_pin = True
    elif decision == UserDecision.ACCEPT:
        should_pin = True
    elif decision == UserDecision.TEMPORARY_ACCEPT:
        # Accept once: verify with the key, never pin it.
        should_pin = False
    else:
        return failure('User rejected key')

    if not _key_not_revoked(public_key_pem, domain, well_known):
        return failure('Public key has been revoked or its status is unavailable')

    try:
        public_key = KeyManager.load_public_key_pem(public_key_pem)
        schema_hash = SchemaPinCore.canonicalize_and_hash(schema)
    except Exception as e:
        return failure(str(e))
    valid = SignatureManager.verify_schema_signature(schema_hash, signature, public_key)

    pinned = False
    if valid and should_pin:
        developer_name = well_known.get('developer_name')
        pinned = workflow.pinning.pin_key(
            tool_id,
            public_key_pem,
            domain,
            developer_name if isinstance(developer_name, str) else None,
        )
    return {
        'valid': valid,
        'pinned': pinned,
        'first_use': True,
        'error': None if valid else 'Signature verification failed',
        'developer_info': developer_info,
        'key_fingerprint': KeyManager.calculate_key_fingerprint(public_key),
        'verification_method': 'discovery_interactive',
    }


def verify_with_discovery(
    schema: Dict[str, Any],
    signature: str,
    domain: str,
    tool_id: Optional[str] = None,
    pinning_db: Optional[str] = None,
    interactive: bool = False,
    auto_pin: bool = False
) -> Dict[str, Any]:
    """Verify schema using discovery and optional pinning."""
    workflow = SchemaVerificationWorkflow(pinning_db)

    if interactive and tool_id:
        method = 'discovery_interactive'
        try:
            domain = validate_domain(domain)
        except InvalidDomainError as e:
            return {
                'valid': False,
                'error': f'Invalid domain: {e}',
                'verification_method': method,
            }

        if workflow.pinning.get_domain_policy(domain) == PinningPolicy.NEVER_TRUST:
            return {
                'valid': False,
                'error': 'Domain is marked never-trust',
                'verification_method': method,
            }

        if not workflow.pinning.get_pinned_key(tool_id, domain):
            return _verify_first_use_interactive(
                workflow, schema, signature, domain, tool_id
            )

        # A pin exists: verify against it and never pin anything new.
        auto_pin = False

    # Use standard verification workflow
    result = workflow.verify_schema(
        schema, signature, tool_id or 'unknown', domain, auto_pin
    )

    result['verification_method'] = 'discovery'
    if interactive:
        result['verification_method'] = 'discovery_interactive'

    return result


class _RecordingResolver(SchemaResolver):
    """Wraps a resolver and remembers the discovery document it returned."""

    def __init__(self, inner: SchemaResolver):
        self._inner = inner
        self.discovery: Optional[Dict[str, Any]] = None

    def resolve_discovery(self, domain: str) -> Optional[Dict[str, Any]]:
        self.discovery = self._inner.resolve_discovery(domain)
        return self.discovery

    def resolve_revocation(self, domain: str, discovery: Dict[str, Any]):
        return self._inner.resolve_revocation(domain, discovery)


class PersistentPinStore:
    """``KeyPinStore``-compatible view of the persistent ``--pinning-db`` store.

    Skill verification pins by fingerprint; the database stores the PEM. The
    PEM is taken from the discovery document the resolver just returned and
    is only written when its fingerprint is the one that was verified.
    """

    def __init__(self, pinning: KeyPinning, resolver: _RecordingResolver):
        self._pinning = pinning
        self._resolver = resolver

    def check(self, tool_id: str, domain: str, fingerprint: str) -> str:
        pinned_pem = self._pinning.get_pinned_key(tool_id, domain)
        if not pinned_pem:
            return "first_use"
        try:
            pinned = KeyManager.calculate_key_fingerprint_from_pem(pinned_pem)
        except Exception:
            return "changed"
        return "pinned" if pinned == fingerprint else "changed"

    def pin(self, tool_id: str, domain: str, fingerprint: str) -> None:
        discovery = self._resolver.discovery or {}
        pem = discovery.get("public_key_pem")
        if (
            not isinstance(pem, str)
            or KeyManager.calculate_key_fingerprint_from_pem(pem) != fingerprint
        ):
            raise ValueError("refusing to pin a key other than the verified one")
        developer_name = discovery.get("developer_name")
        self._pinning.pin_key(
            tool_id,
            pem,
            domain,
            developer_name if isinstance(developer_name, str) else None,
        )


def verify_skill_with_discovery(
    skill_dir: Path,
    domain: str,
    tool_id: Optional[str] = None,
    pinning_db: Optional[str] = None,
    allow_expired: bool = False,
    allow_legacy_signatures: bool = False,
    resolver: Optional[SchemaResolver] = None,
) -> Dict[str, Any]:
    """Verify a skill directory via discovery against the persistent pin store."""
    recording = _RecordingResolver(resolver or WellKnownResolver())
    pin_store = PersistentPinStore(KeyPinning(pinning_db), recording)
    vr = SkillSigner.verify_skill_with_resolver(
        skill_dir,
        domain,
        resolver=recording,
        pin_store=pin_store,  # type: ignore[arg-type]
        tool_id=tool_id,
        allow_expired=allow_expired,
        allow_legacy_signatures=allow_legacy_signatures,
    )
    result = vr.to_dict()
    result['verification_method'] = 'discovery'
    return result


def verify_batch_schemas(
    schema_files: List[Path],
    verification_method: str,
    **kwargs
) -> List[Dict[str, Any]]:
    """Verify multiple schema files."""
    results = []

    for schema_file in schema_files:
        try:
            signed_schema = load_signed_schema(schema_file)
            schema = signed_schema['schema']
            signature = signed_schema['signature']

            if verification_method == 'public_key':
                result = verify_with_public_key(schema, signature, kwargs['public_key_path'])
            else:  # discovery
                result = verify_with_discovery(
                    schema, signature, kwargs['domain'],
                    kwargs.get('tool_id'), kwargs.get('pinning_db'),
                    kwargs.get('interactive', False), kwargs.get('auto_pin', False)
                )

            result['file'] = str(schema_file)
            result['metadata'] = signed_schema.get('metadata', {})
            result['signed_at'] = signed_schema.get('signed_at')

            results.append(result)

        except Exception as e:
            results.append({
                'file': str(schema_file),
                'valid': False,
                'error': str(e),
                'verification_method': verification_method
            })

    return results


def display_verification_result(result: Dict[str, Any], verbose: bool = False) -> None:
    """Display verification result in human-readable format."""
    file_info = f" ({result['file']})" if 'file' in result else ""

    if result['valid']:
        print(f"✅ VALID{file_info}")
        if verbose:
            print(f"   Method: {result.get('verification_method', 'unknown')}")
            if 'key_fingerprint' in result:
                print(f"   Key fingerprint: {result['key_fingerprint']}")
            if 'key_source' in result:
                print(f"   Key source: {result['key_source']}")
            if result.get('pinned'):
                print("   Key status: Pinned")
            if result.get('first_use'):
                print("   Key status: First use")
            if 'developer_info' in result and result['developer_info']:
                dev_info = result['developer_info']
                print(f"   Developer: {dev_info.get('developer_name', 'Unknown')}")
            if 'signed_at' in result:
                print(f"   Signed at: {result['signed_at']}")
    else:
        print(f"❌ INVALID{file_info}")
        if 'error' in result:
            print(f"   Error: {result['error']}")
        if verbose and 'verification_method' in result:
            print(f"   Method: {result['verification_method']}")


def main():
    """Main entry point for verify-schema tool."""
    parser = argparse.ArgumentParser(
        description="Verify signed JSON schemas with SchemaPin",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --schema signed_schema.json --public-key public.pem
  %(prog)s --schema signed_schema.json --domain example.com --tool-id my-tool
  %(prog)s --batch schemas/ --domain example.com --auto-pin
  echo '{"schema": {...}, "signature": "..."}' | %(prog)s --stdin --domain example.com
        """
    )

    # Input options
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument(
        '--schema',
        type=Path,
        help='Signed schema file to verify'
    )
    input_group.add_argument(
        '--batch',
        type=Path,
        help='Directory containing signed schema files'
    )
    input_group.add_argument(
        '--stdin',
        action='store_true',
        help='Read signed schema from stdin'
    )
    input_group.add_argument(
        '--skill',
        type=Path,
        help='Skill directory to verify'
    )

    # Verification method options
    method_group = parser.add_mutually_exclusive_group(required=True)
    method_group.add_argument(
        '--public-key',
        type=Path,
        help='Public key file for verification (PEM format)'
    )
    method_group.add_argument(
        '--domain',
        help='Domain for public key discovery'
    )

    # Discovery and pinning options
    parser.add_argument(
        '--tool-id',
        help='Tool identifier for key pinning'
    )

    parser.add_argument(
        '--pinning-db',
        type=Path,
        help='Path to key pinning database'
    )

    parser.add_argument(
        '--interactive',
        action='store_true',
        help='Enable interactive key pinning prompts'
    )

    parser.add_argument(
        '--allow-expired',
        action='store_true',
        help='Accept skill signatures whose expires_at has passed (degraded, not failed)'
    )
    parser.add_argument(
        '--allow-legacy-signatures',
        action='store_true',
        help='Accept legacy schemapin_version "1.3" skill signatures, which cover '
             'only the root hash (rejected by default)'
    )
    parser.add_argument(
        '--auto-pin',
        action='store_true',
        help='Automatically pin keys on first use'
    )

    # Batch processing options
    parser.add_argument(
        '--pattern',
        default='*.json',
        help='File pattern for batch processing (default: *.json)'
    )

    # Output options
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Verbose output with security information'
    )

    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Quiet output (only errors)'
    )

    parser.add_argument(
        '--json',
        action='store_true',
        help='Output results as JSON'
    )

    parser.add_argument(
        '--exit-code',
        action='store_true',
        help='Exit with non-zero code if any verification fails'
    )

    args = parser.parse_args()

    # Validate arguments
    if args.quiet and args.verbose:
        parser.error("--quiet and --verbose are mutually exclusive")

    if args.domain and args.interactive and not args.tool_id:
        parser.error("--tool-id is required for interactive mode")

    try:
        results = []

        if args.stdin:
            # Process stdin
            schema_data = sys.stdin.read()
            signed_schema = parse_signed_schema(schema_data)

            schema = signed_schema['schema']
            signature = signed_schema['signature']

            if args.public_key:
                result = verify_with_public_key(schema, signature, args.public_key)
            else:
                result = verify_with_discovery(
                    schema, signature, args.domain, args.tool_id,
                    str(args.pinning_db) if args.pinning_db else None,
                    args.interactive, args.auto_pin
                )

            result['metadata'] = signed_schema.get('metadata', {})
            result['signed_at'] = signed_schema.get('signed_at')
            results.append(result)

        elif args.skill:
            # Verify skill directory
            if args.public_key:
                # Direct key verification: the v1.4 signature covers the whole
                # signature document, so run the full offline flow against a
                # synthetic discovery document built from the supplied key.
                public_key_pem = args.public_key.read_text()
                public_key = load_public_key(args.public_key)
                sig_data = SkillSigner.load_signature(args.skill)
                vr = SkillSigner.verify_skill_offline(
                    args.skill,
                    {"schema_version": "1.4", "public_key_pem": public_key_pem},
                    signature_data=sig_data,
                    tool_id=args.tool_id,
                    domain=args.domain,
                    allow_expired=args.allow_expired,
                    allow_legacy_signatures=args.allow_legacy_signatures,
                )
                result = vr.to_dict()
                result.update({
                    'verification_method': 'public_key',
                    'key_fingerprint': KeyManager.calculate_key_fingerprint(public_key),
                    'key_source': str(args.public_key),
                    'skill_name': sig_data.get('skill_name', ''),
                })
            elif args.domain:
                # Resolver-based verification against the persistent pin store
                result = verify_skill_with_discovery(
                    args.skill,
                    args.domain,
                    tool_id=args.tool_id,
                    pinning_db=str(args.pinning_db) if args.pinning_db else None,
                    allow_expired=args.allow_expired,
                    allow_legacy_signatures=args.allow_legacy_signatures,
                )
            else:
                raise ValueError("--public-key or --domain is required for --skill")

            results.append(result)

        elif args.schema:
            # Process single schema
            signed_schema = load_signed_schema(args.schema)
            schema = signed_schema['schema']
            signature = signed_schema['signature']

            if args.public_key:
                result = verify_with_public_key(schema, signature, args.public_key)
            else:
                result = verify_with_discovery(
                    schema, signature, args.domain, args.tool_id,
                    str(args.pinning_db) if args.pinning_db else None,
                    args.interactive, args.auto_pin
                )

            result['file'] = str(args.schema)
            result['metadata'] = signed_schema.get('metadata', {})
            result['signed_at'] = signed_schema.get('signed_at')
            results.append(result)

        elif args.batch:
            # Process batch
            schema_files = list(args.batch.glob(args.pattern))

            if not schema_files:
                raise ValueError(f"No schema files found matching pattern '{args.pattern}' in {args.batch}")

            kwargs = {
                'domain': args.domain,
                'tool_id': args.tool_id,
                'pinning_db': str(args.pinning_db) if args.pinning_db else None,
                'interactive': args.interactive,
                'auto_pin': args.auto_pin,
                'public_key_path': args.public_key
            }

            verification_method = 'public_key' if args.public_key else 'discovery'
            results = verify_batch_schemas(schema_files, verification_method, **kwargs)

        # Output results
        if args.json:
            output = {
                'results': results,
                'total': len(results),
                'valid': len([r for r in results if r.get('valid', False)]),
                'invalid': len([r for r in results if not r.get('valid', False)])
            }
            print(json.dumps(output, indent=2))
        else:
            # Human-readable output
            if not args.quiet:
                for result in results:
                    display_verification_result(result, args.verbose)

                if len(results) > 1:
                    valid_count = len([r for r in results if r.get('valid', False)])
                    print(f"\nSummary: {valid_count}/{len(results)} schemas verified successfully")

        # Exit code handling
        if args.exit_code:
            invalid_count = len([r for r in results if not r.get('valid', False)])
            if invalid_count > 0:
                sys.exit(1)

    except Exception as e:
        if args.json:
            print(json.dumps({'error': str(e)}), file=sys.stderr)
        else:
            print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
