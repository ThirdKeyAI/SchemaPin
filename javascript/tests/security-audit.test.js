/**
 * Regression tests for the 2026-12 security review fixes.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
    chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, truncateSync, writeFileSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { KeyManager, SignatureManager } from '../src/crypto.js';
import { SchemaPinCore } from '../src/core.js';
import { InvalidDomainError, validateRevocationEndpoint } from '../src/domain.js';
import { PublicKeyDiscovery } from '../src/discovery.js';
import {
    ConsoleInteractiveHandler, InteractivePinningManager, KeyInfo, PromptContext, PromptType,
    sanitizeForDisplay
} from '../src/interactive.js';
import { KeyPinning, PinningMode, PinningPolicy } from '../src/pinning.js';
import {
    LocalFileResolver, RevocationFetchError, TrustBundleResolver, WellKnownResolver
} from '../src/resolver.js';
import {
    createBundledDiscovery, createTrustBundle, mergeTrustBundles, seedBundleAuthorityFromPem,
    signTrustBundle, verifyTrustBundle
} from '../src/bundle.js';
import {
    MAX_SIGNATURE_FILE_BYTES, MAX_SKILL_FILES, MAX_SKILL_TOTAL_BYTES, SIGNATURE_FILENAME,
    SkillCanonicalizationError, canonicalizeSkill, canonicalizeSkillV1, loadSignature,
    signSkill, verifySkillOffline, verifySkillOfflineWithDns, verifySkillWithResolver
} from '../src/skill.js';
import {
    ErrorCode, KeyPinStore, verifySchemaForA2A, verifySchemaOffline, verifySchemaWithResolver
} from '../src/verification.js';
import { A2aVerificationContext } from '../src/a2a.js';

const COMPRESSED_KEY = JSON.parse(readFileSync(
    new URL('../../tests/cross-language/signatures/compressed-key.json', import.meta.url), 'utf-8'
));

function withTmp(fn) {
    const dir = mkdtempSync(join(tmpdir(), 'schemapin-audit-'));
    const done = () => rmSync(dir, { recursive: true, force: true });
    let result;
    try {
        result = fn(dir);
    } catch (e) {
        done();
        throw e;
    }
    if (result && typeof result.then === 'function') {
        return result.finally(done);
    }
    done();
    return result;
}

function signLegacyV13(skillDir, privateKey, publicKey, domain) {
    const { rootHash, manifest } = canonicalizeSkillV1(skillDir);
    const sig = {
        schemapin_version: '1.3',
        skill_name: 'skill',
        skill_hash: `sha256:${rootHash.toString('hex')}`,
        signature: SignatureManager.signHash(rootHash, privateKey),
        signed_at: '2026-01-01T00:00:00Z',
        domain,
        signer_kid: KeyManager.calculateKeyFingerprint(publicKey),
        file_manifest: manifest
    };
    writeFileSync(join(skillDir, SIGNATURE_FILENAME), JSON.stringify(sig), 'utf-8');
    return sig;
}

function discoveryFor(publicKey, extra = {}) {
    return { schema_version: '1.4', developer_name: 'Dev', public_key_pem: publicKey, revoked_keys: [], ...extra };
}

class StaticResolver {
    constructor(discovery) {
        this.discovery = discovery;
    }
    async resolveDiscovery() {
        return this.discovery;
    }
    async resolveRevocation() {
        return null;
    }
}

// ---------------------------------------------------------------------------
// Legacy 1.3 skill signatures
// ---------------------------------------------------------------------------

describe('legacy skill signatures are opt-in', () => {
    function legacySkill(dir) {
        const { privateKey, publicKey } = KeyManager.generateKeypair();
        const skillDir = join(dir, 'skill');
        mkdirSync(skillDir);
        writeFileSync(join(skillDir, 'SKILL.md'), '# hi');
        signLegacyV13(skillDir, privateKey, publicKey, 'example.com');
        return { skillDir, publicKey };
    }

    it('offline, DNS and resolver entry points all reject by default', () => withTmp(async (dir) => {
        const { skillDir, publicKey } = legacySkill(dir);
        const discovery = discoveryFor(publicKey);
        const results = [
            verifySkillOffline(skillDir, discovery, null, null, null, null, 'example.com'),
            verifySkillOfflineWithDns(skillDir, discovery, null, null, null, null, null, 'example.com'),
            await verifySkillWithResolver(skillDir, 'example.com', new StaticResolver(discovery))
        ];
        for (const r of results) {
            assert.equal(r.valid, false);
            assert.equal(r.error_code, ErrorCode.SIGNATURE_INVALID);
            assert.match(r.error_message, /legacy schemapin_version "1\.3" skill signatures are not accepted by default/);
        }
    }));

    it('all entry points accept with allowLegacySignatures', () => withTmp(async (dir) => {
        const { skillDir, publicKey } = legacySkill(dir);
        const discovery = discoveryFor(publicKey);
        const results = [
            verifySkillOffline(skillDir, discovery, null, null, null, null, 'example.com', false, true),
            verifySkillOfflineWithDns(skillDir, discovery, null, null, null, null, null, 'example.com', false, true),
            await verifySkillWithResolver(skillDir, 'example.com', new StaticResolver(discovery), null, null, false, false, true)
        ];
        for (const r of results) {
            assert.equal(r.valid, true, JSON.stringify(r));
            assert.ok(r.warnings.includes('legacy_signature_format'));
        }
    }));

    it('downgrading a 1.4 document to 1.3 does not verify by default', () => withTmp((dir) => {
        const { privateKey, publicKey } = KeyManager.generateKeypair();
        const skillDir = join(dir, 'skill');
        mkdirSync(skillDir);
        writeFileSync(join(skillDir, 'SKILL.md'), '# hi');
        const sig = signSkill(skillDir, privateKey, 'example.com');
        sig.schemapin_version = '1.3';
        const r = verifySkillOffline(skillDir, discoveryFor(publicKey), sig, null, null, null, 'example.com');
        assert.equal(r.valid, false);
        assert.equal(r.error_code, ErrorCode.SIGNATURE_INVALID);
    }));

    it('the legacy walk enforces the total-size cap before reading', () => withTmp((dir) => {
        writeFileSync(join(dir, 'a.txt'), 'a');
        writeFileSync(join(dir, 'big.bin'), '');
        truncateSync(join(dir, 'big.bin'), MAX_SKILL_TOTAL_BYTES + 1); // sparse
        assert.throws(() => canonicalizeSkillV1(dir), (e) =>
            e instanceof SkillCanonicalizationError && /exceeds \d+ bytes/.test(e.message));
    }));

    it('the legacy walk enforces the file-count cap', () => withTmp((dir) => {
        for (let i = 0; i <= MAX_SKILL_FILES; i++) {
            writeFileSync(join(dir, `f${i}`), '');
        }
        assert.throws(() => canonicalizeSkillV1(dir), (e) =>
            e instanceof SkillCanonicalizationError && /exceeds \d+ files/.test(e.message));
    }));

    it('a file named __proto__ is kept in the v1 and v2 manifests', { skip: process.platform === 'win32' }, () => withTmp((dir) => {
        writeFileSync(join(dir, '__proto__'), 'payload');
        writeFileSync(join(dir, 'SKILL.md'), '# hi');
        for (const canonicalize of [canonicalizeSkillV1, canonicalizeSkill]) {
            const { manifest } = canonicalize(dir);
            assert.deepEqual(Object.keys(manifest).sort(), ['SKILL.md', '__proto__']);
            assert.ok(Object.hasOwn(manifest, '__proto__'));
            assert.match(manifest['__proto__'], /^sha256:[0-9a-f]{64}$/);
            assert.ok(JSON.stringify(manifest).includes('"__proto__"'));
        }
        // Changing the file changes the legacy root hash.
        const before = canonicalizeSkillV1(dir).rootHash.toString('hex');
        writeFileSync(join(dir, '__proto__'), 'other payload');
        assert.notEqual(canonicalizeSkillV1(dir).rootHash.toString('hex'), before);
    }));
});

// ---------------------------------------------------------------------------
// Size caps are enforced before content is read
// ---------------------------------------------------------------------------

describe('skill size caps', () => {
    it('v2 walk rejects an oversized file from its stat size', () => withTmp((dir) => {
        writeFileSync(join(dir, 'a.txt'), 'a');
        writeFileSync(join(dir, 'big.bin'), '');
        truncateSync(join(dir, 'big.bin'), MAX_SKILL_TOTAL_BYTES + 1); // sparse
        const started = Date.now();
        assert.throws(() => canonicalizeSkill(dir), (e) =>
            e instanceof SkillCanonicalizationError && /exceeds \d+ bytes/.test(e.message));
        assert.ok(Date.now() - started < 5000, 'must fail without reading the file');
    }));

    it('loadSignature refuses an oversized .schemapin.sig', () => withTmp((dir) => {
        const sigPath = join(dir, SIGNATURE_FILENAME);
        writeFileSync(sigPath, '{}');
        assert.deepEqual(loadSignature(dir), {});
        truncateSync(sigPath, MAX_SIGNATURE_FILE_BYTES + 1);
        assert.throws(() => loadSignature(dir), /exceeds \d+ bytes/);
        const { publicKey } = KeyManager.generateKeypair();
        const r = verifySkillOffline(dir, discoveryFor(publicKey));
        assert.equal(r.valid, false);
        assert.equal(r.error_code, ErrorCode.SIGNATURE_INVALID);
    }));
});

// ---------------------------------------------------------------------------
// LocalFileResolver revocation handling
// ---------------------------------------------------------------------------

describe('LocalFileResolver revocation is fail-closed', () => {
    it('returns null only when the file does not exist', () => withTmp(async (dir) => {
        const resolver = new LocalFileResolver(dir, dir);
        assert.equal(await resolver.resolveRevocation('example.com', {}), null);
    }));

    it('throws RevocationFetchError for malformed JSON', () => withTmp(async (dir) => {
        writeFileSync(join(dir, 'example.com.revocations.json'), '{"revoked_keys": [');
        const resolver = new LocalFileResolver(dir, dir);
        await assert.rejects(resolver.resolveRevocation('example.com', {}), RevocationFetchError);
    }));

    it('throws RevocationFetchError for a document without a revoked_keys array', () => withTmp(async (dir) => {
        writeFileSync(join(dir, 'example.com.revocations.json'), '{"domain": "example.com"}');
        const resolver = new LocalFileResolver(dir, dir);
        await assert.rejects(resolver.resolveRevocation('example.com', {}), RevocationFetchError);
    }));

    it('throws RevocationFetchError for an unreadable file', () => withTmp(async (dir) => {
        // A directory in place of the file fails to read with EISDIR on every platform.
        mkdirSync(join(dir, 'example.com.revocations.json'));
        const resolver = new LocalFileResolver(dir, dir);
        await assert.rejects(resolver.resolveRevocation('example.com', {}), RevocationFetchError);
    }));

    it('verification fails closed on a damaged revocation file', () => withTmp(async (dir) => {
        const { privateKey, publicKey } = KeyManager.generateKeypair();
        const schema = { name: 't' };
        const sig = SignatureManager.signSchemaHash(SchemaPinCore.canonicalizeAndHash(schema), privateKey);
        writeFileSync(join(dir, 'example.com.json'), JSON.stringify(discoveryFor(publicKey)));
        writeFileSync(join(dir, 'example.com.revocations.json'), 'not json');
        const resolver = new LocalFileResolver(dir, dir);
        const r = await verifySchemaWithResolver(schema, sig, 'example.com', 't', resolver, new KeyPinStore());
        assert.equal(r.valid, false);
        assert.equal(r.error_code, ErrorCode.DISCOVERY_FETCH_FAILED);
    }));
});

// ---------------------------------------------------------------------------
// revocation_endpoint must be on the discovery domain
// ---------------------------------------------------------------------------

describe('validateRevocationEndpoint', () => {
    it('accepts the domain and its subdomains over https', () => {
        for (const ok of [
            'https://example.com/revocations.json',
            'https://EXAMPLE.com/revocations.json',
            'https://keys.example.com:8443/r.json?x=1#f',
            'https://a.b.example.com',
            'https://example.com'
        ]) {
            assert.equal(validateRevocationEndpoint(ok, 'Example.com'), ok);
        }
    });

    it('rejects everything else', () => {
        for (const bad of [
            'http://example.com/r.json',
            'HTTPS://example.com/r.json',
            'https://evil.com/r.json',
            'https://notexample.com/r.json',
            'https://example.com.evil.com/r.json',
            'https://example.com@evil.com/r.json',
            'https://evil.com\\@example.com/r.json',
            'https://evil.com#@example.com/r.json',
            'https://example.com:999999/r.json',
            'https://example.com:/r.json',
            'https://127.0.0.1/r.json',
            'https://[::1]/r.json',
            'https://localhost/r.json',
            'https://example.com/r.json\n',
            'https://example.com/a b',
            'https://exa\tmple.com/r.json',
            'https:///r.json',
            'https://',
            '',
            null,
            42,
            { toString: () => 'https://example.com/r.json' }
        ]) {
            assert.throws(() => validateRevocationEndpoint(bad, 'example.com'), InvalidDomainError, String(bad));
        }
        assert.throws(() => validateRevocationEndpoint('https://example.com/r.json', 'not a domain'), InvalidDomainError);
    });

    it('WellKnownResolver refuses an off-domain endpoint without fetching', async () => {
        const resolver = new WellKnownResolver();
        await assert.rejects(
            resolver.resolveRevocation('example.com', { revocation_endpoint: 'https://evil.com/r.json' }),
            (e) => e instanceof RevocationFetchError && /revocation_endpoint rejected/.test(e.message)
        );
        assert.equal(await resolver.resolveRevocation('example.com', {}), null);
    });

    it('validateKeyNotRevoked is false for an off-domain endpoint even with allowUnreachable', async () => {
        const { publicKey } = KeyManager.generateKeypair();
        const original = PublicKeyDiscovery.fetchWellKnown;
        PublicKeyDiscovery.fetchWellKnown = async () =>
            discoveryFor(publicKey, { revocation_endpoint: 'https://169.254.169.254.evil.com/latest' });
        try {
            assert.equal(await PublicKeyDiscovery.validateKeyNotRevoked(publicKey, 'example.com', 100, true), false);
        } finally {
            PublicKeyDiscovery.fetchWellKnown = original;
        }
    });
});

// ---------------------------------------------------------------------------
// Trust bundles
// ---------------------------------------------------------------------------

describe('trust bundle merge keeps every revocation', () => {
    const entry = (fingerprint, reason = 'key_compromise') =>
        ({ fingerprint, revoked_at: '2026-01-01T00:00:00Z', reason });
    function bundle(createdAt, keys, updatedAt) {
        const b = createTrustBundle(createdAt);
        b.revocations.push({ schemapin_version: '1.2', domain: 'example.com', updated_at: updatedAt, revoked_keys: keys });
        return b;
    }

    it('unions revoked keys instead of taking one document by rank', () => {
        const older = bundle('2026-01-01T00:00:00Z', [entry('sha256:aa'), entry('sha256:bb', 'superseded')], 'old');
        const newer = bundle('2026-06-01T00:00:00Z', [entry('sha256:cc'), entry('sha256:bb')], 'new');
        for (const input of [[older, newer], [newer, older]]) {
            const merged = mergeTrustBundles(input);
            assert.equal(merged.revocations.length, 1);
            const rev = merged.revocations[0];
            assert.equal(rev.updated_at, 'new');
            // Winner's entries first and in order, then unseen entries from lower ranks.
            assert.deepEqual(rev.revoked_keys.map((k) => k.fingerprint), ['sha256:cc', 'sha256:bb', 'sha256:aa']);
            assert.equal(rev.revoked_keys[1].reason, 'key_compromise');
        }
        // Inputs are not mutated.
        assert.equal(newer.revocations[0].revoked_keys.length, 2);
    });

    it('a higher-precedence authority cannot erase a revocation', () => {
        const { privateKey: k1 } = KeyManager.generateKeypair();
        const { privateKey: k2 } = KeyManager.generateKeypair();
        const high = signTrustBundle(bundle('2026-01-01T00:00:00Z', [], 'high'), k1, 'high', '2026-01-01T00:00:00Z');
        const low = signTrustBundle(bundle('2026-01-01T00:00:00Z', [entry('sha256:dead')], 'low'), k2, 'low', '2026-01-01T00:00:00Z');
        const merged = mergeTrustBundles([high, low], ['high', 'low']);
        assert.equal(merged.revocations[0].updated_at, 'high');
        assert.deepEqual(merged.revocations[0].revoked_keys.map((k) => k.fingerprint), ['sha256:dead']);
    });

    it('equal ranks keep the earlier bundle as the base document', () => {
        const a = bundle('2026-01-01T00:00:00Z', [entry('sha256:aa')], 'a');
        const b = bundle('2026-01-01T00:00:00Z', [entry('sha256:bb')], 'b');
        const rev = mergeTrustBundles([a, b]).revocations[0];
        assert.equal(rev.updated_at, 'a');
        assert.deepEqual(rev.revoked_keys.map((k) => k.fingerprint), ['sha256:aa', 'sha256:bb']);
    });
});

describe('trust bundle maximum age', () => {
    function signedAt(offsetSeconds, { omit = false } = {}) {
        const { privateKey, publicKey } = KeyManager.generateKeypair();
        const ts = new Date(Date.now() + offsetSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
        const signed = signTrustBundle(createTrustBundle(ts), privateKey, 'authority', ts);
        if (omit) {
            delete signed.signed_at;
        }
        const store = new KeyPinStore();
        seedBundleAuthorityFromPem(store, 'authority', publicKey);
        return { signed, store };
    }
    const expired = (e) => e.code === ErrorCode.BUNDLE_EXPIRED;

    it('is off by default and accepts fresh bundles when set', () => {
        const old = signedAt(-10 * 24 * 3600);
        assert.equal(verifyTrustBundle(old.signed, old.store).kid, 'authority');
        assert.equal(verifyTrustBundle(old.signed, old.store, false).kid, 'authority');
        const fresh = signedAt(-60);
        assert.equal(verifyTrustBundle(fresh.signed, fresh.store, { maxAgeSeconds: 3600 }).kid, 'authority');
    });

    it('rejects bundles older than maxAgeSeconds', () => {
        const old = signedAt(-7200);
        assert.throws(() => verifyTrustBundle(old.signed, old.store, { maxAgeSeconds: 3600 }), expired);
    });

    it('rejects a signed_at too far in the future, missing or malformed', () => {
        const future = signedAt(3600);
        assert.throws(() => verifyTrustBundle(future.signed, future.store, { maxAgeSeconds: 86400 }), expired);
        const skewed = signedAt(120);
        assert.equal(verifyTrustBundle(skewed.signed, skewed.store, { maxAgeSeconds: 86400 }).kid, 'authority');
        const missing = signedAt(0, { omit: true });
        assert.throws(() => verifyTrustBundle(missing.signed, missing.store, { maxAgeSeconds: 86400 }), expired);
        const malformed = signedAt(0);
        malformed.signed.signed_at = 'yesterday';
        assert.throws(() => verifyTrustBundle(malformed.signed, malformed.store, { maxAgeSeconds: 86400 }), expired);
    });

    it('still honors allowFirstUse through the options object', () => {
        const { privateKey } = KeyManager.generateKeypair();
        const ts = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
        const signed = signTrustBundle(createTrustBundle(ts), privateKey, 'new-authority', ts);
        assert.throws(() => verifyTrustBundle(signed, new KeyPinStore(), { maxAgeSeconds: 60 }),
            (e) => e.code === ErrorCode.BUNDLE_AUTHORITY_UNTRUSTED);
        const r = verifyTrustBundle(signed, new KeyPinStore(), { allowFirstUse: true, maxAgeSeconds: 60 });
        assert.equal(r.first_use, true);
        assert.throws(() => verifyTrustBundle(signed, new KeyPinStore(), { maxAgeSeconds: -1 }), TypeError);
    });
});

describe('TrustBundleResolver reads what the signature covers', () => {
    it('does not act on a revoked_keys value the signature ignores', async () => {
        const authority = KeyManager.generateKeypair();
        const tool = KeyManager.generateKeypair();
        const fingerprint = KeyManager.calculateKeyFingerprint(tool.publicKey);
        const bundle = createTrustBundle('2026-01-01T00:00:00Z');
        bundle.documents.push(createBundledDiscovery('example.com', {
            schema_version: '1.4', developer_name: 'Dev', public_key_pem: tool.publicKey, revoked_keys: []
        }));
        bundle.revocations.push({
            schemapin_version: '1.2', domain: 'example.com', updated_at: 'x',
            revoked_keys: [{ fingerprint: 'sha256:aa', revoked_at: 'x', reason: 'superseded' }]
        });
        const signed = signTrustBundle(bundle, authority.privateKey, 'authority', '2026-01-01T00:00:00Z');

        // A relay rewrites parts of the bundle that the signature does not cover.
        const relayed = structuredClone(signed);
        relayed.documents[0].revoked_keys = `prefix ${fingerprint} suffix`;
        relayed.documents[0].injected = 'unsigned';
        relayed.revocations[0].revoked_keys[0].injected = 'unsigned';
        relayed.revocations[0].injected = 'unsigned';

        const store = new KeyPinStore();
        seedBundleAuthorityFromPem(store, 'authority', authority.publicKey);
        assert.equal(verifyTrustBundle(relayed, store).kid, 'authority', 'signature still verifies');

        const resolver = new TrustBundleResolver(relayed);
        const discovery = await resolver.resolveDiscovery('example.com');
        assert.deepEqual(discovery.revoked_keys, []);
        assert.equal('injected' in discovery, false);
        assert.equal('domain' in discovery, false);
        assert.equal(discovery.public_key_pem, tool.publicKey);
        const revocation = await resolver.resolveRevocation('example.com', discovery);
        assert.deepEqual(revocation, {
            schemapin_version: '1.2', domain: 'example.com', updated_at: 'x',
            revoked_keys: [{ fingerprint: 'sha256:aa', revoked_at: 'x', reason: 'superseded' }]
        });
        assert.equal(await resolver.resolveDiscovery('missing.com'), null);
        assert.equal(await resolver.resolveRevocation('missing.com', null), null);

        const schema = { name: 't' };
        const sig = SignatureManager.signSchemaHash(SchemaPinCore.canonicalizeAndHash(schema), tool.privateKey);
        const r = await verifySchemaWithResolver(schema, sig, 'example.com', 't', resolver, new KeyPinStore());
        assert.equal(r.valid, true, JSON.stringify(r));
    });
});

// ---------------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------------

describe('malformed discovery documents return structured failures', () => {
    const badKeys = [42, true, {}, ['-----BEGIN PUBLIC KEY-----'], { includes: () => true }];

    it('verifySchemaOffline does not throw on a non-string public_key_pem', () => {
        for (const bad of badKeys) {
            const r = verifySchemaOffline({ name: 't' }, 'AAAA', 'example.com', 't',
                { schema_version: '1.4', public_key_pem: bad }, null, new KeyPinStore());
            assert.equal(r.valid, false);
            assert.equal(r.error_code, ErrorCode.DISCOVERY_INVALID);
        }
    });

    it('verifySkillOffline does not throw on a non-string public_key_pem', () => withTmp((dir) => {
        const { privateKey } = KeyManager.generateKeypair();
        writeFileSync(join(dir, 'SKILL.md'), '# hi');
        signSkill(dir, privateKey, 'example.com');
        for (const bad of badKeys) {
            const r = verifySkillOffline(dir, { schema_version: '1.4', public_key_pem: bad }, null, null, null, null, 'example.com');
            assert.equal(r.valid, false);
            assert.equal(r.error_code, ErrorCode.DISCOVERY_INVALID);
        }
    }));

    it('a non-array revoked_keys is a discovery failure, not a substring match', () => withTmp((dir) => {
        const { privateKey, publicKey } = KeyManager.generateKeypair();
        const schema = { name: 't' };
        const sig = SignatureManager.signSchemaHash(SchemaPinCore.canonicalizeAndHash(schema), privateKey);
        for (const bad of ['sha256:abc', 7, { length: 1 }]) {
            const discovery = { schema_version: '1.4', public_key_pem: publicKey, revoked_keys: bad };
            const r = verifySchemaOffline(schema, sig, 'example.com', 't', discovery, null, new KeyPinStore());
            assert.equal(r.valid, false);
            assert.equal(r.error_code, ErrorCode.DISCOVERY_INVALID);
        }
        writeFileSync(join(dir, 'SKILL.md'), '# hi');
        signSkill(dir, privateKey, 'example.com');
        const r = verifySkillOffline(dir, { schema_version: '1.4', public_key_pem: publicKey, revoked_keys: 7 });
        assert.equal(r.valid, false);
        assert.equal(r.error_code, ErrorCode.DISCOVERY_INVALID);
    }));
});

describe('A2A scope is checked before pinning', () => {
    it('an out-of-scope provider is rejected without writing a pin', () => {
        const { privateKey, publicKey } = KeyManager.generateKeypair();
        const schema = { name: 't' };
        const sig = SignatureManager.signSchemaHash(SchemaPinCore.canonicalizeAndHash(schema), privateKey);
        const store = new KeyPinStore();
        const context = new A2aVerificationContext({ callerAgentId: 'urn:agent:x', trustedDomains: ['other.com'] });
        const r = verifySchemaForA2A(schema, sig, 'example.com', 't', discoveryFor(publicKey), null, store, context);
        assert.equal(r.valid, false);
        assert.equal(r.error_code, ErrorCode.A2A_SCOPE_VIOLATION);
        assert.equal(store.getPinned('t', 'example.com') ?? null, null);
        assert.equal(store.check('t', 'example.com', KeyManager.calculateKeyFingerprint(publicKey)), 'first_use');

        const allowed = new A2aVerificationContext({ callerAgentId: 'urn:agent:x', trustedDomains: ['example.com'] });
        const ok = verifySchemaForA2A(schema, sig, 'example.com', 't', discoveryFor(publicKey), null, store, allowed);
        assert.equal(ok.valid, true, JSON.stringify(ok));
        assert.equal(store.check('t', 'example.com', KeyManager.calculateKeyFingerprint(publicKey)), 'pinned');
    });
});

describe('interactive prompts escape untrusted strings', () => {
    it('the prompt shows the real key fingerprint, whatever the PEM encoding', () => {
        const manager = new InteractivePinningManager();
        const info = manager.createKeyInfo(COMPRESSED_KEY.public_key_pem_compressed, 'example.com');
        assert.equal(info.fingerprint, COMPRESSED_KEY.fingerprint);
        assert.equal(
            manager.createKeyInfo(COMPRESSED_KEY.public_key_pem_uncompressed, 'example.com').fingerprint,
            COMPRESSED_KEY.fingerprint
        );
        assert.equal(manager.createKeyInfo('not a key', 'example.com').fingerprint, 'Invalid key');
    });

    it('sanitizeForDisplay escapes control characters', () => {
        assert.equal(sanitizeForDisplay('a\x1b[31mb'), 'a\\x1b[31mb');
        assert.equal(sanitizeForDisplay('line1\nline2\r\t\x00\x7f'), 'line1\\x0aline2\\x0d\\x09\\x00\\x7f');
        assert.equal(sanitizeForDisplay('\x9b2J\u2028\u2029'), '\\x9b2J\\u2028\\u2029');
        assert.equal(sanitizeForDisplay('Zoë Ltd. 日本'), 'Zoë Ltd. 日本');
        assert.equal(sanitizeForDisplay(null), 'null');
    });

    it('the console handler never prints raw control characters', async () => {
        const handler = new ConsoleInteractiveHandler();
        handler._getUserChoice = async () => 'reject';
        const hostile = 'evil\x1b[2J\x1b[H\nDomain: trusted.example.com';
        const key = new KeyInfo({
            fingerprint: 'sha256:\x1b]0;x\x07',
            pemData: 'pem',
            domain: hostile,
            developerName: hostile,
            pinnedAt: hostile,
            lastVerified: hostile
        });
        const lines = [];
        const original = console.log;
        console.log = (...args) => lines.push(args.join(' '));
        try {
            for (const promptType of [PromptType.FIRST_TIME_KEY, PromptType.KEY_CHANGE, PromptType.REVOKED_KEY]) {
                await handler.promptUser(new PromptContext({
                    promptType,
                    toolId: hostile,
                    domain: hostile,
                    currentKey: key,
                    newKey: key,
                    developerInfo: { developer_name: hostile },
                    securityWarning: hostile
                }));
            }
            handler.displaySecurityWarning(hostile);
        } finally {
            console.log = original;
        }
        const output = lines.join('\n');
        assert.ok(output.includes('evil\\x1b[2J'), output);
        // eslint-disable-next-line no-control-regex
        assert.equal(/[\x00-\x09\x0b-\x1f\x7f]/.test(output), false, 'no control characters besides the handler\'s own newlines');
        assert.equal(output.split('\n').some((line) => line === 'Domain: trusted.example.com'), false, 'no forged line');
    });
});

describe('always_trust domain policy', () => {
    const KEY_A = '-----BEGIN PUBLIC KEY-----\nA\n-----END PUBLIC KEY-----';
    const KEY_B = '-----BEGIN PUBLIC KEY-----\nB\n-----END PUBLIC KEY-----';

    it('skips the first-use prompt but still rejects a different key', () => withTmp(async (dir) => {
        let prompts = 0;
        const handler = { promptUser: async () => { prompts += 1; return 'accept'; } };
        const pinning = new KeyPinning(join(dir, 'pins.json'), PinningMode.INTERACTIVE, handler,
            { revocationChecker: async () => true });
        pinning.setDomainPolicy('example.com', PinningPolicy.ALWAYS_TRUST);

        assert.equal(await pinning.interactivePinKey('tool', KEY_A, 'example.com'), true, 'first use is pinned');
        assert.equal(pinning.getPinnedKey('tool', 'example.com'), KEY_A);
        assert.equal(await pinning.interactivePinKey('tool', KEY_A, 'example.com'), true, 'same key is accepted');
        assert.equal(await pinning.interactivePinKey('tool', KEY_B, 'example.com'), false, 'different key is a mismatch');
        assert.equal(pinning.getPinnedKey('tool', 'example.com'), KEY_A, 'pin is not overwritten');
        assert.equal(prompts, 0);
    }));

    it('does not pin a revoked key on first use', () => withTmp(async (dir) => {
        const pinning = new KeyPinning(join(dir, 'pins.json'), PinningMode.AUTOMATIC, null,
            { revocationChecker: async () => false });
        pinning.setDomainPolicy('example.com', PinningPolicy.ALWAYS_TRUST);
        assert.equal(await pinning.interactivePinKey('tool', KEY_A, 'example.com'), false);
        assert.equal(pinning.getPinnedKey('tool', 'example.com'), null);
    }));
});

// chmod-based unreadable-file check (skipped where permissions are not enforced).
describe('LocalFileResolver permission errors', () => {
    const unenforced = process.platform === 'win32' || (typeof process.getuid === 'function' && process.getuid() === 0);
    it('throws RevocationFetchError for EACCES', { skip: unenforced }, () => withTmp(async (dir) => {
        const path = join(dir, 'example.com.revocations.json');
        writeFileSync(path, '{"domain":"example.com","revoked_keys":[]}');
        chmodSync(path, 0o000);
        try {
            const resolver = new LocalFileResolver(dir, dir);
            await assert.rejects(resolver.resolveRevocation('example.com', {}), RevocationFetchError);
        } finally {
            chmodSync(path, 0o600);
        }
    }));
});
