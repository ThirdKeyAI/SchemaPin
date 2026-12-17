/**
 * Discovery resolver abstraction for SchemaPin.
 */

import { readFileSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';

import { PublicKeyDiscovery } from './discovery.js';
import { fetchRevocationDocument, RevocationFetchError } from './revocation.js';
import {
    findDiscovery,
    findDuplicateDomain,
    findRevocation,
    normalizeBundledDiscovery,
    normalizeBundledRevocation,
    parseTrustBundle
} from './bundle.js';
import { InvalidDomainError, validateDomain, validateRevocationEndpoint } from './domain.js';

/**
 * Join a validated domain-derived file name onto `baseDir` and make sure the
 * result stays inside `baseDir` (SP-16).
 *
 * @param {string} baseDir
 * @param {string} domain
 * @param {string} suffix
 * @returns {string}
 */
function safeDomainPath(baseDir, domain, suffix) {
    const normalized = validateDomain(domain);
    const root = resolve(baseDir);
    const path = resolve(root, `${normalized}${suffix}`);
    if (path !== root && !path.startsWith(root + sep)) {
        throw new Error(`resolved path ${path} escapes ${root}`);
    }
    return path;
}

/**
 * Abstract base class for discovery resolution.
 */
export class SchemaResolver {
    /**
     * Resolve a well-known discovery document for a domain.
     *
     * @param {string} domain
     * @returns {Promise<Object|null>}
     */
    async resolveDiscovery(domain) {
        throw new Error('resolveDiscovery not implemented');
    }

    /**
     * Resolve a revocation document for a domain.
     *
     * @param {string} domain
     * @param {Object} discovery
     * @returns {Promise<Object|null>}
     */
    async resolveRevocation(domain, discovery) {
        throw new Error('resolveRevocation not implemented');
    }
}

/**
 * Resolves discovery via standard .well-known HTTPS endpoints.
 */
export class WellKnownResolver extends SchemaResolver {
    constructor(timeout = 10000) {
        super();
        this._timeout = timeout;
    }

    async resolveDiscovery(domain) {
        try {
            return await PublicKeyDiscovery.fetchWellKnown(domain, this._timeout);
        } catch {
            return null;
        }
    }

    /**
     * Fetch revocation from the discovery's revocation_endpoint.
     *
     * The endpoint must be an https URL on `domain` or one of its subdomains
     * ({@link validateRevocationEndpoint}); anything else is never fetched.
     *
     * @throws {RevocationFetchError} when the endpoint is declared but is
     *   off-domain, or cannot be fetched or parsed (callers fail closed)
     */
    async resolveRevocation(domain, discovery) {
        const endpoint = discovery?.revocation_endpoint;
        if (endpoint === null || endpoint === undefined || endpoint === '') return null;
        try {
            validateRevocationEndpoint(endpoint, domain);
        } catch (e) {
            if (e instanceof InvalidDomainError) {
                throw new RevocationFetchError(`revocation_endpoint rejected: ${e.message}`);
            }
            throw e;
        }
        return await fetchRevocationDocument(endpoint, this._timeout);
    }
}

/**
 * Resolves discovery from local JSON files.
 *
 * The domain is validated and the resolved path must stay inside the
 * configured directory, so a hostile domain string cannot select an
 * arbitrary file.
 */
export class LocalFileResolver extends SchemaResolver {
    constructor(discoveryDir, revocationDir = null) {
        super();
        this._discoveryDir = discoveryDir;
        this._revocationDir = revocationDir;
    }

    async resolveDiscovery(domain) {
        try {
            const path = safeDomainPath(this._discoveryDir, domain, '.json');
            const data = readFileSync(path, 'utf-8');
            return JSON.parse(data);
        } catch {
            return null;
        }
    }

    /**
     * Read `{domain}.revocations.json` from the revocation directory.
     *
     * Only a missing file means "no revocation document". A file that exists
     * but cannot be read or parsed is a {@link RevocationFetchError}, so that
     * a damaged revocation list fails closed instead of reading as empty.
     *
     * @throws {RevocationFetchError}
     */
    async resolveRevocation(domain, discovery) {
        if (!this._revocationDir) return null;
        let path;
        try {
            path = safeDomainPath(this._revocationDir, domain, '.revocations.json');
        } catch (e) {
            throw new RevocationFetchError(`cannot locate revocation file: ${e.message}`);
        }
        let data;
        try {
            data = readFileSync(path, 'utf-8');
        } catch (e) {
            if (e?.code === 'ENOENT') {
                return null;
            }
            throw new RevocationFetchError(`cannot read revocation file ${path}: ${e.message}`);
        }
        let doc;
        try {
            doc = JSON.parse(data);
        } catch (e) {
            throw new RevocationFetchError(`revocation file ${path} is not valid JSON: ${e.message}`);
        }
        if (doc === null || typeof doc !== 'object' || Array.isArray(doc) || !Array.isArray(doc.revoked_keys)) {
            throw new RevocationFetchError(`revocation file ${path} is malformed`);
        }
        return doc;
    }
}

/**
 * Resolves discovery from an in-memory trust bundle.
 *
 * Only load bundles you have verified with `verifyTrustBundle`. Bundles with
 * duplicate domain entries are rejected so lookups are unambiguous.
 *
 * Entries are returned through the same normalized projection that the
 * bundle signature covers, so a field or shape the signature does not
 * protect (an unknown key, a non-array `revoked_keys`) is never acted on.
 */
export class TrustBundleResolver extends SchemaResolver {
    constructor(bundle) {
        super();
        const dup = findDuplicateDomain(bundle);
        if (dup !== null) {
            throw new Error(`trust bundle has duplicate entries for domain ${JSON.stringify(dup)}`);
        }
        this._bundle = bundle;
    }

    static fromJson(jsonStr) {
        const bundle = parseTrustBundle(jsonStr);
        return new TrustBundleResolver(bundle);
    }

    async resolveDiscovery(domain) {
        const doc = findDiscovery(this._bundle, domain);
        if (doc === null) return null;
        const { domain: _, ...rest } = normalizeBundledDiscovery({ ...doc, domain });
        return rest;
    }

    async resolveRevocation(domain, discovery) {
        const rev = findRevocation(this._bundle, domain);
        return rev === null ? null : normalizeBundledRevocation(rev);
    }
}

/**
 * Tries multiple resolvers in order, returning the first success.
 *
 * Precedence is positional: put the most trusted source first. A revocation
 * fetch failure from any member propagates (fail-closed) instead of being
 * skipped.
 */
export class ChainResolver extends SchemaResolver {
    constructor(resolvers) {
        super();
        this._resolvers = resolvers;
    }

    async resolveDiscovery(domain) {
        for (const resolver of this._resolvers) {
            const result = await resolver.resolveDiscovery(domain);
            if (result !== null) return result;
        }
        return null;
    }

    async resolveRevocation(domain, discovery) {
        for (const resolver of this._resolvers) {
            // RevocationFetchError propagates: a declared-but-unreachable
            // revocation source must not be silently skipped.
            const result = await resolver.resolveRevocation(domain, discovery);
            if (result !== null) return result;
        }
        return null;
    }
}

export { RevocationFetchError };
