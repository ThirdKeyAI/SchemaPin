// Package pinning provides TOFU key storage and management using BoltDB.
//
// Deprecated: KeyPinning is the legacy PEM-by-tool store used by
// utils.SchemaVerificationWorkflow. New code should use verification.KeyPinStore
// (fingerprint pins keyed by tool_id@domain) with verification.VerifySchemaOffline;
// this package is retained as a persistence backend for existing deployments.
//
// Pins are keyed by toolID@domain. A pin made for one domain is never returned
// for another, so a key pinned for evil.com cannot satisfy a verification for
// good.com that happens to reuse the same tool id. Stores written by earlier
// releases (keyed by tool id only) are migrated in place on open.
package pinning

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.etcd.io/bbolt"

	"github.com/ThirdKeyAi/schemapin/go/pkg/discovery"
	"github.com/ThirdKeyAi/schemapin/go/pkg/interactive"
)

// PinningMode defines the key pinning behavior
type PinningMode string

const (
	PinningModeInteractive PinningMode = "interactive"
	PinningModeAutomatic   PinningMode = "automatic"
	PinningModeStrict      PinningMode = "strict"
)

// PinningPolicy defines domain-specific pinning policies
type PinningPolicy string

const (
	PinningPolicyDefault         PinningPolicy = "default"
	PinningPolicyAlwaysTrust     PinningPolicy = "always_trust"
	PinningPolicyNeverTrust      PinningPolicy = "never_trust"
	PinningPolicyInteractiveOnly PinningPolicy = "interactive_only"
)

// PinnedKeyInfo represents stored key information
type PinnedKeyInfo struct {
	ToolID        string    `json:"tool_id"`
	PublicKeyPEM  string    `json:"public_key_pem"`
	Domain        string    `json:"domain"`
	DeveloperName string    `json:"developer_name,omitempty"`
	PinnedAt      time.Time `json:"pinned_at"`
	LastVerified  time.Time `json:"last_verified,omitempty"`
}

// DomainPolicy represents a domain-specific policy
type DomainPolicy struct {
	Domain    string        `json:"domain"`
	Policy    PinningPolicy `json:"policy"`
	CreatedAt time.Time     `json:"created_at"`
}

// RevocationChecker reports whether publicKeyPEM is confirmed not revoked for
// domain. An error means the status could not be determined (fail-closed).
type RevocationChecker func(publicKeyPEM, domain string) (bool, error)

// KeyPinning manages TOFU key storage with BoltDB
type KeyPinning struct {
	db                 *bbolt.DB
	dbPath             string
	mode               PinningMode
	interactiveManager *interactive.InteractivePinningManager
	discovery          *discovery.PublicKeyDiscovery
	checkRevoked       RevocationChecker
}

// SetRevocationChecker replaces the discovery-backed revocation check used by
// the interactive pinning flows (for custom resolvers or offline bundles).
func (k *KeyPinning) SetRevocationChecker(fn RevocationChecker) {
	k.checkRevoked = fn
}

func (k *KeyPinning) revocationChecker() RevocationChecker {
	if k.checkRevoked != nil {
		return k.checkRevoked
	}
	return func(publicKeyPEM, domain string) (bool, error) {
		return k.discovery.ValidateKeyNotRevokedWithTimeout(publicKeyPEM, domain, 10*time.Second)
	}
}

var (
	// Bucket names
	pinnedKeysBucket     = []byte("pinned_keys")
	domainPoliciesBucket = []byte("domain_policies")
)

// NewKeyPinning creates a new KeyPinning instance
func NewKeyPinning(dbPath string, mode PinningMode, handler interactive.InteractiveHandler) (*KeyPinning, error) {
	if dbPath == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("failed to get home directory: %w", err)
		}
		dbPath = filepath.Join(homeDir, ".schemapin", "pinned_keys.db")
	}

	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(dbPath), 0750); err != nil {
		return nil, fmt.Errorf("failed to create database directory: %w", err)
	}

	// Open BoltDB
	db, err := bbolt.Open(dbPath, 0600, &bbolt.Options{Timeout: 1 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Create buckets and migrate legacy tool-id-only keys to toolID@domain.
	err = db.Update(func(tx *bbolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(pinnedKeysBucket)
		if err != nil {
			return fmt.Errorf("failed to create pinned_keys bucket: %w", err)
		}
		if _, err := tx.CreateBucketIfNotExists(domainPoliciesBucket); err != nil {
			return fmt.Errorf("failed to create domain_policies bucket: %w", err)
		}
		return migrateLegacyKeys(bucket)
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	var interactiveManager *interactive.InteractivePinningManager
	if mode == PinningModeInteractive && handler != nil {
		interactiveManager = interactive.NewInteractivePinningManager(handler)
	}

	return &KeyPinning{
		db:                 db,
		dbPath:             dbPath,
		mode:               mode,
		interactiveManager: interactiveManager,
		discovery:          discovery.NewPublicKeyDiscovery(),
	}, nil
}

func compositeKey(toolID, domain string) []byte {
	return []byte(toolID + "@" + domain)
}

// migrateLegacyKeys rewrites entries stored under a bare tool id (pre-1.4
// layout) to the composite toolID@domain key.
func migrateLegacyKeys(bucket *bbolt.Bucket) error {
	type legacyEntry struct {
		key  []byte
		info PinnedKeyInfo
	}
	var legacy []legacyEntry
	err := bucket.ForEach(func(key, value []byte) error {
		if strings.Contains(string(key), "@") {
			return nil
		}
		var info PinnedKeyInfo
		if err := json.Unmarshal(value, &info); err != nil {
			return fmt.Errorf("pin store entry %q is corrupt: %w", string(key), err)
		}
		legacy = append(legacy, legacyEntry{key: append([]byte(nil), key...), info: info})
		return nil
	})
	if err != nil {
		return err
	}
	for _, e := range legacy {
		if e.info.ToolID == "" {
			e.info.ToolID = string(e.key)
		}
		data, err := json.Marshal(e.info)
		if err != nil {
			return err
		}
		if err := bucket.Put(compositeKey(e.info.ToolID, e.info.Domain), data); err != nil {
			return err
		}
		if err := bucket.Delete(e.key); err != nil {
			return err
		}
	}
	return nil
}

// lookupKey resolves the store key for a tool. With an empty domain the
// deprecated tool-id-only lookup is performed; it returns nil when the tool id
// is pinned for more than one domain.
func (k *KeyPinning) lookupKey(bucket *bbolt.Bucket, toolID, domain string) []byte {
	if domain != "" {
		key := compositeKey(toolID, domain)
		if bucket.Get(key) != nil {
			return key
		}
		return nil
	}
	prefix := []byte(toolID + "@")
	var found []byte
	count := 0
	c := bucket.Cursor()
	for key, _ := c.Seek(prefix); key != nil && strings.HasPrefix(string(key), string(prefix)); key, _ = c.Next() {
		found = append([]byte(nil), key...)
		count++
	}
	if count != 1 {
		return nil
	}
	return found
}

// Close closes the database connection
func (k *KeyPinning) Close() error {
	if k.db != nil {
		return k.db.Close()
	}
	return nil
}

// ErrKeyAlreadyPinned is returned by PinKey when a different key is already
// pinned for the tool at the domain.
var ErrKeyAlreadyPinned = errors.New("a different key is already pinned")

// PinKey pins a public key for a tool. It is insert-only: pinning the key that
// is already pinned is a no-op, and pinning a different key fails with
// ErrKeyAlreadyPinned and leaves the existing pin untouched. Use
// ReplacePinnedKey to change a pin deliberately.
func (k *KeyPinning) PinKey(toolID, publicKeyPEM, domain, developerName string) error {
	return k.storeKey(toolID, publicKeyPEM, domain, developerName, false)
}

// ReplacePinnedKey pins publicKeyPEM for the tool at the domain, overwriting
// any key pinned before. Only call it after an explicit decision to accept a
// key change.
func (k *KeyPinning) ReplacePinnedKey(toolID, publicKeyPEM, domain, developerName string) error {
	return k.storeKey(toolID, publicKeyPEM, domain, developerName, true)
}

func (k *KeyPinning) storeKey(toolID, publicKeyPEM, domain, developerName string, replace bool) error {
	keyInfo := PinnedKeyInfo{
		ToolID:        toolID,
		PublicKeyPEM:  publicKeyPEM,
		Domain:        domain,
		DeveloperName: developerName,
		PinnedAt:      time.Now().UTC(),
	}

	data, err := json.Marshal(keyInfo)
	if err != nil {
		return fmt.Errorf("failed to marshal key info: %w", err)
	}

	return k.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(pinnedKeysBucket)
		key := compositeKey(toolID, domain)
		if existing := bucket.Get(key); existing != nil && !replace {
			var current PinnedKeyInfo
			if err := json.Unmarshal(existing, &current); err != nil {
				return fmt.Errorf("failed to unmarshal key info: %w", err)
			}
			if current.PublicKeyPEM == publicKeyPEM {
				return nil
			}
			return fmt.Errorf("%w for %s@%s", ErrKeyAlreadyPinned, toolID, domain)
		}
		return bucket.Put(key, data)
	})
}

// GetPinnedKey retrieves the pinned public key for a tool.
//
// Deprecated: use GetPinnedKeyForDomain so that a pin recorded for a different
// domain is never returned. This lookup fails when the tool id is pinned for
// more than one domain.
func (k *KeyPinning) GetPinnedKey(toolID string) (string, error) {
	return k.GetPinnedKeyForDomain(toolID, "")
}

// GetPinnedKeyForDomain retrieves the public key pinned for toolID at domain.
func (k *KeyPinning) GetPinnedKeyForDomain(toolID, domain string) (string, error) {
	var publicKeyPEM string
	err := k.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(pinnedKeysBucket)
		key := k.lookupKey(bucket, toolID, domain)
		if key == nil {
			return nil // Not found
		}
		data := bucket.Get(key)

		var keyInfo PinnedKeyInfo
		if err := json.Unmarshal(data, &keyInfo); err != nil {
			return fmt.Errorf("failed to unmarshal key info: %w", err)
		}

		publicKeyPEM = keyInfo.PublicKeyPEM
		return nil
	})

	if err != nil {
		return "", err
	}
	if publicKeyPEM == "" {
		return "", nil // Not found
	}

	return publicKeyPEM, nil
}

// IsKeyPinned checks if a key is pinned for a tool.
//
// Deprecated: use IsKeyPinnedForDomain.
func (k *KeyPinning) IsKeyPinned(toolID string) bool {
	return k.IsKeyPinnedForDomain(toolID, "")
}

// IsKeyPinnedForDomain checks if a key is pinned for toolID at domain.
func (k *KeyPinning) IsKeyPinnedForDomain(toolID, domain string) bool {
	key, err := k.GetPinnedKeyForDomain(toolID, domain)
	return err == nil && key != ""
}

// UpdateLastVerified updates the last verification timestamp.
//
// Deprecated: use UpdateLastVerifiedForDomain.
func (k *KeyPinning) UpdateLastVerified(toolID string) error {
	return k.UpdateLastVerifiedForDomain(toolID, "")
}

// UpdateLastVerifiedForDomain updates the last verification timestamp for
// toolID at domain.
func (k *KeyPinning) UpdateLastVerifiedForDomain(toolID, domain string) error {
	return k.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(pinnedKeysBucket)
		key := k.lookupKey(bucket, toolID, domain)
		if key == nil {
			return fmt.Errorf("tool not found: %s", toolID)
		}
		data := bucket.Get(key)

		var keyInfo PinnedKeyInfo
		if err := json.Unmarshal(data, &keyInfo); err != nil {
			return fmt.Errorf("failed to unmarshal key info: %w", err)
		}

		keyInfo.LastVerified = time.Now().UTC()

		updatedData, err := json.Marshal(keyInfo)
		if err != nil {
			return fmt.Errorf("failed to marshal updated key info: %w", err)
		}

		return bucket.Put(key, updatedData)
	})
}

// SetDomainPolicy sets the pinning policy for a domain
func (k *KeyPinning) SetDomainPolicy(domain string, policy PinningPolicy) error {
	domainPolicy := DomainPolicy{
		Domain:    domain,
		Policy:    policy,
		CreatedAt: time.Now().UTC(),
	}

	data, err := json.Marshal(domainPolicy)
	if err != nil {
		return fmt.Errorf("failed to marshal domain policy: %w", err)
	}

	return k.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(domainPoliciesBucket)
		return bucket.Put([]byte(domain), data)
	})
}

// GetDomainPolicy retrieves the pinning policy for a domain
func (k *KeyPinning) GetDomainPolicy(domain string) PinningPolicy {
	var policy PinningPolicy = PinningPolicyDefault

	_ = k.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(domainPoliciesBucket)
		data := bucket.Get([]byte(domain))
		if data == nil {
			return nil // Use default
		}

		var domainPolicy DomainPolicy
		if err := json.Unmarshal(data, &domainPolicy); err != nil {
			return nil // Use default on error
		}

		policy = domainPolicy.Policy
		return nil
	})

	return policy
}

// GetKeyInfo retrieves complete information about a pinned key.
//
// Deprecated: use GetKeyInfoForDomain.
func (k *KeyPinning) GetKeyInfo(toolID string) (*PinnedKeyInfo, error) {
	return k.GetKeyInfoForDomain(toolID, "")
}

// GetKeyInfoForDomain retrieves complete information about the key pinned for
// toolID at domain.
func (k *KeyPinning) GetKeyInfoForDomain(toolID, domain string) (*PinnedKeyInfo, error) {
	var keyInfo *PinnedKeyInfo
	err := k.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(pinnedKeysBucket)
		key := k.lookupKey(bucket, toolID, domain)
		if key == nil {
			return nil // Not found
		}
		data := bucket.Get(key)

		var info PinnedKeyInfo
		if err := json.Unmarshal(data, &info); err != nil {
			return fmt.Errorf("failed to unmarshal key info: %w", err)
		}

		keyInfo = &info
		return nil
	})

	return keyInfo, err
}

// ListPinnedKeys lists all pinned keys with metadata
func (k *KeyPinning) ListPinnedKeys() ([]map[string]interface{}, error) {
	var keys []map[string]interface{}

	err := k.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(pinnedKeysBucket)
		return bucket.ForEach(func(k, v []byte) error {
			var keyInfo PinnedKeyInfo
			if err := json.Unmarshal(v, &keyInfo); err != nil {
				return err
			}

			keyMap := map[string]interface{}{
				"tool_id":        keyInfo.ToolID,
				"domain":         keyInfo.Domain,
				"developer_name": keyInfo.DeveloperName,
				"pinned_at":      keyInfo.PinnedAt.Format(time.RFC3339),
			}

			if !keyInfo.LastVerified.IsZero() {
				keyMap["last_verified"] = keyInfo.LastVerified.Format(time.RFC3339)
			}

			keys = append(keys, keyMap)
			return nil
		})
	})

	return keys, err
}

// RemovePinnedKey removes a pinned key for a tool.
//
// Deprecated: use RemovePinnedKeyForDomain.
func (k *KeyPinning) RemovePinnedKey(toolID string) error {
	return k.RemovePinnedKeyForDomain(toolID, "")
}

// RemovePinnedKeyForDomain removes the key pinned for toolID at domain.
func (k *KeyPinning) RemovePinnedKeyForDomain(toolID, domain string) error {
	return k.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(pinnedKeysBucket)
		key := k.lookupKey(bucket, toolID, domain)
		if key == nil {
			return nil
		}
		return bucket.Delete(key)
	})
}

// ExportPinnedKeys exports all pinned keys to JSON format
func (k *KeyPinning) ExportPinnedKeys() (string, error) {
	var keys []PinnedKeyInfo

	err := k.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(pinnedKeysBucket)
		return bucket.ForEach(func(k, v []byte) error {
			var keyInfo PinnedKeyInfo
			if err := json.Unmarshal(v, &keyInfo); err != nil {
				return err
			}
			keys = append(keys, keyInfo)
			return nil
		})
	})

	if err != nil {
		return "", err
	}

	data, err := json.MarshalIndent(keys, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal keys: %w", err)
	}

	return string(data), nil
}

// ImportPinnedKeys imports pinned keys from JSON format
func (k *KeyPinning) ImportPinnedKeys(jsonData string, overwrite bool) (int, error) {
	var keys []PinnedKeyInfo
	if err := json.Unmarshal([]byte(jsonData), &keys); err != nil {
		return 0, fmt.Errorf("failed to unmarshal JSON data: %w", err)
	}

	imported := 0
	for _, keyInfo := range keys {
		if !overwrite && k.IsKeyPinnedForDomain(keyInfo.ToolID, keyInfo.Domain) {
			continue
		}

		store := k.PinKey
		if overwrite {
			store = k.ReplacePinnedKey
		}
		if err := store(keyInfo.ToolID, keyInfo.PublicKeyPEM, keyInfo.Domain, keyInfo.DeveloperName); err == nil {
			imported++
		}
	}

	return imported, nil
}

// InteractivePinKey handles interactive key pinning with user prompts
func (k *KeyPinning) InteractivePinKey(toolID, publicKeyPEM, domain, developerName string) (bool, error) {
	return k.interactivePinKeyWithOptions(toolID, publicKeyPEM, domain, developerName, false)
}

// interactivePinKeyWithOptions handles interactive key pinning with force prompt option
func (k *KeyPinning) interactivePinKeyWithOptions(toolID, publicKeyPEM, domain, developerName string, forcePrompt bool) (bool, error) {
	// Check domain policy first
	domainPolicy := k.GetDomainPolicy(domain)

	if domainPolicy == PinningPolicyNeverTrust {
		return false, nil
	} else if domainPolicy == PinningPolicyAlwaysTrust {
		// always_trust only skips the first-use prompt: an unpinned tool is
		// pinned, the pinned key is accepted, and a different key is still a
		// mismatch (PinKey is insert-only and refuses it).
		if err := k.PinKey(toolID, publicKeyPEM, domain, developerName); err != nil {
			if errors.Is(err, ErrKeyAlreadyPinned) {
				return false, nil
			}
			return false, err
		}
		_ = k.UpdateLastVerifiedForDomain(toolID, domain)
		return true, nil
	}

	// Check if key is already pinned for this tool at this domain
	existingKey, err := k.GetPinnedKeyForDomain(toolID, domain)
	if err != nil {
		return false, fmt.Errorf("failed to check existing key: %w", err)
	}

	if existingKey != "" {
		if existingKey == publicKeyPEM {
			// Same key, just update verification time
			_ = k.UpdateLastVerifiedForDomain(toolID, domain)
			return true, nil
		} else {
			// Different key - handle key change
			return k.handleKeyChange(toolID, domain, existingKey, publicKeyPEM, developerName)
		}
	}

	// First-time key encounter
	return k.handleFirstTimeKey(toolID, domain, publicKeyPEM, developerName, forcePrompt)
}

// handleFirstTimeKey handles first-time key encounter
func (k *KeyPinning) handleFirstTimeKey(toolID, domain, publicKeyPEM, developerName string, forcePrompt bool) (bool, error) {
	// Check if key is revoked. Fail-closed: an unreachable revocation source
	// means the key cannot be trusted.
	isNotRevoked, err := k.revocationChecker()(publicKeyPEM, domain)
	if err != nil {
		return false, fmt.Errorf("revocation status unavailable (fail-closed): %w", err)
	}

	if !isNotRevoked {
		if k.interactiveManager != nil {
			decision, err := k.interactiveManager.PromptRevokedKey(toolID, domain, publicKeyPEM, map[string]string{
				"developer_name": developerName,
			})
			if err != nil {
				return false, err
			}
			return decision == interactive.UserDecisionAccept, nil // Temporary accept for revoked keys
		}
		return false, nil
	}

	// Automatic mode without force prompt
	if k.mode == PinningModeAutomatic && !forcePrompt {
		return k.PinKey(toolID, publicKeyPEM, domain, developerName) == nil, nil
	}

	// Interactive mode or forced prompt
	if k.interactiveManager != nil {
		developerInfo, err := k.discovery.GetDeveloperInfoWithTimeout(domain, 10*time.Second)
		if err != nil {
			// Use provided developer name if discovery fails
			developerInfo = map[string]string{
				"developer_name": developerName,
				"schema_version": "1.0",
			}
		}

		decision, err := k.interactiveManager.PromptFirstTimeKey(toolID, domain, publicKeyPEM, developerInfo)
		if err != nil {
			return false, err
		}

		switch decision {
		case interactive.UserDecisionAccept:
			return k.PinKey(toolID, publicKeyPEM, domain, developerName) == nil, nil
		case interactive.UserDecisionAlwaysTrust:
			_ = k.SetDomainPolicy(domain, PinningPolicyAlwaysTrust)
			return k.PinKey(toolID, publicKeyPEM, domain, developerName) == nil, nil
		case interactive.UserDecisionNeverTrust:
			_ = k.SetDomainPolicy(domain, PinningPolicyNeverTrust)
			return false, nil
		default:
			return false, nil
		}
	}

	return false, nil
}

// handleKeyChange handles key change scenario
func (k *KeyPinning) handleKeyChange(toolID, domain, currentKeyPEM, newKeyPEM, developerName string) (bool, error) {
	// Check if new key is revoked (fail-closed)
	isNotRevoked, err := k.revocationChecker()(newKeyPEM, domain)
	if err != nil {
		return false, fmt.Errorf("revocation status unavailable (fail-closed): %w", err)
	}

	if !isNotRevoked {
		if k.interactiveManager != nil {
			decision, err := k.interactiveManager.PromptRevokedKey(toolID, domain, newKeyPEM, map[string]string{
				"developer_name": developerName,
			})
			if err != nil {
				return false, err
			}
			return decision == interactive.UserDecisionAccept, nil // Temporary accept for revoked keys
		}
		return false, nil
	}

	// In strict mode, always reject key changes
	if k.mode == PinningModeStrict {
		return false, nil
	}

	// Interactive prompt for key change
	if k.interactiveManager != nil {
		currentKeyInfo, _ := k.GetKeyInfoForDomain(toolID, domain)
		currentKeyInfoMap := make(map[string]interface{})
		if currentKeyInfo != nil {
			currentKeyInfoMap["tool_id"] = currentKeyInfo.ToolID
			currentKeyInfoMap["domain"] = currentKeyInfo.Domain
			currentKeyInfoMap["developer_name"] = currentKeyInfo.DeveloperName
			currentKeyInfoMap["pinned_at"] = currentKeyInfo.PinnedAt.Format(time.RFC3339)
			if !currentKeyInfo.LastVerified.IsZero() {
				currentKeyInfoMap["last_verified"] = currentKeyInfo.LastVerified.Format(time.RFC3339)
			}
		}

		developerInfo, err := k.discovery.GetDeveloperInfoWithTimeout(domain, 10*time.Second)
		if err != nil {
			developerInfo = map[string]string{
				"developer_name": developerName,
				"schema_version": "1.0",
			}
		}

		decision, err := k.interactiveManager.PromptKeyChange(toolID, domain, currentKeyPEM, newKeyPEM, currentKeyInfoMap, developerInfo)
		if err != nil {
			return false, err
		}

		switch decision {
		case interactive.UserDecisionAccept:
			// Explicit decision: replace the pinned key
			return k.ReplacePinnedKey(toolID, newKeyPEM, domain, developerName) == nil, nil
		case interactive.UserDecisionAlwaysTrust:
			_ = k.SetDomainPolicy(domain, PinningPolicyAlwaysTrust)
			return k.ReplacePinnedKey(toolID, newKeyPEM, domain, developerName) == nil, nil
		case interactive.UserDecisionNeverTrust:
			_ = k.SetDomainPolicy(domain, PinningPolicyNeverTrust)
			return false, nil
		default:
			return false, nil
		}
	}

	return false, nil
}

// VerifyWithInteractivePinning verifies and potentially pins a key with interactive prompts
func (k *KeyPinning) VerifyWithInteractivePinning(toolID, domain, publicKeyPEM, developerName string) (bool, error) {
	return k.InteractivePinKey(toolID, publicKeyPEM, domain, developerName)
}
