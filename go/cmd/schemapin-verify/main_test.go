package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ThirdKeyAi/schemapin/go/pkg/core"
	"github.com/ThirdKeyAi/schemapin/go/pkg/crypto"
	"github.com/ThirdKeyAi/schemapin/go/pkg/pinning" //nolint:staticcheck // tests the CLI's legacy pin store
)

type testKey struct{ pubPEM, signature string }

var testSchema = map[string]interface{}{"name": "tool", "description": "d"}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	km := crypto.NewKeyManager()
	priv, err := km.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := km.ExportPublicKeyPEM(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := core.NewSchemaPinCore().CanonicalizeAndHash(testSchema)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.NewSignatureManager().SignSchemaHash(hash, priv)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{pubPEM: pubPEM, signature: sig}
}

// setFlags sets the CLI globals for one test and restores them afterwards.
func setFlags(t *testing.T, db, tool string, interactiveFlag, autoPinFlag bool) {
	t.Helper()
	oldDB, oldTool, oldInteractive, oldAuto := pinningDB, toolID, interactiveMode, autoPin
	pinningDB, toolID, interactiveMode, autoPin = db, tool, interactiveFlag, autoPinFlag
	t.Cleanup(func() { pinningDB, toolID, interactiveMode, autoPin = oldDB, oldTool, oldInteractive, oldAuto })
}

func pinnedKey(t *testing.T, db, tool, domainName string) string {
	t.Helper()
	store, err := pinning.NewKeyPinning(db, pinning.PinningModeAutomatic, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	key, err := store.GetPinnedKeyForDomain(tool, domainName)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestNothingIsPinnedWhenTheSignatureFails(t *testing.T) {
	db := filepath.Join(t.TempDir(), "pins.db")
	setFlags(t, db, "tool", false, true)
	signer, attacker := newTestKey(t), newTestKey(t)

	// The domain serves the attacker's key, which did not sign the schema.
	result, err := verifyDiscoveredKey(testSchema, signer.signature, "example.com", attacker.pubPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Valid || result.Pinned {
		t.Fatalf("invalid signature must not verify or pin: %+v", result)
	}
	if _, err := os.Stat(db); err == nil {
		if key := pinnedKey(t, db, "tool", "example.com"); key != "" {
			t.Fatal("a key was pinned before its signature verified")
		}
	}

	// A valid signature pins on first use.
	result, err = verifyDiscoveredKey(testSchema, signer.signature, "example.com", signer.pubPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Valid || !result.Pinned || !result.FirstUse {
		t.Fatalf("expected valid first-use pin: %+v", result)
	}
	if key := pinnedKey(t, db, "tool", "example.com"); key != signer.pubPEM {
		t.Fatal("verified key was not pinned")
	}
}

func TestPinStoreIsConsultedWithoutPinningFlags(t *testing.T) {
	db := filepath.Join(t.TempDir(), "pins.db")
	pinnedSigner, other := newTestKey(t), newTestKey(t)

	setFlags(t, db, "tool", false, true)
	if r, err := verifyDiscoveredKey(testSchema, pinnedSigner.signature, "example.com", pinnedSigner.pubPEM, nil); err != nil || !r.Valid {
		t.Fatalf("setup pin failed: %+v %v", r, err)
	}

	// No --interactive / --auto-pin: a different, validly signing key for
	// the pinned tool must still be reported as a mismatch.
	setFlags(t, db, "tool", false, false)
	r, err := verifyDiscoveredKey(testSchema, other.signature, "example.com", other.pubPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Valid || !strings.Contains(r.Error, "key pin mismatch") {
		t.Fatalf("expected key pin mismatch, got %+v", r)
	}
	// The pinned key still verifies and is reported as pinned.
	r, err = verifyDiscoveredKey(testSchema, pinnedSigner.signature, "example.com", pinnedSigner.pubPEM, nil)
	if err != nil || !r.Valid || !r.Pinned {
		t.Fatalf("pinned key must verify: %+v %v", r, err)
	}

	// Without --tool-id the pins recorded for the domain are consulted.
	setFlags(t, db, "", false, false)
	r, err = verifyDiscoveredKey(testSchema, other.signature, "example.com", other.pubPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Valid || !strings.Contains(r.Error, "key pin mismatch") {
		t.Fatalf("expected key pin mismatch without --tool-id, got %+v", r)
	}
	if r, err = verifyDiscoveredKey(testSchema, pinnedSigner.signature, "example.com", pinnedSigner.pubPEM, nil); err != nil || !r.Valid {
		t.Fatalf("pinned key must verify without --tool-id: %+v %v", r, err)
	}
	// A domain with no pins is unaffected.
	if r, err = verifyDiscoveredKey(testSchema, other.signature, "unpinned.example.org", other.pubPEM, nil); err != nil || !r.Valid || r.Pinned {
		t.Fatalf("unpinned domain must verify unpinned: %+v %v", r, err)
	}

	// --auto-pin never replaces a pinned key.
	setFlags(t, db, "tool", false, true)
	r, err = verifyDiscoveredKey(testSchema, other.signature, "example.com", other.pubPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Valid {
		t.Fatalf("auto-pin must not accept a changed key: %+v", r)
	}
	if key := pinnedKey(t, db, "tool", "example.com"); key != pinnedSigner.pubPEM {
		t.Fatal("auto-pin replaced the pinned key")
	}
}

func TestPlainVerificationDoesNotCreateAPinStore(t *testing.T) {
	db := filepath.Join(t.TempDir(), "pins.db")
	setFlags(t, db, "tool", false, false)
	key := newTestKey(t)
	r, err := verifyDiscoveredKey(testSchema, key.signature, "example.com", key.pubPEM, nil)
	if err != nil || !r.Valid || r.Pinned {
		t.Fatalf("expected valid, unpinned: %+v %v", r, err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("a plain verification must not create a pin database")
	}
}

func TestPinKeyUsesNormalizedDomain(t *testing.T) {
	db := filepath.Join(t.TempDir(), "pins.db")
	setFlags(t, db, "tool", false, true)
	oldDomain := domain
	domain = "Example.COM."
	t.Cleanup(func() { domain = oldDomain })
	if _, err := verifyWithDiscovery(testSchema, "sig"); err == nil {
		t.Fatal("an invalid domain must be rejected before discovery")
	}

	// The pin written for a normalized domain is found again whatever the
	// spelling on the command line, because only the normalized form is used.
	key, other := newTestKey(t), newTestKey(t)
	if r, err := verifyDiscoveredKey(testSchema, key.signature, "example.com", key.pubPEM, nil); err != nil || !r.Valid {
		t.Fatalf("setup pin failed: %+v %v", r, err)
	}
	store, err := pinning.NewKeyPinning(db, pinning.PinningModeAutomatic, nil)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := crypto.NewKeyManager().CalculateKeyFingerprintFromPEM(other.pubPEM)
	_, err = checkPinStore(store, "tool", "example.com", fp)
	_ = store.Close()
	if err == nil {
		t.Fatal("expected a mismatch against the normalized pin key")
	}
}

func TestParseSignedSchemaRejectsDuplicateKeys(t *testing.T) {
	for name, doc := range map[string]string{
		"top level": `{"schema":{"name":"a"},"signature":"x","signature":"y"}`,
		"nested":    `{"schema":{"name":"a","name":"b"},"signature":"x"}`,
		"metadata":  `{"schema":{"name":"a"},"signature":"x","metadata":{"k":1,"k":2}}`,
	} {
		if _, err := parseSignedSchema([]byte(doc)); err == nil {
			t.Errorf("%s: duplicate keys must be rejected", name)
		}
	}
	for name, doc := range map[string]string{
		"missing signature": `{"schema":{"name":"a"}}`,
		"schema not object": `{"schema":[1],"signature":"x"}`,
		"signature type":    `{"schema":{"name":"a"},"signature":5}`,
	} {
		if _, err := parseSignedSchema([]byte(doc)); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
	signed, err := parseSignedSchema([]byte(`{"schema":{"name":"a"},"signature":"x","signed_at":"t","metadata":{"k":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	if signed.Schema["name"] != "a" || signed.Signature != "x" || signed.SignedAt != "t" || signed.Metadata == nil {
		t.Fatalf("unexpected parse result: %+v", signed)
	}

	path := filepath.Join(t.TempDir(), "signed.json")
	if err := os.WriteFile(path, []byte(`{"schema":{"a":1,"a":2},"signature":"x"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSignedSchema(path); err == nil {
		t.Fatal("loadSignedSchema must reject duplicate keys")
	}
}
