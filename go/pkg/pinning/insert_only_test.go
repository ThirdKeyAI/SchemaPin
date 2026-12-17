package pinning

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/ThirdKeyAi/schemapin/go/pkg/interactive"
)

func newTestStore(t *testing.T, mode PinningMode, handler interactive.InteractiveHandler) *KeyPinning {
	t.Helper()
	store, err := NewKeyPinning(filepath.Join(t.TempDir(), "pins.db"), mode, handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.SetRevocationChecker(func(string, string) (bool, error) { return true, nil })
	return store
}

// TestPinKeyIsInsertOnly: PinKey must never silently replace a pinned key.
func TestPinKeyIsInsertOnly(t *testing.T) {
	store := newTestStore(t, PinningModeAutomatic, nil)

	if err := store.PinKey("tool", pemA, "example.com", "Dev"); err != nil {
		t.Fatal(err)
	}
	info, _ := store.GetKeyInfoForDomain("tool", "example.com")

	// Same key again: idempotent, the original record is kept.
	if err := store.PinKey("tool", pemA, "example.com", "Other Dev"); err != nil {
		t.Fatalf("re-pinning the same key must succeed: %v", err)
	}
	again, _ := store.GetKeyInfoForDomain("tool", "example.com")
	if again.DeveloperName != "Dev" || !again.PinnedAt.Equal(info.PinnedAt) {
		t.Fatalf("re-pinning must not rewrite the record: %+v", again)
	}

	// Different key: refused, existing pin untouched.
	err := store.PinKey("tool", pemB, "example.com", "Dev")
	if !errors.Is(err, ErrKeyAlreadyPinned) {
		t.Fatalf("expected ErrKeyAlreadyPinned, got %v", err)
	}
	if key, _ := store.GetPinnedKeyForDomain("tool", "example.com"); key != pemA {
		t.Fatalf("pin was overwritten: %q", key)
	}

	// Explicit replacement.
	if err := store.ReplacePinnedKey("tool", pemB, "example.com", "Dev"); err != nil {
		t.Fatal(err)
	}
	if key, _ := store.GetPinnedKeyForDomain("tool", "example.com"); key != pemB {
		t.Fatalf("ReplacePinnedKey did not replace: %q", key)
	}
}

func TestImportDoesNotOverwriteUnlessAsked(t *testing.T) {
	src := newTestStore(t, PinningModeAutomatic, nil)
	if err := src.PinKey("tool", pemB, "example.com", ""); err != nil {
		t.Fatal(err)
	}
	exported, err := src.ExportPinnedKeys()
	if err != nil {
		t.Fatal(err)
	}

	dst := newTestStore(t, PinningModeAutomatic, nil)
	if err := dst.PinKey("tool", pemA, "example.com", ""); err != nil {
		t.Fatal(err)
	}
	if n, err := dst.ImportPinnedKeys(exported, false); err != nil || n != 0 {
		t.Fatalf("import without overwrite: n=%d err=%v", n, err)
	}
	if key, _ := dst.GetPinnedKeyForDomain("tool", "example.com"); key != pemA {
		t.Fatalf("import without overwrite replaced the pin: %q", key)
	}
	if n, err := dst.ImportPinnedKeys(exported, true); err != nil || n != 1 {
		t.Fatalf("import with overwrite: n=%d err=%v", n, err)
	}
	if key, _ := dst.GetPinnedKeyForDomain("tool", "example.com"); key != pemB {
		t.Fatalf("import with overwrite did not replace the pin: %q", key)
	}
}

// TestAlwaysTrustStillDetectsKeyChange: the always_trust domain policy skips
// the first-use prompt only. A different key is still a mismatch.
func TestAlwaysTrustStillDetectsKeyChange(t *testing.T) {
	// A handler that would accept everything proves no prompt is consulted.
	handler := &mockInteractiveHandler{decision: interactive.UserDecisionAccept}
	store := newTestStore(t, PinningModeInteractive, handler)
	if err := store.SetDomainPolicy("trusted.com", PinningPolicyAlwaysTrust); err != nil {
		t.Fatal(err)
	}

	ok, err := store.InteractivePinKey("tool", pemA, "trusted.com", "Dev")
	if err != nil || !ok {
		t.Fatalf("first use must pin and accept: ok=%v err=%v", ok, err)
	}
	ok, err = store.InteractivePinKey("tool", pemA, "trusted.com", "Dev")
	if err != nil || !ok {
		t.Fatalf("the pinned key must be accepted: ok=%v err=%v", ok, err)
	}
	if info, _ := store.GetKeyInfoForDomain("tool", "trusted.com"); info == nil || info.LastVerified.IsZero() {
		t.Fatalf("last verified must be updated: %+v", info)
	}
	ok, err = store.InteractivePinKey("tool", pemB, "trusted.com", "Dev")
	if err != nil || ok {
		t.Fatalf("a different key must be rejected under always_trust: ok=%v err=%v", ok, err)
	}
	if key, _ := store.GetPinnedKeyForDomain("tool", "trusted.com"); key != pemA {
		t.Fatalf("always_trust overwrote the pin: %q", key)
	}
}

// TestKeyChangePromptDecisionsReplaceExplicitly: accepting a key change in
// the prompt is the explicit path that replaces a pin.
func TestKeyChangePromptDecisionsReplaceExplicitly(t *testing.T) {
	for _, decision := range []interactive.UserDecision{interactive.UserDecisionAccept, interactive.UserDecisionAlwaysTrust} {
		handler := &mockInteractiveHandler{decision: decision}
		store := newTestStore(t, PinningModeInteractive, handler)
		if err := store.PinKey("tool", pemA, "pins.invalid", ""); err != nil {
			t.Fatal(err)
		}
		ok, err := store.InteractivePinKey("tool", pemB, "pins.invalid", "")
		if err != nil || !ok {
			t.Fatalf("%s: key change must be accepted: ok=%v err=%v", decision, ok, err)
		}
		if key, _ := store.GetPinnedKeyForDomain("tool", "pins.invalid"); key != pemB {
			t.Fatalf("%s: pin not replaced: %q", decision, key)
		}
	}
	// Rejecting keeps the old pin.
	handler := &mockInteractiveHandler{decision: interactive.UserDecisionReject}
	store := newTestStore(t, PinningModeInteractive, handler)
	_ = store.PinKey("tool", pemA, "pins.invalid", "")
	if ok, _ := store.InteractivePinKey("tool", pemB, "pins.invalid", ""); ok {
		t.Fatal("rejected key change must not be accepted")
	}
	if key, _ := store.GetPinnedKeyForDomain("tool", "pins.invalid"); key != pemA {
		t.Fatalf("rejected key change replaced the pin: %q", key)
	}
}
