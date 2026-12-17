package skill

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ThirdKeyAi/schemapin/go/pkg/discovery"
	"github.com/ThirdKeyAi/schemapin/go/pkg/dns"
	"github.com/ThirdKeyAi/schemapin/go/pkg/revocation"
	"github.com/ThirdKeyAi/schemapin/go/pkg/verification"
)

type staticResolver struct{ disc *discovery.WellKnownResponse }

func (s staticResolver) ResolveDiscovery(string) (*discovery.WellKnownResponse, error) {
	return s.disc, nil
}

func (s staticResolver) ResolveRevocation(string, *discovery.WellKnownResponse) (*revocation.RevocationDocument, error) {
	return nil, nil
}

func withCaps(t *testing.T, files int, total int64) {
	t.Helper()
	oldFiles, oldTotal := maxSkillFiles, maxSkillTotalBytes
	maxSkillFiles, maxSkillTotalBytes = files, total
	t.Cleanup(func() { maxSkillFiles, maxSkillTotalBytes = oldFiles, oldTotal })
}

func TestLegacySignatureRejectedByDefault(t *testing.T) {
	privPEM, pubPEM := makeKeypair(t)
	dir := createSkillDir(t, map[string]string{"SKILL.md": "# hi"})
	signLegacyV13(t, dir, privPEM, "example.com")
	disc := makeDiscovery(pubPEM)

	check := func(name string, r *verification.VerificationResult) {
		t.Helper()
		if r.Valid || r.ErrorCode != verification.ErrSignatureInvalid {
			t.Fatalf("%s: legacy signature must fail with signature_invalid: %+v", name, r)
		}
		if !strings.Contains(r.ErrorMessage, `legacy schemapin_version "1.3"`) ||
			!strings.Contains(r.ErrorMessage, "AllowLegacySignatures") {
			t.Fatalf("%s: unclear error message: %q", name, r.ErrorMessage)
		}
	}
	check("offline", VerifySkillOffline(dir, disc, nil, nil, nil, ""))
	check("offline options", VerifySkillOfflineWithOptions(dir, disc, nil, nil, nil, VerifyOptions{Domain: "example.com"}))
	check("dns", VerifySkillOfflineWithDNSOptions(dir, disc, nil, nil, nil, (*dns.DnsTxtRecord)(nil), VerifyOptions{Domain: "example.com"}))
	check("resolver", VerifySkillWithResolver(dir, "example.com", staticResolver{disc}, nil, ""))

	// The refusal happens before a pin is written.
	store := verification.NewKeyPinStore()
	check("pin store", VerifySkillOfflineWithOptions(dir, disc, nil, nil, store, VerifyOptions{Domain: "example.com"}))
	if exported, _ := store.ToJSON(); strings.Contains(exported, "sha256:") {
		t.Fatalf("a rejected legacy signature must not pin a key: %s", exported)
	}

	// Opting in works through every entry point.
	for name, r := range map[string]*verification.VerificationResult{
		"offline":  VerifySkillOfflineWithOptions(dir, disc, nil, nil, nil, VerifyOptions{Domain: "example.com", AllowLegacySignatures: true}),
		"dns":      VerifySkillOfflineWithDNSOptions(dir, disc, nil, nil, nil, nil, VerifyOptions{Domain: "example.com", AllowLegacySignatures: true}),
		"resolver": VerifySkillWithResolverOptions(dir, "example.com", staticResolver{disc}, nil, "", verification.ResolverOptions{AllowLegacySignatures: true}),
	} {
		if !r.Valid {
			t.Fatalf("%s: opted-in legacy signature must verify: %+v", name, r)
		}
		found := false
		for _, w := range r.Warnings {
			found = found || w == verification.WarningLegacySignatureFormat
		}
		if !found {
			t.Fatalf("%s: expected legacy warning, got %v", name, r.Warnings)
		}
	}
}

func TestLegacyWalkEnforcesCaps(t *testing.T) {
	dir := createSkillDir(t, map[string]string{"a.txt": "aaaaaaaa", "b.txt": "bbbbbbbb"})

	withCaps(t, 1, MaxSkillTotalBytes)
	if _, _, err := CanonicalizeSkillV1(dir); err == nil || !strings.Contains(err.Error(), "files") {
		t.Fatalf("legacy walk must enforce the file cap, got %v", err)
	}
	withCaps(t, MaxSkillFiles, 10)
	if _, _, err := CanonicalizeSkillV1(dir); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("legacy walk must enforce the size cap, got %v", err)
	}
	withCaps(t, MaxSkillFiles, 16)
	if _, _, err := CanonicalizeSkillV1(dir); err != nil {
		t.Fatalf("a tree exactly at the cap must pass: %v", err)
	}
}

func TestSizeCapCheckedBeforeReading(t *testing.T) {
	dir := createSkillDir(t, map[string]string{"big.bin": strings.Repeat("x", 64)})
	withCaps(t, MaxSkillFiles, 16)

	for name, fn := range map[string]func(string) ([]byte, map[string]string, error){
		"v2": CanonicalizeSkill, "v1": CanonicalizeSkillV1,
	} {
		if _, _, err := fn(dir); err == nil || !strings.Contains(err.Error(), "exceeds 16 bytes") {
			t.Fatalf("%s: oversize file must be rejected, got %v", name, err)
		}
	}

	if os.Geteuid() == 0 {
		t.Skip("permission checks do not apply to root")
	}
	// An unreadable oversize file is refused on its size: it is never opened.
	if err := os.Chmod(filepath.Join(dir, "big.bin"), 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CanonicalizeSkill(dir); err == nil || !strings.Contains(err.Error(), "exceeds 16 bytes") {
		t.Fatalf("size must be checked from stat before the file is opened, got %v", err)
	}
}

func TestFileCapCheckedBeforeReading(t *testing.T) {
	dir := createSkillDir(t, map[string]string{"a": "1", "b": "2", "c": "3"})
	withCaps(t, 2, MaxSkillTotalBytes)
	if _, _, err := CanonicalizeSkill(dir); err == nil || !strings.Contains(err.Error(), "exceeds 2 files") {
		t.Fatalf("file cap must be enforced, got %v", err)
	}
}

func TestLoadSignatureIsBounded(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, SignatureFilename))
	if err != nil {
		t.Fatal(err)
	}
	// Sparse file one byte over the limit.
	if err := f.Truncate(MaxSignatureFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := LoadSignature(dir); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize signature file must be rejected, got %v", err)
	}
	r := VerifySkillOffline(dir, makeDiscovery("x"), nil, nil, nil, "")
	if r.Valid || r.ErrorCode != verification.ErrSignatureInvalid {
		t.Fatalf("oversize signature file must fail verification: %+v", r)
	}
}
