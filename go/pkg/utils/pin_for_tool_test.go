package utils

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ThirdKeyAi/schemapin/go/pkg/crypto"
	"github.com/ThirdKeyAi/schemapin/go/pkg/discovery"
	"github.com/ThirdKeyAi/schemapin/go/pkg/pinning" //nolint:staticcheck // tests the legacy pin store
)

type wellKnownTransport struct{ body string }

func (w *wellKnownTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(w.body)),
		Request:    req,
	}, nil
}

func wellKnownFor(t *testing.T) (string, string) {
	t.Helper()
	km := crypto.NewKeyManager()
	priv, err := km.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pem, err := km.ExportPublicKeyPEM(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"schema_version":"1.2","developer_name":"Dev","public_key_pem":"` +
		strings.ReplaceAll(pem, "\n", `\n`) + `"}`
	return pem, body
}

// TestPinKeyForToolIsInsertOnly: a key served later by the domain must not
// silently replace the pinned key; ReplacePinnedKeyForTool is the explicit path.
func TestPinKeyForToolIsInsertOnly(t *testing.T) {
	keyPinning, err := pinning.NewKeyPinning(filepath.Join(t.TempDir(), "pins.db"), pinning.PinningModeAutomatic, nil)
	if err != nil {
		t.Fatal(err)
	}
	workflow := NewSchemaVerificationWorkflowWithPinning(keyPinning)
	defer workflow.Close()

	firstPEM, firstBody := wellKnownFor(t)
	secondPEM, secondBody := wellKnownFor(t)
	tr := &wellKnownTransport{body: firstBody}
	workflow.discovery = discovery.NewPublicKeyDiscoveryWithClient(&http.Client{Transport: tr})
	ctx := context.Background()

	if err := workflow.PinKeyForTool(ctx, "tool", "example.com", "Dev"); err != nil {
		t.Fatal(err)
	}
	if err := workflow.PinKeyForTool(ctx, "tool", "example.com", "Dev"); err != nil {
		t.Fatalf("re-pinning the same key must succeed: %v", err)
	}

	tr.body = secondBody
	err = workflow.PinKeyForTool(ctx, "tool", "example.com", "Dev")
	if !errors.Is(err, pinning.ErrKeyAlreadyPinned) {
		t.Fatalf("expected ErrKeyAlreadyPinned, got %v", err)
	}
	if key, _ := keyPinning.GetPinnedKeyForDomain("tool", "example.com"); key != firstPEM {
		t.Fatal("PinKeyForTool overwrote the pinned key")
	}

	if err := workflow.ReplacePinnedKeyForTool(ctx, "tool", "example.com", "Dev"); err != nil {
		t.Fatal(err)
	}
	if key, _ := keyPinning.GetPinnedKeyForDomain("tool", "example.com"); key != secondPEM {
		t.Fatal("ReplacePinnedKeyForTool did not replace the pinned key")
	}
}
