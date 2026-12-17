// Package main provides the schemapin-verify CLI tool for verifying signed schemas.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ThirdKeyAi/schemapin/go/internal/version"
	"github.com/ThirdKeyAi/schemapin/go/pkg/core"
	"github.com/ThirdKeyAi/schemapin/go/pkg/crypto"
	"github.com/ThirdKeyAi/schemapin/go/pkg/discovery"
	domainpkg "github.com/ThirdKeyAi/schemapin/go/pkg/domain"
	"github.com/ThirdKeyAi/schemapin/go/pkg/interactive"
	"github.com/ThirdKeyAi/schemapin/go/pkg/pinning" //nolint:staticcheck // the CLI keeps the legacy PEM-by-tool pin store
)

var (
	schemaFile      string
	batchDir        string
	stdinInput      bool
	publicKeyFile   string
	domain          string
	toolID          string
	pinningDB       string
	interactiveMode bool
	autoPin         bool
	pattern         string
	verbose         bool
	quiet           bool
	jsonOutput      bool
	exitCode        bool
)

type SignedSchema struct {
	Schema    map[string]interface{} `json:"schema"`
	Signature string                 `json:"signature"`
	SignedAt  string                 `json:"signed_at,omitempty"`
	Metadata  map[string]interface{} `json:"metadata,omitempty"`
}

type VerificationResult struct {
	Valid              bool                   `json:"valid"`
	VerificationMethod string                 `json:"verification_method"`
	KeyFingerprint     string                 `json:"key_fingerprint,omitempty"`
	KeySource          string                 `json:"key_source,omitempty"`
	File               string                 `json:"file,omitempty"`
	Error              string                 `json:"error,omitempty"`
	Pinned             bool                   `json:"pinned,omitempty"`
	FirstUse           bool                   `json:"first_use,omitempty"`
	DeveloperInfo      map[string]string      `json:"developer_info,omitempty"`
	SignedAt           string                 `json:"signed_at,omitempty"`
	Metadata           map[string]interface{} `json:"metadata,omitempty"`
}

func main() {
	var rootCmd = &cobra.Command{
		Use:   "schemapin-verify",
		Short: "Verify signed JSON schemas with SchemaPin",
		Long: `Verify signed JSON schemas using public key discovery or direct public key verification.

This tool verifies cryptographic signatures on schemas and supports interactive
key pinning for Trust-On-First-Use (TOFU) security.`,
		Example: `  schemapin-verify --schema signed_schema.json --public-key public.pem
  schemapin-verify --schema signed_schema.json --domain example.com --tool-id my-tool
  schemapin-verify --batch schemas/ --domain example.com --auto-pin
  echo '{"schema": {...}, "signature": "..."}' | schemapin-verify --stdin --domain example.com`,
		RunE: runVerify,
	}

	// Input options
	rootCmd.Flags().StringVar(&schemaFile, "schema", "", "Signed schema file to verify")
	rootCmd.Flags().StringVar(&batchDir, "batch", "", "Directory containing signed schema files")
	rootCmd.Flags().BoolVar(&stdinInput, "stdin", false, "Read signed schema from stdin")
	rootCmd.MarkFlagsOneRequired("schema", "batch", "stdin")
	rootCmd.MarkFlagsMutuallyExclusive("schema", "batch", "stdin")

	// Verification method options
	rootCmd.Flags().StringVar(&publicKeyFile, "public-key", "", "Public key file for verification (PEM format)")
	rootCmd.Flags().StringVar(&domain, "domain", "", "Domain for public key discovery")
	rootCmd.MarkFlagsOneRequired("public-key", "domain")
	rootCmd.MarkFlagsMutuallyExclusive("public-key", "domain")

	// Discovery and pinning options
	rootCmd.Flags().StringVar(&toolID, "tool-id", "", "Tool identifier for key pinning")
	rootCmd.Flags().StringVar(&pinningDB, "pinning-db", "", "Path to key pinning database")
	rootCmd.Flags().BoolVar(&interactiveMode, "interactive", false, "Enable interactive key pinning prompts")
	rootCmd.Flags().BoolVar(&autoPin, "auto-pin", false, "Automatically pin keys on first use (requires --tool-id; pins without --interactive)")

	// Batch processing options
	rootCmd.Flags().StringVar(&pattern, "pattern", "*.json", "File pattern for batch processing")

	// Output options
	rootCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output with security information")
	rootCmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "Quiet output (only errors)")
	rootCmd.Flags().BoolVar(&jsonOutput, "json", false, "Output results as JSON")
	rootCmd.Flags().BoolVar(&exitCode, "exit-code", false, "Exit with non-zero code if any verification fails")
	rootCmd.MarkFlagsMutuallyExclusive("quiet", "verbose")

	rootCmd.Version = version.GetVersion()

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func runVerify(cmd *cobra.Command, args []string) error {
	// Validate arguments
	if domain != "" && interactiveMode && toolID == "" {
		return fmt.Errorf("--tool-id is required for interactive mode")
	}

	var results []VerificationResult

	if stdinInput {
		// Process stdin
		result, err := processStdin()
		if err != nil {
			return err
		}
		results = append(results, result)

	} else if schemaFile != "" {
		// Process single schema
		result, err := processSingleSchema(schemaFile)
		if err != nil {
			return err
		}
		results = append(results, result)

	} else if batchDir != "" {
		// Process batch
		batchResults, err := processBatch(batchDir)
		if err != nil {
			return err
		}
		results = append(results, batchResults...)
	}

	// Output results
	if jsonOutput {
		output := map[string]interface{}{
			"results": results,
			"total":   len(results),
			"valid":   countValid(results),
			"invalid": countInvalid(results),
		}
		outputJSON, err := json.MarshalIndent(output, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to marshal result: %w", err)
		}
		fmt.Println(string(outputJSON))
	} else {
		// Human-readable output
		if !quiet {
			for _, result := range results {
				displayVerificationResult(result, verbose)
			}

			if len(results) > 1 {
				validCount := countValid(results)
				fmt.Printf("\nSummary: %d/%d schemas verified successfully\n", validCount, len(results))
			}
		}
	}

	// Exit code handling
	if exitCode {
		invalidCount := countInvalid(results)
		if invalidCount > 0 {
			os.Exit(1)
		}
	}

	return nil
}

func processStdin() (VerificationResult, error) {
	stdinData, err := io.ReadAll(os.Stdin)
	if err != nil {
		return VerificationResult{}, fmt.Errorf("failed to read from stdin: %w", err)
	}

	signedSchema, err := parseSignedSchema(stdinData)
	if err != nil {
		return VerificationResult{}, fmt.Errorf("failed to parse signed schema from stdin: %w", err)
	}

	result, err := verifySignedSchema(signedSchema)
	if err != nil {
		return VerificationResult{}, err
	}

	result.Metadata = signedSchema.Metadata
	result.SignedAt = signedSchema.SignedAt
	return result, nil
}

func processSingleSchema(schemaPath string) (VerificationResult, error) {
	signedSchema, err := loadSignedSchema(schemaPath)
	if err != nil {
		return VerificationResult{}, err
	}

	result, err := verifySignedSchema(signedSchema)
	if err != nil {
		return VerificationResult{}, err
	}

	result.File = schemaPath
	result.Metadata = signedSchema.Metadata
	result.SignedAt = signedSchema.SignedAt
	return result, nil
}

func processBatch(batchPath string) ([]VerificationResult, error) {
	files, err := filepath.Glob(filepath.Join(batchPath, pattern))
	if err != nil {
		return nil, fmt.Errorf("failed to glob files: %w", err)
	}

	if len(files) == 0 {
		return nil, fmt.Errorf("no schema files found matching pattern '%s' in %s", pattern, batchPath)
	}

	var results []VerificationResult
	for _, file := range files {
		result, err := processSingleSchema(file)
		if err != nil {
			results = append(results, VerificationResult{
				File:               file,
				Valid:              false,
				Error:              err.Error(),
				VerificationMethod: getVerificationMethod(),
			})
		} else {
			results = append(results, result)
		}
	}

	return results, nil
}

func loadSignedSchema(schemaPath string) (*SignedSchema, error) {
	data, err := os.ReadFile(schemaPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read schema file: %w", err)
	}

	signedSchema, err := parseSignedSchema(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse JSON schema: %w", err)
	}
	return signedSchema, nil
}

// parseSignedSchema decodes a signed-schema envelope with the strict parser:
// duplicate object keys (at any depth), NaN/Infinity and unsafe numbers are
// rejected, so the bytes that are verified cannot differ from what another
// JSON parser would hand to the tool.
func parseSignedSchema(data []byte) (*SignedSchema, error) {
	obj, err := core.ParseSchemaObject(data)
	if err != nil {
		return nil, err
	}
	signed := &SignedSchema{}
	var ok bool
	if signed.Schema, ok = obj["schema"].(map[string]interface{}); !ok {
		return nil, fmt.Errorf("invalid signed schema format - \"schema\" must be an object")
	}
	if signed.Signature, ok = obj["signature"].(string); !ok || signed.Signature == "" {
		return nil, fmt.Errorf("invalid signed schema format - \"signature\" must be a non-empty string")
	}
	if v, present := obj["signed_at"]; present {
		if signed.SignedAt, ok = v.(string); !ok {
			return nil, fmt.Errorf("invalid signed schema format - \"signed_at\" must be a string")
		}
	}
	if v, present := obj["metadata"]; present && v != nil {
		if signed.Metadata, ok = v.(map[string]interface{}); !ok {
			return nil, fmt.Errorf("invalid signed schema format - \"metadata\" must be an object")
		}
	}
	return signed, nil
}

func verifySignedSchema(signedSchema *SignedSchema) (VerificationResult, error) {
	if publicKeyFile != "" {
		return verifyWithPublicKey(signedSchema.Schema, signedSchema.Signature)
	} else {
		return verifyWithDiscovery(signedSchema.Schema, signedSchema.Signature)
	}
}

func verifyWithPublicKey(schema map[string]interface{}, signature string) (VerificationResult, error) {
	// Load public key
	keyData, err := os.ReadFile(publicKeyFile)
	if err != nil {
		return VerificationResult{}, fmt.Errorf("failed to read public key file: %w", err)
	}

	keyManager := crypto.NewKeyManager()
	publicKey, err := keyManager.LoadPublicKeyPEM(string(keyData))
	if err != nil {
		return VerificationResult{}, fmt.Errorf("failed to load public key: %w", err)
	}

	// Canonicalize and hash schema
	schemaHash, err := core.NewSchemaPinCore().CanonicalizeAndHash(schema)
	if err != nil {
		return VerificationResult{}, fmt.Errorf("failed to canonicalize schema: %w", err)
	}

	// Verify signature
	sigManager := crypto.NewSignatureManager()
	isValid := sigManager.VerifySchemaSignature(schemaHash, signature, publicKey)

	fingerprint, err := keyManager.CalculateKeyFingerprint(publicKey)
	if err != nil {
		fingerprint = "unknown"
	}

	return VerificationResult{
		Valid:              isValid,
		VerificationMethod: "public_key",
		KeyFingerprint:     fingerprint,
		KeySource:          publicKeyFile,
	}, nil
}

func verifyWithDiscovery(schema map[string]interface{}, signature string) (VerificationResult, error) {
	// The normalized domain is used for discovery and as the pin key, so
	// "Example.COM" and "example.com" share one pin.
	normalizedDomain, err := domainpkg.ValidateDomain(domain)
	if err != nil {
		return VerificationResult{}, err
	}

	// Initialize discovery
	discoveryClient := discovery.NewPublicKeyDiscovery()

	// Get public key from .well-known endpoint
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	publicKeyPEM, err := discoveryClient.GetPublicKeyPEM(ctx, normalizedDomain)
	if err != nil {
		return VerificationResult{}, fmt.Errorf("failed to discover public key: %w", err)
	}

	// Check if key is revoked. Fail-closed: if the revocation status cannot
	// be determined the key is not trusted.
	isNotRevoked, err := discoveryClient.ValidateKeyNotRevoked(ctx, publicKeyPEM, normalizedDomain)
	if err != nil {
		return VerificationResult{
			Valid:              false,
			VerificationMethod: getVerificationMethod(),
			Error:              fmt.Sprintf("revocation status unavailable (fail-closed): %v", err),
		}, nil
	}

	if !isNotRevoked {
		return VerificationResult{
			Valid:              false,
			VerificationMethod: getVerificationMethod(),
			Error:              "public key has been revoked",
		}, nil
	}

	developerInfo, err := discoveryClient.GetDeveloperInfo(ctx, normalizedDomain)
	if err != nil {
		developerInfo = map[string]string{
			"developer_name": "Unknown",
			"schema_version": "1.0",
		}
	}

	return verifyDiscoveredKey(schema, signature, normalizedDomain, publicKeyPEM, developerInfo)
}

// verifyDiscoveredKey verifies the signature with a discovered, non-revoked
// key and then applies key pinning. The order matters: nothing is pinned (and
// the user is never prompted) for a key that did not sign the schema, and the
// pin store is consulted whenever it holds a pin that applies, whether or not
// --interactive / --auto-pin was given.
func verifyDiscoveredKey(schema map[string]interface{}, signature, normalizedDomain, publicKeyPEM string, developerInfo map[string]string) (VerificationResult, error) {
	keyManager := crypto.NewKeyManager()
	publicKey, err := keyManager.LoadPublicKeyPEM(publicKeyPEM)
	if err != nil {
		return VerificationResult{}, fmt.Errorf("failed to load discovered public key: %w", err)
	}
	fingerprint, err := keyManager.CalculateKeyFingerprint(publicKey)
	if err != nil {
		return VerificationResult{}, fmt.Errorf("failed to fingerprint discovered public key: %w", err)
	}

	result := VerificationResult{
		VerificationMethod: getVerificationMethod(),
		KeyFingerprint:     fingerprint,
		KeySource:          fmt.Sprintf("https://%s/.well-known/schemapin.json", normalizedDomain),
		DeveloperInfo:      developerInfo,
	}

	// Canonicalize, hash and verify before touching the pin store
	schemaHash, err := core.NewSchemaPinCore().CanonicalizeAndHash(schema)
	if err != nil {
		return VerificationResult{}, fmt.Errorf("failed to canonicalize schema: %w", err)
	}
	if !crypto.NewSignatureManager().VerifySchemaSignature(schemaHash, signature, publicKey) {
		result.Error = "signature verification failed"
		return result, nil
	}

	wantPinning := (interactiveMode || autoPin) && toolID != ""
	if !wantPinning && !pinStoreExists() {
		result.Valid = true
		return result, nil
	}

	pinningManager, err := createPinningManager()
	if err != nil {
		return VerificationResult{}, fmt.Errorf("failed to create pinning manager: %w", err)
	}
	defer pinningManager.Close()

	pinnedBefore, err := checkPinStore(pinningManager, toolID, normalizedDomain, fingerprint)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}

	if wantPinning {
		// Revocation was already established for exactly this key above; the
		// pinning flow must not re-fetch and decide on a different document.
		pinningManager.SetRevocationChecker(func(pem, _ string) (bool, error) {
			if pem != publicKeyPEM {
				return false, fmt.Errorf("revocation status unknown for an unverified key")
			}
			return true, nil
		})
		accepted, err := pinningManager.VerifyWithInteractivePinning(toolID, normalizedDomain, publicKeyPEM, developerInfo["developer_name"])
		if err != nil {
			return VerificationResult{}, fmt.Errorf("interactive pinning failed: %w", err)
		}
		if !accepted {
			result.Error = "key not accepted (rejected by user or domain policy)"
			return result, nil
		}
		result.Pinned = pinningManager.IsKeyPinnedForDomain(toolID, normalizedDomain)
		result.FirstUse = !pinnedBefore
	} else {
		result.Pinned = pinnedBefore
	}

	result.Valid = true
	return result, nil
}

// resolvedPinningDB returns the pin database path the CLI would open.
func resolvedPinningDB() (string, error) {
	if pinningDB != "" {
		return pinningDB, nil
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(homeDir, ".schemapin", "pinned_keys.db"), nil
}

// pinStoreExists reports whether a pin database is already present, so that a
// plain verification consults it without creating one as a side effect.
func pinStoreExists() bool {
	path, err := resolvedPinningDB()
	if err != nil {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// checkPinStore compares the discovered key with the pins already recorded.
// With a tool id the pin for (tool id, domain) must match; without one, every
// pin recorded for the domain is considered and at least one must match. It
// returns whether a matching pin exists, and an error on a mismatch.
func checkPinStore(pm *pinning.KeyPinning, tool, normalizedDomain, fingerprint string) (bool, error) {
	keyManager := crypto.NewKeyManager()
	matches := func(pem string) bool {
		pinned, err := keyManager.CalculateKeyFingerprintFromPEM(pem)
		return err == nil && pinned == fingerprint
	}
	mismatch := fmt.Errorf("key pin mismatch: the key served by %s differs from the pinned key", normalizedDomain)

	if tool != "" {
		pinnedPEM, err := pm.GetPinnedKeyForDomain(tool, normalizedDomain)
		if err != nil {
			return false, fmt.Errorf("failed to read pin store: %w", err)
		}
		if pinnedPEM == "" {
			return false, nil
		}
		if !matches(pinnedPEM) && !interactiveMode {
			return false, mismatch
		}
		return matches(pinnedPEM), nil
	}

	exported, err := pm.ExportPinnedKeys()
	if err != nil {
		return false, fmt.Errorf("failed to read pin store: %w", err)
	}
	var pins []pinning.PinnedKeyInfo
	if err := json.Unmarshal([]byte(exported), &pins); err != nil {
		return false, fmt.Errorf("failed to read pin store: %w", err)
	}
	seen := false
	for _, pin := range pins {
		if strings.ToLower(pin.Domain) != normalizedDomain {
			continue
		}
		seen = true
		if matches(pin.PublicKeyPEM) {
			return true, nil
		}
	}
	if seen {
		return false, mismatch
	}
	return false, nil
}

func createPinningManager() (*pinning.KeyPinning, error) {
	var handler interactive.InteractiveHandler
	if interactiveMode {
		handler = interactive.NewConsoleInteractiveHandler()
	}

	mode := pinning.PinningModeInteractive
	if autoPin {
		mode = pinning.PinningModeAutomatic
	}

	return pinning.NewKeyPinning(pinningDB, mode, handler)
}

func getVerificationMethod() string {
	if publicKeyFile != "" {
		return "public_key"
	} else if interactiveMode {
		return "discovery_interactive"
	} else {
		return "discovery"
	}
}

func displayVerificationResult(result VerificationResult, verbose bool) {
	fileInfo := ""
	if result.File != "" {
		fileInfo = fmt.Sprintf(" (%s)", result.File)
	}

	if result.Valid {
		fmt.Printf("✅ VALID%s\n", fileInfo)
		if verbose {
			fmt.Printf("   Method: %s\n", result.VerificationMethod)
			if result.KeyFingerprint != "" {
				fmt.Printf("   Key fingerprint: %s\n", result.KeyFingerprint)
			}
			if result.KeySource != "" {
				fmt.Printf("   Key source: %s\n", result.KeySource)
			}
			if result.Pinned {
				fmt.Println("   Key status: Pinned")
			}
			if result.FirstUse {
				fmt.Println("   Key status: First use")
			}
			if result.DeveloperInfo != nil && result.DeveloperInfo["developer_name"] != "" {
				fmt.Printf("   Developer: %s\n", result.DeveloperInfo["developer_name"])
			}
			if result.SignedAt != "" {
				fmt.Printf("   Signed at: %s\n", result.SignedAt)
			}
		}
	} else {
		fmt.Printf("❌ INVALID%s\n", fileInfo)
		if result.Error != "" {
			fmt.Printf("   Error: %s\n", result.Error)
		}
		if verbose && result.VerificationMethod != "" {
			fmt.Printf("   Method: %s\n", result.VerificationMethod)
		}
	}
}

func countValid(results []VerificationResult) int {
	count := 0
	for _, result := range results {
		if result.Valid {
			count++
		}
	}
	return count
}

func countInvalid(results []VerificationResult) int {
	count := 0
	for _, result := range results {
		if !result.Valid {
			count++
		}
	}
	return count
}
