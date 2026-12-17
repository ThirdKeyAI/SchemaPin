package discovery

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ThirdKeyAi/schemapin/go/pkg/domain"
)

type cannedTransport struct {
	bodies    map[string]string
	requested []string
}

func (c *cannedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	url := req.URL.String()
	c.requested = append(c.requested, url)
	body, ok := c.bodies[url]
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

const endpointTestPEM = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdaZK0oMLh47IvVYYe8bP2g2ko4c0\nJUmPmN2ecEQreZ9u8oTd0dzrdZRiFDuKcYPGqjSJNCIl/aE5ebj7SRXxjQ==\n-----END PUBLIC KEY-----\n"

func wellKnownBody(endpoint string) string {
	return `{"schema_version":"1.2","developer_name":"Dev","public_key_pem":` +
		`"-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdaZK0oMLh47IvVYYe8bP2g2ko4c0\nJUmPmN2ecEQreZ9u8oTd0dzrdZRiFDuKcYPGqjSJNCIl/aE5ebj7SRXxjQ==\n-----END PUBLIC KEY-----\n",` +
		`"revocation_endpoint":"` + endpoint + `"}`
}

func TestValidateKeyNotRevokedRejectsOffDomainEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		"https://evil.example.net/revocations.json",
		"https://example.com.evil.example.net/revocations.json",
		"https://user@example.com/revocations.json",
		"https://169.254.169.254/latest/meta-data",
	} {
		tr := &cannedTransport{bodies: map[string]string{
			"https://example.com/.well-known/schemapin.json": wellKnownBody(endpoint),
			endpoint: `{"schemapin_version":"1.2","domain":"example.com","updated_at":"2026-01-01T00:00:00Z","revoked_keys":[]}`,
		}}
		d := NewPublicKeyDiscoveryWithClient(&http.Client{Transport: tr})
		ok, err := d.ValidateKeyNotRevoked(context.Background(), endpointTestPEM, "example.com")
		if ok || err == nil {
			t.Fatalf("%s: must fail closed, got ok=%v err=%v", endpoint, ok, err)
		}
		if !errors.Is(err, domain.ErrInvalidDomain) {
			t.Fatalf("%s: expected a domain validation error, got %v", endpoint, err)
		}
		for _, url := range tr.requested {
			if url == endpoint {
				t.Fatalf("%s: off-domain endpoint must never be fetched", endpoint)
			}
		}
	}
}

func TestValidateKeyNotRevokedFetchesSubdomainEndpoint(t *testing.T) {
	endpoint := "https://revocations.example.com/r.json"
	tr := &cannedTransport{bodies: map[string]string{
		"https://example.com/.well-known/schemapin.json": wellKnownBody(endpoint),
		endpoint: `{"schemapin_version":"1.2","domain":"example.com","updated_at":"2026-01-01T00:00:00Z","revoked_keys":[]}`,
	}}
	d := NewPublicKeyDiscoveryWithClient(&http.Client{Transport: tr})
	ok, err := d.ValidateKeyNotRevoked(context.Background(), endpointTestPEM, "example.com")
	if err != nil || !ok {
		t.Fatalf("subdomain endpoint must be accepted: ok=%v err=%v", ok, err)
	}
	if len(tr.requested) != 2 || tr.requested[1] != endpoint {
		t.Fatalf("expected the endpoint to be fetched, got %v", tr.requested)
	}
}
