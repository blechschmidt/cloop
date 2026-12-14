package openrouter

// relay_test.go: a run in a sandbox reaches OpenRouter through the hub's model
// relay (Task 20550). The relay's address and the run's session token, from
// the environment, win over every key and base URL the settings or the other
// variables hold, so the token goes to the relay and nowhere else; a relay
// named in part is refused; and the hub's CA, when it issued the relay's
// certificate, is trusted for the relay alone.

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
)

const relayToken = "cloop_relay_0123456789abcdef01234567.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func clearRelayEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{EnvRelayURL, EnvRelayToken, EnvRelayCA, EnvAPIKey, EnvCloopAPIKey, EnvBaseURL} {
		t.Setenv(k, "")
	}
}

// okAnswer answers a chat completion.
func okAnswer(w http.ResponseWriter, _ *http.Request, _ int) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"id":"gen-1","model":"anthropic/claude-opus-5.5","choices":[{"message":`+
		`{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,`+
		`"completion_tokens":1,"cost":0.0001}}`)
}

// TestRelayEnvWinsOverEveryKeyAndBaseURL: with the relay named, the settings'
// key and base URL — a key the project's config.yaml holds, one the
// environment exports — are never used; the token goes to the relay.
func TestRelayEnvWinsOverEveryKeyAndBaseURL(t *testing.T) {
	clearRelayEnv(t)
	relay := newFake(t, okAnswer)
	elsewhere := newFake(t, okAnswer)
	envKey := redacttest.OpenRouterKey(rand.New(rand.NewPCG(20550, 21)))
	t.Setenv(EnvCloopAPIKey, envKey)
	t.Setenv(EnvRelayURL, relay.srv.URL+"/_openrouter/api/v1")
	t.Setenv(EnvRelayToken, relayToken)

	p, err := New(provider.OpenRouterSettings{APIKey: testKey, BaseURL: elsewhere.srv.URL + "/api/v1",
		Model: "anthropic/claude-opus-5.5"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Relayed() {
		t.Fatal("a provider with the relay named does not say it is relayed")
	}
	res, err := p.Complete(context.Background(), "hi", provider.Options{})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if res.Output != "ok" || !res.CostReported {
		t.Errorf("result %+v", res)
	}
	if n := len(elsewhere.requests()); n != 0 {
		t.Fatalf("the configured base URL was called %d times", n)
	}
	got := relay.requests()
	if len(got) != 1 || got[0].Path != "/_openrouter/api/v1/chat/completions" {
		t.Fatalf("relay saw %+v", got)
	}
	if a := got[0].Header.Get("Authorization"); a != "Bearer "+relayToken {
		t.Errorf("Authorization to the relay = %q", a)
	}
	for _, k := range []string{testKey, envKey} {
		for name, vv := range got[0].Header {
			for _, v := range vv {
				if strings.Contains(v, k) {
					t.Errorf("a key from the settings or the environment reached the relay in %s", name)
				}
			}
		}
	}
	if _, err := p.CheckKey(context.Background()); !errors.Is(err, ErrRelayedKey) {
		t.Errorf("CheckKey on a relayed provider = %v, want ErrRelayedKey", err)
	}
}

// TestRelayNamedInPartIsRefused: a token with no address would go to
// OpenRouter itself, and an address with no token authenticates nothing.
func TestRelayNamedInPartIsRefused(t *testing.T) {
	for _, c := range []struct {
		name           string
		url, token, ca string
		want           string
	}{
		{"token without the relay", "", relayToken, "", EnvRelayURL},
		{"relay without the token", "https://hub.example:8443/_openrouter/api/v1", "", "", EnvRelayToken},
		{"a CA alone", "", "", "-----BEGIN CERTIFICATE-----\n", EnvRelayURL},
		{"plain http beyond the machine", "http://hub.example/_openrouter/api/v1", relayToken, "", "loopback"},
		{"a private key for a CA", "https://hub.example/_openrouter/api/v1", relayToken,
			"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "PRIVATE KEY"},
	} {
		t.Run(c.name, func(t *testing.T) {
			clearRelayEnv(t)
			t.Setenv(EnvAPIKey, testKey)
			t.Setenv(EnvRelayURL, c.url)
			t.Setenv(EnvRelayToken, c.token)
			t.Setenv(EnvRelayCA, c.ca)
			_, err := New(provider.OpenRouterSettings{Model: "anthropic/claude-opus-5.5"})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("New = %v, want an error naming %q", err, c.want)
			}
			if strings.Contains(err.Error(), relayToken) || strings.Contains(err.Error(), testKey) {
				t.Errorf("the error quotes a credential: %v", err)
			}
		})
	}
}

// TestRelayCAIsTrustedForTheRelay: a relay whose certificate the hub's own CA
// issued is reached with that CA and nothing else; without it the handshake
// fails, so a provider never falls back to sending its token unverified.
func TestRelayCAIsTrustedForTheRelay(t *testing.T) {
	clearRelayEnv(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+relayToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		okAnswer(w, r, 1)
	}))
	t.Cleanup(srv.Close)
	t.Setenv(EnvRelayURL, srv.URL+"/_openrouter/api/v1")
	t.Setenv(EnvRelayToken, relayToken)

	untrusting, err := New(provider.OpenRouterSettings{Model: "anthropic/claude-opus-5.5"})
	if err != nil {
		t.Fatal(err)
	}
	untrusting.retry = provider.RetryConfig{MaxAttempts: 1, InitialDelay: time.Millisecond,
		MaxDelay: time.Millisecond, BreakerKey: "openrouter-relay-ca-test-" + t.Name()}
	t.Cleanup(func() { provider.GetBreaker(untrusting.retry.BreakerKey).Reset() })
	if _, err := untrusting.Complete(context.Background(), "hi", provider.Options{}); err == nil {
		t.Fatal("a relay with a certificate the system does not trust was reached without its CA")
	}

	// httptest's certificate is its own CA.
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	t.Setenv(EnvRelayCA, string(ca))
	trusting, err := New(provider.OpenRouterSettings{Model: "anthropic/claude-opus-5.5"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := trusting.Complete(context.Background(), "hi", provider.Options{})
	if err != nil || res.Output != "ok" {
		t.Fatalf("Complete through a relay the hub's CA certifies: %v %+v", err, res)
	}
	tr, ok := trusting.client.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Errorf("the relay client does not pin its roots: %#v", trusting.client.Transport)
	}
}

// TestPinnedBaseURLWinsOverTheSettings: the base URL the hub pins for a
// person's run is where their key goes, whatever the project's settings name;
// the relay, when named, wins over it; a pin that is not a safe URL refuses.
func TestPinnedBaseURLWinsOverTheSettings(t *testing.T) {
	clearRelayEnv(t)
	pinned := newFake(t, okAnswer)
	chosen := newFake(t, okAnswer)
	t.Setenv(EnvBaseURL, pinned.srv.URL+"/api/v1")
	p, err := New(provider.OpenRouterSettings{APIKey: testKey, BaseURL: chosen.srv.URL + "/api/v1",
		Model: "anthropic/claude-opus-5.5"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Complete(context.Background(), "hi", provider.Options{}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if len(chosen.requests()) != 0 || len(pinned.requests()) != 1 {
		t.Fatalf("the key went to the project's base URL %d times and the pinned one %d times",
			len(chosen.requests()), len(pinned.requests()))
	}

	relay := newFake(t, okAnswer)
	t.Setenv(EnvRelayURL, relay.srv.URL+"/_openrouter/api/v1")
	t.Setenv(EnvRelayToken, relayToken)
	r, err := New(provider.OpenRouterSettings{Model: "anthropic/claude-opus-5.5"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Complete(context.Background(), "hi", provider.Options{}); err != nil || len(relay.requests()) != 1 {
		t.Fatalf("with the relay named the call went elsewhere: %v", err)
	}

	clearRelayEnv(t)
	t.Setenv(EnvAPIKey, testKey)
	t.Setenv(EnvBaseURL, "http://gateway.example/api/v1")
	if _, err := New(provider.OpenRouterSettings{Model: "anthropic/claude-opus-5.5"}); err == nil ||
		!strings.Contains(err.Error(), EnvBaseURL) {
		t.Fatalf("a pin in plain http beyond the machine = %v", err)
	}
}
