package openrouter

// Tests for the account endpoints a hub asks on a person's behalf (Task
// 20551): the model catalog and a key's own status.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
)

// accountKey is a key's shape, built when the test runs so no key-shaped
// literal is in the source for a push-protection scanner to stop.
func accountKey(seed uint64) string {
	return redacttest.OpenRouterKey(rand.New(rand.NewPCG(20551, seed)))
}

// accountServer stands in for OpenRouter's API root, recording what each
// request carried in its Authorization header.
type accountServer struct {
	srv   *httptest.Server
	mu    sync.Mutex
	auths []string
}

func newAccountServer(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) *accountServer {
	t.Helper()
	s := &accountServer{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.auths = append(s.auths, r.Header.Get("Authorization"))
		s.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *accountServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.auths...)
}

func (s *accountServer) base() string { return s.srv.URL + "/api/v1" }

const catalogFixture = `{"data":[
 {"id":"anthropic/claude-opus-5.5","name":"Anthropic: Claude Opus 5.5","context_length":1000000,
  "pricing":{"prompt":"0.000004","completion":"0.00002","input_cache_read":"0.0000004"},"architecture":{"modality":"text->text"}},
 {"id":"openrouter/auto","name":"Auto Router","context_length":2000000,"pricing":{"prompt":"-1","completion":"-1"}},
 {"id":"meta/muse-ember-1.1:free","name":"Meta: Muse Ember 1.1 (free)","context_length":131072,"pricing":{"prompt":"0","completion":"0"}},
 {"id":"vendor/numbers","name":"Vendor: Numbers","context_length":8192.0,"pricing":{"prompt":0.000001,"completion":0.000002}},
 {"id":"~anthropic/claude-opus-latest","name":"Anthropic: Claude Opus Latest","context_length":1000000,"pricing":{"prompt":"0.000004","completion":"0.00002"}},
 {"id":"not a slug","name":"Broken","context_length":10,"pricing":{"prompt":"1","completion":"1"}},
 {"id":"anthropic/claude-opus-5.5","name":"A second row of the same slug","context_length":1,"pricing":{"prompt":"9","completion":"9"}},
 {"id":"vendor/odd","name":"Vendor:‮ Odd\u0007\tName","context_length":-5,"pricing":{"prompt":"NaN","completion":"1e400"}},
 {"id":"vendor/bad-row","context_length":"long","pricing":{"prompt":{"x":1}}},
 {"id":42}
]}`

func TestAccountModelsReadsTheCatalog(t *testing.T) {
	s := newAccountServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/models" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(catalogFixture))
	})
	key := accountKey(1)
	acct, err := NewAccount(s.base(), key, nil)
	if err != nil {
		t.Fatal(err)
	}
	models, err := acct.Models(context.Background())
	if err != nil {
		t.Fatalf("Models: %v", err)
	}
	if got := s.seen(); len(got) != 1 || got[0] != "Bearer "+key {
		t.Fatalf("the catalog was asked for with %q, want the account's key", got)
	}
	byID := map[string]Model{}
	var order []string
	for _, m := range models {
		byID[m.ID] = m
		order = append(order, m.ID)
	}
	want := []string{"anthropic/claude-opus-5.5", "openrouter/auto", "meta/muse-ember-1.1:free", "vendor/numbers",
		"~anthropic/claude-opus-latest", "vendor/odd", "vendor/bad-row"}
	if strings.Join(order, " ") != strings.Join(want, " ") {
		t.Fatalf("models %v, want %v (the invalid slugs dropped, the repeat kept once, OpenRouter's order)", order, want)
	}
	price := func(v *float64) string {
		if v == nil {
			return "none"
		}
		return fmt.Sprint(*v)
	}
	for _, c := range []struct {
		id, name, prompt, completion string
		ctx                          int
	}{
		{"anthropic/claude-opus-5.5", "Anthropic: Claude Opus 5.5", "4e-06", "2e-05", 1000000},
		{"openrouter/auto", "Auto Router", "none", "none", 2000000},
		{"meta/muse-ember-1.1:free", "Meta: Muse Ember 1.1 (free)", "0", "0", 131072},
		{"vendor/numbers", "Vendor: Numbers", "1e-06", "2e-06", 8192},
		{"vendor/odd", "Vendor: Odd Name", "none", "none", 0},
		{"vendor/bad-row", "vendor/bad-row", "none", "none", 0},
	} {
		m := byID[c.id]
		if m.Name != c.name || price(m.Prompt) != c.prompt || price(m.Completion) != c.completion || m.ContextLength != c.ctx {
			t.Errorf("%s = {%q, %s, %s, %d}, want {%q, %s, %s, %d}", c.id, m.Name, price(m.Prompt), price(m.Completion),
				m.ContextLength, c.name, c.prompt, c.completion, c.ctx)
		}
	}
}

func TestAccountModelsWithNoKeyAsksWithNone(t *testing.T) {
	// A hub with no key of its caller's asks for the public catalog with no
	// key — never with one from its own environment.
	for _, v := range []string{EnvAPIKey, EnvCloopAPIKey} {
		t.Setenv(v, accountKey(2))
	}
	s := newAccountServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"data":[]}`)) })
	t.Setenv(EnvBaseURL, "https://elsewhere.example.com/api/v1")
	t.Setenv(EnvRelayURL, "https://relay.example.com/_openrouter/api/v1")
	t.Setenv(EnvRelayToken, "cloop_relay_token")
	acct, err := NewAccount(s.base(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	models, err := acct.Models(context.Background())
	if err != nil || len(models) != 0 {
		t.Fatalf("Models = %v, %v", models, err)
	}
	if got := s.seen(); len(got) != 1 || got[0] != "" {
		t.Fatalf("the catalog was asked for with %q, want no key at all", got)
	}
	if _, err := acct.Key(context.Background()); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Key with no key = %v, want ErrNoKey", err)
	}
	if len(s.seen()) != 1 {
		t.Fatal("a key status with no key asked OpenRouter")
	}
}

func TestNewAccountRefusesAnUnencryptedRemoteBaseURL(t *testing.T) {
	if _, err := NewAccount("http://openrouter.example.com/api/v1", accountKey(3), nil); err == nil {
		t.Fatal("a plain-http base URL to a remote host was accepted; the key would cross the network unencrypted")
	}
	if _, err := NewAccount("", "sk-or-v1-has a space", nil); err == nil {
		t.Fatal("a key with a space in it was accepted")
	}
	acct, err := NewAccount("", "", nil)
	if err != nil || acct.p.baseURL != DefaultBaseURL {
		t.Fatalf("no base URL = %v, %v; want OpenRouter's", acct, err)
	}
}

func TestAccountModelsFailures(t *testing.T) {
	key := accountKey(4)
	for _, c := range []struct {
		what   string
		status int
		body   string
		want   string
	}{
		{"an error object", http.StatusServiceUnavailable, `{"error":{"code":503,"message":"no provider available"}}`, "no provider available"},
		{"a proxy page quoting the key", http.StatusBadGateway, "<html>bad gateway for " + key + "</html>", "bad gateway"},
		{"a 200 that is an error", http.StatusOK, `{"error":{"code":500,"message":"internal"}}`, "internal"},
		{"a 200 that is not JSON", http.StatusOK, `<html>`, "not JSON"},
		{"a 200 with no data", http.StatusOK, `{"models":[]}`, "no data"},
	} {
		t.Run(c.what, func(t *testing.T) {
			s := newAccountServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			})
			acct, err := NewAccount(s.base(), key, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = acct.Models(context.Background())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Models = %v, want an error saying %q", err, c.want)
			}
			if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), key[len(key)-16:]) {
				t.Fatalf("the error quotes the key: %v", err)
			}
		})
	}
}

func TestAccountModelsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"data":[`)
	for i := 0; i < MaxCatalogModels+25; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":"vendor/model-%d","name":"Model %d","pricing":{"prompt":"0","completion":"0"}}`, i, i)
	}
	b.WriteString(`]}`)
	many := b.String()
	s := newAccountServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("huge") != "" {
			return
		}
		_, _ = w.Write([]byte(many))
	})
	acct, err := NewAccount(s.base(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	models, err := acct.Models(context.Background())
	if err != nil || len(models) != MaxCatalogModels {
		t.Fatalf("Models of %d = %d models, %v; want %d", MaxCatalogModels+25, len(models), err, MaxCatalogModels)
	}

	endless := newAccountServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[`))
		row := []byte(`{"id":"vendor/x","name":"` + strings.Repeat("x", 4096) + `"},`)
		for written := 0; written <= MaxCatalogBytes; written += len(row) {
			if _, err := w.Write(row); err != nil {
				return
			}
		}
	})
	acct, err = NewAccount(endless.base(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acct.Models(context.Background()); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("a catalog larger than %d bytes = %v, want it refused", MaxCatalogBytes, err)
	}
}

func TestAccountKeyReadsTheFiguresAndNeverTheLabel(t *testing.T) {
	key := accountKey(5)
	masked := key[:12] + "..." + key[len(key)-4:]
	s := newAccountServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/key" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"label": masked, "limit": 100, "limit_remaining": 74.5, "limit_reset": "monthly",
			"usage": 25.5, "usage_daily": 1.25, "usage_weekly": 5, "usage_monthly": 25.5,
			"is_free_tier": false, "expires_at": "2027-12-31T23:59:59Z",
			"free_model_daily_requests": map[string]any{"used": 12, "limit": 1000, "remaining": 988},
			"rate_limit":                map[string]any{"requests": 1000, "interval": "1h", "note": "deprecated"},
		}})
	})
	acct, err := NewAccount(s.base(), key, nil)
	if err != nil {
		t.Fatal(err)
	}
	info, err := acct.Key(context.Background())
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	if got := s.seen(); len(got) != 1 || got[0] != "Bearer "+key {
		t.Fatalf("the key endpoint was asked with %q", got)
	}
	exp := time.Date(2027, 12, 31, 23, 59, 59, 0, time.UTC)
	if info.Limit == nil || *info.Limit != 100 || info.Remaining == nil || *info.Remaining != 74.5 ||
		info.LimitReset != "monthly" || info.Usage != 25.5 || info.UsageDaily == nil || *info.UsageDaily != 1.25 ||
		info.UsageWeekly == nil || *info.UsageWeekly != 5 || info.UsageMonthly == nil || *info.UsageMonthly != 25.5 ||
		info.FreeTier || info.ExpiresAt == nil || !info.ExpiresAt.Equal(exp) ||
		info.FreeModelRequests == nil || *info.FreeModelRequests != (DailyRequests{Used: 12, Limit: 1000, Remaining: 988}) ||
		info.RateLimit == nil || *info.RateLimit != (RateLimit{Requests: 1000, Interval: "1h"}) {
		t.Fatalf("Key = %+v", info)
	}
	raw := fmt.Sprintf("%+v %+v %+v", *info, *info.FreeModelRequests, *info.RateLimit)
	if strings.Contains(raw, masked) || strings.Contains(raw, key[len(key)-4:]) {
		t.Fatalf("the figures carry the key's label: %s", raw)
	}
}

func TestAccountKeyReadsWhatIsNotStatedAsNotStated(t *testing.T) {
	s := newAccountServer(t, func(w http.ResponseWriter, _ *http.Request) {
		// A key with no limit, OpenRouter's deprecated rate limit at -1, and
		// fields of shapes this does not read.
		_, _ = w.Write([]byte(`{"data":{"label":"x","limit":null,"limit_remaining":null,"limit_reset":null,"usage":3,
			"is_free_tier":true,"rate_limit":{"requests":-1,"interval":"10s"},"free_model_daily_requests":{"used":0,"limit":0},
			"usage_daily":"lots","expires_at":"<script>","limit_reset_extra":1}}`))
	})
	acct, err := NewAccount(s.base(), accountKey(6), nil)
	if err != nil {
		t.Fatal(err)
	}
	info, err := acct.Key(context.Background())
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	if info.Limit != nil || info.Remaining != nil || info.LimitReset != "" || info.Usage != 3 || !info.FreeTier ||
		info.RateLimit != nil || info.FreeModelRequests != nil || info.UsageDaily != nil || info.ExpiresAt != nil {
		t.Fatalf("Key = %+v; want nothing that was not stated", info)
	}
}

func TestAccountKeyRefused(t *testing.T) {
	key := accountKey(7)
	s := newAccountServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":401,"message":"No auth credentials found for ` + key + `"}}`))
	})
	acct, err := NewAccount(s.base(), key, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = acct.Key(context.Background())
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Key = %v, want ErrUnauthorized", err)
	}
	if strings.Contains(err.Error(), key) {
		t.Fatalf("the refusal quotes the key: %v", err)
	}
}
