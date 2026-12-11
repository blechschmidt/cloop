package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/state"
)

// initStateDB puts a fully migrated, empty .cloop/state.db at workDir so the
// readiness check can stat + open + ping it. It copies the migrated template
// rather than migrating: a migration under -race is seconds of CPU, and the
// parallel subtests' migrations once starved another subtest's probe past its
// one-second budget in CI ("statedb ping: context deadline exceeded").
func initStateDB(t *testing.T, workDir string) string {
	t.Helper()
	dbPath := state.StateDBPath(workDir)
	if !statedbtest.Seed(t, dbPath) {
		t.Fatalf("a database is already at %s", dbPath)
	}
	return dbPath
}

// newProbeHandler builds the apiserver's HTTP handler chain for httptest.
// It mirrors the construction in Run() so middleware (rate-limit + auth)
// and the probe bypass behave exactly as in production.
func newProbeHandler(s *Server) http.Handler {
	mux := http.NewServeMux()
	// Add a representative protected route so middleware bypass tests can
	// assert real-world behaviour. Tests that only exercise probes never
	// hit this endpoint, so its handler is intentionally trivial.
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	return s.buildHandler(mux)
}

// TestHealthz_AlwaysOK verifies /healthz returns 200 unconditionally. This is
// the load-bearing K8s liveness invariant — a degraded DB MUST NOT cause the
// orchestrator to kill an otherwise-recoverable process.
func TestHealthz_AlwaysOK(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		setup func(t *testing.T) *Server
	}{
		{
			name: "no state directory",
			setup: func(t *testing.T) *Server {
				return New(t.TempDir(), 0, "")
			},
		},
		{
			name: "with healthy state.db",
			setup: func(t *testing.T) *Server {
				wd := t.TempDir()
				initStateDB(t, wd)
				return New(wd, 0, "")
			},
		},
		{
			name: "auth token configured (probe still public)",
			setup: func(t *testing.T) *Server {
				return New(t.TempDir(), 0, "secret-token")
			},
		},
		{
			name: "ReadyCheck override returning error (must not affect healthz)",
			setup: func(t *testing.T) *Server {
				s := New(t.TempDir(), 0, "")
				s.ReadyCheck = func(ctx context.Context) error {
					return errors.New("simulated db failure")
				}
				return s
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := tc.setup(t)
			req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			rr := httptest.NewRecorder()
			newProbeHandler(s).ServeHTTP(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("/healthz: want 200, got %d (body=%s)", rr.Code, rr.Body.String())
			}
			if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Errorf("/healthz: want application/json Content-Type, got %q", ct)
			}
			var body map[string]any
			if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
				t.Fatalf("/healthz: invalid JSON: %v (body=%s)", err, rr.Body.String())
			}
			if body["status"] != "ok" {
				t.Errorf("/healthz: want status=ok, got %v", body["status"])
			}
		})
	}
}

// TestReadyz verifies /readyz reflects the SQLite store's actual reachability:
// 200 when state.db is present and pings successfully, 503 (with a JSON body
// explaining the failed check) otherwise.
func TestReadyz(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name             string
		setup            func(t *testing.T) *Server
		wantStatus       int
		wantStatusField  string // "ready" or "not_ready"
		wantErrSubstring string // partial match on error message when degraded
	}{
		{
			name: "healthy: state.db present and reachable",
			setup: func(t *testing.T) *Server {
				wd := t.TempDir()
				initStateDB(t, wd)
				return New(wd, 0, "")
			},
			wantStatus:      http.StatusOK,
			wantStatusField: "ready",
		},
		{
			name: "degraded: state store not initialized",
			setup: func(t *testing.T) *Server {
				return New(t.TempDir(), 0, "")
			},
			wantStatus:       http.StatusServiceUnavailable,
			wantStatusField:  "not_ready",
			wantErrSubstring: "not initialized",
		},
		{
			name: "degraded: corrupted state.db",
			setup: func(t *testing.T) *Server {
				wd := t.TempDir()
				if err := os.MkdirAll(filepath.Join(wd, ".cloop"), 0o755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				if err := os.WriteFile(state.StateDBPath(wd), []byte("not a sqlite file"), 0o644); err != nil {
					t.Fatalf("write garbage: %v", err)
				}
				return New(wd, 0, "")
			},
			wantStatus:      http.StatusServiceUnavailable,
			wantStatusField: "not_ready",
		},
		{
			name: "degraded: ReadyCheck override returns error (simulates closed db handle)",
			setup: func(t *testing.T) *Server {
				s := New(t.TempDir(), 0, "")
				s.ReadyCheck = func(ctx context.Context) error {
					return errors.New("sql: database is closed")
				}
				return s
			},
			wantStatus:       http.StatusServiceUnavailable,
			wantStatusField:  "not_ready",
			wantErrSubstring: "database is closed",
		},
		{
			name: "degraded: ReadyCheck override returns context deadline exceeded",
			setup: func(t *testing.T) *Server {
				s := New(t.TempDir(), 0, "")
				s.ReadyCheck = func(ctx context.Context) error {
					return context.DeadlineExceeded
				}
				return s
			},
			wantStatus:       http.StatusServiceUnavailable,
			wantStatusField:  "not_ready",
			wantErrSubstring: "deadline",
		},
		{
			name: "auth configured: probe still public (no token in request)",
			setup: func(t *testing.T) *Server {
				wd := t.TempDir()
				initStateDB(t, wd)
				return New(wd, 0, "secret-token")
			},
			wantStatus:      http.StatusOK,
			wantStatusField: "ready",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := tc.setup(t)
			req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
			rr := httptest.NewRecorder()
			newProbeHandler(s).ServeHTTP(rr, req)

			if rr.Code != tc.wantStatus {
				t.Fatalf("/readyz: want status %d, got %d (body=%s)",
					tc.wantStatus, rr.Code, rr.Body.String())
			}
			if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Errorf("/readyz: want application/json Content-Type, got %q", ct)
			}
			var body map[string]any
			if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
				t.Fatalf("/readyz: invalid JSON: %v (body=%s)", err, rr.Body.String())
			}
			if got, _ := body["status"].(string); got != tc.wantStatusField {
				t.Errorf("/readyz: want status=%q, got %q", tc.wantStatusField, got)
			}
			if tc.wantErrSubstring != "" {
				gotErr, _ := body["error"].(string)
				if !strings.Contains(strings.ToLower(gotErr), strings.ToLower(tc.wantErrSubstring)) {
					t.Errorf("/readyz: want error containing %q, got %q",
						tc.wantErrSubstring, gotErr)
				}
			}
		})
	}
}

// TestHealthz_BypassesRateLimit ensures probe endpoints stay reachable even
// when the per-IP rate-limit bucket is fully drained. Without this, a noisy
// neighbor (or a flood from a single LB IP) would cause the orchestrator to
// flap pods.
func TestHealthz_BypassesRateLimit(t *testing.T) {
	t.Parallel()

	s := New(t.TempDir(), 0, "")
	s.RPS = 1
	s.Burst = 1
	h := newProbeHandler(s)

	// Drain the per-IP bucket via a non-probe path that would otherwise be
	// rate-limited.
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/status", nil)
		req.RemoteAddr = "10.0.0.1:1234"
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
	}

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("/healthz under exhausted rate limit: want 200, got %d (body=%s)",
			rr.Code, rr.Body.String())
	}
}

// TestReadyz_BypassesRateLimit mirrors the healthz check for the readiness
// probe.
func TestReadyz_BypassesRateLimit(t *testing.T) {
	t.Parallel()

	wd := t.TempDir()
	initStateDB(t, wd)
	s := New(wd, 0, "")
	s.RPS = 1
	s.Burst = 1
	h := newProbeHandler(s)

	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/status", nil)
		req.RemoteAddr = "10.0.0.2:1234"
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
	}

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	req.RemoteAddr = "10.0.0.2:1234"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("/readyz under exhausted rate limit: want 200, got %d (body=%s)",
			rr.Code, rr.Body.String())
	}
}

// TestReadyz_HonoursRequestTimeout verifies the readiness probe's 1s ctx
// timeout is enforced: a check that blocks longer than the timeout should
// observe ctx.Done() and return an error (degrading to 503), not run to
// completion.
func TestReadyz_HonoursRequestTimeout(t *testing.T) {
	t.Parallel()

	s := New(t.TempDir(), 0, "")
	s.ReadyCheck = func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Second):
			return nil
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rr := httptest.NewRecorder()

	start := time.Now()
	newProbeHandler(s).ServeHTTP(rr, req)
	elapsed := time.Since(start)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz: want 503 on timeout, got %d (body=%s)", rr.Code, rr.Body.String())
	}
	if elapsed > 5*time.Second {
		t.Errorf("/readyz: timeout not honoured — took %v, expected ≤ ~%v",
			elapsed, readyCheckTimeout)
	}
}
