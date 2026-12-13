package e2e_test

// A CI/CD pipeline runs its agent in the sandbox its rule names, and that
// sandbox runs nothing else (Task 20548).
//
// This plays it with real processes: the hub-restart scene's strict hub, its
// device agent and its stand-in claude, plus a stand-in for GitHub's OIDC
// token service. The rule names the device as its sandbox, which reserves the
// device, so the hub's own operator can no longer start the project's run.
// Then the workflow the Settings panel publishes for a rule with sandboxes
// runs under bash, verbatim, as a runner would run it: it federates, hands the
// hub its task, and waits. The task runs on the device; the step ends green
// only once the task is done, and says where it ran.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// ciE2EForge stands in for token.actions.githubusercontent.com and a runner's
// ID-token endpoint, on loopback, where the hub accepts a plaintext issuer.
type ciE2EForge struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey
}

const ciE2ERuntimeToken = "e2e-actions-runtime-token"

func newCIE2EForge(t *testing.T) *ciE2EForge {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &ciE2EForge{t: t, key: key}
	b64 := base64.RawURLEncoding.EncodeToString
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": f.srv.URL, "jwks_uri": f.srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
			"n": b64(f.key.N.Bytes()), "e": b64(big.NewInt(int64(f.key.E)).Bytes()),
		}}})
	})
	// The runner's ID-token endpoint: the runtime bearer, and the audience
	// the step asks for.
	mux.HandleFunc("/id-token", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ciE2ERuntimeToken {
			http.Error(w, "no runtime token", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": f.token(r.URL.Query().Get("audience"))})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// token signs the claims GitHub would for a push to acme/tool's main.
func (f *ciE2EForge) token(audience string) string {
	now := time.Now()
	claims := map[string]any{
		"iss": f.srv.URL, "aud": audience, "sub": "repo:acme/tool:ref:refs/heads/main",
		"jti": fmt.Sprintf("jti-%d", now.UnixNano()), "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"repository": "acme/tool", "repository_owner": "acme", "ref": "refs/heads/main",
		"workflow": "release", "workflow_ref": "acme/tool/.github/workflows/release.yml@refs/heads/main",
		"actor": "dana", "event_name": "push", "run_id": "77",
	}
	b64 := base64.RawURLEncoding.EncodeToString
	hb, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	cb, _ := json.Marshal(claims)
	signing := b64(hb) + "." + b64(cb)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
	if err != nil {
		f.t.Fatal(err)
	}
	return signing + "." + b64(sig)
}

// runBlock is the shell of a workflow's first `run: |` step, de-indented.
func runBlock(t *testing.T, workflow string) string {
	t.Helper()
	lines := strings.Split(workflow, "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) != "run: |" {
			continue
		}
		indent := ""
		var out []string
		for _, body := range lines[i+1:] {
			if indent == "" {
				indent = body[:len(body)-len(strings.TrimLeft(body, " "))]
			}
			if strings.TrimSpace(body) != "" && !strings.HasPrefix(body, indent) {
				break
			}
			out = append(out, strings.TrimPrefix(body, indent))
		}
		return strings.Join(out, "\n") + "\n"
	}
	t.Fatalf("the workflow has no run: | step:\n%s", workflow)
	return ""
}

func TestE2EAPipelineRunsItsAgentInTheSandboxItsRuleNames(t *testing.T) {
	for _, tool := range []string{"curl", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is needed to run the published workflow", tool)
		}
	}
	forge := newCIE2EForge(t)
	s := newRestartScene(t, false)
	s.startHub()
	s.startAgent()
	s.bind()
	idx := s.projectIdx(s.proj)

	if code, body := s.call("PUT", "/api/ci/config", map[string]any{
		"enabled": true, "issuer": forge.srv.URL, "audience": "cloop"}); code != http.StatusOK {
		t.Fatalf("turn federation on = %d %v", code, body)
	}
	code, body := s.call("POST", "/api/ci/rules", map[string]any{
		"name": "acme/tool releases", "repository": "acme/tool", "ref": "refs/heads/main",
		"project": s.proj, "sandboxes": []string{s.executorID}, "confirm_reserve": true,
	})
	if code != http.StatusOK {
		t.Fatalf("a rule naming the device as its sandbox = %d %v", code, body)
	}
	ruleID := fmt.Sprint(body["id"])

	// The device is reserved for the pipeline now: the hub's own operator
	// cannot start the project's run there.
	if code, body := s.call("POST", fmt.Sprintf("/api/run?project_idx=%d", idx), nil); code != http.StatusForbidden {
		t.Fatalf("the operator's run on the reserved device = %d %v, want 403", code, body)
	}
	if n := s.stubStarts(); n != 0 {
		t.Fatalf("a refused run started the harness %d times", n)
	}

	// The workflow the panel publishes, as a runner runs a step.
	_, settings := s.call("GET", "/api/ci/config", nil)
	workflow, _ := settings["runs_snippet"].(string)
	if !strings.Contains(workflow, s.base+"/api/ci/runs") {
		t.Fatalf("the published workflow does not name this hub's runs endpoint:\n%s", workflow)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	step := exec.CommandContext(ctx, "bash", "-e", "-c", runBlock(t, workflow))
	step.Env = append(withoutCloopEnv(os.Environ()),
		"ACTIONS_ID_TOKEN_REQUEST_URL="+forge.srv.URL+"/id-token?api-version=2.0",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN="+ciE2ERuntimeToken,
		"GITHUB_SHA=0123456789abcdef0123456789abcdef01234567")
	out := &strings.Builder{}
	step.Stdout, step.Stderr = &syncWriter{w: out}, &syncWriter{w: out}
	if err := step.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- step.Wait() }()

	// The agent runs on the device, for the task the step handed the hub.
	s.waitFor("the pipeline's task to start the harness on the device", 2*time.Minute, func() bool {
		return s.stubStarts() == 1
	})
	s.releaseHarness(true)
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		t.Fatalf("the workflow step did not finish:\n%s", out)
	}
	if err != nil {
		t.Fatalf("the workflow step failed: %v\n%s", err, out)
	}
	log := out.String()
	if !strings.Contains(log, "cloop: started on "+s.executorID) {
		t.Errorf("the step did not say the run started on the device %s:\n%s", s.executorID, log)
	}

	// The task is the project's, done, marked as the pipeline's.
	rows := s.query(s.proj, `SELECT id, status, tags FROM plan_tasks WHERE title = ?`,
		"Review 0123456789abcdef0123456789abcdef01234567")
	if len(rows) != 1 || rows[0][1] != "done" || !strings.Contains(rows[0][2], "ci") {
		t.Fatalf("the pipeline's task in the project = %v", rows)
	}
	// The hub recorded the run as the pipeline's, and audited it.
	runs := s.query(s.hubDir, `SELECT rule_id, decision, executor_id FROM ci_runs`)
	if len(runs) != 1 || runs[0][0] != ruleID || runs[0][1] != "started" || runs[0][2] != s.executorID {
		t.Fatalf("ci_runs = %v", runs)
	}
	for _, action := range []string{"ci.run.requested", "ci.run.decided"} {
		if n := s.query(s.hubDir, `SELECT COUNT(*) FROM audit_events WHERE event_type = ?`, action); len(n) != 1 || n[0][0] != "1" {
			t.Errorf("audit rows %s = %v, want one", action, n)
		}
	}
	initiator := s.query(s.hubDir, `SELECT value FROM metadata WHERE key = ?`, "hub.harness.initiator.run:"+s.proj)
	if len(initiator) != 1 || !strings.Contains(initiator[0][0], `"pipeline":"`+ruleID+`"`) {
		t.Errorf("the run was not recorded as the pipeline's: %v", initiator)
	}
}
