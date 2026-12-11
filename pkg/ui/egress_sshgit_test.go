package ui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/egressbroker"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/gitproxy"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// TestTheSSHRelayHoldsGitToTheGitProxysSettings: git over the egress proxy's
// SSH relay gets the git proxy's branch policy and push scan, with the values
// its run was given and its project's stricter mode — on a hub that runs no
// git proxy too (Task 20540).
func TestTheSSHRelayHoldsGitToTheGitProxysSettings(t *testing.T) {
	prev, prevEgress := gitProxySingleton.Load(), egressProxyCurrent.Load()
	gitProxySingleton.Store(nil)
	egressProxyCurrent.Store(&egressProxyService{})
	t.Cleanup(func() {
		gitProxySingleton.Store(prev)
		egressProxyCurrent.Store(prevEgress)
		pushScans.Lock()
		pushScans.runs = map[string]*runPushScan{}
		pushScans.Unlock()
	})

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.ConfigPath(dir), []byte("executors:\n  git_proxy:\n    push_scan: shapes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const value = "run-value-4d7e1c9a"
	end := registerRunPushScan("run_ssh", dir, nil, executor.Spec{Env: []string{"API_KEY=" + value, redact.EnvKey + "=API_KEY"}})
	defer end()

	cfg := &config.Config{}
	cfg.Executors.GitProxy.AllowedRefs = []string{"refs/heads/release/*"}
	cfg.Executors.GitProxy.PushScan = "values"
	g := egressSSHGit(cfg, nil)(&egressbroker.Session{RunID: "run_ssh", ProjectID: dir})

	if !g.Policy.AllowsRef("refs/heads/release/1") || g.Policy.AllowsRef("refs/heads/main") || !g.Policy.AllowFetch {
		t.Fatalf("policy = %+v, want the git proxy's", g.Policy)
	}
	if g.Scan.Mode != gitproxy.ScanShapes {
		t.Fatalf("scan mode = %s, want the project's stricter shapes", g.Scan.Mode)
	}
	found := false
	for _, s := range g.Scan.Secrets {
		found = found || s.Value == value
	}
	if !found {
		t.Fatalf("the scan lacks the run's value: %+v", g.Scan.Secrets)
	}
	if g.Emit == nil {
		t.Fatal("decisions go nowhere")
	}

	// The defaults hold where the hub configures nothing.
	d := egressSSHGit(nil, nil)(&egressbroker.Session{RunID: "run_other"})
	if !d.Policy.AllowsRef("refs/heads/cloop/x") || d.Policy.AllowsRef("refs/heads/main") || d.Scan.Mode != gitproxy.ScanValues {
		t.Fatalf("defaults = %+v / %s", d.Policy, d.Scan.Mode)
	}
}
