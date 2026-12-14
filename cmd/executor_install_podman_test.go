package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/hostsandbox"
)

// TestPodmanIsLookedForOnTheDeviceBeingInstalled (Task 20554): a staged
// install (--root, an image build) decides the podman grant from the staged
// tree, not from the machine building it.
func TestPodmanIsLookedForOnTheDeviceBeingInstalled(t *testing.T) {
	root := t.TempDir()
	look := podmanLookPath(root)
	if _, err := look("podman"); err == nil {
		t.Fatal("found podman in an empty staged tree")
	}
	bin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "podman"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := look("podman"); err != nil || got != "/usr/bin/podman" {
		t.Errorf("look(podman) = %q, %v; want the device's /usr/bin/podman", got, err)
	}
}

// TestAnAgentRestrictsItsPayloadsWhenItsUnitGaveThemUp: the podman drop-in
// asks; so does a service systemd started without no_new_privs, as a unit
// relaxed by hand for an engine does; a run outside systemd does not.
func TestAnAgentRestrictsItsPayloadsWhenItsUnitGaveThemUp(t *testing.T) {
	t.Setenv(hostsandbox.RestrictPayloadsEnv, "1")
	t.Setenv("INVOCATION_ID", "")
	if !agentRestrictsPayloads() {
		t.Error("the drop-in's request was ignored")
	}
	t.Setenv(hostsandbox.RestrictPayloadsEnv, "")
	if agentRestrictsPayloads() {
		t.Error("an agent outside systemd restricted its payloads unasked")
	}
	has, err := hostsandbox.ProcessHasNoNewPrivs()
	if err != nil {
		t.Skipf("no_new_privs cannot be read here: %v", err)
	}
	t.Setenv("INVOCATION_ID", "0123456789abcdef0123456789abcdef")
	want := !has && os.Geteuid() != 0
	if got := agentRestrictsPayloads(); got != want {
		t.Errorf("as a service, with no_new_privs %t and uid %d: %t, want %t", has, os.Geteuid(), got, want)
	}
}

// runInstallDryRun runs `cloop executor agent install --dry-run` as a terminal
// would, staged under root, and returns what it printed.
func runInstallDryRun(t *testing.T, root string, args ...string) (string, error) {
	t.Helper()
	resetFlags(executorAgentInstallCmd)
	t.Cleanup(func() { resetFlags(executorAgentInstallCmd) })
	var out bytes.Buffer
	rootCmd.SetArgs(append([]string{"executor", "agent", "install", "--dry-run", "--root", root,
		"--server", "https://hub.example", "--token", "x"}, args...))
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	defer func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	}()
	err := rootCmd.Execute()
	return out.String(), err
}

// TestARootAgentIsNeverGivenThePodmanGrant (Task 20554): podman on the device
// grants the drop-in to the default service user, never to root, whose podman
// is rootful and to which the drop-in's bounding set would be capabilities
// held outright; asked for explicitly, it is refused.
func TestARootAgentIsNeverGivenThePodmanGrant(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "podman"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	const written = "12-rootless-podman.conf  (mode 0644)"

	out, err := runInstallDryRun(t, root)
	if err != nil || !strings.Contains(out, written) {
		t.Fatalf("default user, podman installed: %v, want the drop-in written:\n%s", err, out)
	}
	out, err = runInstallDryRun(t, root, "--user", "root")
	if err != nil || strings.Contains(out, written) || !strings.Contains(out, "12-rootless-podman.conf  (removed") {
		t.Fatalf("--user root: %v, want the drop-in left out:\n%s", err, out)
	}
	out, err = runInstallDryRun(t, root, "--user", "root", "--podman")
	if err == nil || !strings.Contains(err.Error(), "runs as root") {
		t.Fatalf("--user root --podman = %v, want a refusal:\n%s", err, out)
	}
}
