package cmd

import (
	"fmt"
	"os"

	"github.com/blechschmidt/cloop/pkg/caps"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hostsandbox"
	"github.com/blechschmidt/cloop/pkg/isolationprobe"
)

// Main is the cloop binary's main function. main.go calls it, and so does a
// test build of the whole CLI (tests/serviceprovider/sphub), which may set two
// clocks before it and is otherwise cloop exactly.
func Main() {
	// The isolation probe (Task 20439) runs inside a sandbox, bound in from
	// outside its image, with no configuration, home or writable filesystem to
	// rely on: it leaves before anything else in the binary runs.
	if isolationprobe.IsInvocation(os.Args) {
		os.Exit(isolationprobe.Main(os.Stdout, os.Stderr))
	}
	// The host sandbox's helper (Task 20480) confines itself and becomes the
	// workload it was started for. Nothing of the CLI may run before it: the
	// workload's restrictions must be the first thing the process does.
	if hostsandbox.IsInvocation(os.Args) {
		os.Exit(hostsandbox.Main())
	}
	// Its smallest form (Task 20554): no_new_privs and no user namespaces, on
	// what an executor agent whose unit gave both up for rootless podman runs
	// for the hub. The same rule: they are set before anything else runs.
	if hostsandbox.IsRestrictInvocation(os.Args) {
		os.Exit(hostsandbox.RestrictMain(os.Args))
	}
	// Before anything can start a child process: a capability this process
	// was started with — the executor agent's CAP_NET_ADMIN — stays with it
	// and never reaches a workload. See pkg/caps.
	if err := caps.Confine(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	}
	// A run whose project binds credentials for the hub's egress proxy to
	// present (Task 20541): the sandbox's own trust store, with the proxy
	// session's CA added, for every program this process starts. Before
	// anything can start one; a no-op outside such a run.
	trustDir, err := executor.PrepareEgressTrust(executor.EgressTrustEnv{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	}
	Execute()
	if trustDir != "" {
		_ = os.RemoveAll(trustDir)
	}
}
