package cmd

// executor_sandbox_pin.go reads a device's own limit on where its payloads run
// (Task 20553) from the three --sandbox flags that `cloop executor agent`,
// `cloop executor agent install` and `cloop executor enroll` share, so the
// three spell and check it the same way.

import (
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/blechschmidt/cloop/pkg/executor"
)

// addSandboxPinFlags registers --sandbox, --sandbox-engine and
// --sandbox-runtime. how is a sentence on what this command does with the
// limit, for the help text.
func addSandboxPinFlags(fs *pflag.FlagSet, how string) {
	fs.String("sandbox", "",
		"where payloads may run on the device: host (only as processes on its host), container (only in a "+
			"container on it), or hub (no limit: the hub decides per executor; the default). "+how)
	fs.String("sandbox-engine", "",
		"with --sandbox container: the only container engine payloads may run under (docker, podman or nerdctl); "+
			"default any")
	fs.String("sandbox-runtime", "",
		"with --sandbox container: the only OCI runtime payloads may run under (runc, runsc for gVisor, kata, …); "+
			"default any")
}

// sandboxPinFlagsChanged reports whether any of the three flags was passed.
func sandboxPinFlagsChanged(cmd *cobra.Command) bool {
	for _, name := range []string{"sandbox", "sandbox-engine", "sandbox-runtime"} {
		if cmd.Flags().Changed(name) {
			return true
		}
	}
	return false
}

// sandboxPinFromFlags reads the limit the flags name, or nil for none. With
// fromEnv, and when no flag was passed, it reads the environment the
// installer's drop-in sets instead: that is how an installed agent receives
// its limit from a root-owned file beside its unit.
func sandboxPinFromFlags(cmd *cobra.Command, fromEnv bool) (*executor.SandboxPin, error) {
	if fromEnv && !sandboxPinFlagsChanged(cmd) {
		return executor.ParseSandboxPin(os.Getenv(executor.SandboxPinEnv),
			os.Getenv(executor.SandboxPinEngineEnv), os.Getenv(executor.SandboxPinRuntimeEnv))
	}
	mode, _ := cmd.Flags().GetString("sandbox")
	engine, _ := cmd.Flags().GetString("sandbox-engine")
	runtime, _ := cmd.Flags().GetString("sandbox-runtime")
	return executor.ParseSandboxPin(mode, engine, runtime)
}

// describeSandboxPinLine is the agent banner's line about the limit.
func describeSandboxPinLine(pin *executor.SandboxPin) string {
	if !pin.Pinned() {
		return "where the hub decides — this device sets no limit (--sandbox)"
	}
	return "only " + pin.Where() + " — this device's own limit (" +
		strings.Join(pin.Args(), " ") + "); the hub cannot change it"
}
