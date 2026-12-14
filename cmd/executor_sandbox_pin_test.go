package cmd

// The --sandbox flags (Task 20553): an installed agent reads its limit from
// the environment its drop-in sets, flags passed on the command line win over
// it, and a malformed limit is an error rather than none.

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/executor"
)

func pinCommand(args ...string) *cobra.Command {
	c := &cobra.Command{Use: "t", RunE: func(*cobra.Command, []string) error { return nil }}
	addSandboxPinFlags(c.Flags(), "test")
	_ = c.ParseFlags(args)
	return c
}

func TestSandboxPinFromTheDropInsEnvironment(t *testing.T) {
	t.Setenv(executor.SandboxPinEnv, "container")
	t.Setenv(executor.SandboxPinEngineEnv, "")
	t.Setenv(executor.SandboxPinRuntimeEnv, "runsc")

	got, err := sandboxPinFromFlags(pinCommand(), true)
	if err != nil || !got.Equal(&executor.SandboxPin{Mode: executor.SandboxModeContainer, Runtime: "runsc"}) {
		t.Fatalf("from the environment: %+v, %v", got, err)
	}
	// Not for a command that takes the limit from flags only.
	if got, err := sandboxPinFromFlags(pinCommand(), false); got != nil || err != nil {
		t.Errorf("enroll or install read the environment: %+v, %v", got, err)
	}
	// Flags win, and --sandbox hub on the command line clears the drop-in's.
	if got, err := sandboxPinFromFlags(pinCommand("--sandbox", "host"), true); err != nil || got.Mode != executor.SandboxModeHost {
		t.Errorf("--sandbox host over the environment: %+v, %v", got, err)
	}
	if got, err := sandboxPinFromFlags(pinCommand("--sandbox", "hub"), true); got != nil || err != nil {
		t.Errorf("--sandbox hub over the environment: %+v, %v", got, err)
	}
}

func TestSandboxPinMalformedIsAnError(t *testing.T) {
	t.Setenv(executor.SandboxPinEnv, "vm")
	if _, err := sandboxPinFromFlags(pinCommand(), true); err == nil {
		t.Fatal("a drop-in naming an unknown limit was read as no limit")
	}
	if _, err := sandboxPinFromFlags(pinCommand("--sandbox-runtime", "runsc"), true); err == nil ||
		!strings.Contains(err.Error(), "--sandbox container") {
		t.Fatalf("--sandbox-runtime without --sandbox container: %v", err)
	}
}

func TestSandboxPinBannerLine(t *testing.T) {
	if got := describeSandboxPinLine(nil); !strings.Contains(got, "where the hub decides") {
		t.Errorf("no limit: %q", got)
	}
	got := describeSandboxPinLine(&executor.SandboxPin{Mode: executor.SandboxModeContainer, Runtime: "runsc"})
	for _, want := range []string{"a container (runtime runsc)", "--sandbox container --sandbox-runtime runsc", "the hub cannot change it"} {
		if !strings.Contains(got, want) {
			t.Errorf("banner %q does not say %q", got, want)
		}
	}
}
