package ui

// executor_sandbox_engine_test.go pins the advice the sandbox panel gives about
// a device's container engines (protocol v34).
//
// The sentence an admin reads is the deliverable here. A device with podman
// installed that its agent cannot invoke reported no engine at all, and the
// panel answered that with "Install docker or podman on it" — advice whose only
// effect is to send someone to the one place the answer is not. Behaviour tests
// cannot catch a wrong sentence, so the sentence is what these assert.

import (
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
)

// connectedDevice is a device whose agent is new enough for every gate here.
func connectedDevice() sandboxTargetInfo {
	return sandboxTargetInfo{
		known: true, remote: true, connected: true,
		protocol:       remote.ProtocolVersion,
		sandboxCapable: true,
		enginesProbed:  true,
	}
}

func TestSandboxWarningNamesTheEngineItCannotDrive(t *testing.T) {
	inv := connectedDevice()
	inv.engineIssues = map[string]string{
		"podman": "`podman info` failed: cannot re-exec process — the agent's service unit is hardened",
	}
	got := sandboxWarning(&executorSandboxView{}, inv)

	if !strings.Contains(got, "podman") {
		t.Errorf("warning = %q, want the engine named", got)
	}
	if !strings.Contains(got, "cannot re-exec process") {
		t.Errorf("warning = %q, want the device's own reason quoted", got)
	}
	if strings.Contains(got, "Install docker or podman") {
		t.Errorf("warning = %q — it must not tell an admin to install an engine the device has", got)
	}
}

// Both engines broken for different reasons: an admin shown only one fixes it
// and walks into the other.
func TestSandboxWarningNamesEveryUnusableEngine(t *testing.T) {
	inv := connectedDevice()
	inv.engineIssues = map[string]string{
		"docker": "permission denied on the socket",
		"podman": "cannot re-exec process",
	}
	got := sandboxWarning(&executorSandboxView{}, inv)

	for _, want := range []string{"docker", "podman", "permission denied on the socket", "cannot re-exec process"} {
		if !strings.Contains(got, want) {
			t.Errorf("warning = %q, want it to contain %q", got, want)
		}
	}
	// The probe is the other thing that silently stops working, and it is what
	// the operator's card was already complaining about.
	if !strings.Contains(got, "isolation probe") {
		t.Errorf("warning = %q, want the isolation probe's failure explained by the same cause", got)
	}
}

// A machine that genuinely has no engine still gets the install advice — the
// fix above must not have swapped one wrong sentence for another.
func TestSandboxWarningStillAdvisesInstallWhenNothingIsInstalled(t *testing.T) {
	got := sandboxWarning(&executorSandboxView{}, connectedDevice())
	if !strings.Contains(got, "Install docker or podman") {
		t.Errorf("warning = %q, want the install advice for a device with no engine", got)
	}
}

// An agent too old to have probed its engines must not be described as if it
// had: an empty list from it means "found nothing on PATH", which is a weaker
// claim and a different remedy.
func TestSandboxWarningSaysWhenEnginesWereNeverProbed(t *testing.T) {
	inv := connectedDevice()
	inv.enginesProbed = false
	inv.protocol = remote.MinContainerEngineProbeVersion - 1
	got := sandboxWarning(&executorSandboxView{}, inv)

	if !strings.Contains(got, "predates the engine probe") {
		t.Errorf("warning = %q, want the unprobed list qualified", got)
	}
}

// A device that can drive one engine but not the one the admin selected: the
// list is not empty, so the empty-list branches do not fire, and silence here
// would be the panel endorsing a choice the device has already refused.
func TestSandboxWarningFlagsASelectedEngineTheDeviceRefuses(t *testing.T) {
	inv := connectedDevice()
	inv.engines = []string{"docker"}
	inv.engineIssues = map[string]string{"podman": "cannot re-exec process"}
	view := &executorSandboxView{Settings: executor.SandboxSettings{
		Mode: executor.SandboxModeContainer, Engine: "podman",
	}}
	got := sandboxWarning(view, inv)

	if !strings.Contains(got, "podman") || !strings.Contains(got, "cannot re-exec process") {
		t.Errorf("warning = %q, want the selected engine's refusal named", got)
	}
}

// An engine the device reports it *can* drive draws no warning, even while a
// different engine on the same device is broken.
func TestSandboxWarningSilentWhenTheSelectedEngineWorks(t *testing.T) {
	inv := connectedDevice()
	inv.engines = []string{"docker"}
	inv.engineIssues = map[string]string{"podman": "cannot re-exec process"}
	view := &executorSandboxView{Settings: executor.SandboxSettings{
		Mode: executor.SandboxModeContainer, Engine: "docker",
	}}
	if got := sandboxWarning(view, inv); got != "" {
		t.Errorf("warning = %q, want none", got)
	}
}

// An offline device is not blamed for anything: its engines were last reported
// when it was up, and nothing an admin does now changes that.
func TestSandboxWarningSilentForAnOfflineDevice(t *testing.T) {
	inv := connectedDevice()
	inv.connected = false
	inv.engineIssues = map[string]string{"podman": "cannot re-exec process"}
	if got := sandboxWarning(&executorSandboxView{}, inv); got != "" {
		t.Errorf("warning = %q, want none for a device that is not connected", got)
	}
}

func TestJoinEngineNamesIsStableAndReadable(t *testing.T) {
	cases := []struct {
		in   map[string]string
		want string
	}{
		{map[string]string{"podman": "x"}, "podman"},
		{map[string]string{"podman": "x", "docker": "y"}, "docker and podman"},
		{map[string]string{"podman": "x", "docker": "y", "nerdctl": "z"}, "docker, nerdctl and podman"},
	}
	for _, c := range cases {
		if got := joinEngineNames(c.in); got != c.want {
			t.Errorf("joinEngineNames(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}
