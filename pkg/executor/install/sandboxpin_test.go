package install

// The device's own limit on where its payloads run (Task 20553), as the
// installer keeps it: a drop-in beside the unit that a full install writes or
// removes, a plain upgrade keeps, and `--upgrade --sandbox` changes.

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
)

var gvisorOnly = &executor.SandboxPin{Mode: executor.SandboxModeContainer, Runtime: "runsc"}

func limitSpec(t *testing.T) Spec {
	t.Helper()
	dir := t.TempDir()
	return Spec{
		ServiceName: "cloop-executor",
		Server:      "wss://hub.example/api/executors/connect",
		Token:       "clet1.id.secret.mac",
		StateDir:    dir + "/state",
		UnitDir:     dir + "/units",
		InitDir:     dir + "/init",
		BinaryPath:  dir + "/cloop",
	}
}

func TestSandboxDropInReadsBackAsItsLimit(t *testing.T) {
	s, err := limitSpec(t).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	for _, pin := range []*executor.SandboxPin{
		gvisorOnly,
		{Mode: executor.SandboxModeHost},
		{Mode: executor.SandboxModeContainer, Engine: "podman", Runtime: "kata"},
	} {
		body := SandboxDropIn(s, pin)
		back, err := pinFromAssignments(envAssignments(body))
		if err != nil || !back.Equal(pin) {
			t.Errorf("drop-in for %+v read back as %+v, %v:\n%s", pin, back, err, body)
		}
		if !strings.Contains(body, "only root on this device can") && !strings.Contains(body, "Only root on this device can") {
			t.Errorf("the drop-in does not say who may change it:\n%s", body)
		}
	}
	if got, err := pinFromAssignments(nil); got != nil || err != nil {
		t.Errorf("no assignments read as %+v, %v; want no limit", got, err)
	}
}

func TestInstallPlanWritesOrRemovesTheLimit(t *testing.T) {
	spec := limitSpec(t)
	spec.Sandbox = gvisorOnly
	p, err := BuildPlan(spec, OutputSystemd)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	var dropIn *Artifact
	for i := range p.Artifacts {
		if p.Artifacts[i].Path == p.Spec.SandboxDropInPath() {
			dropIn = &p.Artifacts[i]
		}
	}
	if dropIn == nil {
		t.Fatalf("no sandbox drop-in in the plan: %+v", p.Artifacts)
	}
	for _, want := range []string{"Environment=CLOOP_AGENT_SANDBOX=container", "Environment=CLOOP_AGENT_SANDBOX_RUNTIME=runsc"} {
		if !slices.Contains(unitDirectives(dropIn.Content), want) {
			t.Errorf("the drop-in lacks %q:\n%s", want, dropIn.Content)
		}
	}
	// In the drop-in and nowhere else: an upgrade keeps the unit as it is,
	// and could not change a limit baked into ExecStart.
	if strings.Contains(p.Display, "--sandbox") {
		t.Errorf("the unit carries the limit in its command line:\n%s", p.Display)
	}

	spec.Sandbox = nil
	p, err = BuildPlan(spec, OutputSystemd)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if !slices.Contains(p.Remove, p.Spec.SandboxDropInPath()) {
		t.Errorf("an install with no limit keeps an earlier one: Remove = %q", p.Remove)
	}
}

// An init script has no drop-in, so the limit is in the agent's arguments.
func TestShellInstallCarriesTheLimitInItsArguments(t *testing.T) {
	spec := limitSpec(t)
	spec.Sandbox = gvisorOnly
	p, err := BuildPlan(spec, OutputShell)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if !strings.Contains(p.Display, "'--sandbox' 'container'") && !strings.Contains(p.Display, "--sandbox container") {
		t.Errorf("the init script does not pass the limit:\n%s", p.Display)
	}
}

// A bundle that asks for a limit is installed only with it.
func TestInstallRefusesAnEnrollmentWhoseLimitItLacks(t *testing.T) {
	enc, err := remote.Bundle{Server: "wss://hub.example/api/executors/connect", Token: "clet1.id.secret.mac",
		Name: "edge-1", Sandbox: gvisorOnly}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	spec := limitSpec(t)
	spec.Token, spec.Bundle = "", enc
	if _, err := BuildPlan(spec, OutputSystemd); err == nil ||
		!strings.Contains(err.Error(), "--sandbox container --sandbox-runtime runsc") {
		t.Fatalf("installing without the limit the bundle asks for: %v", err)
	}
	spec.Sandbox = &executor.SandboxPin{Mode: executor.SandboxModeContainer, Runtime: "runc"}
	if _, err := BuildPlan(spec, OutputSystemd); err == nil {
		t.Fatal("installed with another runtime than the bundle asks for")
	}
	spec.Sandbox = gvisorOnly
	if _, err := BuildPlan(spec, OutputSystemd); err != nil {
		t.Fatalf("installing with the limit asked for: %v", err)
	}
	// Removal never needs the bundle's agreement.
	spec.Sandbox = nil
	if _, err := spec.NormalizeForRemoval(); err != nil {
		t.Fatalf("NormalizeForRemoval: %v", err)
	}
}

// `--upgrade --sandbox` writes, keeps and removes the limit, restarting the
// agent so it starts under the new one; a plain upgrade — which is what an
// upgrade the hub asks for ends in — leaves it exactly as root set it.
func TestUpgradeChangesTheLimitOnlyWhenAsked(t *testing.T) {
	f := newUpgradeFixture(t, OutputSystemd, "SAME BUILD")
	src := f.newBinary(t, "SAME BUILD")

	res, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: src,
		Sandbox: SandboxChange{Set: true, Pin: gvisorOnly}})
	if err != nil {
		t.Fatalf("Upgrade --sandbox: %v", err)
	}
	if !res.SandboxChanged || !res.Sandbox.Equal(gvisorOnly) || !res.Restarted || res.BinaryReplaced {
		t.Errorf("result = %+v, want the limit changed and the agent restarted on the same binary", res)
	}
	body, err := os.ReadFile(f.spec.SandboxDropInPath())
	if err != nil {
		t.Fatalf("no sandbox drop-in: %v", err)
	}
	if got, _ := pinFromAssignments(envAssignments(string(body))); !got.Equal(gvisorOnly) {
		t.Errorf("the drop-in sets %+v", got)
	}
	if got, err := f.inst.DeviceSandboxPin(f.spec); err != nil || !got.Equal(gvisorOnly) {
		t.Errorf("DeviceSandboxPin = %+v, %v", got, err)
	}

	// A plain upgrade to a new build keeps it, byte for byte.
	plain, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: f.newBinary(t, "NEW BUILD")})
	if err != nil {
		t.Fatalf("plain Upgrade: %v", err)
	}
	if plain.SandboxChanged || !plain.Sandbox.Equal(gvisorOnly) {
		t.Errorf("a plain upgrade = %+v, want the limit kept and reported", plain)
	}
	if after, _ := os.ReadFile(f.spec.SandboxDropInPath()); string(after) != string(body) {
		t.Error("the drop-in changed across a plain upgrade")
	}

	// --sandbox hub removes it.
	back, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: f.newBinary(t, "NEW BUILD"),
		Sandbox: SandboxChange{Set: true}})
	if err != nil || !back.SandboxChanged || back.Sandbox != nil {
		t.Errorf("--sandbox hub = %+v, %v", back, err)
	}
	if f.exists(t, f.spec.SandboxDropInPath()) {
		t.Error("--sandbox hub left the drop-in behind")
	}
}

// The limit is a systemd drop-in: asked of another output's upgrade, it is
// refused rather than silently not made.
func TestUpgradeLimitIsSystemdOnly(t *testing.T) {
	f := newUpgradeFixture(t, OutputShell, "SAME BUILD")
	_, err := f.inst.Upgrade(f.spec, OutputShell, UpgradeOptions{Source: f.newBinary(t, "SAME BUILD"),
		Sandbox: SandboxChange{Set: true, Pin: gvisorOnly}})
	if err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Fatalf("Upgrade --sandbox on a shell install: %v", err)
	}
}
