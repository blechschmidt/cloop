package remote_test

// Tests for a device's own limit on where its payloads run, as the protocol
// and the hub see it (Task 20553): the enrollment bundle that asks for one,
// and the hub applying the one a device reports before it dispatches.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
)

var gvisorOnly = &executor.SandboxPin{Mode: executor.SandboxModeContainer, Runtime: "runsc"}

func TestBundleAsksForAndChecksASandboxLimit(t *testing.T) {
	b := remote.Bundle{Server: "wss://hub.example/api/executors/connect", Token: "clet1.x.y.z", Name: "edge-1",
		Sandbox: gvisorOnly}
	enc, err := b.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	// Its own prefix, so a build that predates limits refuses the bundle
	// rather than enrolling the device without one.
	if !strings.HasPrefix(enc, "cloopenroll2.") || !remote.IsBundle(enc) {
		t.Fatalf("a bundle asking for a limit encoded as %q…", enc[:14])
	}
	got, err := remote.DecodeBundle(enc)
	if err != nil {
		t.Fatalf("DecodeBundle: %v", err)
	}
	if !got.Sandbox.Equal(gvisorOnly) {
		t.Fatalf("decoded limit = %+v, want %+v", got.Sandbox, gvisorOnly)
	}

	// The device must have the limit, or a stricter one, to enroll.
	if err := got.CheckSandbox(nil); err == nil {
		t.Error("an unlimited device was let enroll with a bundle asking for gVisor")
	} else if !strings.Contains(err.Error(), "--sandbox container --sandbox-runtime runsc") {
		t.Errorf("the refusal does not name the flags to pass: %v", err)
	}
	if err := got.CheckSandbox(&executor.SandboxPin{Mode: executor.SandboxModeContainer, Runtime: "runc"}); err == nil {
		t.Error("a device limited to runc was let enroll with a bundle asking for runsc")
	}
	if err := got.CheckSandbox(&executor.SandboxPin{Mode: executor.SandboxModeContainer, Engine: "docker", Runtime: "runsc"}); err != nil {
		t.Errorf("a device limited further than asked was refused: %v", err)
	}

	// The device command carries the limit as flags the operator reads.
	if cmd := got.Command(); !strings.Contains(cmd, "--sandbox container --sandbox-runtime runsc") {
		t.Errorf("Command() = %q, want the limit's flags in it", cmd)
	}
}

func TestBundleWithoutALimitIsUnchanged(t *testing.T) {
	b := remote.Bundle{Server: "wss://hub.example/api/executors/connect", Token: "clet1.x.y.z", Name: "edge-1"}
	enc, err := b.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !strings.HasPrefix(enc, "cloopenroll1.") {
		t.Fatalf("a bundle with no limit changed version: %q…", enc[:14])
	}
	got, err := remote.DecodeBundle(enc)
	if err != nil || got.Sandbox != nil {
		t.Fatalf("DecodeBundle = %+v, %v", got.Sandbox, err)
	}
	if err := got.CheckSandbox(nil); err != nil {
		t.Errorf("a bundle with no limit refused an unlimited device: %v", err)
	}
	if strings.Contains(got.Command(), "--sandbox") {
		t.Errorf("Command() names a limit nobody asked for: %q", got.Command())
	}
}

// A limit smuggled into a version-1 bundle — which older builds would decode
// and ignore — is refused rather than honoured or dropped.
func TestVersionOneBundleCannotCarryALimit(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"server": "wss://hub.example/api/executors/connect", "token": "clet1.x.y.z",
		"sandbox": map[string]string{"mode": "container"},
	})
	if _, err := remote.DecodeBundle("cloopenroll1." + base64.RawURLEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("a version-1 bundle carrying a limit was accepted")
	}
	// And a limit this build cannot enforce is refused in any bundle.
	raw, _ = json.Marshal(map[string]any{
		"server": "wss://hub.example/api/executors/connect", "token": "clet1.x.y.z",
		"sandbox": map[string]string{"mode": "host", "runtime": "runsc"},
	})
	if _, err := remote.DecodeBundle("cloopenroll2." + base64.RawURLEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("a bundle asking for a host limit with a runtime was accepted")
	}
}

// pinnedDevice connects an executor whose device reports pin in its hello,
// with the hub's own sandbox settings s.
func pinnedDevice(t *testing.T, s executor.SandboxSettings, pin *executor.SandboxPin) (*remote.Executor, *peer) {
	t.Helper()
	ex := sandboxExecutor(t, s, nil)
	hello := helloAt(remote.ProtocolVersion)
	hello.Capabilities.SandboxPin = pin
	p, sess := connect(t, ex, remote.AgentRecord{AgentID: "agent-1", Name: "edge-1"}, hello, nil)
	t.Cleanup(func() { _ = sess.Close() })
	return ex, p
}

// The hub describes and places a limited device as it will behave: a device
// the hub never configured, limited to gVisor, is a kernel-isolated container
// executor, not a host one.
func TestHubAppliesTheDevicesReportedLimit(t *testing.T) {
	ex, _ := pinnedDevice(t, executor.SandboxSettings{}, gvisorOnly)
	if got := ex.SandboxPin(); !got.Equal(gvisorOnly) {
		t.Fatalf("SandboxPin() = %+v, want %+v", got, gvisorOnly)
	}
	caps := ex.Capabilities()
	if !caps.KernelIsolated || !caps.SupportsImageOverride {
		t.Errorf("a gVisor-limited device placed as KernelIsolated=%v SupportsImageOverride=%v, want both",
			caps.KernelIsolated, caps.SupportsImageOverride)
	}
	if ex.RunsHostProcesses() {
		t.Error("a device limited to containers reported running host processes")
	}
	if rt, ok := ex.IsolationRuntime(); !ok || rt != "runsc" {
		t.Errorf("IsolationRuntime() = %q, %v, want runsc", rt, ok)
	}
}

// A start under settings the device's limit leaves room for carries the
// limited settings, so the device is told exactly what it will run.
func TestStartCarriesSettingsHeldToTheLimit(t *testing.T) {
	ex, p := pinnedDevice(t, executor.SandboxSettings{Mode: executor.SandboxModeContainer, Network: "bridge"}, gvisorOnly)
	got := make(chan executor.SandboxSettings, 1)
	go func() {
		f := p.readUntil(remote.TypeStart)
		payload, err := remote.DecodeStart(f)
		if err != nil {
			t.Errorf("DecodeStart: %v", err)
			return
		}
		got <- payload.Sandbox
	}()
	_, _ = ex.Start(briefly(t), plainSpec(t.TempDir()))
	want := executor.SandboxSettings{Mode: executor.SandboxModeContainer, Runtime: "runsc", Network: "bridge"}
	select {
	case s := <-got:
		if s != want {
			t.Errorf("start frame sandbox = %+v, want %+v", s, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no start frame reached the device")
	}
}

// Settings that contradict the device's limit are refused before anything is
// leased or sent, as a refusal naming the device and its limit — never run
// some other way.
func TestHubRefusesSettingsTheDevicesLimitForbids(t *testing.T) {
	for _, c := range []struct {
		name string
		s    executor.SandboxSettings
		pin  *executor.SandboxPin
	}{
		{"host on a container device", executor.SandboxSettings{Mode: executor.SandboxModeHost}, gvisorOnly},
		{"another runtime", executor.SandboxSettings{Mode: executor.SandboxModeContainer, Runtime: "runc"}, gvisorOnly},
		{"a container on a host device", executor.SandboxSettings{Mode: executor.SandboxModeContainer},
			&executor.SandboxPin{Mode: executor.SandboxModeHost}},
	} {
		ex, _ := pinnedDevice(t, c.s, c.pin)
		_, err := ex.Start(context.Background(), plainSpec(t.TempDir()))
		if !errors.Is(err, executor.ErrSandboxPinned) {
			t.Errorf("%s: Start = %v, want ErrSandboxPinned", c.name, err)
			continue
		}
		if !strings.Contains(err.Error(), "edge-1") || !strings.Contains(err.Error(), c.pin.Describe()) {
			t.Errorf("%s: refusal does not name the device and its limit: %v", c.name, err)
		}
		// And it is the claim that grants the least everywhere else.
		if caps := ex.Capabilities(); caps.KernelIsolated || caps.Virtualized {
			t.Errorf("%s: a contradicted device still advertised isolation", c.name)
		}
	}
}

// A virtual executor is a sandbox on its device, and held to the device's
// limit like the device's own settings.
func TestVirtualExecutorIsHeldToItsDevicesLimit(t *testing.T) {
	parent, _ := pinnedDevice(t, executor.SandboxSettings{}, &executor.SandboxPin{Mode: executor.SandboxModeHost})
	v, err := remote.NewVirtual(parent, "vx-host-pinned", "vx", func() (executor.VirtualSpec, error) {
		return executor.VirtualSpec{Sandbox: executor.SandboxSettings{Mode: executor.SandboxModeContainer, Image: "alpine:3.20"}}, nil
	})
	if err != nil {
		t.Fatalf("NewVirtual: %v", err)
	}
	if _, err := v.Spec(); !errors.Is(err, executor.ErrSandboxPinned) {
		t.Fatalf("Spec() = %v, want the device's limit to refuse a container", err)
	}
	if _, err := v.Start(context.Background(), plainSpec(t.TempDir())); !errors.Is(err, executor.ErrSandboxPinned) {
		t.Errorf("Start() = %v, want ErrSandboxPinned", err)
	}

	parent2, _ := pinnedDevice(t, executor.SandboxSettings{}, gvisorOnly)
	v2, err := remote.NewVirtual(parent2, "vx-gvisor", "vx", func() (executor.VirtualSpec, error) {
		return executor.VirtualSpec{Sandbox: executor.SandboxSettings{Mode: executor.SandboxModeContainer, Image: "alpine:3.20"}}, nil
	})
	if err != nil {
		t.Fatalf("NewVirtual: %v", err)
	}
	spec, err := v2.Spec()
	if err != nil {
		t.Fatalf("Spec(): %v", err)
	}
	if spec.Sandbox.Runtime != "runsc" {
		t.Errorf("virtual executor's runtime = %q, want the device's runsc filled in", spec.Sandbox.Runtime)
	}
}
