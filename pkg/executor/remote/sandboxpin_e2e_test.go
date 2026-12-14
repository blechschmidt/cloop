package remote_test

// A device's own limit on where its payloads run (Task 20553), end to end: a
// real hub and a real agent over a real WebSocket, the agent limited with the
// flags its installer would have written.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/agent"
	"github.com/blechschmidt/cloop/pkg/executor/localprocess"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
)

// limitedLoopback is a hub whose sandbox settings for the device are hub, and
// a device limited to pin whose "container driver" is a host process that
// records the settings it was built for.
func limitedLoopback(t *testing.T, hub executor.SandboxSettings, pin *executor.SandboxPin) (*loopback, func() []executor.SandboxSettings) {
	t.Helper()
	var (
		mu    sync.Mutex
		built []executor.SandboxSettings
	)
	sandbox := localprocess.New("limited-test")
	lb := newLoopbackHub(t, func(o *remote.HubOptions) {
		o.SandboxSource = func(string) func() (executor.SandboxSettings, error) {
			return func() (executor.SandboxSettings, error) { return hub, nil }
		}
	}, func(c *agent.Config) {
		c.SandboxPin = pin
		c.ContainerDriver = func(s executor.SandboxSettings) (executor.Executor, error) {
			mu.Lock()
			built = append(built, s)
			mu.Unlock()
			return sandbox, nil
		}
	})
	return lb, func() []executor.SandboxSettings {
		mu.Lock()
		defer mu.Unlock()
		return append([]executor.SandboxSettings(nil), built...)
	}
}

// The hub learns the device's limit from its hello and asks for what the
// limit allows; the device builds exactly that.
func TestLoopbackDeviceLimitShapesWhatRuns(t *testing.T) {
	lb, built := limitedLoopback(t, executor.SandboxSettings{}, gvisorOnly)
	ex := lb.executor(t)
	rex, ok := lb.hub.Executor(ex.ID())
	if !ok {
		t.Fatalf("hub has no executor %s", ex.ID())
	}
	if got := rex.SandboxPin(); !got.Equal(gvisorOnly) {
		t.Fatalf("the hub sees limit %+v, want %+v", got, gvisorOnly)
	}

	h, err := ex.Start(context.Background(), executor.Spec{WorkDir: "limited", Argv: []string{"/bin/sh", "-c", "true"}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = ex.Signal(context.Background(), h.ID, executor.SignalKill) })
	got := built()
	if len(got) != 1 || got[0].Mode != executor.SandboxModeContainer || got[0].Runtime != "runsc" {
		t.Fatalf("the device built %+v, want one container under runsc", got)
	}
}

// Settings an administrator saved on the hub that the device's limit forbids
// are refused, and nothing reaches the device.
func TestLoopbackHubSettingsCannotOverrideTheDevice(t *testing.T) {
	lb, built := limitedLoopback(t, executor.SandboxSettings{Mode: executor.SandboxModeHost}, gvisorOnly)
	ex := lb.executor(t)
	_, err := ex.Start(context.Background(), executor.Spec{WorkDir: "limited", Argv: []string{"/bin/sh", "-c", "true"}})
	if !errors.Is(err, executor.ErrSandboxPinned) {
		t.Fatalf("Start = %v, want ErrSandboxPinned", err)
	}
	if got := built(); len(got) != 0 {
		t.Errorf("the device built a sandbox for a refused dispatch: %+v", got)
	}
}

// A terminal on a device limited to containers would be a process on its
// host, beside the container; the device refuses to open one.
func TestLoopbackContainerLimitedDeviceRefusesHostTerminals(t *testing.T) {
	lb, _ := limitedLoopback(t, executor.SandboxSettings{}, gvisorOnly)
	h, ex := startLongRunning(t, lb, executor.Spec{WorkDir: "limited-attach"})
	at, err := executor.AttachTarget(ex.ex)
	if err != nil {
		t.Fatalf("AttachTarget: %v", err)
	}
	conn, err := at.Attach(context.Background(), executor.AttachRequest{
		HandleID: h.ID, Command: []string{"/bin/sh", "-c", "echo SHOULD_NOT_RUN"},
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("a container-limited device opened a terminal on its host")
	}
	if !strings.Contains(err.Error(), "runs payloads only in") {
		t.Errorf("the refusal does not say why: %v", err)
	}
}

// A device limited to its host keeps host terminals: the limit is the
// operator's choice of boundary, and that one has none to keep.
func TestLoopbackHostLimitedDeviceKeepsTerminals(t *testing.T) {
	lb, _ := limitedLoopback(t, executor.SandboxSettings{}, &executor.SandboxPin{Mode: executor.SandboxModeHost})
	h, ex := startLongRunning(t, lb, executor.Spec{WorkDir: "host-attach"})
	conn := ex.attach(t, executor.AttachRequest{
		HandleID: h.ID, Command: []string{"/bin/sh", "-c", "echo HOST_LIMITED_$((6*7))"},
	})
	if out, ok := readUntilE2E(t, conn, "HOST_LIMITED_42", 30e9); !ok {
		t.Fatalf("no terminal output on a host-limited device: %q", out)
	}
}
