package agent

// The device's own limit on where its payloads run (Task 20553), as the agent
// enforces it. These talk to the agent the way a hub would — frames over a
// pipe — but as a hub that ignores the limit: an older one, or one that has
// been taken over. Whatever such a hub sends, the device runs nothing its
// limit forbids.

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/localprocess"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
)

var gvisorOnly = &executor.SandboxPin{Mode: executor.SandboxModeContainer, Runtime: "runsc"}

// limitedAgent is an enrolled agent limited to pin, whose container driver
// is a host process recording what it was built for, connected to a scripted
// control plane that has already welcomed it.
type limitedAgent struct {
	a     *Agent
	cp    *controlPlane
	hello remote.HelloPayload
	mu    sync.Mutex
	built []executor.SandboxSettings
	probe []executor.SandboxSettings
}

func newLimitedAgent(t *testing.T, pin *executor.SandboxPin) *limitedAgent {
	t.Helper()
	dir := t.TempDir()
	credPath := filepath.Join(dir, "agent.json")
	if err := SaveCredential(credPath, Credential{Server: "wss://control-plane.invalid/api/executors/connect",
		AgentID: "edge-1", Credential: "clac1.edge-1.secret.mac"}); err != nil {
		t.Fatal(err)
	}
	conns := make(chan *controlPlane, 2)
	la := &limitedAgent{}
	sandbox := localprocess.New("limited-agent-test")
	a, err := New(Config{
		CredentialPath: credPath,
		WorkDirRoot:    filepath.Join(dir, "work"),
		SandboxPin:     pin,
		Logf:           func(format string, args ...any) { t.Logf("agent: "+format, args...) },
		Dial: func(ctx context.Context, server, token string) (remote.Conn, error) {
			agentSide, cpSide := remote.NewPipe(64)
			conns <- &controlPlane{t: t, conn: cpSide}
			return agentSide, nil
		},
		ContainerDriver: func(s executor.SandboxSettings) (executor.Executor, error) {
			la.mu.Lock()
			la.built = append(la.built, s)
			la.mu.Unlock()
			return sandbox, nil
		},
		IsolationProbe: func(_ context.Context, s executor.SandboxSettings) remote.IsolationEvidencePayload {
			la.mu.Lock()
			la.probe = append(la.probe, s)
			la.mu.Unlock()
			// A marker in the error field: an evidence frame must carry
			// evidence or an error, and this one only reports what it ran.
			return remote.IsolationEvidencePayload{Engine: "docker", Error: "fake probe under " + s.Runtime}
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	reapOnCleanup(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = a.Run(ctx) }()
	la.a = a
	la.cp = <-conns
	la.hello = la.cp.handshake(t, "edge-1", nil, "")
	return la
}

// start sends a start frame under sandbox s and returns the agent's answer:
// the started payload, or the error frame's message.
func (la *limitedAgent) start(t *testing.T, handle string, s executor.SandboxSettings) (remote.StartedPayload, string) {
	t.Helper()
	f, err := remote.NewFrame(remote.TypeStart, "start-"+handle, handle, remote.StartPayload{
		HandleID: handle, Sandbox: s,
		Spec: executor.Spec{WorkDir: "limited-" + handle, Argv: []string{"/bin/sh", "-c", "true"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	la.cp.write(f)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		reply, err := la.cp.read(time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for the answer to %s: %v", handle, err)
		}
		if reply.ID != f.ID {
			continue
		}
		switch reply.Type {
		case remote.TypeStarted:
			p, err := remote.DecodeStarted(reply)
			if err != nil {
				t.Fatal(err)
			}
			return p, p.Error
		case remote.TypeError:
			p, err := remote.DecodeError(reply)
			if err != nil {
				t.Fatal(err)
			}
			return remote.StartedPayload{}, p.Message
		}
	}
	t.Fatalf("no answer to %s", handle)
	return remote.StartedPayload{}, ""
}

func (la *limitedAgent) builtFor() []executor.SandboxSettings {
	la.mu.Lock()
	defer la.mu.Unlock()
	return append([]executor.SandboxSettings(nil), la.built...)
}

func TestHelloReportsTheDevicesLimit(t *testing.T) {
	la := newLimitedAgent(t, gvisorOnly)
	if !la.hello.Capabilities.SandboxPin.Equal(gvisorOnly) {
		t.Fatalf("hello reports limit %+v, want %+v", la.hello.Capabilities.SandboxPin, gvisorOnly)
	}
	unlimited := newLimitedAgent(t, nil)
	if unlimited.hello.Capabilities.SandboxPin != nil {
		t.Errorf("an unlimited device reported a limit: %+v", unlimited.hello.Capabilities.SandboxPin)
	}
}

// What the hub leaves unset, the device fills in from its limit.
func TestDeviceFillsInWhatTheHubLeftUnset(t *testing.T) {
	la := newLimitedAgent(t, gvisorOnly)
	if _, refusal := la.start(t, "h-unset", executor.SandboxSettings{}); refusal != "" {
		t.Fatalf("an unset start was refused: %s", refusal)
	}
	got := la.builtFor()
	if len(got) != 1 || got[0].Mode != executor.SandboxModeContainer || got[0].Runtime != "runsc" {
		t.Fatalf("the device built %+v, want one container under runsc", got)
	}
}

// What contradicts the limit is refused on the device, whoever asked — and
// never run some other way.
func TestDeviceRefusesWhatItsLimitForbids(t *testing.T) {
	la := newLimitedAgent(t, gvisorOnly)
	for i, s := range []executor.SandboxSettings{
		{Mode: executor.SandboxModeHost},
		{Mode: executor.SandboxModeContainer, Runtime: "runc"},
	} {
		handle := "h-refused-" + string(rune('a'+i))
		if _, refusal := la.start(t, handle, s); !strings.Contains(refusal, "limited to") {
			t.Errorf("start under %+v answered %q, want the device's limit named", s, refusal)
		}
		if _, ok := la.a.workload(handle); ok {
			t.Errorf("a refused start under %+v left a workload behind", s)
		}
	}
	if got := la.builtFor(); len(got) != 0 {
		t.Errorf("the device built a sandbox for a refused start: %+v", got)
	}

	// And a host-limited device refuses a container, rather than running the
	// payload on its host.
	host := newLimitedAgent(t, &executor.SandboxPin{Mode: executor.SandboxModeHost})
	if _, refusal := host.start(t, "h-container", executor.SandboxSettings{Mode: executor.SandboxModeContainer}); !strings.Contains(refusal, "limited to") {
		t.Errorf("a host-limited device answered a container start with %q", refusal)
	}
}

// The isolation probe measures only sandboxes the device would really start.
func TestIsolationProbeIsHeldToTheLimit(t *testing.T) {
	la := newLimitedAgent(t, gvisorOnly)
	probe := func(id string, s executor.SandboxSettings) remote.IsolationEvidencePayload {
		f, err := remote.NewFrame(remote.TypeIsolationProbe, id, "", remote.IsolationProbeRequest{Sandbox: s})
		if err != nil {
			t.Fatal(err)
		}
		la.cp.write(f)
		reply := la.cp.readUntil(remote.TypeIsolationEvidence, 10*time.Second)
		p, err := remote.DecodeIsolationEvidence(reply)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A container with the runtime left to the device: the device's own.
	if p := probe("p-1", executor.SandboxSettings{Mode: executor.SandboxModeContainer}); p.Error != "fake probe under runsc" {
		t.Fatalf("probe of a container with no runtime answered %q, want the probe run under runsc", p.Error)
	}
	if p := probe("p-2", executor.SandboxSettings{Mode: executor.SandboxModeContainer, Runtime: "runc"}); !strings.Contains(p.Error, "limited to") {
		t.Errorf("probe of a forbidden runtime answered %+v", p)
	}
	la.mu.Lock()
	defer la.mu.Unlock()
	if len(la.probe) != 1 || la.probe[0].Runtime != "runsc" {
		t.Errorf("the device probed %+v, want only runsc", la.probe)
	}
}

// A device limited to containers installs nothing on its host for the hub.
func TestContainerLimitedDeviceInstallsNoHarness(t *testing.T) {
	a := &Agent{cfg: Config{SandboxPin: gvisorOnly}}
	out := a.installHarness(context.Background(), remote.InstallHarnessPayload{Harness: "claude"})
	if out.Installed || !strings.Contains(out.Reason, "installs nothing on its own host") {
		t.Fatalf("installHarness = %+v, want a refusal naming the limit", out)
	}
}

// An enrollment that asks for a limit is redeemed only by a device that has
// it, decided before anything is dialled; an enrolled device is not asked.
func TestEnrollmentAsksForTheLimitBeforeRedeeming(t *testing.T) {
	cfg := func(pin, asked *executor.SandboxPin, credPath string) Config {
		return Config{
			Server: "wss://hub.invalid/api/executors/connect", Token: "clet1.id.secret.mac",
			CredentialPath: credPath, WorkDirRoot: t.TempDir(),
			SandboxPin: pin, EnrollmentSandbox: asked,
		}
	}
	fresh := func() string { return filepath.Join(t.TempDir(), "agent.json") }

	_, err := New(cfg(nil, gvisorOnly, fresh()))
	if err == nil || !strings.Contains(err.Error(), "--sandbox container --sandbox-runtime runsc") {
		t.Fatalf("an unlimited device enrolling for gVisor: %v", err)
	}
	if _, err := New(cfg(&executor.SandboxPin{Mode: executor.SandboxModeContainer, Runtime: "runc"}, gvisorOnly, fresh())); err == nil {
		t.Fatal("a runc-limited device was let enroll for gVisor")
	}
	if _, err := New(cfg(gvisorOnly, gvisorOnly, fresh())); err != nil {
		t.Fatalf("a device with the limit asked for was refused: %v", err)
	}
	if _, err := New(cfg(gvisorOnly, nil, fresh())); err != nil {
		t.Fatalf("a limited device was refused an enrollment asking for none: %v", err)
	}

	// Already enrolled: the limit is its operator's to change.
	enrolled := fresh()
	if err := SaveCredential(enrolled, Credential{Server: "wss://hub.invalid/api/executors/connect",
		AgentID: "edge-1", Credential: "clac1.edge-1.secret.mac"}); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg(nil, gvisorOnly, enrolled)); err != nil {
		t.Fatalf("an enrolled device was held to its old enrollment's limit: %v", err)
	}

	// A limit this build cannot enforce stops the agent.
	if _, err := New(cfg(&executor.SandboxPin{Mode: "vm"}, nil, fresh())); err == nil {
		t.Fatal("an agent started under a limit it cannot enforce")
	}
}
