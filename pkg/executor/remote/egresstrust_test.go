package remote_test

// The hub side of the egress proxy's trust on a device (Task 20541): an agent
// too old to place it is refused a workload whose project binds proxy-only
// credentials, naming the upgrade; a current one is sent it in the start
// frame, public material only.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/egressbroker/egresstest"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
)

// boundSpec is a workload whose project binds proxy-only credentials.
func boundSpec(t *testing.T) (executor.Spec, egresstest.Run) {
	run := egresstest.BoundRun(t, executor.EgressProxyRoute{Host: "203.0.113.5", Port: 8899})
	spec := plainSpec(t.TempDir())
	spec.Env = append(spec.Env, run.Spec.Env...)
	spec.EgressProxy = run.Spec.EgressProxy
	spec.EgressTrust = run.Spec.EgressTrust
	return spec, run
}

func TestAnOlderAgentIsRefusedARunWithBoundCredentials(t *testing.T) {
	old := remote.MinEgressTrustVersion - 1
	ex, _ := deviceAt(t, executor.SandboxSettings{Mode: executor.SandboxModeHost}, old)
	spec, _ := boundSpec(t)
	_, err := ex.Start(context.Background(), spec)
	if !errors.Is(err, remote.ErrEgressTrustUnsupported) {
		t.Fatalf("Start on a v%d agent = %v, want ErrEgressTrustUnsupported", old, err)
	}
	if !strings.Contains(err.Error(), executor.AgentUpgradePath(old, remote.MinEgressTrustVersion)) {
		t.Errorf("refusal does not name the upgrade: %v", err)
	}
	if !strings.Contains(err.Error(), "unbind") {
		t.Errorf("refusal does not name the way to run it without them: %v", err)
	}
}

func TestACurrentAgentIsSentTheEgressTrustAndNoCredential(t *testing.T) {
	if remote.ProtocolVersion < remote.MinEgressTrustVersion {
		t.Fatalf("this build speaks v%d, below the v%d its own hub needs", remote.ProtocolVersion, remote.MinEgressTrustVersion)
	}
	ex, p := deviceAt(t, executor.SandboxSettings{Mode: executor.SandboxModeHost}, remote.ProtocolVersion)
	sent := answerStart(t, p)
	spec, run := boundSpec(t)
	if _, err := ex.Start(context.Background(), spec); err != nil {
		t.Fatalf("Start: %v", err)
	}
	payload := <-sent
	got := payload.Spec.EgressTrust
	if got == nil || string(got.CA) != string(run.Redemption.InterceptCA) || got.SSHKnownHosts != run.Redemption.SSHKnownHosts {
		t.Fatalf("the start frame carried %+v", got)
	}
	frame, _ := json.Marshal(payload)
	if leaked := run.Leaked(string(frame)); len(leaked) > 0 {
		t.Fatalf("a bound credential travelled to the device: %q", leaked)
	}
}
