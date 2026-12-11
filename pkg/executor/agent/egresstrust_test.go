package agent

// A device's half of the egress proxy's trust (Task 20541): the start frame a
// device receives for a run whose project binds proxy-only credentials decodes
// with the trust intact, and the driver the agent starts a host workload with
// places it — the frame built and decoded by pkg/executor/remote, so this is
// exactly what a device is fed.

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/egressbroker/egresstest"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/localprocess"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
)

func TestADeviceRunGetsTheEgressTrustAndNoCredential(t *testing.T) {
	run := egresstest.BoundRun(t, executor.EgressProxyRoute{Host: "203.0.113.5", Port: 8899})
	spec := run.Spec
	spec.WorkDir = t.TempDir()
	spec.Argv = []string{"/bin/sh", "-c", `cat "$CLOOP_EGRESS_CA_FILE" "$(dirname "$CLOOP_EGRESS_SSH_CONFIG")/known_hosts"
echo "gitssh=$GIT_SSH_COMMAND"; env`}
	spec.Env = append(append([]string(nil), spec.Env...), "PATH="+os.Getenv("PATH"))

	frame, err := remote.NewFrame(remote.TypeStart, "f1", "", remote.StartPayload{Spec: spec, HandleID: "h-egress"})
	if err != nil {
		t.Fatalf("NewFrame: %v", err)
	}
	start, err := remote.DecodeStart(frame)
	if err != nil {
		t.Fatalf("the device refuses the start frame: %v", err)
	}
	got := start.Spec.EgressTrust
	if got == nil || string(got.CA) != string(run.Redemption.InterceptCA) || len(got.SSHHosts) != 1 {
		t.Fatalf("the frame decoded to %+v", got)
	}
	res, err := executor.Run(context.Background(), localprocess.New("agent-host"), start.Spec)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	out := string(res.Output)
	if res.Status.ExitCode != 0 || !strings.Contains(out, strings.TrimSpace(string(run.Redemption.InterceptCA))) ||
		!strings.Contains(out, strings.TrimSpace(run.Redemption.SSHKnownHosts)) || !strings.Contains(out, "gitssh=ssh -F ") {
		t.Fatalf("the device workload was not given its trust (exit %d):\n%s", res.Status.ExitCode, out)
	}
	if leaked := run.Leaked(out); len(leaked) > 0 {
		t.Fatalf("a bound credential reached the device workload: %q", leaked)
	}
}
