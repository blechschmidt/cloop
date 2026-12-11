package localprocess

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/egressbroker/egresstest"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hostsandbox"
)

// egressProbe prints what a workload was given for the egress proxy: the
// variables naming its trust, and the files they name.
const egressProbe = `echo "ca=$CLOOP_EGRESS_CA_FILE"
echo "node=$NODE_EXTRA_CA_CERTS"
echo "sshcfg=$CLOOP_EGRESS_SSH_CONFIG"
echo "gitssh=$GIT_SSH_COMMAND"
i=0; while [ "$i" -lt "${GIT_CONFIG_COUNT:-0}" ]; do
eval k=\$GIT_CONFIG_KEY_$i; eval v=\$GIT_CONFIG_VALUE_$i; echo "pair $k=$v"; i=$((i+1)); done
echo "---files"
cat "$CLOOP_EGRESS_CA_FILE" "$NODE_EXTRA_CA_CERTS" "$CLOOP_EGRESS_SSH_CONFIG"
cat "$(dirname "$CLOOP_EGRESS_SSH_CONFIG")/known_hosts"
echo "---env"
env
echo "---write"
echo x > "$CLOOP_EGRESS_SSH_CONFIG" 2>/dev/null && echo "trust-writable" || echo "trust-read-only"`

// TestHostProcessGetsTheEgressTrustAndNoCredential (Task 20541): a run on
// the host whose project binds proxy-only credentials finds the session's
// interception CA, Node's bundle, the relay's known_hosts and the ssh_config
// in a private directory of its own — under the host sandbox too, read-only
// there — named by its environment, and none of the bound credentials'
// values anywhere it can look. The directory is gone once the run ends.
func TestHostProcessGetsTheEgressTrustAndNoCredential(t *testing.T) {
	for _, sandboxed := range []bool{false, true} {
		name := "host"
		if sandboxed {
			name = "host sandbox"
		}
		t.Run(name, func(t *testing.T) {
			if sandboxed {
				if err := hostsandbox.Available(); err != nil {
					t.Skipf("no host sandbox here: %v", err)
				}
			}
			run := egresstest.BoundRun(t, executor.EgressProxyRoute{Host: "127.0.0.1", Port: 8899})
			spec := run.Spec
			spec.WorkDir = t.TempDir()
			spec.Argv = []string{"/bin/sh", "-c", egressProbe}
			spec.Env = append(append([]string(nil), spec.Env...), "PATH="+os.Getenv("PATH"))
			if sandboxed {
				spec.HostSandbox = &executor.HostSandbox{Person: "alice@example.com"}
			}
			out, st := runToEnd(t, spec)
			if st.ExitCode != 0 {
				t.Fatalf("the workload exited %d:\n%s", st.ExitCode, out)
			}
			ca := regexp.MustCompile(`(?m)^ca=(/\S+)/ca\.crt$`).FindStringSubmatch(out)
			if ca == nil {
				t.Fatalf("no CA file named:\n%s", out)
			}
			dir := ca[1]
			red := run.Redemption
			for _, want := range []string{
				"node=" + dir + "/node-ca.crt",
				"sshcfg=" + dir + "/ssh_config",
				"gitssh=ssh -F '" + dir + "/ssh_config'",
				"pair http.https://api.example.com/.sslCAInfo=" + dir + "/ca.crt",
				"UserKnownHostsFile " + dir + "/known_hosts",
				"Host git.example.com",
				strings.TrimSpace(string(red.InterceptCA)),
				strings.TrimSpace(red.SSHKnownHosts),
			} {
				if !strings.Contains(out, want) {
					t.Errorf("the workload was not given %q:\n%s", want, out)
				}
			}
			if !strings.Contains(out, "ProxyCommand ") || !strings.Contains(out, " egress connect %r@%h:%p") {
				t.Errorf("no ProxyCommand to the relay:\n%s", out)
			}
			if sandboxed && !strings.Contains(out, "trust-read-only") {
				t.Errorf("the sandboxed workload could rewrite its trust:\n%s", out)
			}
			if leaked := run.Leaked(out); len(leaked) > 0 {
				t.Fatalf("a bound credential reached the host workload: %q", leaked)
			}
			if _, err := os.Stat(filepath.Clean(dir)); !os.IsNotExist(err) {
				t.Errorf("the trust directory %s outlived the workload (stat: %v)", dir, err)
			}
		})
	}
}
