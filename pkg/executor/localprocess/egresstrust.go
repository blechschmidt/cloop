package localprocess

// egresstrust.go places a run's egress trust (Spec.EgressTrust, Task 20541)
// for a host process: the proxy session's interception CA, the SSH relay's
// known_hosts line and the ssh_config that uses it, in a private directory of
// the run's own, with the variables naming them in the workload's environment.
// Under the host sandbox (Landlock) the directory is granted read-only.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/blechschmidt/cloop/pkg/executor"
)

// egressConnectCommand is the ProxyCommand a host process's ssh runs: this
// process's own cloop binary when it is one — the hub's, or a device agent's —
// which a host workload can run because it runs the same binaries the host
// does; PATH's cloop otherwise.
func egressConnectCommand() string {
	exe, err := os.Executable()
	if err != nil || !strings.HasPrefix(filepath.Base(exe), "cloop") ||
		strings.ContainsAny(exe, "'\"\\$`\n\r\t %;|&<>()") {
		return executor.DefaultEgressConnect
	}
	return exe + " egress connect"
}

// withEgressTrust writes spec's egress trust into a fresh 0700 directory and
// returns env with the variables naming its files set, and the directory,
// which is the caller's to remove. With no trust it returns env and "".
//
// A directory of the run's own, as for the hub's CA (gitca.go): a path another
// local user could create first is one whose contents they choose, and these
// decide which server the workload's ssh and TLS accept for a bound host.
func withEgressTrust(spec executor.Spec, env []string) ([]string, string, error) {
	if spec.EgressTrust.Empty() {
		return env, "", nil
	}
	if err := spec.EgressTrust.Validate(); err != nil {
		return nil, "", err
	}
	dir, err := os.MkdirTemp("", "cloop-egress-")
	if err != nil {
		return nil, "", fmt.Errorf("localprocess: create a directory for the egress proxy's trust: %w", err)
	}
	files, err := spec.EgressTrust.Files(dir, spec.GitCA, egressConnectCommand())
	if err != nil {
		removeEgressTrust(dir)
		return nil, "", fmt.Errorf("localprocess: %w", err)
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f.Name), f.Data, 0o600); err != nil {
			removeEgressTrust(dir)
			return nil, "", fmt.Errorf("localprocess: write %s: %w", f.Name, err)
		}
	}
	if env == nil {
		env = os.Environ()
	}
	out, err := spec.EgressTrust.Apply(append([]string(nil), env...), dir)
	if err != nil {
		removeEgressTrust(dir)
		return nil, "", err
	}
	return out, dir, nil
}

// removeEgressTrust removes a directory withEgressTrust made. Its files are
// public, so this is tidiness, not a wipe.
func removeEgressTrust(dir string) {
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
}
