package container

// egresstrust.go binds a run's egress trust (Spec.EgressTrust, Task 20541)
// into its sandbox: the proxy session's interception CA, the SSH relay's
// known_hosts line and the ssh_config that uses it, read-only at
// executor.SandboxEgressDir, with the variables naming them in the container's
// environment. The same for every runtime this driver starts — runc, gVisor's
// runsc, a Kata VM — because a bind mount and an environment are what each of
// them gives the workload.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/blechschmidt/cloop/pkg/executor"
)

// egressTrustDirPrefix names the staging directories.
const egressTrustDirPrefix = "cloop-egress-"

// stageEgressTrust writes spec's egress trust into a fresh directory of its
// own, to be bound read-only at executor.SandboxEgressDir, and returns spec
// with the variables naming the files set. With no trust it returns spec
// untouched and no mount.
//
// Like the hub's CA (gitca.go) the files are world-readable (0644 in a 0755
// directory): they are certificates and a config file, and the sandbox's uid
// is not the hub's. Read-only inside the container all the same: a workload
// that could rewrite them could point its ssh or its trust at another server
// for a bound host.
func (e *Executor) stageEgressTrust(spec executor.Spec) (executor.Spec, *mount, string, error) {
	if spec.EgressTrust.Empty() {
		return spec, nil, "", nil
	}
	if err := spec.EgressTrust.Validate(); err != nil {
		return spec, nil, "", fmt.Errorf("container: %w", err)
	}
	files, err := spec.EgressTrust.Files(executor.SandboxEgressDir, spec.GitCA, executor.DefaultEgressConnect)
	if err != nil {
		return spec, nil, "", fmt.Errorf("container: %w", err)
	}
	base := strings.TrimSpace(e.opts.StageDir)
	if base == "" {
		base = secretStageBase()
	}
	dir, err := os.MkdirTemp(base, egressTrustDirPrefix)
	if err != nil {
		return spec, nil, "", fmt.Errorf("container: create a directory for the egress proxy's trust: %w", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		removeEgressTrust(dir)
		return spec, nil, "", fmt.Errorf("container: open the egress trust directory to the sandbox: %w", err)
	}
	for _, f := range files {
		path := filepath.Join(dir, f.Name)
		if err := os.WriteFile(path, f.Data, 0o644); err != nil {
			removeEgressTrust(dir)
			return spec, nil, "", fmt.Errorf("container: write %s: %w", f.Name, err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			removeEgressTrust(dir)
			return spec, nil, "", fmt.Errorf("container: set %s's mode: %w", f.Name, err)
		}
	}
	// A copy of the environment: the Spec belongs to the caller, which
	// persists it.
	env, err := spec.EgressTrust.Apply(append([]string(nil), spec.Env...), executor.SandboxEgressDir)
	if err != nil {
		removeEgressTrust(dir)
		return spec, nil, "", err
	}
	spec.Env = env
	return spec, &mount{HostPath: dir, TargetPath: executor.SandboxEgressDir, ReadOnly: true}, dir, nil
}

// removeEgressTrust removes a directory stageEgressTrust made. Its files are
// public, so this is tidiness, not a wipe.
func removeEgressTrust(dir string) {
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
}
