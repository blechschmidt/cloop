package kubernetes

// egresstrust.go projects a run's egress trust (Spec.EgressTrust, Task 20541)
// into its Pod: the proxy session's interception CA, the SSH relay's
// known_hosts line and the ssh_config that uses it travel in the run's lease
// Secret, as the hub's CA does (cabundle.go), and are projected read-only at
// executor.SandboxEgressDir in the harness container, with the variables
// naming them set as plain values — paths, not credentials.
//
// Public material in a Secret rather than a ConfigMap for the hub CA's reason:
// the Secret already exists per run and is deleted with the Pod, where a
// ConfigMap would be one more object this driver needs authority over.

import (
	"fmt"
	"strings"

	"github.com/blechschmidt/cloop/pkg/executor"
)

const (
	// egressTrustVolume projects the trust's keys.
	egressTrustVolume = "egress-trust"
	// egressTrustKeyPrefix prefixes each file's key in the lease Secret.
	egressTrustKeyPrefix = "egress-"
)

// egressTrustFiles returns the files a Pod's trust directory holds.
func egressTrustFiles(trust *executor.EgressTrust, gitCA *executor.GitCA) ([]executor.EgressTrustFile, error) {
	if trust.Empty() {
		return nil, nil
	}
	if err := trust.Validate(); err != nil {
		return nil, err
	}
	return trust.Files(executor.SandboxEgressDir, gitCA, executor.DefaultEgressConnect)
}

// addEgressTrustData puts the trust's files into a lease Secret's data, under
// keys of their own.
func addEgressTrustData(data map[string][]byte, files []executor.EgressTrustFile) (map[string][]byte, error) {
	if len(files) == 0 {
		return data, nil
	}
	if data == nil {
		data = map[string][]byte{}
	}
	for _, f := range files {
		key := egressTrustKeyPrefix + f.Name
		if _, clash := data[key]; clash {
			return nil, fmt.Errorf("%w: lease Secret key %q would carry two values", executor.ErrInvalidSpec, key)
		}
		data[key] = append([]byte(nil), f.Data...)
	}
	return data, nil
}

// egressTrustVolumeFor projects the trust's keys as files at their names.
func egressTrustVolumeFor(leaseSecret string, files []executor.EgressTrustFile) volume {
	items := make([]keyToPath, 0, len(files))
	for _, f := range files {
		items = append(items, keyToPath{Key: egressTrustKeyPrefix + f.Name, Path: f.Name})
	}
	return volume{
		Name: egressTrustVolume,
		Secret: &secretSource{
			SecretName:  leaseSecret,
			Items:       items,
			DefaultMode: &gitCAFileMode,
			Optional:    boolPtr(false),
		},
	}
}

func egressTrustMount() volumeMount {
	return volumeMount{Name: egressTrustVolume, MountPath: executor.SandboxEgressDir, ReadOnly: true}
}

// egressTrustEnv is the harness's plain variables for the trust, and the
// names whose Spec values they supersede — dropped from what the lease Secret
// carries, so the container is not given one name twice.
func egressTrustEnv(trust *executor.EgressTrust, env []string) ([]envVar, map[string]bool) {
	vars := trust.Vars(executor.SandboxEgressDir)
	if len(vars) == 0 {
		return nil, nil
	}
	// A NODE_EXTRA_CA_CERTS the Spec named, kept for the workload's cloop to
	// join to Node's bundle (executor.EgressNodeBaseEnvKey).
	if base := executor.NodeCABase(env, executor.SandboxEgressDir); base != "" {
		vars = append(vars, [2]string{executor.EgressNodeBaseEnvKey, base})
	}
	out := make([]envVar, 0, len(vars))
	names := make(map[string]bool, len(vars))
	for _, kv := range vars {
		out = append(out, envVar{Name: kv[0], Value: kv[1]})
		names[kv[0]] = true
	}
	return out, names
}

// withoutEnvNames returns env (K=V strings) without the variables named.
func withoutEnvNames(env []string, names map[string]bool) []string {
	if len(names) == 0 {
		return env
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if !names[name] {
			out = append(out, kv)
		}
	}
	return out
}
