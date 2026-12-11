package kubernetes

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/egressbroker/egresstest"
	"github.com/blechschmidt/cloop/pkg/executor"
)

// TestStart_PodGetsTheEgressTrustAndNoCredential (Task 20541): a Pod whose
// project binds proxy-only credentials gets the session's interception CA,
// Node's bundle, the relay's known_hosts and the ssh_config from its run's
// lease Secret, projected read-only at /etc/cloop/egress in the harness, with
// plain variables naming them — and none of the bound credentials' values is
// in the Pod object or the Secret, in any encoding.
func TestStart_PodGetsTheEgressTrustAndNoCredential(t *testing.T) {
	ex, api, _ := newTestExecutor(t, nil)
	run := egresstest.BoundRun(t, executor.EgressProxyRoute{Host: "10.96.0.20", Port: 8899})
	spec := run.Spec
	spec.WorkDir = "/srv/bound-app"
	spec.Labels = map[string]string{"project": egresstest.Project, "task_id": "7"}
	spec.GitCA = hubGitCA(t)
	spec.GitCA.Node = true

	handle, err := ex.Start(context.Background(), spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	secretName := leaseSecretName(handle.ID)
	api.mu.Lock()
	sec := api.secrets[secretName]
	api.mu.Unlock()
	if sec == nil {
		t.Fatalf("no lease Secret %s: %v", secretName, api.secretNames())
	}
	red := run.Redemption
	want := map[string]string{
		"egress-ca.crt":      string(red.InterceptCA),
		"egress-known_hosts": strings.TrimSuffix(red.SSHKnownHosts, "\n") + "\n",
	}
	for k, v := range want {
		if string(sec.Data[k]) != v {
			t.Errorf("Secret key %s = %q, want %q", k, sec.Data[k], v)
		}
	}
	if n := string(sec.Data["egress-node-ca.crt"]); !strings.Contains(n, string(red.InterceptCA)) ||
		!strings.Contains(n, string(spec.GitCA.PEM)) {
		t.Error("Node's bundle does not hold the interception CA and the hub's")
	}
	if cfg := string(sec.Data["egress-ssh_config"]); !strings.Contains(cfg, "UserKnownHostsFile /etc/cloop/egress/known_hosts") ||
		!strings.Contains(cfg, "ProxyCommand cloop egress connect %r@%h:%p") {
		t.Errorf("ssh_config = %q", cfg)
	}

	name := api.onlyPodName(t)
	api.mu.Lock()
	created := *api.pods[name]
	api.mu.Unlock()
	var vol *volume
	for i := range created.Spec.Volumes {
		if created.Spec.Volumes[i].Name == egressTrustVolume {
			vol = &created.Spec.Volumes[i]
		}
	}
	if vol == nil || vol.Secret == nil || vol.Secret.SecretName != secretName || len(vol.Secret.Items) != 4 {
		t.Fatalf("no projection of the trust from the lease Secret: %+v", vol)
	}
	harness := created.Spec.Containers[0]
	mounted := false
	for _, m := range harness.VolumeMounts {
		if m.Name == egressTrustVolume {
			mounted = m.MountPath == executor.SandboxEgressDir && m.ReadOnly
		}
	}
	if !mounted {
		t.Errorf("the harness does not mount the trust read-only at %s", executor.SandboxEgressDir)
	}
	plain := map[string][]string{}
	for _, e := range harness.Env {
		if e.ValueFrom == nil {
			plain[e.Name] = append(plain[e.Name], e.Value)
		}
	}
	for k, v := range map[string]string{
		"CLOOP_EGRESS_CA_FILE":    "/etc/cloop/egress/ca.crt",
		"NODE_EXTRA_CA_CERTS":     "/etc/cloop/egress/node-ca.crt",
		"CLOOP_EGRESS_SSH_CONFIG": "/etc/cloop/egress/ssh_config",
		"GIT_SSH_COMMAND":         "ssh -F '/etc/cloop/egress/ssh_config'",
	} {
		if len(plain[k]) != 1 || plain[k][0] != v {
			t.Errorf("%s = %q, want %q alone", k, plain[k], v)
		}
	}
	names := map[string]int{}
	for _, e := range harness.Env {
		names[e.Name]++
	}
	for n, c := range names {
		if c > 1 {
			t.Errorf("the harness is given %s %d times", n, c)
		}
	}
	trusted := false
	for k, vs := range plain {
		if strings.HasPrefix(k, "GIT_CONFIG_KEY_") && len(vs) == 1 && vs[0] == "http.https://api.example.com/.sslCAInfo" {
			trusted = true
		}
	}
	if !trusted {
		t.Error("git does not trust the CA for the bound https host")
	}
	// The session's credential is a reference into the Secret, never a
	// plain value of the Pod.
	if v := plain["HTTPS_PROXY"]; len(v) != 0 {
		t.Errorf("HTTPS_PROXY is a plain value of the Pod: %q", v)
	}

	podJSON, _ := json.Marshal(created)
	secretJSON, _ := json.Marshal(sec)
	var data []string
	for _, v := range sec.Data {
		data = append(data, string(v))
	}
	if leaked := run.Leaked(append([]string{string(podJSON), string(secretJSON)}, data...)...); len(leaked) > 0 {
		t.Fatalf("a bound credential reached the Pod or its Secret: %q", leaked)
	}
}
