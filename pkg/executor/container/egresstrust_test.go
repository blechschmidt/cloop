package container

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/egressbroker/egresstest"
	"github.com/blechschmidt/cloop/pkg/executor"
)

// TestContainerGetsTheEgressTrustAndNoCredential (Task 20541): a run whose
// project binds proxy-only credentials gets, bound read-only at
// /etc/cloop/egress, the session's interception CA, Node's bundle with the
// hub's CA beside it, the SSH relay's known_hosts and the ssh_config using it —
// with the variables naming them — and none of the bound credentials' values,
// in the container's environment, its arguments or any file it is given. The
// same for every runtime: runc, runsc and kata get a bind mount and an
// environment alike.
func TestContainerGetsTheEgressTrustAndNoCredential(t *testing.T) {
	for _, runtime := range []string{"", "runsc", "kata-runtime"} {
		t.Run("runtime "+runtime, func(t *testing.T) {
			run := egresstest.BoundRun(t, executor.EgressProxyRoute{Host: executor.EgressGatewayHost, Port: 8899,
				Gateway: true})
			e := fakeExecutor(t, Options{StageDir: t.TempDir(), OCIRuntime: runtime, Network: "bridge"})
			spec := run.Spec
			spec.WorkDir = t.TempDir()
			// The workload runs as the project directory's owner, never root.
			if os.Geteuid() == 0 {
				if err := os.Chown(spec.WorkDir, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			}
			spec.GitCA = &executor.GitCA{URLs: []string{"https://hub.example.com:8443/"}, PEM: selfSignedCA(t), Node: true}
			before := append([]string(nil), spec.Env...)

			spec, caMount, caDir, err := e.stageGitCA(spec)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { removeGitCA(caDir) })
			spec, m, dir, err := e.stageEgressTrust(spec)
			if err != nil {
				t.Fatalf("stage: %v", err)
			}
			if m == nil || m.TargetPath != executor.SandboxEgressDir || !m.ReadOnly || m.HostPath != dir {
				t.Fatalf("mount %+v", m)
			}
			if strings.Join(run.Spec.Env, "\n") != strings.Join(before, "\n") {
				t.Error("the caller's environment was rewritten")
			}

			red := run.Redemption
			files := map[string]string{}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, ent := range entries {
				p := filepath.Join(dir, ent.Name())
				fi, _ := os.Stat(p)
				if fi.Mode().Perm() != 0o644 {
					t.Errorf("%s has mode %v", ent.Name(), fi.Mode().Perm())
				}
				b, _ := os.ReadFile(p)
				files[ent.Name()] = string(b)
			}
			if files["ca.crt"] != string(red.InterceptCA) {
				t.Error("ca.crt is not the session's interception CA")
			}
			if n := files["node-ca.crt"]; !strings.Contains(n, string(red.InterceptCA)) || !strings.Contains(n, string(spec.GitCA.PEM)) {
				t.Error("Node's bundle does not hold the interception CA and the hub's")
			}
			if files["known_hosts"] != red.SSHKnownHosts+"\n" && files["known_hosts"] != red.SSHKnownHosts {
				t.Errorf("known_hosts = %q", files["known_hosts"])
			}
			cfg := files["ssh_config"]
			for _, want := range []string{"Host git.example.com\n", "ProxyCommand cloop egress connect %r@%h:%p",
				"UserKnownHostsFile /etc/cloop/egress/known_hosts"} {
				if !strings.Contains(cfg, want) {
					t.Errorf("ssh_config lacks %q:\n%s", want, cfg)
				}
			}

			env := map[string][]string{}
			for _, kv := range spec.Env {
				k, v, _ := strings.Cut(kv, "=")
				env[k] = append(env[k], v)
			}
			for k, v := range map[string]string{
				"CLOOP_EGRESS_CA_FILE":    "/etc/cloop/egress/ca.crt",
				"NODE_EXTRA_CA_CERTS":     "/etc/cloop/egress/node-ca.crt",
				"CLOOP_EGRESS_SSH_CONFIG": "/etc/cloop/egress/ssh_config",
				"GIT_SSH_COMMAND":         "ssh -F '/etc/cloop/egress/ssh_config'",
			} {
				if len(env[k]) != 1 || env[k][0] != v {
					t.Errorf("%s = %q, want %q alone", k, env[k], v)
				}
			}
			if !strings.Contains(strings.Join(spec.Env, "\n"), "http.https://api.example.com/.sslCAInfo") {
				t.Error("git does not trust the CA for the bound https host")
			}
			if len(env["HTTPS_PROXY"]) != 1 || !strings.Contains(env["HTTPS_PROXY"][0], red.Token) {
				t.Error("the session's credential is not in the proxy variables")
			}

			// The container's command line, as the engine is given it.
			mounts := []mount{*m}
			if caMount != nil {
				mounts = append(mounts, *caMount)
			}
			req, err := e.buildRequestFor(spec, spec.WorkDir, spec.WorkDir, mounts)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			cmd, err := buildRunArgs(req)
			if err != nil {
				t.Fatalf("args: %v", err)
			}
			args := strings.Join(cmd.Args, " ")
			if !strings.Contains(args, dir+":"+executor.SandboxEgressDir+":ro") &&
				!strings.Contains(args, "source="+dir+",target="+executor.SandboxEgressDir+",readonly") &&
				!(strings.Contains(args, dir) && strings.Contains(args, executor.SandboxEgressDir)) {
				t.Errorf("the trust is not bound read-only at %s: %s", executor.SandboxEgressDir, args)
			}
			if runtime != "" && !strings.Contains(args, "--runtime="+runtime) && !strings.Contains(args, "--runtime "+runtime) {
				t.Errorf("runtime %s not asked for: %s", runtime, args)
			}

			texts := []string{args, strings.Join(cmd.Env, "\n"), strings.Join(spec.Env, "\n")}
			for _, f := range files {
				texts = append(texts, f)
			}
			if leaked := run.Leaked(texts...); len(leaked) > 0 {
				t.Fatalf("a bound credential reached the container: %q", leaked)
			}

			removeEgressTrust(dir)
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("the trust directory outlived its removal: %v", err)
			}
		})
	}
}

// TestContainerRefusesAnUnconstrainedEgressCA: a CA without name constraints
// would let a sandbox trust it for every host; the driver writes nothing.
func TestContainerRefusesAnUnconstrainedEgressCA(t *testing.T) {
	e := fakeExecutor(t, Options{StageDir: t.TempDir()})
	spec := executor.Spec{Argv: []string{"true"},
		EgressProxy: &executor.EgressProxyRoute{Host: "10.0.0.1", Port: 8899},
		EgressTrust: &executor.EgressTrust{CA: selfSignedCA(t), HTTPSHosts: []string{"api.example.com:443"}}}
	if _, m, dir, err := e.stageEgressTrust(spec); err == nil || m != nil || dir != "" {
		t.Fatalf("staged an unconstrained CA: %v %+v %q", err, m, dir)
	}
}

func selfSignedCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "hub CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
