package executor_test

// Tests for the egress trust a workload is given (Task 20541): what a driver
// may write, what it writes, and the bundle the workload makes of it.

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

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hubca"
)

const knownHostsLine = "@cert-authority api.example.com,[git.example.com]:2222 ssh-ed25519 " +
	"AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl cloop-egress-relay:egs_x"

// interceptTrust is a trust carrying a real interception CA for two hosts and
// the SSH relay's line.
func interceptTrust(t *testing.T) *executor.EgressTrust {
	t.Helper()
	ca, err := hubca.NewInterceptCA([]string{"api.example.com", "*.files.example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &executor.EgressTrust{
		CA:            ca.CertPEM(),
		HTTPSHosts:    []string{"*.files.example.com:443", "api.example.com:8443"},
		SSHKnownHosts: knownHostsLine,
		SSHHosts:      []string{"api.example.com", "[git.example.com]:2222"},
	}
}

// dnsOnlyCA is a CA whose critical name constraints permit name and say
// nothing of addresses — so every address would be vouched for.
func dnsOnlyCA(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: "dns only"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{name}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// plainCA is a CA certificate with no name constraints, or a leaf.
func plainCA(t *testing.T, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "unconstrained"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestEgressTrustValidatesWhatADriverWrites(t *testing.T) {
	good := interceptTrust(t)
	if err := good.Validate(); err != nil {
		t.Fatalf("a hub-minted trust: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("not really a key")})
	cases := map[string]func(*executor.EgressTrust){
		"an unconstrained CA":   func(tr *executor.EgressTrust) { tr.CA = plainCA(t, true) },
		"a certificate, no CA":  func(tr *executor.EgressTrust) { tr.CA = plainCA(t, false) },
		"a private key":         func(tr *executor.EgressTrust) { tr.CA = keyPEM },
		"a key behind the CA":   func(tr *executor.EgressTrust) { tr.CA = append(append([]byte(nil), tr.CA...), keyPEM...) },
		"not PEM":               func(tr *executor.EgressTrust) { tr.CA = []byte("hello") },
		"a CA for no host":      func(tr *executor.EgressTrust) { tr.HTTPSHosts = nil },
		"hosts with no CA":      func(tr *executor.EgressTrust) { tr.CA = nil },
		"a host with a quote":   func(tr *executor.EgressTrust) { tr.HTTPSHosts = []string{"a'b.example.com:443"} },
		"a host with no port":   func(tr *executor.EgressTrust) { tr.HTTPSHosts = []string{"api.example.com"} },
		"a repeated host":       func(tr *executor.EgressTrust) { tr.HTTPSHosts = []string{"a.example.com:443", "a.example.com:443"} },
		"two known_hosts lines": func(tr *executor.EgressTrust) { tr.SSHKnownHosts += "\n" + knownHostsLine },
		"a plain known_hosts entry": func(tr *executor.EgressTrust) {
			tr.SSHKnownHosts = strings.TrimPrefix(tr.SSHKnownHosts, "@cert-authority ")
		},
		"hosts the line does not name": func(tr *executor.EgressTrust) { tr.SSHHosts = []string{"api.example.com"} },
		"a negated pattern": func(tr *executor.EgressTrust) {
			tr.SSHHosts = []string{"!api.example.com", "[git.example.com]:2222"}
			tr.SSHKnownHosts = strings.Replace(tr.SSHKnownHosts, "api.example.com,", "!api.example.com,", 1)
		},
		"a line with no hosts": func(tr *executor.EgressTrust) { tr.SSHHosts = nil },
		"an unknown key type": func(tr *executor.EgressTrust) {
			tr.SSHKnownHosts = strings.Replace(tr.SSHKnownHosts, "ssh-ed25519", "ssh-dss", 1)
		},
		"nothing at all": func(tr *executor.EgressTrust) { *tr = executor.EgressTrust{} },
		"a CA for more than it is sent for": func(tr *executor.EgressTrust) {
			tr.HTTPSHosts = []string{"api.example.com:8443"}
		},
		"a CA for a whole domain": func(tr *executor.EgressTrust) {
			ca, err := hubca.NewInterceptCA([]string{"example.com"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			tr.CA, tr.HTTPSHosts = ca.CertPEM(), []string{"api.example.com:443"}
		},
		"a CA constraining names alone": func(tr *executor.EgressTrust) {
			tr.CA, tr.HTTPSHosts = dnsOnlyCA(t, "api.example.com"), []string{"api.example.com:443"}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			tr := good.Clone()
			mutate(tr)
			if err := tr.Validate(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	// A Spec carries it only beside the session it belongs to.
	spec := executor.Spec{Argv: []string{"true"}, EgressTrust: good}
	if err := spec.Validate(); err == nil || !strings.Contains(err.Error(), "egress_proxy") {
		t.Fatalf("a trust without a session: %v", err)
	}
	spec.EgressProxy = &executor.EgressProxyRoute{Host: "10.0.0.1", Port: 8899}
	if err := spec.Validate(); err != nil {
		t.Fatalf("a trust beside its session: %v", err)
	}
}

func TestEgressTrustFilesAndEnvironment(t *testing.T) {
	tr := interceptTrust(t)
	hubCA := &executor.GitCA{URLs: []string{"https://hub.example.com:8443/"}, PEM: plainCA(t, true), Node: true}
	files, err := tr.Files("/etc/cloop/egress", hubCA, "")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Name] = string(f.Data)
	}
	if got["ca.crt"] != string(tr.CA) {
		t.Error("ca.crt is not the interception CA")
	}
	if node := got["node-ca.crt"]; !strings.Contains(node, string(tr.CA)) || !strings.Contains(node, string(hubCA.PEM)) {
		t.Error("Node's bundle does not carry both the interception CA and the hub's")
	}
	if got["known_hosts"] != knownHostsLine+"\n" {
		t.Errorf("known_hosts = %q", got["known_hosts"])
	}
	cfg := got["ssh_config"]
	for _, want := range []string{
		"Host api.example.com git.example.com\n",
		"    ProxyCommand cloop egress connect %r@%h:%p\n",
		"    HostName %h\n",
		"    UserKnownHostsFile /etc/cloop/egress/known_hosts\n",
		"    StrictHostKeyChecking yes\n",
		"    PubkeyAuthentication no\n",
		"Include ~/.ssh/config\n",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("ssh_config lacks %q:\n%s", want, cfg)
		}
	}
	// Without the hub's CA for Node, Node's bundle is the interception CA.
	files, _ = tr.Files("/etc/cloop/egress", &executor.GitCA{URLs: hubCA.URLs, PEM: hubCA.PEM}, "/opt/cloop egress connect")
	for _, f := range files {
		if f.Name == "node-ca.crt" && string(f.Data) != string(tr.CA) {
			t.Error("Node's bundle carries the hub's CA when Node was not asked to trust it")
		}
		if f.Name == "ssh_config" && !strings.Contains(string(f.Data), "ProxyCommand /opt/cloop egress connect") {
			t.Error("the ProxyCommand is not the one given")
		}
	}

	env, err := tr.Apply([]string{"PATH=/usr/bin", "NODE_EXTRA_CA_CERTS=/old", "GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=url.https://proxy/.insteadOf", "GIT_CONFIG_VALUE_0=https://github.com/",
		"GIT_SSH_COMMAND=ssh -i /somewhere"}, "/etc/cloop/egress")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"CLOOP_EGRESS_CA_FILE":    "/etc/cloop/egress/ca.crt",
		"NODE_EXTRA_CA_CERTS":     "/etc/cloop/egress/node-ca.crt",
		"CLOOP_EGRESS_SSH_CONFIG": "/etc/cloop/egress/ssh_config",
		"GIT_SSH_COMMAND":         "ssh -F '/etc/cloop/egress/ssh_config'",
		"GIT_CONFIG_COUNT":        "3",
		"GIT_CONFIG_KEY_0":        "url.https://proxy/.insteadOf",
		"GIT_CONFIG_KEY_1":        "http.https://*.files.example.com/.sslCAInfo",
		"GIT_CONFIG_VALUE_1":      "/etc/cloop/egress/ca.crt",
		"GIT_CONFIG_KEY_2":        "http.https://api.example.com:8443/.sslCAInfo",
		"PATH":                    "/usr/bin",
	}
	have := map[string][]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		have[k] = append(have[k], v)
	}
	for k, v := range want {
		if len(have[k]) != 1 || have[k][0] != v {
			t.Errorf("%s = %q, want %q alone", k, have[k], v)
		}
	}
	if _, err := tr.Apply(nil, "relative/dir"); err == nil {
		t.Error("a relative directory was accepted")
	}
	if _, err := tr.Apply(nil, "/tmp/with space"); err == nil {
		t.Error("a directory ssh_config cannot name was accepted")
	}
	var none *executor.EgressTrust
	if out, err := none.Apply([]string{"A=1"}, "/x"); err != nil || len(out) != 1 {
		t.Errorf("no trust changed the environment: %v %v", out, err)
	}
}

func TestPrepareEgressTrustComposesTheSandboxesOwnStore(t *testing.T) {
	dir := t.TempDir()
	tr := interceptTrust(t)
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, tr.CA, 0o644); err != nil {
		t.Fatal(err)
	}
	systemRoot := plainCA(t, true)
	store := filepath.Join(dir, "system.pem")
	if err := os.WriteFile(store, systemRoot, 0o644); err != nil {
		t.Fatal(err)
	}
	corporate := plainCA(t, true)
	own := filepath.Join(dir, "corporate.pem")
	if err := os.WriteFile(own, corporate, 0o644); err != nil {
		t.Fatal(err)
	}

	newEnv := func(vars map[string]string) (executor.EgressTrustEnv, map[string]string) {
		return executor.EgressTrustEnv{
			Getenv:  func(k string) string { return vars[k] },
			Setenv:  func(k, v string) error { vars[k] = v; return nil },
			TempDir: dir,
			Stores:  []string{filepath.Join(dir, "missing.pem"), store},
		}, vars
	}

	env, vars := newEnv(map[string]string{executor.EgressCAFileEnvKey: caFile, "REQUESTS_CA_BUNDLE": own})
	made, err := executor.PrepareEgressTrust(env)
	if err != nil || made == "" {
		t.Fatalf("prepare: %q %v", made, err)
	}
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(b)
	}
	for _, k := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "PIP_CERT", "AWS_CA_BUNDLE"} {
		b := read(vars[k])
		if !strings.Contains(b, string(systemRoot)) || !strings.Contains(b, string(tr.CA)) {
			t.Errorf("%s's bundle does not hold the system's roots and the interception CA", k)
		}
	}
	if b := read(vars["REQUESTS_CA_BUNDLE"]); !strings.Contains(b, string(corporate)) || !strings.Contains(b, string(tr.CA)) ||
		strings.Contains(b, string(systemRoot)) {
		t.Error("the workload's own bundle was not kept and joined by the CA")
	}
	if vars[executor.EgressTrustBundleEnvKey] == "" {
		t.Fatal("no marker for the cloop processes beneath")
	}
	// A NODE_EXTRA_CA_CERTS the run's environment named before the driver
	// pointed it at Node's bundle is joined to it.
	nodeFile := filepath.Join(dir, "node-ca.crt")
	if err := os.WriteFile(nodeFile, tr.CA, 0o644); err != nil {
		t.Fatal(err)
	}
	nenv, nvars := newEnv(map[string]string{executor.EgressCAFileEnvKey: caFile, "NODE_EXTRA_CA_CERTS": nodeFile,
		executor.EgressNodeBaseEnvKey: own})
	if _, err := executor.PrepareEgressTrust(nenv); err != nil {
		t.Fatal(err)
	}
	if b := read(nvars["NODE_EXTRA_CA_CERTS"]); !strings.Contains(b, string(corporate)) || !strings.Contains(b, string(tr.CA)) {
		t.Error("Node's bundle was not joined to the CA file the run had named")
	}
	envList, err := tr.Apply([]string{"NODE_EXTRA_CA_CERTS=" + own}, "/etc/cloop/egress")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(envList, "\n"), executor.EgressNodeBaseEnvKey+"="+own) {
		t.Errorf("the run's own NODE_EXTRA_CA_CERTS was not kept: %v", envList)
	}

	// A cloop beneath the first makes none.
	if again, err := executor.PrepareEgressTrust(env); err != nil || again != "" {
		t.Errorf("a nested process made another bundle: %q %v", again, err)
	}

	// No CA named: nothing.
	env, vars = newEnv(map[string]string{})
	if made, err := executor.PrepareEgressTrust(env); err != nil || made != "" || len(vars) != 0 {
		t.Errorf("nothing named, yet %q %v %v", made, err, vars)
	}
	// No store to add it to: the variables are left alone and the reason said.
	env, vars = newEnv(map[string]string{executor.EgressCAFileEnvKey: caFile})
	env.Stores = []string{filepath.Join(dir, "missing.pem")}
	if made, err := executor.PrepareEgressTrust(env); err == nil || made != "" || vars["SSL_CERT_FILE"] != "" {
		t.Errorf("no store, yet %q %v %v", made, err, vars)
	}
	// A CA file holding a key is refused.
	keyed := filepath.Join(dir, "keyed.crt")
	_ = os.WriteFile(keyed, append(append([]byte(nil), tr.CA...),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})...), 0o644)
	env, vars = newEnv(map[string]string{executor.EgressCAFileEnvKey: keyed})
	if _, err := executor.PrepareEgressTrust(env); err == nil || vars["SSL_CERT_FILE"] != "" {
		t.Errorf("a CA file with a key: %v %v", err, vars)
	}
}
