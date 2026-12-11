// Package egresstest builds, for tests of the drivers that place it, the spec
// a hub dispatches for a run whose project binds proxy-only credentials (Task
// 20541): a real secret broker holding an https credential and an SSH key,
// both bound to the run's project, and a real egress proxy session redeemed for
// them. A driver's test hands the spec to the driver and checks that none of
// the credentials' values reach the sandbox — not its environment, not a file
// it is given, not a Pod or a Secret.
package egresstest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"sort"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/blechschmidt/cloop/pkg/egressbroker"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretbroker/secretbrokertest"
)

// Project is the project the credentials are bound to.
const Project = "/srv/bound-app"

// Run is what BoundRun built.
type Run struct {
	// Spec is the workload's spec as the hub dispatches it: the session's
	// proxy variables in Env, declared sensitive, the route, and the trust.
	Spec executor.Spec
	// Redemption is the session the spec was given.
	Redemption *egressbroker.Redemption
	// Secrets are values of the bound credentials that must reach no
	// sandbox: the https credential's token and the SSH key's material.
	Secrets []string
}

// BoundRun mints an https bearer credential and an SSH key, binds them to
// Project — https://api.example.com and ssh://git.example.com — and redeems a
// session for the bindings, as a hub dispatching a run of the project does.
// route is where the spec says the proxy is.
func BoundRun(t testing.TB, route executor.EgressProxyRoute) Run {
	t.Helper()
	ctx := context.Background()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cipher, err := secretbroker.NewCipherWithKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := secretbroker.New(secretbrokertest.NewStore(), secretbroker.WithCipher(cipher))
	if err != nil {
		t.Fatal(err)
	}

	token := "egress-bound-token-" + randomHex(t, 16)
	mint(t, sb, "api-token", map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": token}})

	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(clientKey, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(block))
	knownHosts := "git.example.com " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))
	mint(t, sb, "deploy-key", map[string]any{"scheme": "ssh_private_key", "ssh_private_key": map[string]any{
		"username": "git", "private_key": keyPEM, "known_hosts": knownHosts}})

	allow := secretbroker.ProjectAuthorityFunc(func(string, secretbroker.Secret) error { return nil })
	reach := secretbroker.ProjectReach{ProjectID: Project, Unfiltered: true}
	https := secretbroker.Destination{Scheme: secretbroker.ProtocolHTTPS, Host: "api.example.com", Port: 443}
	sshDest := secretbroker.Destination{Scheme: secretbroker.ProtocolSSH, Host: "git.example.com", Port: 22}
	for name, d := range map[string]secretbroker.Destination{"api-token": https, "deploy-key": sshDest} {
		if _, err := sb.Bind(ctx, secretbroker.BindRequest{SecretRef: name, ProjectID: Project,
			Destinations: []secretbroker.Destination{d}, Actor: "test", Viewer: secretbroker.PrivilegedViewer("test"),
			Authority: allow, Reach: reach}); err != nil {
			t.Fatalf("bind %s: %v", name, err)
		}
	}

	b, err := egressbroker.New(egressbroker.NewMemStore(), egressbroker.WithInjector(sb))
	if err != nil {
		t.Fatal(err)
	}
	// An executor the hub has no record of: its ID alone, as a hub without
	// records would know it.
	exec, err := secretbroker.LookupExecutor(nil, "exec-bound")
	if err != nil {
		t.Fatal(err)
	}
	red, err := b.Redeem(ctx, egressbroker.RedeemRequest{
		Requester: secretbroker.NewRequester(exec, secretbroker.RequestScope{ProjectID: Project}),
		RunID:     "run-bound", TaskID: "run-bound", Actor: "test",
		Endpoint: route.String(), BindingsOnly: true, Intercept: true, SSHRelay: true,
		Reach: []secretbroker.Destination{https, sshDest},
	})
	if err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if red.Trust() == nil || len(red.InterceptCA) == 0 || red.SSHKnownHosts == "" {
		t.Fatalf("the session presents nothing: %+v", red.Trust())
	}

	vars := red.Env()
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	sort.Strings(names)
	env := []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/home/runner"}
	for _, k := range names {
		env = append(env, k+"="+vars[k])
	}
	env = append(env, redact.EnvKey+"="+strings.Join(egressbroker.ProxyEnvKeys, ","))
	r := route
	spec := executor.Spec{
		Argv:        []string{"cloop", "run", "--pm"},
		Env:         env,
		Labels:      map[string]string{"project": Project},
		EgressProxy: &r,
		EgressTrust: red.Trust(),
	}
	if err := spec.Validate(); err != nil {
		t.Fatalf("the dispatched spec does not validate: %v", err)
	}
	var keyBody []string
	for _, l := range strings.Split(keyPEM, "\n") {
		if len(l) > 20 && !strings.HasPrefix(l, "-----") {
			keyBody = append(keyBody, l)
		}
	}
	return Run{Spec: spec, Redemption: red, Secrets: append([]string{token}, keyBody...)}
}

// Leaked returns the secrets that appear in any of texts, as they are or in
// any form a Kubernetes object or an audit row might carry them in.
func (r Run) Leaked(texts ...string) []string {
	var out []string
	for _, s := range r.Secrets {
		forms := redact.Forms(s)
		for _, text := range texts {
			hit := strings.Contains(text, s)
			for _, f := range forms {
				if f.Text != "" && strings.Contains(text, f.Text) {
					hit = true
				}
			}
			if hit {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

func mint(t testing.TB, sb *secretbroker.Broker, name string, doc map[string]any) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sb.Mint(context.Background(), secretbroker.MintRequest{Name: name,
		Kind: secretbroker.KindEgressCredential, Payload: raw, Actor: "test"}); err != nil {
		t.Fatalf("mint %s: %v", name, err)
	}
}

func randomHex(t testing.TB, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}
