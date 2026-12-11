package ui

// The Overview's Egress proxy section and the proxy-only credential form in
// the layout sweep (Task 20542): the sweep's hub binds two credentials with
// long names to long destinations, has a live session with an interception
// CA, and has presented, refused and been refused — so the section is laid
// out with every list it has full of the fixture's long content.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/sessionrecord"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// The sweep's egress fixture.
const (
	layoutEgressHost    = "observability-ingest-pipeline-vendor-api.internal-platform.example.com"
	layoutEgressSSHHost = "git.observability-ingest-pipeline.internal-platform.example.com"
)

// layoutEgressNames are the names of the sweep's proxy-only credentials: the
// bound bearer token, the bound SSH key, and one left to bind in the dialog.
func layoutEgressNames(s sweepStrings) (bearer, git, spare string) {
	return s.Secret + "_vendor_api", s.Secret + "_git", s.Secret + "_spare_header"
}

// seedLayoutEgress stores, binds and exercises the sweep's proxy-only
// credentials on the primary project.
func seedLayoutEgress(t *testing.T, srv *Server, ts *httptest.Server, primary string, s sweepStrings) {
	t.Helper()
	bearer, git, spare := layoutEgressNames(s)
	mint := func(name string, doc map[string]any) {
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		seedHub(t, ts, http.MethodPost, "/api/secrets", jsonBody(t, map[string]any{
			"name": name, "kind": "egress_credential", "payload": string(raw), "personal": false}))
	}
	mint(bearer, map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "layout-sweep-bearer-token-value"}})
	mint(spare, map[string]any{"scheme": "header", "header": map[string]any{"headers": []any{
		map[string]any{"name": "X-Observability-Ingest-Api-Key", "value": "layout-sweep-header-value"}}}})
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	hostPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hk, err := ssh.NewPublicKey(hostPub)
	if err != nil {
		t.Fatal(err)
	}
	mint(git, map[string]any{"scheme": "ssh_private_key", "ssh_private_key": map[string]any{
		"username": "git", "private_key": string(pem.EncodeToMemory(block)),
		"known_hosts": layoutEgressSSHHost + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hk)))}})

	idx := layoutProjectIdx(t, ts, primary)
	bind := func(secret string, dests ...map[string]any) string {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/projects/"+itoa(idx)+"/egress/bindings",
			strings.NewReader(jsonBody(t, map[string]any{"secret": secret, "destinations": dests})))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Binding struct {
				ID string `json:"id"`
			} `json:"binding"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK || out.Binding.ID == "" {
			t.Fatalf("bind %s: %d %v", secret, resp.StatusCode, err)
		}
		return out.Binding.ID
	}
	bearerBinding := bind(bearer,
		map[string]any{"url": "https://" + layoutEgressHost + "/v1/tenants/internal_platform_observability/ingest",
			"methods": []string{"GET", "POST", "PATCH"}, "websocket": true},
		map[string]any{"url": "https://*.ingest-pipeline-regional-endpoints.internal-platform.example.com:8443/api"})
	gitBinding := bind(git, map[string]any{"url": "ssh://" + layoutEgressSSHHost, "commands": true,
		"branches": []string{"feature/observability_ingest_pipeline_*", "release/2026.*"}})

	db, err := statedb.Open(state.DBPath(srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	project := secretbroker.NormalizeProjectID(primary)
	run := "run_" + strings.Repeat("7c3a", 6)
	auditor := secretstore.NewAuditor(db)
	auditor.Audit(secretbroker.Event{Time: time.Now().Add(-2 * time.Minute), Action: secretbroker.ActionEgressCredentialUse,
		Decision: secretbroker.DecisionAllow, Actor: "egress-proxy", ProjectID: project, RunID: run, TaskID: "1",
		BindingID: bearerBinding, SecretName: bearer, Kind: secretbroker.KindEgressCredential, Host: layoutEgressHost, Port: 443,
		Constraints: "https://" + layoutEgressHost + ":443/v1/tenants/internal_platform_observability/ingest", Reason: "presented bearer"})
	auditor.Audit(secretbroker.Event{Time: time.Now().Add(-time.Minute), Action: secretbroker.ActionEgressCredentialRefuse,
		Decision: secretbroker.DecisionDeny, Actor: "egress-proxy", ProjectID: project, RunID: run, TaskID: "1",
		BindingID: gitBinding, SecretName: git, Kind: secretbroker.KindEgressCredential, Host: layoutEgressSSHHost, Port: 22,
		Reason: layoutLong(git+"'s known_hosts has no entry for", layoutEgressSSHHost+":2222", "— see", s.URL)})
	auditor.Audit(secretbroker.Event{Time: time.Now(), Action: secretbroker.ActionEgressConnect,
		Decision: secretbroker.DecisionDeny, Actor: "egress-proxy", ProjectID: project, RunID: run, TaskID: "1",
		Host: "telemetry-exporter.observability-ingest-pipeline.third-party-vendor.example.net", Port: 4317,
		Reason: layoutLong("no egress grant of the session names the host; the run reaches only", layoutEgressHost)})

	caPEM := layoutInterceptCA(t)
	scope, err := json.Marshal(sessionrecord.EgressScope{
		InterceptCA: caPEM, SSHHosts: []string{layoutEgressSSHHost},
		Bound: []secretbroker.Destination{{Scheme: "https", Host: layoutEgressHost, Port: 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(run))
	if err := db.PutProxySession(statedb.ProxySessionRow{
		Kind: statedb.ProxySessionEgress, SessionID: "egs_" + strings.Repeat("5e1f", 8), TokenSHA256: hex.EncodeToString(sum[:]),
		Holder: "hub-member-" + s.Device, RunID: run, ProjectID: project, ExecutorID: s.Device, TaskID: "1",
		Scope: string(scope), Counters: `{"bytes_up":73400320,"bytes_down":1288490188,"requests":48211}`,
		IssuedAt: time.Now().Add(-20 * time.Minute), ExpiresAt: time.Now().Add(40 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
}

// layoutProjectIdx is the index of the project at path in the hub's list.
func layoutProjectIdx(t *testing.T, ts *httptest.Server, path string) int {
	t.Helper()
	resp, err := http.Get(ts.URL + "/api/projects")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Projects []struct {
			Path string `json:"path"`
		} `json:"projects"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	for i, p := range out.Projects {
		if p.Path == path {
			return i
		}
	}
	t.Fatalf("%s is not in the hub's project list", path)
	return -1
}

// layoutInterceptCA is a CA certificate like a session's, name-constrained to
// the fixture's host, PEM.
func layoutInterceptCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "cloop egress interception"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{layoutEgressHost},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
