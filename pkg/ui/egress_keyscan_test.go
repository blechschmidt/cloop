package ui

// Fetching an SSH server's host keys for a proxy-only credential's pin (Task
// 20542): the keys the server offers, one per type, with their fingerprints
// and known_hosts lines; the addresses the hub will not connect to for the
// caller; and the audit row each fetch writes.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// testSSHHost is the name the tests' SSH server answers on: resolved to
// loopback by withTestSSHHost, and by nothing else.
const testSSHHost = "git.cloop-keyscan.test"

// testSSHServer answers SSH handshakes on loopback with an ed25519 and an
// ECDSA host key, and logs nobody in.
type testSSHServer struct {
	port int
	keys []ssh.PublicKey
	ln   net.Listener
	wg   sync.WaitGroup
}

func startTestSSHServer(t *testing.T) *testSSHServer {
	t.Helper()
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		return nil, ssh.ErrNoAuth
	}}
	srv := &testSSHServer{}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []any{edPriv, ecPriv} {
		signer, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cfg.AddHostKey(signer)
		srv.keys = append(srv.keys, signer.PublicKey())
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.ln = ln
	srv.port = ln.Addr().(*net.TCPAddr).Port
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func() {
				defer srv.wg.Done()
				defer c.Close()
				if sc, chans, reqs, err := ssh.NewServerConn(c, cfg); err == nil {
					go ssh.DiscardRequests(reqs)
					go func() {
						for ch := range chans {
							_ = ch.Reject(ssh.Prohibited, "no")
						}
					}()
					_ = sc.Close()
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		srv.wg.Wait()
	})
	return srv
}

// withTestSSHHost resolves testSSHHost to loopback and lets the hub connect
// there, which it otherwise refuses, for the life of the test.
func withTestSSHHost(t *testing.T) {
	t.Helper()
	prevLookup, prevRefusal := keyscanLookup, keyscanAddrRefusal
	keyscanLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == testSSHHost {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return prevLookup(ctx, host)
	}
	keyscanAddrRefusal = func(a netip.Addr, admin bool) string {
		if a.Unmap().IsLoopback() {
			return ""
		}
		return prevRefusal(a, admin)
	}
	t.Cleanup(func() { keyscanLookup, keyscanAddrRefusal = prevLookup, prevRefusal })
}

// hostKeyRows lists the host_keys rows on the control plane's trail.
func hostKeyRows(t *testing.T, srv *Server) []statedb.AuditEvent {
	t.Helper()
	db, err := statedb.Open(state.DBPath(srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	evs, _, err := db.ListAuditEvents(statedb.AuditFilter{EventType: string(auditaction.ActionEgressCredentialHostKeys), Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func TestSSHHostKeys_FetchesEachKeyTheServerOffers(t *testing.T) {
	f := newEgressFixture(t)
	sshd := startTestSSHServer(t)

	// Without the seam the name does not resolve, and a literal loopback
	// address is not a destination a binding could name.
	for _, host := range []string{testSSHHost, "127.0.0.1"} {
		if code, body := f.do(t, f.alice, http.MethodPost, "/api/egress/ssh-host-keys",
			map[string]any{"host": host, "port": sshd.port}); code == http.StatusOK {
			t.Errorf("fetching from %s answered %v", host, body)
		}
	}

	withTestSSHHost(t)
	code, body := f.do(t, f.alice, http.MethodPost, "/api/egress/ssh-host-keys",
		map[string]any{"host": testSSHHost, "port": sshd.port})
	if code != http.StatusOK {
		t.Fatalf("fetch: %d %v", code, body)
	}
	raw, _ := json.Marshal(body)
	var resp sshHostKeysResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, k := range sshd.keys {
		want[ssh.FingerprintSHA256(k)] = true
	}
	if len(resp.Keys) != len(want) {
		t.Fatalf("keys %+v, want the server's %d", resp.Keys, len(want))
	}
	prefix := "[" + testSSHHost + "]:" + strconv.Itoa(sshd.port) + " "
	for _, k := range resp.Keys {
		if !want[k.Fingerprint] {
			t.Errorf("fingerprint %s is not one of the server's", k.Fingerprint)
		}
		if !strings.HasPrefix(k.KnownHosts, prefix+k.Type+" ") {
			t.Errorf("known_hosts line %q", k.KnownHosts)
		}
	}
	if resp.Keys[0].Type != ssh.KeyAlgoED25519 || resp.Address != "127.0.0.1:"+strconv.Itoa(sshd.port) {
		t.Errorf("keys %+v from %s", resp.Keys, resp.Address)
	}
	if !strings.Contains(resp.Note, "Compare each fingerprint") {
		t.Errorf("note: %q", resp.Note)
	}

	// What it read is a pin the broker takes, and binds to that server.
	f.mint(t, f.alice, "alice-git", true, map[string]any{"scheme": "ssh_password", "ssh_password": map[string]any{
		"username": "git", "password": "zzSSHpass0123456789abcdef", "known_hosts": resp.KnownHosts}},
		"zzSSHpass0123456789abcdef")

	// Each fetch is on the trail: the refused ones and the one that read.
	rows := hostKeyRows(t, f.srv)
	allowed, denied := 0, 0
	for _, ev := range rows {
		switch {
		case strings.Contains(ev.Payload, `"decision":"allow"`):
			allowed++
			for fp := range want {
				if !strings.Contains(ev.Payload, fp) {
					t.Errorf("the allow row names no %s: %s", fp, ev.Payload)
				}
			}
			if ev.EntityID != "ssh://"+net.JoinHostPort(testSSHHost, strconv.Itoa(sshd.port)) {
				t.Errorf("entity %q", ev.EntityID)
			}
		case strings.Contains(ev.Payload, `"decision":"deny"`):
			denied++
		}
	}
	if allowed != 1 || denied < 1 {
		t.Errorf("host_keys rows: %d allowed, %d denied: %+v", allowed, denied, rows)
	}
}

func TestSSHHostKeys_RefusesWhatNoBindingCouldName(t *testing.T) {
	f := newEgressFixture(t)
	for _, bad := range []map[string]any{
		{"host": "*.example.com", "port": 22},
		{"host": "git.example.com", "port": 70000},
		{"host": "", "port": 22},
		{"host": "localhost", "port": 22},
		{"host": "169.254.169.254", "port": 22},
	} {
		if code, body := f.do(t, f.alice, http.MethodPost, "/api/egress/ssh-host-keys", bad); code != http.StatusBadRequest &&
			code != http.StatusForbidden {
			t.Errorf("%v: %d %v, want a refusal", bad, code, body)
		}
	}
	// carol is a viewer: she cannot mint a credential, so she fetches no keys.
	if code, body := f.do(t, f.carol, http.MethodPost, "/api/egress/ssh-host-keys",
		map[string]any{"host": "git.example.com", "port": 22}); code != http.StatusForbidden {
		t.Errorf("a viewer fetches keys: %d %v, want 403", code, body)
	}
}

func TestSSHHostKeys_AddressRules(t *testing.T) {
	for _, c := range []struct {
		addr  string
		admin bool
		ok    bool
	}{
		{"8.8.8.8", false, true},
		{"2001:4860:4860::8888", false, true},
		{"10.1.2.3", false, false},
		{"10.1.2.3", true, true},
		{"100.64.0.9", false, false},
		{"100.64.0.9", true, true},
		{"127.0.0.1", true, false},
		{"169.254.169.254", true, false},
		{"fe80::1", true, false},
		{"224.0.0.1", true, false},
		{"::", true, false},
	} {
		why := keyscanAddrRefusal(netip.MustParseAddr(c.addr), c.admin)
		if (why == "") != c.ok {
			t.Errorf("%s (admin %v): refusal %q, want allowed %v", c.addr, c.admin, why, c.ok)
		}
	}
}

// TestSSHHostKeys_NoInternalAnswersForNonAdmins: a name that resolves to a
// private address is refused to a non-administrator without saying which
// address — the hub's resolver does not answer for its network to them.
func TestSSHHostKeys_NoInternalAnswersForNonAdmins(t *testing.T) {
	f := newEgressFixture(t)
	prev := keyscanLookup
	keyscanLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "db.cloop-keyscan.test" {
			return []netip.Addr{netip.MustParseAddr("10.9.8.7")}, nil
		}
		return prev(ctx, host)
	}
	t.Cleanup(func() { keyscanLookup = prev })
	code, body := f.do(t, f.alice, http.MethodPost, "/api/egress/ssh-host-keys", map[string]any{"host": "db.cloop-keyscan.test"})
	if code != http.StatusForbidden || strings.Contains(egressJSON(body), "10.9.8.7") {
		t.Errorf("a non-administrator's fetch of an internal name: %d %v", code, body)
	}
	rows := hostKeyRows(t, f.srv)
	if len(rows) == 0 || !strings.Contains(rows[len(rows)-1].Payload, "10.9.8.7") {
		t.Errorf("the trail lost the refused address: %+v", rows)
	}
}
