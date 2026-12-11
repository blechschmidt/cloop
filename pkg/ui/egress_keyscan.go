package ui

// An SSH server's host keys, for a proxy-only SSH credential's pin (Task
// 20542):
//
//	POST /api/egress/ssh-host-keys   {"host": "git.example.com", "port": 22}
//
// Every SSH scheme of an egress_credential carries a host pin — known_hosts
// text or one host key — and the egress proxy's SSH relay refuses a server
// whose key it does not match. Typing one in is where people go wrong, so the
// dashboard and `cloop secret add` offer to fetch it: the hub connects to the
// server as the relay would, reads the host keys the server offers one key
// type at a time, as ssh-keyscan does, and answers with each key's
// fingerprint and known_hosts line. Nothing is stored. The person compares
// the fingerprint with one the server's operator publishes and confirms it;
// the credential's mint, which asks for a recent sign-in, stores the pin.
//
// The hub is the one connecting, from its own network, so where it may
// connect is held to what a binding may name: never loopback, link-local,
// multicast, a cloud metadata service or a sandbox network of this host, and a
// private or carrier-grade NAT address for a hub administrator alone — the
// address a name resolves to is checked, and dialled, not the name. Each fetch
// is an egress_credential.host_keys row.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/cloudmeta"
	"github.com/blechschmidt/cloop/pkg/egressbroker"
	"github.com/blechschmidt/cloop/pkg/executor/container"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// keyscanTimeout bounds one fetch, every connection included; keyscanDial
// bounds each connection's dial and handshake.
const (
	keyscanTimeout = 15 * time.Second
	keyscanDial    = 5 * time.Second
)

// keyscanSlots bounds the fetches the hub makes at once, and keyscanCallers
// to one per caller, so nobody holds every slot.
var (
	keyscanSlots     = make(chan struct{}, 4)
	keyscanCallersMu sync.Mutex
	keyscanCallers   = map[string]bool{}
)

// sshKeyProbes are the host key algorithms offered on each connection: a
// server answers with its key of one of them, so each connection reads one
// key type.
var sshKeyProbes = [][]string{
	{ssh.KeyAlgoED25519},
	{ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521},
	{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
}

// cgnatRange is RFC 6598's shared address space.
var cgnatRange = netip.MustParsePrefix("100.64.0.0/10")

// keyscanAddrRefusal says why the hub does not connect to addr for a caller,
// or "". admin is whether the caller administers the hub, which is what lets
// a private address be fetched. A variable so a test can fetch from a server
// on loopback.
var keyscanAddrRefusal = func(addr netip.Addr, admin bool) string {
	a := addr.Unmap()
	if svc, ok := cloudmeta.Lookup(a); ok {
		return svc.Reason()
	}
	// The hub's own addresses reach its own services, which its outside
	// firewall may keep from everyone else.
	if !admin && hubOwnAddress(a) {
		return "an address of the hub itself"
	}
	if why := egressbroker.BlockReason(a); why != "" {
		if !(admin && (a.IsPrivate() || (a.Is4() && cgnatRange.Contains(a)))) {
			if a.IsPrivate() || (a.Is4() && cgnatRange.Contains(a)) {
				return why + "; only a hub administrator may fetch a private address's host keys — paste them instead"
			}
			return why
		}
	}
	return container.SandboxAddressRefusal(a)
}

// hubOwnAddress reports whether a is an address of one of this host's
// interfaces.
func hubOwnAddress(a netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // unknown: treated as the hub's own, which refuses it
	}
	for _, ia := range addrs {
		if p, err := netip.ParsePrefix(ia.String()); err == nil && p.Addr().Unmap() == a {
			return true
		}
	}
	return false
}

// sshHostKeysRequest is the POST body.
type sshHostKeysRequest struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// sshHostKeyView is one key the server offered.
type sshHostKeyView struct {
	Type string `json:"type"`
	// Fingerprint is the key's SHA-256 fingerprint, as ssh-keygen -l
	// prints it: what the person compares.
	Fingerprint string `json:"fingerprint"`
	// KnownHosts is its known_hosts line for the host and port asked.
	KnownHosts string `json:"known_hosts"`
	Bits       int    `json:"bits,omitempty"`
}

// sshHostKeysResponse is the answer.
type sshHostKeysResponse struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// Address is the address the keys were read from.
	Address string           `json:"address"`
	Keys    []sshHostKeyView `json:"keys"`
	// KnownHosts is every key's line, for the credential's known_hosts.
	KnownHosts string `json:"known_hosts"`
	Note       string `json:"note"`
}

// handleSSHHostKeys serves POST /api/egress/ssh-host-keys.
func (s *Server) handleSSHHostKeys(w http.ResponseWriter, r *http.Request) {
	var req sshHostKeysRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	host, port, err := keyscanTarget(req.Host, req.Port)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}
	caller := s.auditActor(r)
	keyscanCallersMu.Lock()
	busy := keyscanCallers[caller]
	if !busy {
		keyscanCallers[caller] = true
	}
	keyscanCallersMu.Unlock()
	if busy {
		apierror.WriteError(w, apierror.New(apierror.CodeRateLimited,
			"you are already fetching a server's host keys; wait for that fetch to finish"))
		return
	}
	defer func() {
		keyscanCallersMu.Lock()
		delete(keyscanCallers, caller)
		keyscanCallersMu.Unlock()
	}()
	select {
	case keyscanSlots <- struct{}{}:
		defer func() { <-keyscanSlots }()
	default:
		apierror.WriteError(w, apierror.New(apierror.CodeRateLimited,
			"the hub is fetching other servers' host keys; try again in a moment"))
		return
	}
	admin := s.permissionsFor(r, authz.GlobalScope).Allows(authz.PermUserManage)
	ctx, cancel := context.WithTimeout(r.Context(), keyscanTimeout)
	defer cancel()
	resp, err := scanSSHHostKeys(ctx, host, port, admin)
	s.auditHostKeys(r, host, port, resp, err)
	if err != nil {
		var refused *keyscanRefusal
		if errors.As(err, &refused) {
			// Which addresses a name resolves to, and why each was refused,
			// is the hub's resolver answering for its network: the trail
			// keeps it, and an administrator is told it.
			msg := "the hub does not connect to " + host + " for you"
			if admin {
				msg = err.Error()
			}
			apierror.WriteError(w, apierror.New(apierror.CodeForbidden, msg))
			return
		}
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, err.Error()).
			WithDetails(map[string]any{"reason": "host_keys_unavailable"}))
		return
	}
	jsonOK(w, resp)
}

// keyscanTarget validates what to connect to: one host a binding could name,
// and a port.
func keyscanTarget(rawHost string, port int) (string, int, error) {
	h := strings.TrimSpace(rawHost)
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if h == "" {
		return "", 0, errors.New("host is required: the SSH server whose keys to fetch")
	}
	if strings.ContainsAny(h, "*?") {
		return "", 0, errors.New("name one host to fetch its keys, not a pattern")
	}
	if port == 0 {
		port = 22
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("port %d is outside 1-65535", port)
	}
	d, err := secretbroker.ParseDestination("ssh://" + net.JoinHostPort(h, strconv.Itoa(port)))
	if err != nil {
		return "", 0, err
	}
	return d.Host, d.Port, nil
}

// keyscanRefusal is an address the hub will not connect to for the caller.
type keyscanRefusal struct{ msg string }

func (e *keyscanRefusal) Error() string { return e.msg }

// scanSSHHostKeys reads the host keys the server at host:port offers.
func scanSSHHostKeys(ctx context.Context, host string, port int, admin bool) (*sshHostKeysResponse, error) {
	addrs, err := keyscanAddresses(ctx, host)
	if err != nil {
		return nil, err
	}
	var target netip.Addr
	var refused []string
	for _, a := range addrs {
		if why := keyscanAddrRefusal(a, admin); why != "" {
			refused = append(refused, a.String()+" ("+why+")")
			continue
		}
		target = a
		break
	}
	if !target.IsValid() {
		return nil, &keyscanRefusal{msg: "the hub does not connect to " + host + " for you: it resolves to " +
			strings.Join(refused, ", ")}
	}
	ap := netip.AddrPortFrom(target, uint16(port))
	resp := &sshHostKeysResponse{Host: host, Port: port, Address: ap.String(), Keys: []sshHostKeyView{}}
	pattern := host
	if port != 22 {
		pattern = "[" + host + "]:" + strconv.Itoa(port)
	}
	seen := map[string]bool{}
	var firstErr error
	for i, algos := range sshKeyProbes {
		key, err := probeSSHHostKey(ctx, ap, host, port, algos)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			// A server that cannot be reached at all is said on the first
			// connection; one that lacks a key type answers the rest.
			if i == 0 && isDialFailure(err) {
				return nil, fmt.Errorf("could not reach %s: %v", ap, err)
			}
			continue
		}
		fp := ssh.FingerprintSHA256(key)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		kv := sshHostKeyView{
			Type: key.Type(), Fingerprint: fp,
			KnownHosts: pattern + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		}
		if ck, ok := key.(ssh.CryptoPublicKey); ok {
			if rk, ok := ck.CryptoPublicKey().(interface{ Size() int }); ok && key.Type() == ssh.KeyAlgoRSA {
				kv.Bits = rk.Size() * 8
			}
		}
		resp.Keys = append(resp.Keys, kv)
	}
	if len(resp.Keys) == 0 {
		if firstErr == nil {
			firstErr = errors.New("it offered none")
		}
		return nil, fmt.Errorf("%s offered no host key the hub reads: %v", ap, firstErr)
	}
	sort.SliceStable(resp.Keys, func(i, j int) bool { return keyTypeRank(resp.Keys[i].Type) < keyTypeRank(resp.Keys[j].Type) })
	lines := make([]string, 0, len(resp.Keys))
	for _, k := range resp.Keys {
		lines = append(lines, k.KnownHosts)
	}
	resp.KnownHosts = strings.Join(lines, "\n")
	resp.Note = "Compare each fingerprint with the one the server's operator publishes before you trust it: " +
		"these are the keys " + ap.String() + " offered the hub just now, and whoever answered there chose them."
	return resp, nil
}

// keyscanLookup resolves a host name; a variable so a test can name a server
// it runs.
var keyscanLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// keyscanAddresses resolves host, or reads it as an address.
func keyscanAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	addrs, err := keyscanLookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("could not resolve %s: %v", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s resolves to no address", host)
	}
	return addrs, nil
}

// errKeyCaptured ends a probe's handshake once the server's key is read: no
// login is ever attempted.
var errKeyCaptured = errors.New("host key read")

// probeSSHHostKey opens one connection to ap and reads the host key the
// server offers among algos.
func probeSSHHostKey(ctx context.Context, ap netip.AddrPort, host string, port int, algos []string) (ssh.PublicKey, error) {
	dctx, cancel := context.WithTimeout(ctx, keyscanDial)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dctx, "tcp", ap.String())
	if err != nil {
		return nil, &dialFailure{err}
	}
	defer conn.Close()
	deadline := time.Now().Add(keyscanDial)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "cloop-host-keys",
		HostKeyAlgorithms: algos,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return errKeyCaptured
		},
		Timeout:       keyscanDial,
		ClientVersion: "SSH-2.0-cloop-host-keys",
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, net.JoinHostPort(host, strconv.Itoa(port)), cfg)
	if err == nil {
		// Not reached: the callback refuses every key. Closed regardless.
		go ssh.DiscardRequests(reqs)
		go func() {
			for ch := range chans {
				_ = ch.Reject(ssh.Prohibited, "no")
			}
		}()
		_ = c.Close()
	}
	if got != nil {
		return got, nil
	}
	return nil, err
}

// dialFailure is a probe that never reached the server.
type dialFailure struct{ err error }

func (e *dialFailure) Error() string { return e.err.Error() }
func (e *dialFailure) Unwrap() error { return e.err }

func isDialFailure(err error) bool {
	var d *dialFailure
	return errors.As(err, &d)
}

// keyTypeRank orders keys as OpenSSH prefers them.
func keyTypeRank(t string) int {
	switch t {
	case ssh.KeyAlgoED25519:
		return 0
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return 1
	case ssh.KeyAlgoRSA:
		return 2
	}
	return 3
}

// auditHostKeys records a fetch: who asked the hub to connect where, and what
// came back.
func (s *Server) auditHostKeys(r *http.Request, host string, port int, resp *sshHostKeysResponse, err error) {
	db, derr := s.controlPlaneDB()
	if derr != nil {
		s.log().Warn(logger.EventAuthz, 0, "audit: open control-plane db for a host key fetch",
			map[string]interface{}{"error": derr.Error()})
		return
	}
	defer db.Close()
	payload := map[string]any{"host": host, "port": port, "decision": string(secretbroker.DecisionAllow)}
	if err != nil {
		payload["decision"] = string(secretbroker.DecisionDeny)
		payload["reason"] = secretbroker.RedactString(err.Error())
	} else {
		fps := make([]string, 0, len(resp.Keys))
		for _, k := range resp.Keys {
			fps = append(fps, k.Type+" "+k.Fingerprint)
		}
		payload["reason"] = "read from " + resp.Address + ": " + strings.Join(fps, ", ")
	}
	statedb.AuditSecretDecision(db, statedb.SecretAuditInput{
		Actor:     s.auditActor(r),
		EventType: auditaction.ActionEgressCredentialHostKeys,
		EntityID:  "ssh://" + net.JoinHostPort(host, strconv.Itoa(port)),
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	})
	s.broadcastAuditAppend(string(auditaction.ActionEgressCredentialHostKeys))
}
