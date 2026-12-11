package secretbroker

// What the egress proxy's SSH relay needs from an SSH scheme's document (Task
// 20540): who it logs in as, how it authenticates, and how it checks the
// server it authenticates to against the credential's host pin.
//
// They live here, beside the validation, so that what Mint accepts as a pin
// and what the relay enforces as one cannot drift apart: the same parser reads
// the known_hosts text for both, and the same matching decides which entries
// name a host.

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrHostKeyRejected: the key an SSH server presented is not the one the
// credential's host pin names for it, or is a certificate the pin's CAs did
// not sign for it. The relay refuses to authenticate to such a server.
var ErrHostKeyRejected = errors.New("secretbroker: the SSH server's host key does not match the credential's pin")

// HostKeyError is ErrHostKeyRejected with what the server presented: its key
// type and SHA256 fingerprint, which are public, and why the pin refuses it.
type HostKeyError struct {
	Host        string
	Port        int
	KeyType     string
	Fingerprint string
	Reason      string
}

func (e *HostKeyError) Error() string {
	return fmt.Sprintf("%s: %s presented %s %s, and %s", ErrHostKeyRejected.Error(), hostPortLabel(e.Host, e.Port),
		e.KeyType, e.Fingerprint, e.Reason)
}

// Unwrap makes errors.Is(err, ErrHostKeyRejected) hold.
func (e *HostKeyError) Unwrap() error { return ErrHostKeyRejected }

func hostPortLabel(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// SSHUsername returns the login an SSH scheme authenticates as, or "" for an
// HTTP scheme.
func (c EgressCredential) SSHUsername() string {
	switch {
	case c.SSHPrivateKey != nil:
		return c.SSHPrivateKey.Username
	case c.SSHPassword != nil:
		return c.SSHPassword.Username
	case c.SSHCertificate != nil:
		return c.SSHCertificate.Username
	}
	return ""
}

// SSHClientAuth returns how the SSH relay authenticates to the server with an
// SSH scheme's credential: its key; its certificate, signed for with its key;
// or its password, offered as password authentication and as the answer to a
// keyboard-interactive prompt for one, which is how many servers ask. The
// methods hold the credential in the relay's own client and nowhere else.
func (c EgressCredential) SSHClientAuth() ([]ssh.AuthMethod, error) {
	switch {
	case c.SSHPrivateKey != nil:
		// The key validation opened, when this document came from
		// ParseEgressCredential: an encrypted key is not opened twice.
		signer := c.SSHPrivateKey.signer
		if signer == nil {
			var err error
			if signer, err = parseSSHSigner("ssh_private_key", c.SSHPrivateKey.PrivateKey, c.SSHPrivateKey.Passphrase); err != nil {
				return nil, err
			}
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	case c.SSHCertificate != nil:
		signer := c.SSHCertificate.signer
		if signer == nil {
			var err error
			if signer, err = parseSSHSigner("ssh_certificate", c.SSHCertificate.PrivateKey, c.SSHCertificate.Passphrase); err != nil {
				return nil, err
			}
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.SSHCertificate.Certificate))
		if err != nil {
			return nil, egressCredErr("ssh_certificate.certificate is not an OpenSSH certificate line")
		}
		cert, ok := pub.(*ssh.Certificate)
		if !ok {
			return nil, egressCredErr("ssh_certificate.certificate is a public key, not a certificate")
		}
		certSigner, err := ssh.NewCertSigner(cert, signer)
		if err != nil {
			return nil, egressCredErr("ssh_certificate.certificate does not certify ssh_certificate.private_key")
		}
		return []ssh.AuthMethod{ssh.PublicKeys(certSigner)}, nil
	case c.SSHPassword != nil:
		pw := c.SSHPassword.Password
		answer := func(_, _ string, questions []string, echos []bool) ([]string, error) {
			switch {
			case len(questions) == 0:
				// An informational round, which every server may send.
				return []string{}, nil
			case len(questions) == 1 && !echos[0]:
				return []string{pw}, nil
			}
			return nil, errors.New("the server asked for more than a password")
		}
		return []ssh.AuthMethod{ssh.Password(pw), ssh.KeyboardInteractive(answer)}, nil
	}
	return nil, egressCredErr("%s is not an SSH scheme", c.Scheme)
}

// knownHostsKey is one known_hosts line the pin holds: its marker, its host
// patterns and its key.
type knownHostsKey struct {
	marker   string // "", "cert-authority" or "revoked"
	patterns []string
	key      ssh.PublicKey
}

// parseKnownHostsKeys reads known_hosts text into its lines, keys included.
func parseKnownHostsKeys(text string) ([]knownHostsKey, error) {
	rest := []byte(text)
	var out []knownHostsKey
	for {
		marker, hosts, pub, _, next, err := ssh.ParseKnownHosts(rest)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, egressCredErr("known_hosts has an entry that does not parse: %s", clip(err.Error(), 120))
		}
		if len(out) >= maxKnownHostsEntries {
			return nil, egressCredErr("known_hosts has more than %d entries", maxKnownHostsEntries)
		}
		out = append(out, knownHostsKey{marker: marker, patterns: append([]string(nil), hosts...), key: pub})
		if next == nil {
			return out, nil
		}
		rest = next
	}
}

// entryNames reports whether one line's patterns name candidate: a pattern
// matches and no negated one does.
func entryNames(patterns []string, candidate string) bool {
	matched := false
	for _, p := range patterns {
		neg := strings.HasPrefix(p, "!")
		if !knownHostsPatternMatches(strings.TrimPrefix(p, "!"), candidate) {
			continue
		}
		if neg {
			return false
		}
		matched = true
	}
	return matched
}

// knownHostsCandidate is how OpenSSH names a host in known_hosts: the name on
// port 22, "[name]:port" on any other.
func knownHostsCandidate(host string, port int) string {
	if port == 22 {
		return host
	}
	return "[" + host + "]:" + strconv.Itoa(port)
}

// The host key algorithms the relay offers a server, by the type of the key
// the pin expects. A pin names a key, so the relay asks for that key's
// algorithm — offering every algorithm would let a server holding several
// host keys present one the pin does not name, and be refused for it.
var (
	sshCertAlgorithms = []string{
		ssh.CertAlgoED25519v01, ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01, ssh.CertAlgoECDSA521v01,
		ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01,
	}
	sshPlainAlgorithms = []string{
		ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
	}
)

// algorithmsFor returns the host key algorithms that present a key of type t.
func algorithmsFor(t string) []string {
	if t == ssh.KeyAlgoRSA {
		// The key type names SHA-1 signatures as well; the relay asks for the
		// SHA-2 ones only.
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{t}
}

// HostKeyAlgorithms returns the host key algorithms the relay offers a server
// it reaches as host on port, most preferred first: certificate algorithms
// when a CA line of the pin names the host, then the algorithms of the keys
// its plain lines name for it. A single-key pin asks for that key's algorithm;
// a fingerprint, whose key type is unknown, for every plain algorithm.
func (p SSHHostPin) HostKeyAlgorithms(host string, port int) []string {
	host = normalizeSSHHost(host)
	if hk := strings.TrimSpace(p.HostKey); hk != "" {
		if strings.HasPrefix(hk, "SHA256:") {
			return append([]string(nil), sshPlainAlgorithms...)
		}
		pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hk))
		if err != nil {
			return append([]string(nil), sshPlainAlgorithms...)
		}
		return algorithmsFor(pinned.Type())
	}
	entries, err := parseKnownHostsKeys(p.KnownHosts)
	if err != nil {
		return append([]string(nil), sshPlainAlgorithms...)
	}
	candidate := knownHostsCandidate(host, port)
	var out []string
	seen := map[string]bool{}
	add := func(algos ...string) {
		for _, a := range algos {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	for _, e := range entries {
		if e.marker == "cert-authority" && entryNames(e.patterns, candidate) {
			add(sshCertAlgorithms...)
			break
		}
	}
	// The plain keys in the relay's order of preference, not the file's.
	types := map[string]bool{}
	for _, e := range entries {
		if e.marker == "" && entryNames(e.patterns, candidate) {
			for _, a := range algorithmsFor(e.key.Type()) {
				types[a] = true
			}
		}
	}
	for _, a := range sshPlainAlgorithms {
		if types[a] {
			add(a)
			delete(types, a)
		}
	}
	for a := range types {
		add(a)
	}
	if len(out) == 0 {
		return append([]string(nil), sshPlainAlgorithms...)
	}
	return out
}

// HostKeyCallback returns the check the relay makes of the key a server
// presents when it reaches the server as host on port. now is the clock a
// host certificate's validity is read against.
func (p SSHHostPin) HostKeyCallback(host string, port int, now func() time.Time) ssh.HostKeyCallback {
	if now == nil {
		now = time.Now
	}
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		return p.VerifyHostKey(host, port, key, now())
	}
}

// VerifyHostKey checks the key a server presented as host on port against the
// pin, the way OpenSSH checks known_hosts:
//
//   - a host_key pin accepts that one key, or the key whose SHA256
//     fingerprint it is, and no certificate;
//   - a known_hosts pin accepts a plain key that a line naming the host holds,
//     or a host certificate signed by a key an @cert-authority line names the
//     host for — of type host, naming the host among its principals, and
//     valid at now;
//   - a key an @revoked line holds is refused for every host, as the key, as
//     a certificate's key and as a certificate's signer.
//
// A certificate must name its principals: one that names none is refused,
// where OpenSSH accepts it for every host the CA is trusted for.
func (p SSHHostPin) VerifyHostKey(host string, port int, key ssh.PublicKey, now time.Time) error {
	host = normalizeSSHHost(host)
	refuse := func(reason string) error {
		return &HostKeyError{Host: host, Port: port, KeyType: key.Type(), Fingerprint: ssh.FingerprintSHA256(key),
			Reason: reason}
	}
	if hk := strings.TrimSpace(p.HostKey); hk != "" {
		if _, isCert := key.(*ssh.Certificate); isCert {
			return refuse("the credential pins a single host key, not a CA")
		}
		if fp, ok := strings.CutPrefix(hk, "SHA256:"); ok {
			want := "SHA256:" + strings.TrimRight(fp, "=")
			if subtle.ConstantTimeCompare([]byte(ssh.FingerprintSHA256(key)), []byte(want)) == 1 {
				return nil
			}
			return refuse("the credential pins a key with another fingerprint")
		}
		pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hk))
		if err != nil {
			return refuse("the credential's host_key does not parse")
		}
		if bytes.Equal(pinned.Marshal(), key.Marshal()) {
			return nil
		}
		return refuse("the credential pins another host key")
	}

	entries, err := parseKnownHostsKeys(p.KnownHosts)
	if err != nil {
		return refuse("the credential's known_hosts does not parse")
	}
	revoked := func(k ssh.PublicKey) bool {
		for _, e := range entries {
			if e.marker == "revoked" && bytes.Equal(e.key.Marshal(), k.Marshal()) {
				return true
			}
		}
		return false
	}
	candidate := knownHostsCandidate(host, port)

	if cert, ok := key.(*ssh.Certificate); ok {
		if revoked(cert.Key) || revoked(cert.SignatureKey) {
			return refuse("the credential's known_hosts revokes it, or the CA that signed it")
		}
		trusted := false
		for _, e := range entries {
			if e.marker == "cert-authority" && entryNames(e.patterns, candidate) &&
				bytes.Equal(e.key.Marshal(), cert.SignatureKey.Marshal()) {
				trusted = true
				break
			}
		}
		if !trusted {
			return refuse("it is a certificate signed by " + ssh.FingerprintSHA256(cert.SignatureKey) +
				", which no @cert-authority line of the credential's known_hosts names for " + candidate)
		}
		if cert.CertType != ssh.HostCert {
			return refuse("it is a user certificate, not a host certificate")
		}
		principal, ok := foldedEntry(cert.ValidPrincipals, host)
		if !ok {
			return refuse("the certificate does not name " + host + " among its principals")
		}
		checker := ssh.CertChecker{Clock: func() time.Time { return now }}
		if err := checker.CheckCert(principal, cert); err != nil {
			return refuse("the certificate does not check: " + clip(strings.TrimPrefix(err.Error(), "ssh: "), 120))
		}
		return nil
	}

	if revoked(key) {
		return refuse("the credential's known_hosts revokes it")
	}
	named := false
	for _, e := range entries {
		if e.marker != "" || !entryNames(e.patterns, candidate) {
			continue
		}
		named = true
		if bytes.Equal(e.key.Marshal(), key.Marshal()) {
			return nil
		}
	}
	if !named {
		return refuse("no line of the credential's known_hosts names " + candidate + " with a plain key")
	}
	return refuse("the credential's known_hosts names another key for " + candidate)
}

// normalizeSSHHost lower-cases a host name and drops a trailing dot, as a
// binding's destination is written.
func normalizeSSHHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// foldedEntry returns the entry of list equal to s in any case.
func foldedEntry(list []string, s string) (string, bool) {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return v, true
		}
	}
	return "", false
}
