package hubca

// intercept.go is the certificate authority the hub's egress proxy terminates
// TLS with (Task 20538).
//
// A proxy-only credential (pkg/secretbroker's egress_credential) is presented
// by the egress proxy on a run's behalf and never handed to the run. For an
// https destination that means the proxy has to see the request: it ends the
// workload's TLS session, adds the credential, and opens its own session to the
// destination. The workload therefore has to trust a CA the proxy holds — and
// a CA a workload trusts for every host would let whoever holds its key read
// every connection the workload makes.
//
// So the CA is minted per proxy session, for the destinations the run's
// project has credentials bound to, and constrained to them the way a rotation
// constrains the monitors' CA (names.go): critical X.509 name constraints that
// permit those hosts and the names beneath them (RFC 5280 subtrees cannot say
// "this name alone", and a wildcard binding needs its base's subtree anyway),
// and nothing else. Go, OpenSSL (and with it curl, Python and Node) and GnuTLS
// refuse a certificate it signed for any other name, so the workload's trust
// in it stops at the bound destinations' domains, whatever trust store it is
// added to. Within them the proxy asks for a leaf only for a host a binding
// names. Since Task 20541 its key is derived from the session's token
// (pkg/egressbroker), so the hub process serving the session (after a restart,
// or another member) opens it again from the token the run presents and the
// certificate the session's record keeps; nothing writes the key down.
// Whoever holds the token can derive it, as they can use the session.
//
// Leaves are minted on demand, one exact host each, short-lived, and cached
// for the session's connections. The CA mints a leaf only for a name its own
// constraints permit, so even a caller that asked for another host would get
// nothing a verifier accepts.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// InterceptCALifetime is how long an interception CA is valid. It covers
	// the run it was minted for: a session is renewed for as long as its run
	// lives, and the workload trusts this CA, not its leaves, so a CA that
	// expired under a long run would end every intercepted connection it
	// makes. Nothing but the run's own sandbox trusts it, and its key is
	// never written down, which is what makes a long lifetime cheap.
	InterceptCALifetime = 365 * 24 * time.Hour
	// InterceptLeafLifetime is how long a leaf for one destination is valid.
	InterceptLeafLifetime = 12 * time.Hour
	// interceptLeafRenew: a cached leaf with less than this left is replaced
	// before it is presented again.
	interceptLeafRenew = time.Hour
	// MaxInterceptNames bounds the names one interception CA vouches for.
	MaxInterceptNames = 256
	// maxInterceptLeaves bounds the leaves one CA keeps: a wildcard binding
	// names a host per label, and a workload chooses the labels.
	maxInterceptLeaves = 256
)

// ErrNotPermitted: an interception CA was asked for a certificate for a host
// its name constraints do not permit.
var ErrNotPermitted = errors.New("hubca: the interception CA does not vouch for this host")

// InterceptCA is a session's interception CA, opened for signing.
type InterceptCA struct {
	cert    *x509.Certificate
	certPEM []byte
	names   []string
	clock   func() time.Time

	mu      sync.Mutex
	key     *ecdsa.PrivateKey
	leaves  map[string]*tls.Certificate
	order   []string
	retired bool
}

// InterceptNames turns the hosts credentials are bound to — exact names,
// one-label wildcards ("*.api.example.com") and address literals — into the
// names an interception CA is constrained to: the name itself, a wildcard's
// base (RFC 5280 subtrees permit a name and every name beneath it), the
// address. Sorted and without duplicates.
func InterceptNames(hosts []string) ([]string, error) {
	var raw []string
	for _, h := range hosts {
		h = strings.TrimPrefix(hostName(h), "*.")
		if h != "" {
			raw = append(raw, h)
		}
	}
	names, err := NormalizeSANs(raw)
	if err != nil {
		return nil, err
	}
	if len(names) > MaxInterceptNames {
		return nil, fmt.Errorf("hubca: an interception CA vouches for at most %d names, not %d", MaxInterceptNames, len(names))
	}
	return names, nil
}

// NewInterceptCA mints an interception CA constrained to the hosts given (see
// InterceptNames). clock is the time source for the CA and its leaves; nil is
// the wall clock.
func NewInterceptCA(hosts []string, clock func() time.Time) (*InterceptCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("hubca: generate the interception CA's key: %w", err)
	}
	return NewInterceptCAWithKey(key, hosts, clock)
}

// NewInterceptCAWithKey is NewInterceptCA for a key the caller holds: the
// egress proxy derives a session's from the session's token (Task 20541), so
// that any hub process the token is presented to can open the CA again with
// OpenInterceptCA and the certificate the session's record keeps.
func NewInterceptCAWithKey(key *ecdsa.PrivateKey, hosts []string, clock func() time.Time) (*InterceptCA, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("hubca: an interception CA's key is a P-256 key")
	}
	if clock == nil {
		clock = time.Now
	}
	names, err := InterceptNames(hosts)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, errors.New("hubca: an interception CA needs at least one host to vouch for")
	}
	now := clock()
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	ski, err := keyIdentifier(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("hubca: interception CA key identifier: %w", err)
	}
	short := serialHex(serial)
	if len(short) > 8 {
		short = short[:8]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"cloop"},
			CommonName:   "cloop egress interception CA " + short,
		},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(InterceptCALifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}
	if err := constrain(tmpl, names); err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("hubca: sign the interception CA: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("hubca: parse the interception CA: %w", err)
	}
	return &InterceptCA{
		cert: cert, certPEM: pemCert(der), names: names, clock: clock,
		key: key, leaves: map[string]*tls.Certificate{},
	}, nil
}

// OpenInterceptCA opens an interception CA a hub process minted with
// NewInterceptCAWithKey, from its certificate and its key (Task 20541): the
// certificate a session's record keeps, the key the session's token derives.
// The certificate must be an interception CA — a CA with critical name
// constraints — and certify key; a key that does not match is refused, so a
// record whose certificate was swapped opens nothing.
func OpenInterceptCA(certPEM []byte, key *ecdsa.PrivateKey, clock func() time.Time) (*InterceptCA, error) {
	if key == nil {
		return nil, errors.New("hubca: no key to open the interception CA with")
	}
	if clock == nil {
		clock = time.Now
	}
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("hubca: the interception CA's certificate is not one PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("hubca: parse the interception CA: %w", err)
	}
	if !cert.IsCA || !cert.PermittedDNSDomainsCritical || !Constrained(cert) {
		return nil, errors.New("hubca: the certificate is not a name-constrained CA")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("hubca: the key does not belong to the interception CA's certificate")
	}
	return &InterceptCA{
		cert: cert, certPEM: pemCert(block.Bytes), names: ConstraintNames(cert), clock: clock,
		key: key, leaves: map[string]*tls.Certificate{},
	}, nil
}

// Certificate returns the CA certificate.
func (c *InterceptCA) Certificate() *x509.Certificate { return c.cert }

// CertPEM returns the CA certificate, PEM-encoded: what the workload trusts.
// Public.
func (c *InterceptCA) CertPEM() []byte { return append([]byte(nil), c.certPEM...) }

// Names returns the names the CA's constraints permit, and everything beneath
// each DNS name.
func (c *InterceptCA) Names() []string { return append([]string(nil), c.names...) }

// Permits reports whether the CA's name constraints permit host, a concrete
// DNS name or address.
func (c *InterceptCA) Permits(host string) bool {
	norm, err := NormalizeSANs([]string{hostName(host)})
	if err != nil || len(norm) != 1 {
		return false
	}
	return permits(c.cert, norm[0])
}

// hostName is host as a certificate names it: lower-case, without the
// trailing dot of a fully-qualified name.
func hostName(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// Retire drops the CA's key and leaves: a session that ended mints nothing
// more. Idempotent.
func (c *InterceptCA) Retire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retired = true
	c.key = nil
	c.leaves = map[string]*tls.Certificate{}
	c.order = nil
}

// Leaf returns a certificate for exactly host, minting one when none is cached
// or the cached one is within an hour of its end. host must be a name the CA's
// constraints permit.
func (c *InterceptCA) Leaf(host string) (*tls.Certificate, error) {
	norm, err := NormalizeSANs([]string{hostName(host)})
	if err != nil || len(norm) != 1 {
		return nil, fmt.Errorf("%w: %q is not a host name or address", ErrNotPermitted, host)
	}
	name := norm[0]
	if !permits(c.cert, name) {
		return nil, fmt.Errorf("%w: %s is outside the names it is constrained to (%s)", ErrNotPermitted, name,
			strings.Join(c.names, ", "))
	}
	now := c.clock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.retired || c.key == nil {
		return nil, errors.New("hubca: the interception CA was retired with its session")
	}
	if l, ok := c.leaves[name]; ok && l.Leaf != nil && l.Leaf.NotAfter.Sub(now) > interceptLeafRenew {
		return l, nil
	}
	l, err := c.issueLeaf(name, now)
	if err != nil {
		return nil, err
	}
	if _, cached := c.leaves[name]; !cached {
		c.order = append(c.order, name)
		if len(c.order) > maxInterceptLeaves {
			delete(c.leaves, c.order[0])
			c.order = c.order[1:]
		}
	}
	c.leaves[name] = l
	return l, nil
}

// issueLeaf signs a leaf for name. The caller holds mu.
func (c *InterceptCA) issueLeaf(name string, now time.Time) (*tls.Certificate, error) {
	dns, ips, err := splitSANs([]string{name})
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("hubca: generate a key for %s: %w", name, err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(InterceptLeafLifetime)
	if notAfter.After(c.cert.NotAfter) {
		notAfter = c.cert.NotAfter
	}
	// The common name is the DNS name, and an address's leaf has none: a
	// verifier that finds no DNS name in a leaf checks its common name against
	// the CA's DNS constraints — GnuTLS does, whatever the name looks like —
	// and a CA vouching for addresses alone permits no DNS name.
	cn := ""
	if len(dns) > 0 {
		cn = dns[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization:       []string{"cloop"},
			OrganizationalUnit: []string{"egress proxy"},
			CommonName:         cn,
		},
		NotBefore:             now.Add(-backdate),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
		AuthorityKeyId:        c.cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("hubca: sign a certificate for %s: %w", name, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("hubca: parse the certificate for %s: %w", name, err)
	}
	pair := tlsPair(leaf, key)
	return &pair, nil
}
