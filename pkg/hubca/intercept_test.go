package hubca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// interceptClock is a settable clock for the leaf cache tests.
type interceptClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *interceptClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *interceptClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newTestInterceptCA(t *testing.T, hosts ...string) *InterceptCA {
	t.Helper()
	ca, err := NewInterceptCA(hosts, nil)
	if err != nil {
		t.Fatalf("NewInterceptCA(%v): %v", hosts, err)
	}
	return ca
}

func caPool(ca *InterceptCA) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Certificate())
	return p
}

func TestInterceptCAIsConstrainedToTheBoundHosts(t *testing.T) {
	ca := newTestInterceptCA(t, "API.example.com.", "*.svc.example.org", "203.0.113.7", "api.example.com")
	c := ca.Certificate()
	if !c.IsCA || !c.MaxPathLenZero || c.MaxPathLen != 0 {
		t.Fatalf("not a path-length-zero CA: IsCA=%v MaxPathLen=%d zero=%v", c.IsCA, c.MaxPathLen, c.MaxPathLenZero)
	}
	if !c.PermittedDNSDomainsCritical {
		t.Error("the name constraints are not critical; a verifier that ignores them would trust the CA for every host")
	}
	if got := strings.Join(c.PermittedDNSDomains, ","); got != "api.example.com,svc.example.org" {
		t.Errorf("permitted DNS subtrees = %s", got)
	}
	if len(c.PermittedIPRanges) != 1 || c.PermittedIPRanges[0].String() != "203.0.113.7/32" {
		t.Errorf("permitted address ranges = %v", c.PermittedIPRanges)
	}
	if got := strings.Join(ca.Names(), ","); got != "203.0.113.7,api.example.com,svc.example.org" {
		t.Errorf("Names = %s", got)
	}
	if !c.NotAfter.After(time.Now().Add(InterceptCALifetime - 2*time.Hour)) {
		t.Errorf("the CA ends at %s, before the run it covers could", c.NotAfter)
	}
	// A CA vouching for addresses only permits no DNS name at all.
	addrOnly := newTestInterceptCA(t, "198.51.100.20")
	if got := addrOnly.Certificate().PermittedDNSDomains; len(got) != 1 || got[0] != noDNSName {
		t.Errorf("an address-only CA permits DNS subtrees %v", got)
	}
	if _, err := addrOnly.Leaf("example.com"); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("an address-only CA minted a leaf for a DNS name: %v", err)
	}
	// And one vouching for names only, no address.
	namesOnly := newTestInterceptCA(t, "api.example.com")
	if _, err := namesOnly.Leaf("192.0.2.1"); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("a names-only CA minted a leaf for an address: %v", err)
	}
}

func TestInterceptCARefusesNoHostsAndTooMany(t *testing.T) {
	if _, err := NewInterceptCA(nil, nil); err == nil {
		t.Error("a CA vouching for nothing was minted")
	}
	if _, err := NewInterceptCA([]string{"bad host!"}, nil); err == nil {
		t.Error("a CA for a host that is no host name was minted")
	}
	many := make([]string, 0, MaxInterceptNames+1)
	for i := 0; i <= MaxInterceptNames; i++ {
		many = append(many, "h"+strings.Repeat("x", i%5)+"-"+itoa(i)+".example.com")
	}
	if _, err := NewInterceptCA(many, nil); err == nil {
		t.Errorf("a CA for %d names was minted", len(many))
	}
}

func itoa(i int) string {
	const digits = "0123456789"
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{digits[i%10]}, b...)
		i /= 10
	}
	return string(b)
}

func TestInterceptLeavesVerifyForTheBoundHostsOnly(t *testing.T) {
	ca := newTestInterceptCA(t, "api.example.com", "*.svc.example.org", "203.0.113.7")
	for _, host := range []string{"api.example.com", "eu.svc.example.org", "203.0.113.7"} {
		l, err := ca.Leaf(host)
		if err != nil {
			t.Fatalf("Leaf(%s): %v", host, err)
		}
		opts := x509.VerifyOptions{Roots: caPool(ca), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSName: host}
		if _, err := l.Leaf.Verify(opts); err != nil {
			t.Errorf("the leaf for %s does not verify against its CA: %v", host, err)
		}
		// Exactly one name, the one asked for.
		if n := len(l.Leaf.DNSNames) + len(l.Leaf.IPAddresses); n != 1 {
			t.Errorf("the leaf for %s names %d hosts", host, n)
		}
		if ip := net.ParseIP(host); ip != nil && l.Leaf.Subject.CommonName != "" {
			t.Errorf("the address leaf carries common name %q; GnuTLS checks it against the DNS constraints", l.Leaf.Subject.CommonName)
		}
		if !l.Leaf.NotAfter.Before(time.Now().Add(InterceptLeafLifetime + time.Minute)) {
			t.Errorf("the leaf for %s lives until %s, past its lifetime", host, l.Leaf.NotAfter)
		}
	}
	for _, host := range []string{"github.com", "api.example.com.evil.net", "evil-api.example.com",
		"example.com", "198.51.100.1", "203.0.113.8", "not a host"} {
		if _, err := ca.Leaf(host); !errors.Is(err, ErrNotPermitted) {
			t.Errorf("Leaf(%q) = %v, want ErrNotPermitted", host, err)
		}
		if ca.Permits(host) {
			t.Errorf("Permits(%q) is true", host)
		}
	}
}

// forgeLeaf signs a leaf for host with the CA's key, past Leaf's own check: what
// a holder of the key could make. Verifiers must refuse it by the constraints.
func forgeLeaf(t *testing.T, ca *InterceptCA, host string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := newSerial()
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
		tmpl.Subject.CommonName = ""
	} else {
		tmpl.DNSNames = []string{host}
	}
	ca.mu.Lock()
	signer := ca.key
	ca.mu.Unlock()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Certificate(), &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestALeafForgedForAnotherHostIsRefusedByEveryVerifier(t *testing.T) {
	ca := newTestInterceptCA(t, "api.example.com", "203.0.113.7")
	good, err := ca.Leaf("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pemCert(der), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caFile := write("ca.pem", ca.Certificate().Raw)
	goodFile := write("good.pem", good.Leaf.Raw)

	for _, host := range []string{"github.com", "api.anthropic.com", "198.51.100.1"} {
		forged := forgeLeaf(t, ca, host)
		_, err := forged.Verify(x509.VerifyOptions{Roots: caPool(ca), DNSName: host,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		var inv x509.CertificateInvalidError
		if !errors.As(err, &inv) || inv.Reason != x509.CANotAuthorizedForThisName {
			t.Errorf("Go verified a leaf forged for %s, or refused it for another reason: %v", host, err)
		}
		forgedFile := write("forged-"+strings.ReplaceAll(host, ".", "_")+".pem", forged.Raw)

		if openssl, err := exec.LookPath("openssl"); err == nil {
			flag := "-verify_hostname"
			if net.ParseIP(host) != nil {
				flag = "-verify_ip"
			}
			out, err := exec.Command(openssl, "verify", "-CAfile", caFile, flag, host, forgedFile).CombinedOutput()
			if err == nil {
				t.Errorf("OpenSSL verified a leaf forged for %s:\n%s", host, out)
			} else if !strings.Contains(string(out), "subtree") {
				t.Errorf("OpenSSL refused the leaf forged for %s, but not for its name constraints:\n%s", host, out)
			}
		}
		if certtool, err := exec.LookPath("certtool"); err == nil {
			out, err := exec.Command(certtool, "--verify", "--load-ca-certificate", caFile, "--infile", forgedFile).
				CombinedOutput()
			if err == nil {
				t.Errorf("GnuTLS verified a leaf forged for %s:\n%s", host, out)
			}
		}
	}

	// And both accept what the CA issued for a host it vouches for.
	if openssl, err := exec.LookPath("openssl"); err == nil {
		out, err := exec.Command(openssl, "verify", "-CAfile", caFile, "-verify_hostname", "api.example.com", goodFile).
			CombinedOutput()
		if err != nil {
			t.Errorf("OpenSSL refused the leaf issued for api.example.com: %v\n%s", err, out)
		}
	} else {
		t.Log("openssl not installed; OpenSSL's reading of the constraints is not checked")
	}
	if certtool, err := exec.LookPath("certtool"); err == nil {
		out, err := exec.Command(certtool, "--verify", "--load-ca-certificate", caFile, "--verify-hostname",
			"api.example.com", "--infile", goodFile).CombinedOutput()
		if err != nil {
			t.Errorf("GnuTLS refused the leaf issued for api.example.com: %v\n%s", err, out)
		}
	} else {
		t.Log("certtool not installed; GnuTLS's reading of the constraints is not checked")
	}
}

func TestInterceptLeavesAreCachedAndRenewedBeforeTheyEnd(t *testing.T) {
	clock := &interceptClock{now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	ca, err := NewInterceptCA([]string{"api.example.com"}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	first, err := ca.Leaf("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	again, err := ca.Leaf("API.example.com.")
	if err != nil {
		t.Fatal(err)
	}
	if again != first {
		t.Error("a second connection to the same host got a new leaf; leaves are cached per CA")
	}
	if want := clock.Now().Add(InterceptLeafLifetime); !first.Leaf.NotAfter.Equal(want) {
		t.Errorf("leaf ends at %s, want %s", first.Leaf.NotAfter, want)
	}
	clock.Advance(InterceptLeafLifetime - interceptLeafRenew + time.Minute)
	renewed, err := ca.Leaf("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if renewed == first || !renewed.Leaf.NotAfter.After(first.Leaf.NotAfter) {
		t.Error("a leaf within an hour of its end was presented again instead of replaced")
	}
	// A leaf never outlives its CA.
	clock.Advance(InterceptCALifetime - InterceptLeafLifetime)
	late, err := ca.Leaf("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if late.Leaf.NotAfter.After(ca.Certificate().NotAfter) {
		t.Errorf("leaf ends at %s, after its CA at %s", late.Leaf.NotAfter, ca.Certificate().NotAfter)
	}
}

func TestInterceptLeafCacheIsBounded(t *testing.T) {
	ca := newTestInterceptCA(t, "*.example.net")
	for i := 0; i < maxInterceptLeaves+20; i++ {
		if _, err := ca.Leaf("h" + itoa(i) + ".example.net"); err != nil {
			t.Fatal(err)
		}
	}
	ca.mu.Lock()
	n, order := len(ca.leaves), len(ca.order)
	ca.mu.Unlock()
	if n > maxInterceptLeaves || order > maxInterceptLeaves {
		t.Errorf("the CA keeps %d leaves (%d in order), more than %d", n, order, maxInterceptLeaves)
	}
}

func TestARetiredInterceptCAMintsNothing(t *testing.T) {
	ca := newTestInterceptCA(t, "api.example.com")
	if _, err := ca.Leaf("api.example.com"); err != nil {
		t.Fatal(err)
	}
	ca.Retire()
	ca.Retire()
	if _, err := ca.Leaf("api.example.com"); err == nil {
		t.Error("a retired CA presented a leaf")
	}
	if len(ca.CertPEM()) == 0 {
		t.Error("a retired CA lost its public certificate")
	}
}
