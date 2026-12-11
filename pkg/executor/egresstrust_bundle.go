package executor

// egresstrust_bundle.go is the workload's half of the egress trust (Task
// 20541): at the start of a cloop process whose environment names the
// session's interception CA (EgressCAFileEnvKey), a copy of the sandbox's own
// system trust store with the CA added, and the variables the common TLS
// stacks read pointed at it.
//
// It has to happen here, inside the sandbox. OpenSSL's SSL_CERT_FILE, Python's
// REQUESTS_CA_BUNDLE, curl's CURL_CA_BUNDLE and the rest *replace* a program's
// trust store rather than add to it, so a bundle holding the CA alone would
// break every host the proxy does not intercept; and only the sandbox can read
// its own store — the hub has no idea which roots, corporate ones included, an
// image carries. Node.js, which has an additive variable, and git, which has a
// per-URL one, are set by the driver and need nothing from here.
//
// The CA is constrained to the bound hosts by critical name constraints, so a
// bundle carrying it lets a program trust the proxy for those hosts and for
// nothing else; every other host is verified against the roots that were
// there before.

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// EgressTrustBundleEnvKey marks a process tree whose bundle is made: the path
// of the bundle, so a cloop started beneath the first one does not make
// another.
const EgressTrustBundleEnvKey = "CLOOP_EGRESS_TRUST_BUNDLE"

// EgressTrustBundleVars are the variables PrepareEgressTrust points at a
// bundle holding the system's roots and the session's CA, each of which
// replaces its program's trust store when set.
var EgressTrustBundleVars = []string{
	"SSL_CERT_FILE",      // OpenSSL, and with it Ruby, PHP, Python's ssl module, Go, curl's tool
	"REQUESTS_CA_BUNDLE", // Python requests
	"CURL_CA_BUNDLE",     // curl, and requests when the above is unset
	"PIP_CERT",           // pip, which vendors certifi
	"AWS_CA_BUNDLE",      // the AWS CLI and SDKs, for an aws_sigv4 binding
}

// systemTrustBundles are the places Linux distributions keep their trust
// store as one PEM file, in the order Go's crypto/x509 reads them.
var systemTrustBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Gentoo, Alpine, Arch
	"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL 6
	"/etc/ssl/ca-bundle.pem",                            // openSUSE
	"/etc/pki/tls/cacert.pem",                           // OpenELEC
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
	"/etc/ssl/cert.pem",                                 // Alpine, macOS
}

const (
	// maxTrustStoreBytes bounds a trust store read to copy. A distribution's
	// is about 200 KiB.
	maxTrustStoreBytes    = 8 << 20
	egressBundleDirPrefix = "cloop-egress-trust-"
	egressBundleFileName  = "bundle.pem"
)

// EgressTrustEnv is the process environment PrepareEgressTrust reads and
// writes: os.Getenv and os.Setenv in a cloop process, a map in a test.
type EgressTrustEnv struct {
	Getenv func(string) string
	Setenv func(string, string) error
	// TempDir is where the bundle's directory is made; "" is os.TempDir.
	TempDir string
	// Stores overrides systemTrustBundles, for a test.
	Stores []string
}

// PrepareEgressTrust makes the bundle for a process whose environment names an
// interception CA and points EgressTrustBundleVars at it. It does nothing when
// none is named, or when a cloop above this one already made it. A variable
// that already named a readable bundle of the workload's own is pointed at a
// copy of that bundle with the CA added, so a corporate root it carried is
// kept.
//
// It returns the directory it made, for the caller to remove when the process
// tree is done, and an error saying why the bundle could not be made; the
// variables are then left as they were, and only Node and git — set by the
// driver — trust the proxy.
func PrepareEgressTrust(env EgressTrustEnv) (string, error) {
	getenv, setenv := env.Getenv, env.Setenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if setenv == nil {
		setenv = os.Setenv
	}
	caPath := strings.TrimSpace(getenv(EgressCAFileEnvKey))
	if caPath == "" {
		return "", nil
	}
	if made := strings.TrimSpace(getenv(EgressTrustBundleEnvKey)); made != "" {
		if _, err := os.Stat(made); err == nil {
			return "", nil
		}
	}
	ca, err := readPEMCerts(caPath, MaxEgressTrustPEMBytes)
	if err != nil {
		return "", fmt.Errorf("egress trust: the interception CA at %s: %w", caPath, err)
	}
	stores := env.Stores
	if stores == nil {
		stores = systemTrustBundles
	}
	var system []byte
	for _, p := range stores {
		if b, err := readPEMCerts(p, maxTrustStoreBytes); err == nil {
			system = b
			break
		}
	}
	dir, err := os.MkdirTemp(env.TempDir, egressBundleDirPrefix)
	if err != nil {
		return "", fmt.Errorf("egress trust: a directory for the bundle: %w", err)
	}
	done := false
	defer func() {
		if !done {
			_ = os.RemoveAll(dir)
		}
	}()
	// The directory and its files are readable by everyone: they hold
	// certificates, and a program the run starts under another uid reads
	// them too.
	if err := os.Chmod(dir, 0o755); err != nil {
		return "", fmt.Errorf("egress trust: %w", err)
	}

	write := func(name string, base []byte) (string, error) {
		path := filepath.Join(dir, name)
		data := append(append([]byte(nil), base...), '\n')
		data = append(append(data, ca...), '\n')
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return "", err
		}
		return path, os.Chmod(path, 0o644)
	}

	var shared string
	if len(system) > 0 {
		if shared, err = write(egressBundleFileName, system); err != nil {
			return "", fmt.Errorf("egress trust: write the bundle: %w", err)
		}
	}
	set := map[string]string{}
	for i, name := range EgressTrustBundleVars {
		own := strings.TrimSpace(getenv(name))
		if own != "" {
			// The workload's own bundle, kept and joined by the CA.
			if b, err := readPEMCerts(own, maxTrustStoreBytes); err == nil {
				path, err := write(fmt.Sprintf("%02d-%s.pem", i, strings.ToLower(name)), b)
				if err != nil {
					return "", fmt.Errorf("egress trust: write the bundle for %s: %w", name, err)
				}
				set[name] = path
				continue
			}
		}
		if shared == "" {
			continue
		}
		set[name] = shared
	}
	// Node's bundle, joined to the NODE_EXTRA_CA_CERTS the run's environment
	// named before the driver pointed it at the bundle (EgressNodeBaseEnvKey).
	if base := strings.TrimSpace(getenv(EgressNodeBaseEnvKey)); base != "" {
		node := strings.TrimSpace(getenv(NodeCAEnvKey))
		baseCerts, berr := readPEMCerts(base, maxTrustStoreBytes)
		nodeCerts, nerr := readPEMCerts(node, MaxEgressTrustPEMBytes+maxTrustStoreBytes)
		if berr == nil && nerr == nil {
			path := filepath.Join(dir, "node-extra-ca.pem")
			data := append(append(append([]byte(nil), baseCerts...), '\n'), nodeCerts...)
			if err := os.WriteFile(path, append(data, '\n'), 0o644); err == nil {
				_ = os.Chmod(path, 0o644)
				set[NodeCAEnvKey] = path
			}
		}
	}
	if len(set) == 0 {
		return "", errors.New("egress trust: no system trust store was found to add the interception CA to; " +
			"tools that read SSL_CERT_FILE and the like will not trust the proxy for the bound hosts " +
			"(Node.js and git still do)")
	}
	marker := shared
	if marker == "" {
		for _, v := range set {
			marker = v
			break
		}
	}
	for name, path := range set {
		if err := setenv(name, path); err != nil {
			return "", fmt.Errorf("egress trust: set %s: %w", name, err)
		}
	}
	if err := setenv(EgressTrustBundleEnvKey, marker); err != nil {
		return "", fmt.Errorf("egress trust: set %s: %w", EgressTrustBundleEnvKey, err)
	}
	done = true
	return dir, nil
}

// readPEMCerts reads a PEM file of certificates, bounded, and refuses one that
// holds no certificate or anything other than certificates.
func readPEMCerts(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("it is larger than %d bytes", limit)
	}
	rest := data
	n := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if strings.Contains(block.Type, "PRIVATE") {
			// Never copied into a bundle a sandbox's programs read.
			return nil, fmt.Errorf("it holds a %q block", block.Type)
		}
		if block.Type != "CERTIFICATE" {
			// Some distributions' bundles carry TRUSTED CERTIFICATE blocks
			// (OpenSSL's auxiliary form); skipped, not fatal.
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			continue
		}
		n++
	}
	if n == 0 {
		return nil, errors.New("it holds no certificate")
	}
	return bytes.TrimRight(data, "\n"), nil
}
