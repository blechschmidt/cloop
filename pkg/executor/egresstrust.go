package executor

// egresstrust.go carries what a workload needs to use the credentials the
// hub's egress proxy presents on its behalf (Task 20541), and nothing else.
//
// A proxy-only credential (pkg/secretbroker's egress_credential) never enters a
// sandbox: its project binds it to destinations, and the proxy presents it on
// the run's requests to them. For that to work the run needs three things, all
// public:
//
//   - the session's interception CA, which its TLS clients trust for the hosts
//     the project bound https credentials to. The CA carries critical X.509
//     name constraints naming those hosts (pkg/hubca), so whatever store it is
//     added to, it vouches for them and nothing else — Validate refuses a CA
//     without them, so not even a hub that has gone wrong can hand a sandbox a
//     CA that would let it read every connection;
//   - the SSH relay's known_hosts line, an @cert-authority entry for the hosts
//     the project bound ssh credentials to, keyed to a CA derived from the
//     session's token (pkg/egressbroker);
//   - an ssh_config that sends OpenSSH to those hosts through the relay, with
//     `cloop egress connect` as its ProxyCommand. The connection is opened with
//     the session credential the run's proxy variables already carry, so the
//     file holds no credential of its own.
//
// The session credential itself is not here: it travels in Spec.Env, declared
// sensitive, as it has since Task 20378. And nothing of the bound credentials
// is anywhere in a Spec, by construction — the proxy opens them per request
// and keeps them.
//
// # Where each driver puts it
//
// Every driver writes the same files (Files) into a directory of the run's —
// SandboxEgressDir, mounted read-only, in a container or a Pod; a private
// directory beside the workload for a host process — and sets the same
// variables (Vars, GitConfigPairs):
//
//	CLOOP_EGRESS_CA_FILE      the CA, for `cloop` at the workload's start to
//	                          add to a copy of the system trust store
//	                          (PrepareEgressTrust) and point SSL_CERT_FILE,
//	                          REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, PIP_CERT and
//	                          AWS_CA_BUNDLE at it
//	NODE_EXTRA_CA_CERTS       the CA (with the hub's own when the model relay
//	                          asked for Node's trust), for Claude Code
//	http.<url>.sslCAInfo      the CA, for git, per bound https host only
//	GIT_SSH_COMMAND           ssh -F <dir>/ssh_config
//	CLOOP_EGRESS_SSH_CONFIG   the same file, for an agent's own `ssh -F`
//
// The system trust store is the sandbox's own, which only the workload can
// read; that is why the combined bundle is made at the workload's start rather
// than by the hub.

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const (
	// SandboxEgressDir is where a sandbox with a filesystem of its own — a
	// container, a Pod, a container on an edge device — finds the files,
	// mounted read-only.
	SandboxEgressDir = "/etc/cloop/egress"
	// EgressCAFileName holds the session's interception CA.
	EgressCAFileName = "ca.crt"
	// EgressNodeCAFileName holds what Node.js trusts beyond its own store:
	// the interception CA, and the hub's CA when Spec.GitCA asks for Node.
	EgressNodeCAFileName = "node-ca.crt"
	// EgressKnownHostsFileName holds the SSH relay's @cert-authority line.
	EgressKnownHostsFileName = "known_hosts"
	// EgressSSHConfigFileName holds the ssh_config sending OpenSSH through
	// the relay.
	EgressSSHConfigFileName = "ssh_config"

	// EgressCAFileEnvKey names the CA file for PrepareEgressTrust.
	EgressCAFileEnvKey = "CLOOP_EGRESS_CA_FILE"
	// EgressSSHConfigEnvKey names the ssh_config.
	EgressSSHConfigEnvKey = "CLOOP_EGRESS_SSH_CONFIG"
	// GitSSHCommandEnvKey is the variable git runs ssh by.
	GitSSHCommandEnvKey = "GIT_SSH_COMMAND"
	// EgressNodeBaseEnvKey keeps a NODE_EXTRA_CA_CERTS the run's environment
	// already named, which Node's bundle supersedes: PrepareEgressTrust joins
	// the two at the workload's start, so Node trusts both.
	EgressNodeBaseEnvKey = "CLOOP_EGRESS_NODE_BASE"

	// DefaultEgressConnect is the ProxyCommand's program in a sandbox whose
	// image carries cloop on its PATH — every image a run's `cloop run`
	// starts in does.
	DefaultEgressConnect = "cloop egress connect"

	// MaxEgressTrustPEMBytes bounds the CA. One certificate is a kilobyte.
	MaxEgressTrustPEMBytes = 16 << 10
	// maxEgressTrustHosts bounds the hosts either list names, as the CA's own
	// constraints are bounded (hubca.MaxInterceptNames).
	maxEgressTrustHosts = 256
	// maxKnownHostsBytes bounds the known_hosts line.
	maxKnownHostsBytes = 32 << 10
)

// EgressTrust is the public half of a run's egress proxy session that lets it
// use the credentials its project bound (Task 20541). nil when the session
// presents none. See the file comment.
type EgressTrust struct {
	// CA is the PEM of the session's interception CA: one CA certificate
	// with critical name constraints. Empty when the project binds no https
	// destination.
	CA []byte `json:"ca,omitempty"`
	// HTTPSHosts are the https destinations the CA vouches for, as
	// "host:port" ("[addr]:port" for IPv6), host possibly "*.base" — the
	// URLs git trusts it for (GitConfigPairs).
	HTTPSHosts []string `json:"https_hosts,omitempty"`
	// SSHKnownHosts is the SSH relay's known_hosts line: "@cert-authority
	// <patterns> <key> <comment>". Empty when the project binds no ssh
	// destination.
	SSHKnownHosts string `json:"ssh_known_hosts,omitempty"`
	// SSHHosts are the line's patterns: "host" for port 22, "[host]:port"
	// otherwise.
	SSHHosts []string `json:"ssh_hosts,omitempty"`
}

// EgressTrustFile is one file of a run's egress trust directory.
type EgressTrustFile struct {
	// Name is the file's base name.
	Name string
	// Data is its content. Public.
	Data []byte
}

// Empty reports whether the trust carries nothing a driver would write.
func (t *EgressTrust) Empty() bool {
	return t == nil || (len(t.CA) == 0 && strings.TrimSpace(t.SSHKnownHosts) == "")
}

// Clone returns a deep copy.
func (t *EgressTrust) Clone() *EgressTrust {
	if t == nil {
		return nil
	}
	return &EgressTrust{
		CA:            append([]byte(nil), t.CA...),
		HTTPSHosts:    append([]string(nil), t.HTTPSHosts...),
		SSHKnownHosts: t.SSHKnownHosts,
		SSHHosts:      append([]string(nil), t.SSHHosts...),
	}
}

// Validate checks the trust as a driver is about to write it — possibly having
// received it over the wire from another machine. The CA must be one CA
// certificate whose critical name constraints confine it, every host a host,
// and the known_hosts line one @cert-authority entry for exactly SSHHosts.
func (t *EgressTrust) Validate() error {
	if t == nil {
		return nil
	}
	if t.Empty() {
		return fmt.Errorf("%w: egress_trust carries neither a CA nor a known_hosts line", ErrInvalidSpec)
	}
	if err := t.validateCA(); err != nil {
		return err
	}
	return t.validateSSH()
}

func (t *EgressTrust) validateCA() error {
	if len(t.CA) == 0 {
		if len(t.HTTPSHosts) > 0 {
			return fmt.Errorf("%w: egress_trust names https hosts but carries no CA for them", ErrInvalidSpec)
		}
		return nil
	}
	if len(t.HTTPSHosts) == 0 {
		return fmt.Errorf("%w: egress_trust carries a CA for no https host", ErrInvalidSpec)
	}
	if len(t.HTTPSHosts) > maxEgressTrustHosts {
		return fmt.Errorf("%w: egress_trust names %d https hosts; at most %d", ErrInvalidSpec,
			len(t.HTTPSHosts), maxEgressTrustHosts)
	}
	seen := map[string]bool{}
	for _, h := range t.HTTPSHosts {
		if _, _, err := SplitEgressHost(h); err != nil {
			return fmt.Errorf("%w: egress_trust https host %q: %v", ErrInvalidSpec, clipText(h, 80), err)
		}
		if seen[h] {
			return fmt.Errorf("%w: egress_trust names https host %s twice", ErrInvalidSpec, h)
		}
		seen[h] = true
	}
	if len(t.CA) > MaxEgressTrustPEMBytes {
		return fmt.Errorf("%w: egress_trust carries %d bytes of CA; at most %d", ErrInvalidSpec,
			len(t.CA), MaxEgressTrustPEMBytes)
	}
	block, rest := pem.Decode(t.CA)
	if block == nil {
		return fmt.Errorf("%w: egress_trust CA is not PEM", ErrInvalidSpec)
	}
	if block.Type != "CERTIFICATE" {
		// Nothing but a certificate, so no private key can reach a sandbox
		// through this field.
		return fmt.Errorf("%w: egress_trust CA holds a %q block; only a certificate may travel to a sandbox",
			ErrInvalidSpec, block.Type)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return fmt.Errorf("%w: egress_trust CA holds more than one PEM block", ErrInvalidSpec)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("%w: egress_trust CA does not parse: %v", ErrInvalidSpec, err)
	}
	if !cert.IsCA {
		return fmt.Errorf("%w: egress_trust CA %q is not a CA certificate", ErrInvalidSpec, cert.Subject.CommonName)
	}
	// The guarantee the whole design rests on: a CA a sandbox trusts for the
	// bound hosts vouches for nothing else. A certificate without critical
	// name constraints would be trusted for every host its TLS clients reach,
	// and one constraining names but not addresses (or the reverse) for every
	// address (or name); so both are required, and every name and range they
	// permit must be one of the hosts the CA is sent for.
	if !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) == 0 || len(cert.PermittedIPRanges) == 0 {
		return fmt.Errorf("%w: egress_trust CA %q does not constrain both the names and the addresses it vouches "+
			"for, so a sandbox trusting it would trust it for hosts nobody bound; refusing it",
			ErrInvalidSpec, cert.Subject.CommonName)
	}
	names, addrs := map[string]bool{}, map[netip.Addr]bool{}
	for _, hp := range t.HTTPSHosts {
		host, _, _ := SplitEgressHost(hp)
		if a, err := netip.ParseAddr(host); err == nil {
			addrs[a.Unmap()] = true
			continue
		}
		names[strings.ToLower(strings.TrimPrefix(host, "*."))] = true
	}
	for _, d := range cert.PermittedDNSDomains {
		d = strings.ToLower(d)
		if d == noDNSNamePlaceholder {
			continue
		}
		if !names[d] {
			return fmt.Errorf("%w: egress_trust CA %q vouches for %s, which is not a host it is sent for",
				ErrInvalidSpec, cert.Subject.CommonName, clipText(d, 80))
		}
	}
	for _, r := range cert.PermittedIPRanges {
		ones, bits := r.Mask.Size()
		a, ok := netip.AddrFromSlice(r.IP)
		if !ok || ones != bits {
			return fmt.Errorf("%w: egress_trust CA %q vouches for the range %s, not one address it is sent for",
				ErrInvalidSpec, cert.Subject.CommonName, r)
		}
		a = a.Unmap()
		if a == netip.IPv4Unspecified() {
			// The placeholder a CA for names alone carries: it permits only
			// 0.0.0.0, which no destination is.
			continue
		}
		if !addrs[a] {
			return fmt.Errorf("%w: egress_trust CA %q vouches for %s, which is not a host it is sent for",
				ErrInvalidSpec, cert.Subject.CommonName, a)
		}
	}
	return nil
}

// noDNSNamePlaceholder is the one name a CA constrained to addresses alone
// permits (pkg/hubca's): no host has it.
const noDNSNamePlaceholder = "invalid"

func (t *EgressTrust) validateSSH() error {
	line := strings.TrimSuffix(t.SSHKnownHosts, "\n")
	if strings.TrimSpace(line) == "" {
		if len(t.SSHHosts) > 0 {
			return fmt.Errorf("%w: egress_trust names ssh hosts but carries no known_hosts line for them", ErrInvalidSpec)
		}
		return nil
	}
	if len(t.SSHHosts) == 0 {
		return fmt.Errorf("%w: egress_trust carries a known_hosts line for no ssh host", ErrInvalidSpec)
	}
	if len(t.SSHHosts) > maxEgressTrustHosts {
		return fmt.Errorf("%w: egress_trust names %d ssh hosts; at most %d", ErrInvalidSpec,
			len(t.SSHHosts), maxEgressTrustHosts)
	}
	if len(line) > maxKnownHostsBytes {
		return fmt.Errorf("%w: egress_trust known_hosts line is %d bytes; at most %d", ErrInvalidSpec,
			len(line), maxKnownHostsBytes)
	}
	if strings.ContainsAny(line, "\r\n\x00") {
		return fmt.Errorf("%w: egress_trust known_hosts must be one line", ErrInvalidSpec)
	}
	fields := strings.Fields(line)
	if len(fields) < 4 || fields[0] != "@cert-authority" {
		return fmt.Errorf("%w: egress_trust known_hosts is not one @cert-authority line", ErrInvalidSpec)
	}
	patterns := strings.Split(fields[1], ",")
	if strings.Join(patterns, ",") != strings.Join(t.SSHHosts, ",") {
		return fmt.Errorf("%w: egress_trust known_hosts names %s, not the ssh hosts it is sent for (%s)",
			ErrInvalidSpec, clipText(fields[1], 120), clipText(strings.Join(t.SSHHosts, ","), 120))
	}
	for _, p := range t.SSHHosts {
		if err := checkSSHHostPattern(p); err != nil {
			return fmt.Errorf("%w: egress_trust ssh host %q: %v", ErrInvalidSpec, clipText(p, 80), err)
		}
	}
	switch fields[2] {
	case "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa":
	default:
		return fmt.Errorf("%w: egress_trust known_hosts key type %q is not one the relay uses",
			ErrInvalidSpec, clipText(fields[2], 40))
	}
	if _, err := base64.StdEncoding.DecodeString(fields[3]); err != nil {
		return fmt.Errorf("%w: egress_trust known_hosts key is not base64", ErrInvalidSpec)
	}
	return nil
}

// checkSSHHostPattern accepts a known_hosts pattern the relay writes: a host
// (port 22) or "[host]:port", host a name, an address or "*.base" — and
// nothing ssh would read as more than one host (no "!", "?", "," or a bare
// "*").
func checkSSHHostPattern(p string) error {
	host, port := p, 22
	if strings.HasPrefix(p, "[") {
		end := strings.Index(p, "]:")
		if end < 0 {
			return fmt.Errorf("a bracketed pattern needs a port")
		}
		n, err := strconv.Atoi(p[end+2:])
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("its port is not a port")
		}
		host, port = p[1:end], n
	}
	_ = port
	return checkEgressHostName(host)
}

// checkEgressHostName accepts a DNS name, an address literal, or a one-label
// wildcard over a name.
func checkEgressHostName(host string) error {
	if host == "" {
		return fmt.Errorf("no host")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	name := strings.TrimPrefix(host, "*.")
	if strings.ContainsAny(name, "*?!,[] \t'\"\\$`;|&<>()") {
		return fmt.Errorf("it holds a character a host name cannot")
	}
	if len(name) > 253 {
		return fmt.Errorf("it is longer than 253 characters")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("it has an empty or overlong label")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c >= 'A' && c <= 'Z') {
				return fmt.Errorf("it holds a character a host name cannot")
			}
		}
	}
	return nil
}

// SplitEgressHost splits an EgressTrust https host, "host:port" or
// "[addr]:port", into its parts.
func SplitEgressHost(hostPort string) (string, int, error) {
	host, portText, err := net.SplitHostPort(hostPort)
	if err != nil {
		return "", 0, fmt.Errorf("not host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("its port is not a port")
	}
	if err := checkEgressHostName(host); err != nil {
		return "", 0, err
	}
	return host, port, nil
}

// EgressHostPort renders a host and port the way HTTPSHosts holds them.
func EgressHostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// Files returns what a driver writes into the run's egress trust directory,
// which the workload sees at dir: the CA and Node's bundle, the known_hosts
// line and the ssh_config naming dir's known_hosts, whose ProxyCommand runs
// connect (DefaultEgressConnect when empty). gitCA is the run's Spec.GitCA:
// when it asks for Node's trust, Node's bundle carries its certificates beside
// the interception CA, because Node reads one file.
func (t *EgressTrust) Files(dir string, gitCA *GitCA, connect string) ([]EgressTrustFile, error) {
	if t.Empty() {
		return nil, nil
	}
	if err := checkTrustDir(dir); err != nil {
		return nil, err
	}
	var out []EgressTrustFile
	if len(t.CA) > 0 {
		out = append(out, EgressTrustFile{Name: EgressCAFileName, Data: append([]byte(nil), t.CA...)})
		node := append([]byte(nil), t.CA...)
		if gitCA != nil && gitCA.Node && len(gitCA.PEM) > 0 {
			if node[len(node)-1] != '\n' {
				node = append(node, '\n')
			}
			node = append(node, gitCA.PEM...)
		}
		out = append(out, EgressTrustFile{Name: EgressNodeCAFileName, Data: node})
	}
	if strings.TrimSpace(t.SSHKnownHosts) != "" {
		kh := strings.TrimSuffix(t.SSHKnownHosts, "\n") + "\n"
		out = append(out, EgressTrustFile{Name: EgressKnownHostsFileName, Data: []byte(kh)})
		cfg := EgressSSHConfig(t.SSHHosts, joinTrustPath(dir, EgressKnownHostsFileName), connect)
		out = append(out, EgressTrustFile{Name: EgressSSHConfigFileName, Data: []byte(cfg)})
	}
	return out, nil
}

// Vars returns the plain variables a workload whose trust directory is at dir
// runs with: paths, never a credential. GitConfigPairs is the git half.
func (t *EgressTrust) Vars(dir string) [][2]string {
	if t.Empty() {
		return nil
	}
	var out [][2]string
	if len(t.CA) > 0 {
		out = append(out,
			[2]string{EgressCAFileEnvKey, joinTrustPath(dir, EgressCAFileName)},
			[2]string{NodeCAEnvKey, joinTrustPath(dir, EgressNodeCAFileName)})
	}
	if strings.TrimSpace(t.SSHKnownHosts) != "" {
		cfg := joinTrustPath(dir, EgressSSHConfigFileName)
		out = append(out,
			[2]string{EgressSSHConfigEnvKey, cfg},
			[2]string{GitSSHCommandEnvKey, "ssh -F " + shellQuote(cfg)})
	}
	return out
}

// GitConfigPairs trusts the CA, at dir, for each https host's URL and for
// nothing else: one http.<url>.sslCAInfo per host. git matches a "*" in a
// URL's host against exactly one label, as a binding's wildcard does.
func (t *EgressTrust) GitConfigPairs(dir string) [][2]string {
	if t == nil || len(t.CA) == 0 {
		return nil
	}
	path := joinTrustPath(dir, EgressCAFileName)
	out := make([][2]string, 0, len(t.HTTPSHosts))
	for _, hp := range t.HTTPSHosts {
		host, port, err := SplitEgressHost(hp)
		if err != nil {
			continue
		}
		u := "https://" + host
		if strings.Contains(host, ":") {
			u = "https://[" + host + "]"
		}
		if port != 443 {
			u += ":" + strconv.Itoa(port)
		}
		out = append(out, [2]string{"http." + u + "/.sslCAInfo", path})
	}
	return out
}

// Apply returns env (K=V strings) with Vars set — replacing what it already
// held under those names, NODE_EXTRA_CA_CERTS included, which Node's bundle
// supersedes — and GitConfigPairs joined to its GIT_CONFIG_COUNT block.
func (t *EgressTrust) Apply(env []string, dir string) ([]string, error) {
	if t.Empty() {
		return env, nil
	}
	if err := checkTrustDir(dir); err != nil {
		return nil, err
	}
	vars := t.Vars(dir)
	if base := NodeCABase(env, dir); base != "" {
		vars = append(vars, [2]string{EgressNodeBaseEnvKey, base})
	}
	replaced := make(map[string]bool, len(vars))
	for _, kv := range vars {
		replaced[kv[0]] = true
	}
	out := make([]string, 0, len(env)+len(vars))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if replaced[name] {
			continue
		}
		out = append(out, kv)
	}
	for _, kv := range vars {
		out = append(out, kv[0]+"="+kv[1])
	}
	return WithGitConfig(out, t.GitConfigPairs(dir))
}

// NodeCABase is the NODE_EXTRA_CA_CERTS env (K=V strings) already names,
// when it is not Node's bundle in dir: the file Node's bundle would
// supersede, which the workload's cloop joins to it at start
// (EgressNodeBaseEnvKey). "" when there is none.
func NodeCABase(env []string, dir string) string {
	v := ""
	for _, kv := range env {
		if val, ok := strings.CutPrefix(kv, NodeCAEnvKey+"="); ok {
			v = strings.TrimSpace(val)
		}
	}
	if v == "" || v == joinTrustPath(dir, EgressNodeCAFileName) || strings.ContainsAny(v, "\n\r") {
		return ""
	}
	return v
}

// EgressSSHConfig renders the ssh_config(5) that sends OpenSSH to hosts — the
// relay's known_hosts patterns — through the egress proxy's SSH relay: a
// ProxyCommand running connect, the relay's known_hosts at knownHostsPath and
// no other, and no login of the workload's own (the relay presents the bound
// credential, and lets the workload in on the strength of its CONNECT). The
// name the workload typed is kept (HostName %h) whatever a later file says.
//
// After it, the user's own configuration and the system's are included for
// every other host: GIT_SSH_COMMAND's -F replaces both, and a git remote that
// is not bound should keep reaching its server the way it always has.
func EgressSSHConfig(hosts []string, knownHostsPath, connect string) string {
	if len(hosts) == 0 {
		return ""
	}
	if strings.TrimSpace(connect) == "" {
		connect = DefaultEgressConnect
	}
	seen := map[string]bool{}
	var names []string
	for _, h := range hosts {
		name := h
		if strings.HasPrefix(h, "[") {
			if end := strings.Index(h, "]"); end > 0 {
				name = h[1:end]
			}
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return "# Written by cloop for this run (Task 20541): ssh to these hosts goes through the hub's\n" +
		"# egress proxy, whose SSH relay logs in with the credential the project bound.\n" +
		"Host " + strings.Join(names, " ") + "\n" +
		"    ProxyCommand " + connect + " %r@%h:%p\n" +
		"    HostName %h\n" +
		"    UserKnownHostsFile " + knownHostsPath + "\n" +
		"    GlobalKnownHostsFile /dev/null\n" +
		"    StrictHostKeyChecking yes\n" +
		"    UpdateHostKeys no\n" +
		"    CheckHostIP no\n" +
		// The relay logs in with the binding's credential, and the workload
		// with nothing: its own keys and a password prompt have no part.
		"    PubkeyAuthentication no\n" +
		"    PasswordAuthentication no\n" +
		"    KbdInteractiveAuthentication no\n" +
		"    BatchMode yes\n" +
		"\n" +
		"Host *\n" +
		"Include ~/.ssh/config\n" +
		"Include /etc/ssh/ssh_config\n"
}

// SortedEgressHosts returns hosts sorted and without repeats.
func SortedEgressHosts(hosts []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// checkTrustDir accepts the directory a driver writes the files to: absolute,
// and nothing a shell or ssh_config would read as more than a path.
func checkTrustDir(dir string) error {
	if !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("%w: the egress trust directory %q is not absolute", ErrInvalidSpec, dir)
	}
	if strings.ContainsAny(dir, "'\"\\$`\n\r\t %") {
		return fmt.Errorf("%w: the egress trust directory %q holds a character a path in ssh_config cannot",
			ErrInvalidSpec, dir)
	}
	return nil
}

func joinTrustPath(dir, name string) string {
	return strings.TrimSuffix(dir, "/") + "/" + name
}

// shellQuote quotes a path checkTrustDir accepted for a shell command line.
func shellQuote(s string) string { return "'" + s + "'" }

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
