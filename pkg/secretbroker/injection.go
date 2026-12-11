package secretbroker

// Injection bindings: which destinations the hub's egress proxy presents a
// proxy-only credential to, and for which project (Task 20537).
//
// A grant names who may *hold* a credential. A binding names where the hub
// may *present* one on a project's behalf, which is a different authority with
// a different shape: one project, never a wildcard; and a list of destinations
// — a scheme, a host or a one-label wildcard under a registrable domain, a
// port, and for https an optional path prefix and set of methods. The proxy
// asks ProxyCredential, per request or connection, whether the run's project
// has a binding naming the destination it is about to reach, and presents the
// credential if so. The run never sees it.
//
// What a binding may name is validated strictly, because a binding that is too
// wide hands the credential to whoever answers at the far end:
//
//   - no bare "*", and no wildcard over a public suffix (*.com, *.co.uk,
//     *.github.io, *.s3.amazonaws.com): each is many owners' hosts at once;
//   - no loopback, link-local, multicast or cloud metadata address, and no
//     localhost — the hub's own services are not a destination;
//   - no cleartext http unless the destination says so (Cleartext): every hop
//     would read the credential, so presenting one there is an explicit choice;
//   - no TRACE or CONNECT method, which echo or tunnel what they are given;
//   - no destination the project's runs cannot reach anyway, by the effective
//     firewall or an egress grant the hub resolved for it (ProjectReach);
//   - no destination another active binding of the same project also names
//     (same scheme and port, overlapping host, path and methods), which would
//     leave the proxy to guess which credential to present.
//
// Who may bind follows the rest of the broker. A personal secret is bound by
// its owner alone (SpendableBy), and an egress_credential is never shareable,
// so nobody else spends it. Whether the caller may attach credentials to the
// project is the hub's RBAC on that project's own scope, which the broker asks
// through ProjectAuthority and which fails closed when it is not supplied.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/fwpolicy"
	"github.com/blechschmidt/cloop/pkg/netfilter"
)

// Binding errors.
var (
	// ErrInvalidBinding: a binding or one of its destinations failed
	// validation.
	ErrInvalidBinding = errors.New("secretbroker: invalid injection binding")
	// ErrBindingNotFound: no binding with that ID exists.
	ErrBindingNotFound = errors.New("secretbroker: injection binding not found")
	// ErrBindingConflict: another active binding of the project already names
	// a destination this one names, or already binds the same secret.
	ErrBindingConflict = errors.New("secretbroker: conflicting injection binding")
	// ErrBindingsUnsupported: the broker's store keeps no bindings.
	ErrBindingsUnsupported = errors.New("secretbroker: this store keeps no injection bindings")
	// ErrBindForbidden: the caller may not attach credentials to the project,
	// or may not remove this binding.
	ErrBindForbidden = errors.New("secretbroker: not allowed to bind credentials to this project")
	// ErrDestinationUnreachable: the project's runs cannot reach the
	// destination — no egress grant names it and no firewall lets it through
	// — so a credential for it would be presented nowhere.
	ErrDestinationUnreachable = errors.New("secretbroker: the project's runs cannot reach this destination")
	// ErrNoInjection: no active binding of the run's project names the
	// destination. The ordinary answer for most requests, not a refusal.
	ErrNoInjection = errors.New("secretbroker: no injection binding names this destination")
	// ErrInjectionRefused: a binding was asked for and is not presented — it
	// is another project's, it no longer stands, its secret is gone, or what
	// the secret holds does not fit the destination.
	ErrInjectionRefused = errors.New("secretbroker: injection refused")
	// ErrBindingUnreadable: whether a binding stands could not be read — the
	// store failed, which says nothing about the binding. InjectionStands
	// answers it so a caller checking on a timer asks again rather than end
	// what the binding serves over one failed read (Task 20541).
	ErrBindingUnreadable = errors.New("secretbroker: the binding could not be read")
)

// Limits on a binding.
const (
	maxBindingDestinations = 32
	maxPathPrefixLen       = 1024
)

// injectableMethods are the request methods a credential may be presented on.
// TRACE echoes the request — injected headers included — back to the client,
// and CONNECT asks the far end to tunnel elsewhere; neither is ever one.
var injectableMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true,
}

// InjectableMethod reports whether a credential may be presented on an HTTP
// request with this method at all, whatever a binding lists.
func InjectableMethod(method string) bool { return injectableMethods[method] }

// Destination is one place a binding lets its credential be presented.
type Destination struct {
	// Scheme is ProtocolHTTPS, ProtocolSSH, or ProtocolHTTP with Cleartext.
	Scheme string `json:"scheme"`
	// Host is an exact host name or address literal, or a wildcard over one
	// leftmost label: "*.api.example.com" names eu.api.example.com and not
	// api.example.com itself, nor a.eu.api.example.com.
	Host string `json:"host"`
	// Port is the destination port: 443 or 22 when the scheme's default.
	Port int `json:"port"`
	// PathPrefix, https only, limits the binding to requests for that path
	// or below it, on a segment boundary: /v1 names /v1 and /v1/x, not /v10.
	PathPrefix string `json:"path_prefix,omitempty"`
	// Methods, https only, limits the binding to these request methods.
	// Empty means every method a credential may be presented on.
	Methods []string `json:"methods,omitempty"`
	// Cleartext accepts an http destination (Task 20538): the credential is
	// presented on plain HTTP, where every hop between the hub and the
	// destination can read it. Required for scheme http, refused on any
	// other; never for a client certificate, which only TLS can carry.
	Cleartext bool `json:"cleartext,omitempty"`
	// WebSocket lets the proxy present the credential on a WebSocket upgrade
	// to the destination (Task 20538). Without it an upgrade to a host the
	// proxy presents a credential to is refused: past the handshake the
	// connection is a stream of frames the proxy relays without parsing, and
	// the destination's answers on it are scrubbed of the credential only as
	// raw bytes.
	WebSocket bool `json:"websocket,omitempty"`
	// AgentForwarding, X11Forwarding and PortForwarding are an ssh
	// destination's (Task 20540): whether the egress proxy's SSH relay
	// carries the run's agent forwarding, its X11 forwarding, and its port
	// forwarding — local, remote and Unix-socket forwards — between the run
	// and the server. Each is refused without its flag. An agent forwarded is
	// the run's own: the relay presents the bound credential itself and
	// lends the server no agent of the hub's.
	AgentForwarding bool `json:"agent_forwarding,omitempty"`
	X11Forwarding   bool `json:"x11_forwarding,omitempty"`
	PortForwarding  bool `json:"port_forwarding,omitempty"`
	// Commands is an ssh destination's too (Task 20540): whether the relay
	// runs anything on the server beyond git's own services — a shell, any
	// command, the sftp subsystem. Without it the relay runs
	// git-upload-pack, git-receive-pack and git-upload-archive and nothing
	// else. That is all a forge needs, and it keeps out of the run's reach
	// the other commands a forge's SSH server answers for the account, such
	// as minting an access token or printing its recovery codes.
	Commands bool `json:"commands,omitempty"`
	// Branches, an ssh destination's too, narrows where a git push over the
	// relay may go, within the git proxy's own allowlist, as a GitHub
	// grant's branches do: a ref must match both. Empty adds nothing.
	Branches []string `json:"branches,omitempty"`
}

// forwards reports whether the destination sets anything only an ssh
// destination may: forwarding, commands, branches.
func (d Destination) forwards() bool {
	return d.AgentForwarding || d.X11Forwarding || d.PortForwarding || d.Commands || len(d.Branches) > 0
}

// ParseDestination reads a destination written as a URL —
// "https://*.api.example.com:8443/v1" or "ssh://git.example.com:2222" — with
// the methods it is limited to, if any. The result is normalized.
func ParseDestination(raw string, methods ...string) (Destination, error) {
	s := strings.TrimSpace(raw)
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return Destination{}, bindingErr("destination %q has no scheme (write https://host or ssh://host)", clip(s, 80))
	}
	authority, p := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, p = rest[:i], rest[i:]
	}
	if strings.ContainsAny(authority, "@?#") {
		return Destination{}, bindingErr("destination %q has userinfo, a query or a fragment; name a host and port only", clip(s, 80))
	}
	host, port := authority, 0
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return Destination{}, bindingErr("destination %q has an unterminated IPv6 literal", clip(s, 80))
		}
		host = authority[1:end]
		if tail := authority[end+1:]; tail != "" {
			ps, ok := strings.CutPrefix(tail, ":")
			if !ok {
				return Destination{}, bindingErr("destination %q has text after its IPv6 literal", clip(s, 80))
			}
			n, err := strconv.Atoi(ps)
			if err != nil {
				return Destination{}, bindingErr("destination %q has an invalid port", clip(s, 80))
			}
			port = n
		}
	} else if i := strings.LastIndexByte(authority, ':'); i >= 0 {
		n, err := strconv.Atoi(authority[i+1:])
		if err != nil {
			return Destination{}, bindingErr("destination %q has an invalid port", clip(s, 80))
		}
		host, port = authority[:i], n
	}
	return Destination{Scheme: scheme, Host: host, Port: port, PathPrefix: p, Methods: methods}.Normalize()
}

// Normalize validates a destination and returns its canonical form: the
// scheme and host lower-cased, the default port filled in, the path prefix
// without a trailing slash, the methods upper-cased and sorted.
func (d Destination) Normalize() (Destination, error) {
	out := Destination{Scheme: strings.ToLower(strings.TrimSpace(d.Scheme))}
	switch out.Scheme {
	case ProtocolHTTPS, ProtocolSSH:
		if d.Cleartext {
			return Destination{}, bindingErr("destination %s://%s is marked cleartext, which only an http destination is", out.Scheme, clip(d.Host, 80))
		}
	case ProtocolHTTP:
		if !d.Cleartext {
			return Destination{}, bindingErr("destination scheme http is cleartext, where every hop between the hub and %s reads the credential; bind https, or mark the destination cleartext to accept that", clip(d.Host, 80))
		}
		out.Cleartext = true
	default:
		return Destination{}, bindingErr("destination scheme %q is not https or ssh", clip(d.Scheme, 20))
	}

	host, err := normalizeBindingHost(d.Host)
	if err != nil {
		return Destination{}, err
	}
	out.Host = host

	switch {
	case d.Port == 0 && out.Scheme == ProtocolHTTPS:
		out.Port = 443
	case d.Port == 0 && out.Scheme == ProtocolHTTP:
		out.Port = 80
	case d.Port == 0:
		out.Port = 22
	case d.Port < 1 || d.Port > 65535:
		return Destination{}, bindingErr("destination %s has port %d, outside 1-65535", host, d.Port)
	default:
		out.Port = d.Port
	}

	if out.Scheme == ProtocolSSH {
		if strings.TrimSpace(d.PathPrefix) != "" {
			return Destination{}, bindingErr("ssh destination %s has a path prefix; paths are an https destination's", host)
		}
		if len(d.Methods) > 0 {
			return Destination{}, bindingErr("ssh destination %s lists methods; methods are an https destination's", host)
		}
		if d.WebSocket {
			return Destination{}, bindingErr("ssh destination %s allows WebSockets, which are an https destination's", host)
		}
		out.AgentForwarding, out.X11Forwarding, out.PortForwarding = d.AgentForwarding, d.X11Forwarding, d.PortForwarding
		out.Commands = d.Commands
		if len(d.Branches) > 0 {
			if err := validateBranches(d.Branches); err != nil {
				return Destination{}, bindingErr("ssh destination %s: %s", host,
					strings.TrimPrefix(err.Error(), ErrInvalidConstraint.Error()+": "))
			}
			out.Branches = append([]string(nil), d.Branches...)
		}
		return out, nil
	}
	if d.forwards() {
		return Destination{}, bindingErr("destination %s://%s sets SSH commands, forwarding or branches, which only an ssh destination does", out.Scheme, host)
	}
	out.WebSocket = d.WebSocket

	if out.PathPrefix, err = normalizePathPrefix(d.PathPrefix); err != nil {
		return Destination{}, err
	}
	seen := map[string]bool{}
	for _, m := range d.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		switch {
		case m == "TRACE" || m == "CONNECT":
			return Destination{}, bindingErr("destination %s lists %s, which a credential is never presented on: %s",
				host, m, map[string]string{
					"TRACE":   "it echoes the request, credential included, back to the client",
					"CONNECT": "it asks the far end to tunnel somewhere else",
				}[m])
		case !injectableMethods[m]:
			return Destination{}, bindingErr("destination %s lists %q, not one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS", host, clip(m, 20))
		case seen[m]:
			return Destination{}, bindingErr("destination %s lists %s twice", host, m)
		}
		seen[m] = true
		out.Methods = append(out.Methods, m)
	}
	sort.Strings(out.Methods)
	return out, nil
}

// normalizeBindingHost validates a destination host: a DNS name in its ASCII
// form, an address literal, or a wildcard over one leftmost label of a name
// that is not a public suffix.
func normalizeBindingHost(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	switch {
	case h == "":
		return "", bindingErr("destination has no host")
	case h == "*" || h == "*.*" || strings.HasPrefix(h, "*.*"):
		return "", bindingErr("destination host %q matches every host; name one, or a wildcard over a domain you control", clip(raw, 80))
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.Zone() != "" {
			return "", bindingErr("destination host %s carries a zone; name the address alone", clip(raw, 80))
		}
		addr = addr.Unmap()
		if why := refusedAddressHost(addr.String()); why != "" {
			return "", bindingErr("destination host %s is refused: %s", addr, strings.TrimPrefix(why, "which is "))
		}
		return addr.String(), nil
	}
	wildcard := strings.HasPrefix(h, "*.")
	base := strings.TrimPrefix(h, "*.")
	if strings.ContainsAny(base, "*?") {
		return "", bindingErr("destination host %q has a wildcard inside it; a wildcard is a whole leftmost label (*.example.com)", clip(raw, 80))
	}
	if err := checkDNSName(base); err != nil {
		return "", bindingErr("destination host %q is not a host name: %s", clip(raw, 80), err.Error())
	}
	if why := refusedAddressHost(base); why != "" {
		return "", bindingErr("destination host %s is refused: %s", clip(raw, 80), strings.TrimPrefix(why, "which is "))
	}
	if wildcard {
		if !strings.Contains(base, ".") {
			return "", bindingErr("destination host %s is a wildcard over a top-level domain", h)
		}
		if suffix, _ := publicsuffix.PublicSuffix(base); suffix == base {
			return "", bindingErr("destination host %s is a wildcard over the public suffix %s, under which anybody may register a name; bind the hosts you mean", h, base)
		}
	}
	return h, nil
}

// checkDNSName validates an ASCII DNS name: labels of letters, digits and
// inner dashes, at most 63 bytes each and 253 in all, the last not numeric.
func checkDNSName(name string) error {
	if len(name) > 253 {
		return errors.New("it is longer than 253 characters")
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if l == "" {
			return errors.New("it has an empty label")
		}
		if len(l) > 63 {
			return errors.New("it has a label longer than 63 characters")
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return errors.New("a label starts or ends with a dash")
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if c >= 0x80 {
				return errors.New("it is not ASCII; give its punycode (xn--) form")
			}
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return errors.New("it holds a character a host name cannot")
			}
		}
	}
	// Every top-level domain starts with a letter. A name that does not is an
	// address in some other notation — 127.1, 2130706433, 0x7f000001 — which
	// a resolver may read as one, and the address checks above never saw.
	if c := labels[len(labels)-1][0]; c < 'a' || c > 'z' {
		return errors.New("its last label does not start with a letter, as every top-level domain does " +
			"(an address in another notation, such as 127.1 or 0x7f000001, is refused)")
	}
	return nil
}

// normalizePathPrefix validates an https path prefix: absolute, made of plain
// path characters, with no dot segment, empty segment, percent-encoding or
// backslash — each of which is a second spelling of a path, and a prefix with
// two spellings is a prefix a request can walk around.
func normalizePathPrefix(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return "", nil
	}
	if len(p) > maxPathPrefixLen {
		return "", bindingErr("path prefix is longer than %d characters", maxPathPrefixLen)
	}
	if p[0] != '/' {
		return "", bindingErr("path prefix %q does not start with /", clip(p, 80))
	}
	p = strings.TrimSuffix(p, "/")
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(isAlnum(c) || strings.IndexByte("/-._~!$&'()*+,=:@", c) >= 0) {
			return "", bindingErr("path prefix %q holds %q; use plain path characters (no %%-encoding, ';' parameters, query or fragment)", clip(p, 80), string(c))
		}
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", bindingErr("path prefix %q has an empty or dot segment", clip(p, 80))
		}
	}
	return p, nil
}

// String renders a destination for an audit row and an error: a URL, and the
// methods it is limited to.
func (d Destination) String() string {
	host := d.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	s := d.Scheme + "://" + host + ":" + strconv.Itoa(d.Port) + d.PathPrefix
	if len(d.Methods) > 0 {
		s += " (" + strings.Join(d.Methods, ",") + ")"
	}
	if d.WebSocket {
		s += " [websocket]"
	}
	if d.Commands {
		s += " [commands]"
	}
	if len(d.Branches) > 0 {
		s += " [branches: " + strings.Join(d.Branches, ",") + "]"
	}
	var fwd []string
	if d.AgentForwarding {
		fwd = append(fwd, "agent")
	}
	if d.X11Forwarding {
		fwd = append(fwd, "x11")
	}
	if d.PortForwarding {
		fwd = append(fwd, "port")
	}
	if len(fwd) > 0 {
		s += " [forwarding: " + strings.Join(fwd, ",") + "]"
	}
	return s
}

// NamesHost reports whether the destination names host, a concrete,
// normalized host: its own name, or one label under a wildcard's base.
func (d Destination) NamesHost(host string) bool { return d.matchesHost(host) }

// matchesHost reports whether a destination host names host, which is a
// concrete, normalized host.
func (d Destination) matchesHost(host string) bool {
	base, wildcard := strings.CutPrefix(d.Host, "*.")
	if !wildcard {
		return d.Host == host
	}
	label, ok := strings.CutSuffix(host, "."+base)
	return ok && label != "" && !strings.Contains(label, ".")
}

// Matches reports whether a request for scheme://host:port with this path and
// method falls under the destination. host is a concrete, normalized host; a
// path with a dot segment, an empty segment, a backslash or percent-encoding
// matches no prefix, since the server may read it as a path the prefix does
// not cover.
func (d Destination) Matches(scheme, host string, port int, reqPath, method string) bool {
	if d.Scheme != scheme || d.Port != port || !d.matchesHost(host) {
		return false
	}
	if d.Scheme == ProtocolSSH {
		return true
	}
	if !InjectableMethod(method) || (len(d.Methods) > 0 && !hasString(d.Methods, method)) {
		return false
	}
	return pathUnder(d.PathPrefix, reqPath)
}

// pathUnder reports whether reqPath is prefix or below it. A path a server
// might read as another — with percent-encoding, a backslash, a ';' path
// parameter (Tomcat and Jetty read /v1/..;/admin as /admin), anything outside
// printable ASCII, a dot segment or an empty one — is under no prefix.
func pathUnder(prefix, reqPath string) bool {
	if prefix == "" {
		return true
	}
	for i := 0; i < len(reqPath); i++ {
		if c := reqPath[i]; c < 0x21 || c > 0x7e || c == '%' || c == '\\' || c == ';' {
			return false
		}
	}
	for _, seg := range strings.Split(strings.TrimPrefix(reqPath, "/"), "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	if strings.Contains(reqPath, "//") {
		return false
	}
	return reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/")
}

// destinationsOverlap reports whether some request would fall under both.
func destinationsOverlap(a, b Destination) bool {
	if a.Scheme != b.Scheme || a.Port != b.Port || !hostsOverlap(a.Host, b.Host) {
		return false
	}
	if a.Scheme == ProtocolSSH {
		return true
	}
	if a.PathPrefix != "" && b.PathPrefix != "" && a.PathPrefix != b.PathPrefix &&
		!strings.HasPrefix(a.PathPrefix, b.PathPrefix+"/") && !strings.HasPrefix(b.PathPrefix, a.PathPrefix+"/") {
		return false
	}
	if len(a.Methods) == 0 || len(b.Methods) == 0 {
		return true
	}
	for _, m := range a.Methods {
		if hasString(b.Methods, m) {
			return true
		}
	}
	return false
}

// hostsOverlap reports whether some host is named by both. Two different
// one-label wildcards never name the same host.
func hostsOverlap(a, b string) bool {
	switch aw, bw := strings.HasPrefix(a, "*."), strings.HasPrefix(b, "*."); {
	case a == b:
		return true
	case aw && !bw:
		return Destination{Host: a}.matchesHost(b)
	case bw && !aw:
		return Destination{Host: b}.matchesHost(a)
	}
	return false
}

func bindingErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidBinding, fmt.Sprintf(format, args...))
}

// UnbindCause is why a binding ended, when something other than a person
// unbinding it ended it.
type UnbindCause string

const (
	// UnbindSecretDeleted: the secret was deleted.
	UnbindSecretDeleted UnbindCause = "secret_deleted"
	// UnbindOwnerOffboarded: the secret's owner was offboarded.
	UnbindOwnerOffboarded UnbindCause = "owner_offboarded"
	// UnbindProjectDeleted: the project was deleted.
	UnbindProjectDeleted UnbindCause = "project_deleted"
)

// InjectionBinding ties one egress_credential secret to one project and the
// destinations the egress proxy may present it to for that project's runs.
type InjectionBinding struct {
	ID           string        `json:"id"`
	SecretID     string        `json:"secret_id"`
	ProjectID    string        `json:"project_id"`
	Destinations []Destination `json:"destinations"`
	// Owner is the secret's owner when it is personal, denormalised as a
	// grant's is, so a binding left behind by a deleted secret still says
	// whose credential it presented.
	Owner     string    `json:"owner,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
	// UnboundAt is when the binding ended; zero while it stands. A binding
	// is never deleted: what was presented where, and until when, is history
	// the trail and the dashboard keep.
	UnboundAt     time.Time   `json:"unbound_at,omitempty"`
	UnboundBy     string      `json:"unbound_by,omitempty"`
	UnboundCause  UnbindCause `json:"unbound_cause,omitempty"`
	UnboundReason string      `json:"unbound_reason,omitempty"`
	// SuspendedAt is when the binding was suspended because its owner was
	// deactivated at the identity provider, as a grant is (Task 20415), and
	// SuspendedBy which SCIM credential did it. Zero while not suspended.
	SuspendedAt time.Time `json:"suspended_at,omitempty"`
	SuspendedBy string    `json:"suspended_by,omitempty"`
}

// Personal reports whether the binding presents a personally-owned secret.
func (ib InjectionBinding) Personal() bool { return strings.TrimSpace(ib.Owner) != "" }

// Standing reports whether the binding has not been unbound — usable, or
// suspended and able to be again.
func (ib InjectionBinding) Standing() bool { return ib.UnboundAt.IsZero() }

// DenyReason says why the binding cannot be presented, or "" when it can.
func (ib InjectionBinding) DenyReason() string {
	if !ib.UnboundAt.IsZero() {
		r := "binding " + ib.ID + " was unbound at " + ib.UnboundAt.UTC().Format(time.RFC3339)
		if ib.UnboundCause != "" {
			r += " (" + string(ib.UnboundCause) + ")"
		}
		return r
	}
	if !ib.SuspendedAt.IsZero() {
		return "binding " + ib.ID + " was suspended at " + ib.SuspendedAt.UTC().Format(time.RFC3339) +
			": its owner was deactivated at the identity provider"
	}
	return ""
}

// Active reports whether the binding may be presented.
func (ib InjectionBinding) Active() bool { return ib.DenyReason() == "" }

// VisibleTo reports whether v may see the binding: one over a shared secret,
// anyone who may see secrets; one over a personal secret, its owner and an
// admin — the rule a grant follows.
func (ib InjectionBinding) VisibleTo(v Viewer) bool {
	if !ib.Personal() || v.Admin {
		return true
	}
	want := NormalizeOwner(v.Identity)
	return want != "" && NormalizeOwner(ib.Owner) == want
}

// Summary renders the destinations for an audit row.
func (ib InjectionBinding) Summary() string {
	parts := make([]string, 0, len(ib.Destinations))
	for _, d := range ib.Destinations {
		parts = append(parts, d.String())
	}
	return strings.Join(parts, " ")
}

// Matching returns the binding's destination a request falls under.
func (ib InjectionBinding) Matching(scheme, host string, port int, reqPath, method string) (Destination, bool) {
	for _, d := range ib.Destinations {
		if d.Matches(scheme, host, port, reqPath, method) {
			return d, true
		}
	}
	return Destination{}, false
}

// BindingStore is the optional Store extension that keeps injection bindings.
// A broker over a store without it binds nothing (ErrBindingsUnsupported).
// A store that implements it also ends a secret's standing bindings when the
// secret is deleted.
type BindingStore interface {
	// PutInjectionBinding inserts a new binding, unless conflicts refuses it.
	// The store hands conflicts the standing bindings of ib's project, read
	// in the same write transaction as the insert, so two hub processes
	// binding the same destinations at once cannot both succeed: the second
	// to take the write lock sees the first. An error from conflicts is
	// returned as it is and nothing is written. An ID already present is an
	// error too: a binding is never rewritten.
	PutInjectionBinding(ib InjectionBinding, conflicts func(standing []InjectionBinding) error) error
	// GetInjectionBinding returns one binding, or a wrapped
	// ErrBindingNotFound.
	GetInjectionBinding(id string) (InjectionBinding, error)
	// ListInjectionBindings returns every binding, ended ones included.
	ListInjectionBindings() ([]InjectionBinding, error)
	// UnbindInjectionBinding ends a standing binding, reporting whether it
	// was standing. Ending one that already ended keeps its first record.
	UnbindInjectionBinding(id string, at time.Time, by string, cause UnbindCause, reason string) (bool, error)
}

// ProjectBindingLister is the optional BindingStore extension that lists one
// project's standing bindings by its index, rather than every binding ever
// made: what the egress proxy asks on each request.
type ProjectBindingLister interface {
	ListProjectInjectionBindings(projectID string) ([]InjectionBinding, error)
}

func (b *Broker) bindingStore() (BindingStore, bool) {
	bs, ok := b.store.(BindingStore)
	return bs, ok
}

// KeepsBindings reports whether this broker's store keeps injection bindings.
func (b *Broker) KeepsBindings() bool {
	_, ok := b.bindingStore()
	return ok
}

// ProjectAuthority is the hub's RBAC, asked for one project: may the caller
// attach credentials to it?
//
// The hub answers from the caller's role on that project's own scope, as it
// answers a project-scoped secret route: a shared secret needs secret.grant
// there, a personal one secret.own. Reading a project — project.read, a viewer
// role, or the project being on another project's readers list — never
// answers yes: those let a person or a run read the project, and a binding
// spends a credential in it.
type ProjectAuthority interface {
	MayBind(projectID string, s Secret) error
}

// ProjectAuthorityFunc adapts a function to ProjectAuthority.
type ProjectAuthorityFunc func(projectID string, s Secret) error

// MayBind implements ProjectAuthority.
func (f ProjectAuthorityFunc) MayBind(projectID string, s Secret) error { return f(projectID, s) }

// ProjectReach is what one project's runs can reach, as the hub resolved it:
// the egress grants they may redeem at the egress proxy, and the effective
// firewall of the network they run on. A binding is refused for a destination
// neither lets through. The zero value reaches nothing.
type ProjectReach struct {
	// ProjectID is the project this was resolved for; a binding is checked
	// only against its own project's reach.
	ProjectID string
	// Unfiltered says the runs have a network nothing narrows: a host run, a
	// container executor with no egress filter.
	Unfiltered bool
	// Firewall is the effective IP-layer firewall of the runs' network, the
	// executor's and the project's levels composed (fwpolicy.Effective). Nil
	// when the runs have no direct network.
	Firewall *executor.FirewallRules
	// Egress are the egress grants the runs may redeem.
	Egress []EgressReach
}

// EgressReach is one egress grant, as far as reach is concerned.
type EgressReach struct {
	GrantID string
	// Hosts are the grant's host patterns, in the egress grant syntax: an
	// exact name, "*.example.com" for its subdomains at any depth, or "*".
	Hosts []string
	// CIDRs are the grant's address prefixes.
	CIDRs []string
	// Ports are the grant's ports.
	Ports []int
}

// Reaches reports whether the project's runs reach d, and through what — or
// why not.
func (r ProjectReach) Reaches(d Destination) (bool, string) {
	if r.Unfiltered {
		return true, "the project's runs reach the network unfiltered"
	}
	addr, isAddr := netip.Addr{}, false
	if a, err := netip.ParseAddr(d.Host); err == nil {
		addr, isAddr = a, true
	}
	for _, g := range r.Egress {
		if !hasInt(g.Ports, d.Port) {
			continue
		}
		if egressHostsCover(g.Hosts, d.Host) {
			return true, "egress grant " + g.GrantID
		}
		if isAddr && cidrsContain(g.CIDRs, addr) {
			return true, "egress grant " + g.GrantID
		}
	}
	if r.Firewall != nil {
		ok, why := firewallReaches(*r.Firewall, d, addr, isAddr)
		if ok {
			return true, why
		}
		return false, "no egress grant of the project names " + d.Host + ":" + strconv.Itoa(d.Port) + ", and " + why
	}
	return false, "no egress grant of the project names " + d.Host + ":" + strconv.Itoa(d.Port) +
		", and its runs have no other network"
}

// egressHostsCover reports whether egress host patterns cover every host a
// destination host names.
func egressHostsCover(patterns []string, host string) bool {
	base, wildcard := strings.CutPrefix(host, "*.")
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p), "."))
		switch {
		case p == "*":
			return true
		case !wildcard && (Constraints{Hosts: []string{p}}).AllowsHost(host):
			return true
		case wildcard && strings.HasPrefix(p, "*."):
			// "*.example.com" covers every subdomain of example.com at any
			// depth, so it covers *.example.com and *.api.example.com.
			if suffix := p[2:]; base == suffix || strings.HasSuffix(base, "."+suffix) {
				return true
			}
		}
	}
	return false
}

func cidrsContain(cidrs []string, addr netip.Addr) bool {
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil && p.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func hasInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// firewallReaches reports whether IP-layer rules let a run reach d. An address
// is evaluated exactly, by the policy the packet filter compiles; a host name
// has no address to evaluate, so it is reached only through rules that open
// the public Internet on its port — a firewall of address ranges alone cannot
// vouch for a name.
func firewallReaches(rules executor.FirewallRules, d Destination, addr netip.Addr, isAddr bool) (bool, string) {
	n, err := rules.Normalize()
	if err != nil {
		return false, "its firewall does not parse: " + err.Error()
	}
	if len(n.AllowPorts) > 0 && !hasInt(n.AllowPorts, d.Port) {
		return false, "its firewall opens no port " + strconv.Itoa(d.Port)
	}
	if isAddr {
		in, err := fwpolicy.Input(n)
		if err != nil {
			return false, "its firewall does not compile: " + err.Error()
		}
		pol, err := netfilter.Compile(in)
		if err != nil {
			return false, "its firewall does not compile: " + err.Error()
		}
		if v, why := pol.Evaluate(addr, uint16(d.Port), netfilter.ProtoTCP); v != netfilter.VerdictAllow {
			return false, "its firewall refuses " + addr.String() + ":" + strconv.Itoa(d.Port) + " (" + why + ")"
		}
		return true, "the project's firewall"
	}
	if n.AllowPublicInternet {
		return true, "the project's firewall, which opens the public Internet"
	}
	return false, "its firewall names address ranges only, which cannot vouch for a host name; grant the host through the egress proxy, or bind an address"
}

// ─── binding ───────────────────────────────────────────────────────────────

// BindRequest describes a binding to create.
type BindRequest struct {
	// SecretRef is an egress_credential secret's ID or name.
	SecretRef string
	// ProjectID is the project whose runs the credential is presented for.
	ProjectID    string
	Destinations []Destination
	Actor        string
	// Viewer is who binds. A personal secret is bound by its owner alone.
	Viewer Viewer
	// Authority is the hub's answer to whether Viewer may attach credentials
	// to ProjectID. Nil refuses.
	Authority ProjectAuthority
	// Reach is what ProjectID's runs can reach. Its zero value reaches
	// nothing, so a caller that resolves none binds nothing.
	Reach ProjectReach
}

// Bind ties an egress_credential secret to a project and the destinations the
// egress proxy may present it to.
func (b *Broker) Bind(ctx context.Context, req BindRequest) (InjectionBinding, error) {
	if err := ctx.Err(); err != nil {
		return InjectionBinding{}, err
	}
	project := NormalizeProjectID(req.ProjectID)
	ev := Event{
		Action: ActionEgressCredentialBind, Actor: req.Actor, ProjectID: project,
		Subject: string(SubjectProject) + ":" + project,
	}
	store, ok := b.bindingStore()
	if !ok {
		return InjectionBinding{}, b.denyf(ev, ErrBindingsUnsupported, "bind %q", SafeRef(req.SecretRef))
	}
	s, err := resolveSecret(b.store, req.SecretRef)
	if err != nil {
		return InjectionBinding{}, b.denyf(ev, ErrSecretNotFound, "resolve %q: %v", SafeRef(req.SecretRef), err)
	}
	ev.SecretID, ev.SecretName, ev.Kind = s.ID, s.Name, s.Kind

	// Whose credential it is comes first, before anything about the project
	// or the destinations, so a refusal over somebody else's secret says so.
	if err := checkSpendable(s, req.Viewer); err != nil {
		return InjectionBinding{}, b.denyErr(ev, err)
	}
	if !s.Kind.ProxyOnly() {
		return InjectionBinding{}, b.denyf(ev, ErrInvalidKind,
			"%s is a %s secret; bindings present %s secrets through the egress proxy, and %s secrets are granted instead",
			s.Name, s.Kind, KindEgressCredential, s.Kind)
	}
	scheme, err := EgressCredentialScheme(s)
	if err != nil {
		return InjectionBinding{}, b.denyErr(ev, err)
	}

	if project == "" || strings.ContainsAny(project, "*?") {
		return InjectionBinding{}, b.denyf(ev, ErrInvalidBinding,
			"a binding names one project, not %q", clip(req.ProjectID, 80))
	}
	if req.Authority == nil {
		return InjectionBinding{}, b.denyf(ev, ErrBindForbidden,
			"nobody established that %s may attach credentials to %s", nonEmpty(req.Actor, "the caller"), project)
	}
	if err := req.Authority.MayBind(project, s); err != nil {
		return InjectionBinding{}, b.denyf(ev, ErrBindForbidden, "%s may not bind credentials to %s: %v",
			nonEmpty(req.Actor, "the caller"), project, err)
	}

	dests, err := normalizeDestinations(req.Destinations)
	if err != nil {
		return InjectionBinding{}, b.denyErr(ev, err)
	}
	ev.Constraints = InjectionBinding{Destinations: dests}.Summary()
	for _, d := range dests {
		if !scheme.presentsOver(d.Scheme) {
			if d.Scheme == ProtocolHTTP {
				return InjectionBinding{}, b.denyf(ev, ErrInvalidBinding,
					"%s is a %s credential, which only a TLS handshake carries, and %s is cleartext", s.Name, scheme, d)
			}
			return InjectionBinding{}, b.denyf(ev, ErrInvalidBinding,
				"%s is a %s credential, presented to %s destinations, and %s is not one", s.Name, scheme, scheme.Protocol(), d)
		}
		// A client certificate is presented in the TLS handshake, before any
		// request, and stays with the connection: every later request on it
		// carries the certificate whatever its path or method, so a limit on
		// either would not hold.
		if scheme == AuthMTLSClientCert && (d.PathPrefix != "" || len(d.Methods) > 0) {
			return InjectionBinding{}, b.denyf(ev, ErrInvalidBinding,
				"%s is a client certificate, presented for the whole connection to %s:%d; a path prefix or "+
					"method list on it would not hold, so bind the host and port alone", s.Name, d.Host, d.Port)
		}
		if d.Scheme == ProtocolSSH {
			covered, err := sshPinCovers(s, d.Host, d.Port)
			if err != nil {
				return InjectionBinding{}, b.denyErr(ev, err)
			}
			if !covered {
				return InjectionBinding{}, b.denyf(ev, ErrInvalidBinding,
					"%s's known_hosts has no entry for %s, so the proxy could not verify the server it presents the credential to; add one, or bind a host it names",
					s.Name, d)
			}
		}
	}
	if NormalizeProjectID(req.Reach.ProjectID) != project {
		return InjectionBinding{}, b.denyf(ev, ErrDestinationUnreachable,
			"the reach given is for %q, not %s", clip(req.Reach.ProjectID, 80), project)
	}
	for _, d := range dests {
		if ok, why := req.Reach.Reaches(d); !ok {
			return InjectionBinding{}, b.denyf(ev, ErrDestinationUnreachable, "%s: %s", d, why)
		}
	}
	// An OAuth 2.0 credential is exchanged at its token endpoint, which the
	// proxy reaches on the run's behalf: a binding may not take the run's
	// project anywhere its runs could not go themselves.
	if scheme == AuthOAuth2ClientCredentials || scheme == AuthOAuth2RefreshToken {
		ep, err := tokenEndpointOf(s)
		if err != nil {
			return InjectionBinding{}, b.denyErr(ev, err)
		}
		if ok, why := req.Reach.Reaches(ep); !ok {
			return InjectionBinding{}, b.denyf(ev, ErrDestinationUnreachable,
				"%s's token endpoint %s: %s", s.Name, ep, why)
		}
	}

	id, err := newID("ibd")
	if err != nil {
		return InjectionBinding{}, err
	}
	ib := InjectionBinding{
		ID: id, SecretID: s.ID, ProjectID: project, Destinations: dests,
		Owner: s.Owner, CreatedAt: b.now(), CreatedBy: req.Actor,
	}
	ev.BindingID = ib.ID
	// The conflict check runs inside the store's write transaction, against
	// the project's standing bindings as that transaction reads them, so a
	// binding another hub process makes at the same moment is either seen
	// here or sees this one.
	var conflict error
	if err := store.PutInjectionBinding(ib, func(standing []InjectionBinding) error {
		conflict = bindingConflict(ib, standing)
		return conflict
	}); err != nil {
		if conflict != nil {
			return InjectionBinding{}, b.denyErr(ev, conflict)
		}
		return InjectionBinding{}, b.denyf(ev, ErrInvalidBinding, "store binding: %v", err)
	}

	ev.Decision = DecisionAllow
	ev.Reason = "presents " + string(scheme) + " for " + project
	b.emit(ev)
	return ib, nil
}

// normalizeDestinations validates a binding's destination list: at least one,
// at most maxBindingDestinations, each normalized, none overlapping another.
func normalizeDestinations(in []Destination) ([]Destination, error) {
	if len(in) == 0 {
		return nil, bindingErr("a binding names at least one destination")
	}
	if len(in) > maxBindingDestinations {
		return nil, bindingErr("a binding names at most %d destinations, not %d", maxBindingDestinations, len(in))
	}
	out := make([]Destination, 0, len(in))
	for _, d := range in {
		n, err := d.Normalize()
		if err != nil {
			return nil, err
		}
		for _, prev := range out {
			if destinationsOverlap(prev, n) {
				return nil, bindingErr("destinations %s and %s overlap; name each request once", prev, n)
			}
		}
		out = append(out, n)
	}
	return out, nil
}

// bindingConflict refuses ib against the other bindings: the same secret
// already bound to the project, or a destination another standing binding of
// the project already names. A suspended binding still counts — it is lifted
// as it was, and would then collide.
func bindingConflict(ib InjectionBinding, others []InjectionBinding) error {
	for _, o := range others {
		if o.ID == ib.ID || !o.Standing() || o.ProjectID != ib.ProjectID {
			continue
		}
		if o.SecretID == ib.SecretID {
			return fmt.Errorf("%w: the secret is already bound to %s by binding %s; unbind it first", ErrBindingConflict, ib.ProjectID, o.ID)
		}
		for _, d := range ib.Destinations {
			for _, od := range o.Destinations {
				if destinationsOverlap(d, od) {
					return fmt.Errorf("%w: %s overlaps %s of binding %s on %s, and the proxy would not know which credential to present",
						ErrBindingConflict, d, od, o.ID, ib.ProjectID)
				}
			}
		}
	}
	return nil
}

// bindingBefore orders bindings by creation, then id.
func bindingBefore(a, b InjectionBinding) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return a.ID < b.ID
}

// UnbindRequest describes a binding to end.
type UnbindRequest struct {
	BindingID string
	Actor     string
	// Viewer is who unbinds. The secret's owner may always take their
	// credential back, and an admin viewer (offboarding, the hub's own
	// cleanup) may end any binding.
	Viewer Viewer
	// Authority, when set, lets a caller with authority over the binding's
	// project remove a credential from it without owning the secret — a
	// colleague's personal one too. The hub answers it for removal: the
	// permission that withdraws a credential on that project's scope.
	Authority ProjectAuthority
	Cause     UnbindCause
	Reason    string
}

// Unbind ends a binding. Ending one that already ended reports it as it is.
func (b *Broker) Unbind(ctx context.Context, req UnbindRequest) (InjectionBinding, error) {
	if err := ctx.Err(); err != nil {
		return InjectionBinding{}, err
	}
	ev := Event{Action: ActionEgressCredentialUnbind, Actor: req.Actor, BindingID: strings.TrimSpace(req.BindingID)}
	store, ok := b.bindingStore()
	if !ok {
		return InjectionBinding{}, b.denyf(ev, ErrBindingsUnsupported, "unbind %s", ev.BindingID)
	}
	ib, err := store.GetInjectionBinding(ev.BindingID)
	if err != nil {
		return InjectionBinding{}, b.denyf(ev, ErrBindingNotFound, "%s", clip(ev.BindingID, 64))
	}
	ev.ProjectID, ev.SecretID = ib.ProjectID, ib.SecretID
	ev.Subject = string(SubjectProject) + ":" + ib.ProjectID
	ev.Constraints = ib.Summary()
	s, serr := b.store.GetSecret(ib.SecretID)
	if serr == nil {
		ev.SecretName, ev.Kind = s.Name, s.Kind
	} else {
		ev.Kind = KindEgressCredential
	}
	// The project's own authority may take a credential out of the project,
	// a colleague's personal one included: what is presented for a project's
	// runs is its maintainers' to stop. Anybody else is told the binding is
	// not there when they may not see it.
	allowed := b.mayUnbind(ib, s, serr == nil, req)
	if !allowed && !ib.VisibleTo(req.Viewer) {
		return InjectionBinding{}, b.denyf(ev, ErrBindingNotFound, "%s", ib.ID)
	}
	if !allowed {
		return InjectionBinding{}, b.denyf(ev, ErrBindForbidden, "%s may not unbind %s from %s",
			nonEmpty(req.Actor, "the caller"), ib.ID, ib.ProjectID)
	}
	if !ib.Standing() {
		return ib, nil
	}
	now := b.now()
	reason := RedactString(strings.TrimSpace(req.Reason))
	ended, err := store.UnbindInjectionBinding(ib.ID, now, req.Actor, req.Cause, reason)
	if err != nil {
		return InjectionBinding{}, b.denyf(ev, ErrBindingNotFound, "unbind %s: %v", ib.ID, err)
	}
	if !ended {
		cur, gerr := store.GetInjectionBinding(ib.ID)
		if gerr != nil {
			return InjectionBinding{}, gerr
		}
		return cur, nil
	}
	ib.UnboundAt, ib.UnboundBy, ib.UnboundCause, ib.UnboundReason = now, req.Actor, req.Cause, reason
	ev.Decision = DecisionAllow
	ev.Reason = unbindReason(req.Cause, reason)
	b.emit(ev)
	return ib, nil
}

// mayUnbind is Unbind's authorization: the owner of a personal secret, an
// admin viewer, a maintainer over a shared secret, or the project's authority.
func (b *Broker) mayUnbind(ib InjectionBinding, s Secret, haveSecret bool, req UnbindRequest) bool {
	if req.Viewer.Admin {
		return true
	}
	if ib.Personal() && NormalizeOwner(ib.Owner) == NormalizeOwner(req.Viewer.Identity) &&
		NormalizeOwner(req.Viewer.Identity) != "" {
		return true
	}
	if req.Authority == nil {
		return false
	}
	if !haveSecret {
		s = Secret{ID: ib.SecretID, Kind: KindEgressCredential, Owner: ib.Owner}
	}
	return req.Authority.MayBind(ib.ProjectID, s) == nil
}

func unbindReason(cause UnbindCause, reason string) string {
	switch {
	case cause != "" && reason != "":
		return string(cause) + ": " + reason
	case cause != "":
		return string(cause)
	}
	return reason
}

// BindingFilter narrows ListBindings.
type BindingFilter struct {
	// ProjectID keeps one project's bindings.
	ProjectID string
	// SecretRef keeps one secret's bindings.
	SecretRef string
	// StandingOnly drops bindings that were unbound.
	StandingOnly bool
}

// ListBindings returns bindings matching f, newest first. Unscoped: a caller
// serving a request narrows it with ListBindingsFor.
func (b *Broker) ListBindings(f BindingFilter) ([]InjectionBinding, error) {
	store, ok := b.bindingStore()
	if !ok {
		return nil, ErrBindingsUnsupported
	}
	all, err := store.ListInjectionBindings()
	if err != nil {
		return nil, err
	}
	secretID := ""
	if strings.TrimSpace(f.SecretRef) != "" {
		s, err := resolveSecret(b.store, f.SecretRef)
		if err != nil {
			return nil, err
		}
		secretID = s.ID
	}
	project := NormalizeProjectID(f.ProjectID)
	out := all[:0:0]
	for _, ib := range all {
		if project != "" && ib.ProjectID != project {
			continue
		}
		if secretID != "" && ib.SecretID != secretID {
			continue
		}
		if f.StandingOnly && !ib.Standing() {
			continue
		}
		out = append(out, ib)
	}
	sort.SliceStable(out, func(i, j int) bool { return bindingBefore(out[j], out[i]) })
	return out, nil
}

// ListBindingsFor is ListBindings narrowed to what v may see.
func (b *Broker) ListBindingsFor(f BindingFilter, v Viewer) ([]InjectionBinding, error) {
	all, err := b.ListBindings(f)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, ib := range all {
		if ib.VisibleTo(v) {
			out = append(out, ib)
		}
	}
	return out, nil
}

// unbindSecret ends every standing binding of a secret being deleted, each
// with its own unbind row.
func (b *Broker) unbindSecret(ctx context.Context, s Secret, actor string, cause UnbindCause, reason string) error {
	store, ok := b.bindingStore()
	if !ok {
		return nil
	}
	all, err := store.ListInjectionBindings()
	if err != nil {
		return err
	}
	var errs []error
	for _, ib := range all {
		if ib.SecretID != s.ID || !ib.Standing() {
			continue
		}
		if _, err := b.Unbind(ctx, UnbindRequest{
			BindingID: ib.ID, Actor: actor, Viewer: PrivilegedViewer(actor), Cause: cause, Reason: reason,
		}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// UnbindProject ends every standing binding of a project, for a project that
// is being deleted: a project re-created at the same path must not inherit
// the credentials the old one presented.
func (b *Broker) UnbindProject(ctx context.Context, projectID, actor, reason string) ([]InjectionBinding, error) {
	store, ok := b.bindingStore()
	if !ok {
		return nil, nil
	}
	project := NormalizeProjectID(projectID)
	all, err := store.ListInjectionBindings()
	if err != nil {
		return nil, err
	}
	var (
		out  []InjectionBinding
		errs []error
	)
	for _, ib := range all {
		if ib.ProjectID != project || !ib.Standing() {
			continue
		}
		ended, err := b.Unbind(ctx, UnbindRequest{
			BindingID: ib.ID, Actor: actor, Viewer: PrivilegedViewer(actor),
			Cause: UnbindProjectDeleted, Reason: reason,
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, ended)
	}
	return out, errors.Join(errs...)
}

// ─── presenting ────────────────────────────────────────────────────────────

// InjectionRequest is the egress proxy asking, on one run's behalf, for the
// credential to present to one destination.
type InjectionRequest struct {
	// ProjectID is the run's policy project: the project a feature's run
	// belongs to, as the egress grant it redeemed was resolved for.
	ProjectID string
	RunID     string
	// ExecutorID is the executor the run is on, for the trail.
	ExecutorID string
	// Actor is the proxy's own name in the trail.
	Actor string
	// Scheme, Host and Port are the destination; Path, RawQuery, Method and
	// Header the HTTP request, for an https destination.
	Scheme   string
	Host     string
	Port     int
	Path     string
	RawQuery string
	Method   string
	Header   http.Header
	// BindingID, when set, pins the binding the proxy expects — the one a
	// session was told about at dispatch. Another project's binding, or one
	// that no longer stands, is refused rather than skipped.
	BindingID string
	// SessionID is the egress proxy session the request arrived on, recorded
	// on the rows it causes (as their lease id).
	SessionID string
	// Schemes are the schemes the caller presents. A binding whose credential
	// is of another scheme is refused before its payload is opened. Empty
	// accepts every scheme.
	Schemes []AuthScheme
	// Record, when set, is asked before a row about a binding is written —
	// the use row of a credential presented, or the refuse row of a binding
	// that is not — and reports whether to write it. The egress proxy answers
	// yes once per session, action and binding: a run presenting a credential
	// on a thousand requests writes one use row, not a thousand. Nil writes
	// every row.
	Record func(action Action, bindingID string) bool
}

// methodOverrideHeaders ask a server to treat a request as another method.
// A credential limited to GET would otherwise go out on a POST that the
// server runs as DELETE, and one with no limit on a request run as TRACE.
var methodOverrideHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// overridesMethod reports whether a request asks the server to read it as
// another method: by a header (in any case, and with underscores for dashes,
// as a CGI environment spells it), or by a _method query parameter — percent-
// decoded, and as PHP reads a name, where ".", " " and "[" become "_".
func overridesMethod(h http.Header, rawQuery string) bool {
	for k := range h {
		norm := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "_", "-")
		for _, o := range methodOverrideHeaders {
			if norm == strings.ToLower(o) {
				return true
			}
		}
	}
	for _, kv := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		k, _, _ := strings.Cut(kv, "=")
		if dec, err := url.QueryUnescape(k); err == nil {
			k = dec
		}
		k = strings.Map(func(r rune) rune {
			if r == '.' || r == ' ' || r == '[' {
				return '_'
			}
			return r
		}, strings.TrimLeft(k, " "))
		if strings.EqualFold(k, "_method") || strings.HasPrefix(strings.ToLower(k), "_method_") {
			return true
		}
	}
	return false
}

// carriesForm reports whether a request's body is a form, where Rails,
// Laravel, Symfony and others read a _method field before the request's own
// method.
func carriesForm(h http.Header) bool {
	for _, ct := range h.Values("Content-Type") {
		mt := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
		if mt == "application/x-www-form-urlencoded" || mt == "multipart/form-data" {
			return true
		}
	}
	return false
}

// Injection is a credential the proxy presents: the binding and destination
// it presents it under, and the opened document.
type Injection struct {
	BindingID   string
	SecretID    string
	SecretName  string
	Destination Destination
	// Credential is the opened payload. It never leaves the proxy.
	Credential EgressCredential `json:"-"`
}

// ProxyCredential returns the credential the run's project has bound to a
// destination, opened, for the egress proxy to present on the run's behalf.
// The proxy resolves it once per upstream connection, not per request.
//
// It is the one path a proxy-only secret is opened by, and it returns no
// Material, lease or file: the credential goes to the proxy and stops there.
//
// Three answers besides a credential:
//
//   - ErrNoInjection, without a row: no binding of the project names the
//     destination, which is most requests.
//   - ErrInjectionRefused without a row: the request is not one a credential
//     is matched to safely — no project, an invalid host or port, a method
//     override. Its shape is the workload's to choose, so a row per request
//     would be the workload's to multiply.
//   - ErrInjectionRefused with an egress_credential.refuse row: a binding was
//     asked for and is not presented — pinned and another project's, no
//     longer standing, its secret gone, or its document no longer valid or
//     not fitting the destination.
//
// A credential presented is an egress_credential.use row.
func (b *Broker) ProxyCredential(ctx context.Context, req InjectionRequest) (*Injection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, ok := b.bindingStore()
	if !ok {
		return nil, ErrBindingsUnsupported
	}
	project := NormalizeProjectID(req.ProjectID)
	scheme := strings.ToLower(strings.TrimSpace(req.Scheme))
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	host, herr := normalizeBindingHost(req.Host)
	switch {
	case project == "":
		return nil, fmt.Errorf("%w: the request names no project", ErrInjectionRefused)
	case herr != nil:
		return nil, fmt.Errorf("%w: %v", ErrInjectionRefused, herr)
	case strings.HasPrefix(host, "*."):
		return nil, fmt.Errorf("%w: the request names a wildcard host", ErrInjectionRefused)
	case scheme != ProtocolHTTPS && scheme != ProtocolSSH && scheme != ProtocolHTTP:
		return nil, fmt.Errorf("%w: scheme %q is not https, http or ssh", ErrInjectionRefused, clip(scheme, 20))
	case req.Port < 1 || req.Port > 65535:
		return nil, fmt.Errorf("%w: port %d is outside 1-65535", ErrInjectionRefused, req.Port)
	case scheme != ProtocolSSH && overridesMethod(req.Header, req.RawQuery):
		return nil, fmt.Errorf("%w: the request asks the server to read it as another method, and is never given a credential",
			ErrInjectionRefused)
	}
	ev := Event{
		Action: ActionEgressCredentialRefuse, Actor: nonEmpty(req.Actor, "egress-proxy"),
		ProjectID: project, RunID: req.RunID, ExecutorID: req.ExecutorID, LeaseID: strings.TrimSpace(req.SessionID),
		Kind: KindEgressCredential, Host: host, Port: req.Port, BindingID: strings.TrimSpace(req.BindingID),
	}
	// refuse and refuseErr are denyf and denyErr for a row about a binding,
	// written when the caller's Record says so; the error is returned either
	// way.
	recordRefusal := func() bool {
		return req.Record == nil || req.Record(ActionEgressCredentialRefuse, ev.BindingID)
	}
	refuse := func(format string, args ...any) error {
		if !recordRefusal() {
			return wrapf(ErrInjectionRefused, format, args...)
		}
		return b.denyf(ev, ErrInjectionRefused, format, args...)
	}
	refuseErr := func(err error) error {
		if !recordRefusal() {
			return err
		}
		return b.denyErr(ev, err)
	}

	var ib InjectionBinding
	var dest Destination
	if ev.BindingID != "" {
		got, err := store.GetInjectionBinding(ev.BindingID)
		if err != nil {
			return nil, refuse("binding %s does not exist", clip(ev.BindingID, 64))
		}
		ev.SecretID, ev.Constraints = got.SecretID, got.Summary()
		if got.ProjectID != project {
			return nil, refuse("binding %s is %s's, not %s's", got.ID, got.ProjectID, project)
		}
		if why := got.DenyReason(); why != "" {
			return nil, refuse("%s", why)
		}
		d, ok := got.Matching(scheme, host, req.Port, req.Path, method)
		if !ok {
			// A request outside what the binding names is the workload's
			// choice, like one with no binding at all.
			return nil, ErrNoInjection
		}
		ib, dest = got, d
	} else {
		standing, err := b.projectBindings(store, project)
		if err != nil {
			return nil, refuse("list bindings: %v", err)
		}
		var found []InjectionBinding
		for _, cand := range standing {
			if cand.ProjectID != project || !cand.Active() {
				continue
			}
			if d, ok := cand.Matching(scheme, host, req.Port, req.Path, method); ok {
				found = append(found, cand)
				dest = d
			}
		}
		switch len(found) {
		case 0:
			return nil, ErrNoInjection
		case 1:
			ib = found[0]
		default:
			ids := make([]string, 0, len(found))
			for _, f := range found {
				ids = append(ids, f.ID)
			}
			sort.Strings(ids)
			return nil, refuse("bindings %s all name %s://%s:%d; none is presented while they overlap",
				strings.Join(ids, ", "), scheme, host, req.Port)
		}
	}
	ev.BindingID, ev.SecretID, ev.Constraints = ib.ID, ib.SecretID, dest.String()
	// A destination limited to some methods holds only if the server cannot
	// be asked to run another: a form body's _method field is such a request,
	// and the body is the workload's to shape, so the refusal writes no row.
	if len(dest.Methods) > 0 && carriesForm(req.Header) {
		return nil, fmt.Errorf("%w: %s is limited to %s, and a form body can ask the server for another method",
			ErrInjectionRefused, dest, strings.Join(dest.Methods, ", "))
	}

	s, err := b.store.GetSecret(ib.SecretID)
	if err != nil {
		why := "its secret " + ib.SecretID + " no longer exists"
		if t, desc, gone := b.deletedSecretRefusal(Grant{ID: ib.ID, SecretID: ib.SecretID}); gone {
			ev.SecretName = t.Name
			why = desc
		}
		return nil, refuse("binding %s: %s", ib.ID, why)
	}
	ev.SecretName, ev.Kind = s.Name, s.Kind
	if !s.Kind.ProxyOnly() {
		return nil, refuse("binding %s points at %s, a %s secret, which the proxy never presents", ib.ID, s.Name, s.Kind)
	}
	// The caller says what it presents. A scheme it does not is refused
	// before the payload is opened: there is no reason to decrypt what
	// nothing will present.
	if len(req.Schemes) > 0 {
		minted, err := EgressCredentialScheme(s)
		if err != nil {
			return nil, refuseErr(fmt.Errorf("%w: %w", ErrInjectionRefused, err))
		}
		if !hasScheme(req.Schemes, minted) {
			return nil, refuse("%s holds a %s credential, which the egress proxy does not present", s.Name, minted)
		}
	}
	plaintext, err := b.openSealed(s, useProxy)
	if err != nil {
		return nil, refuseErr(fmt.Errorf("%w: %w", ErrInjectionRefused, err))
	}
	doc, err := ParseEgressCredential(plaintext, b.now())
	zero(plaintext)
	if err != nil {
		return nil, refuseErr(fmt.Errorf("%w: %s: %w", ErrInjectionRefused, s.Name, err))
	}
	if !doc.Scheme.presentsOver(dest.Scheme) {
		return nil, refuse("%s holds a %s credential, which is not presented to %s", s.Name, doc.Scheme, dest)
	}
	if len(req.Schemes) > 0 && !hasScheme(req.Schemes, doc.Scheme) {
		return nil, refuse("%s holds a %s credential, which the egress proxy does not present", s.Name, doc.Scheme)
	}
	if doc.Scheme == AuthMTLSClientCert && (dest.PathPrefix != "" || len(dest.Methods) > 0) {
		return nil, refuse("%s is a client certificate, and %s limits paths or methods it cannot hold to",
			s.Name, dest)
	}
	if pin, ok := doc.Pin(); ok && strings.TrimSpace(pin.KnownHosts) != "" {
		entries, err := parseKnownHostsPatterns("known_hosts", pin.KnownHosts)
		if err != nil || !knownHostsCovers(entries, host, req.Port) {
			return nil, refuse("%s's known_hosts has no entry for %s:%d", s.Name, host, req.Port)
		}
	}
	// An OAuth 2.0 client secret goes to the token endpoint the binding was
	// validated against — the one the secret's metadata recorded at mint,
	// which Bind checked the project reaches (Task 20539) — and to no other.
	if ep, ok := doc.TokenEndpoint(); ok {
		got, gerr := ep.Normalize()
		want, werr := tokenEndpointOf(s)
		if gerr != nil || werr != nil || got.Scheme != want.Scheme || got.Host != want.Host || got.Port != want.Port {
			return nil, refuse("%s's token endpoint is not the one recorded when it was minted, which its bindings "+
				"were checked against; mint it again", s.Name)
		}
	}

	ev.Action, ev.Decision = ActionEgressCredentialUse, DecisionAllow
	ev.Reason = "presented " + doc.Summary()
	if end, ok := doc.NotAfter(); ok {
		if note := CertificateExpiryNote(end, b.now()); note != "" {
			ev.Reason += "; " + note
		}
	}
	if req.Record == nil || req.Record(ActionEgressCredentialUse, ib.ID) {
		b.emit(ev)
	}
	return &Injection{BindingID: ib.ID, SecretID: s.ID, SecretName: s.Name, Destination: dest, Credential: doc}, nil
}

// projectBindings lists a project's standing bindings, by the store's index
// when it has one.
func (b *Broker) projectBindings(store BindingStore, project string) ([]InjectionBinding, error) {
	if pl, ok := store.(ProjectBindingLister); ok {
		return pl.ListProjectInjectionBindings(project)
	}
	all, err := store.ListInjectionBindings()
	if err != nil {
		return nil, err
	}
	out := all[:0:0]
	for _, ib := range all {
		if ib.ProjectID == project && ib.Standing() {
			out = append(out, ib)
		}
	}
	return out, nil
}

func hasScheme(list []AuthScheme, s AuthScheme) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// InjectionDestinations lists the destinations a project's active bindings
// name (Task 20538): where the egress proxy may present a credential for the
// project's runs. The proxy asks it to decide which connections it terminates
// TLS on, and which hosts plain HTTP is refused to. It opens no payload and
// writes no row; the credential itself is still asked for per request, through
// ProxyCredential, which checks everything again.
func (b *Broker) InjectionDestinations(ctx context.Context, projectID string) ([]Destination, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, ok := b.bindingStore()
	if !ok {
		return nil, nil
	}
	project := NormalizeProjectID(projectID)
	if project == "" {
		return nil, nil
	}
	standing, err := b.projectBindings(store, project)
	if err != nil {
		return nil, err
	}
	var out []Destination
	for _, ib := range standing {
		if ib.ProjectID != project || !ib.Active() {
			continue
		}
		out = append(out, ib.Destinations...)
	}
	return out, nil
}

// InjectionStands reports whether a binding still presents its credential
// for a project (Task 20540): it stands, is not suspended, is the project's,
// and its secret is still there and still proxy-only. It opens nothing and
// writes no row. The SSH relay asks it of a connection it logged in through
// the binding, every half minute and when the run opens a session, so that a
// binding ended meanwhile ends the connection, without the cost of opening
// the payload each time.
func (b *Broker) InjectionStands(ctx context.Context, projectID, bindingID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	store, ok := b.bindingStore()
	if !ok {
		return ErrBindingsUnsupported
	}
	project := NormalizeProjectID(projectID)
	ib, err := store.GetInjectionBinding(strings.TrimSpace(bindingID))
	if err != nil {
		if !errors.Is(err, ErrBindingNotFound) {
			return fmt.Errorf("%w: binding %s: %v", ErrBindingUnreadable, clip(bindingID, 64), err)
		}
		return fmt.Errorf("%w: binding %s does not exist", ErrInjectionRefused, clip(bindingID, 64))
	}
	if ib.ProjectID != project {
		return fmt.Errorf("%w: binding %s is %s's, not %s's", ErrInjectionRefused, ib.ID, ib.ProjectID, project)
	}
	if why := ib.DenyReason(); why != "" {
		return fmt.Errorf("%w: %s", ErrInjectionRefused, why)
	}
	s, err := b.store.GetSecret(ib.SecretID)
	if err != nil {
		if !errors.Is(err, ErrSecretNotFound) {
			return fmt.Errorf("%w: binding %s: its secret %s: %v", ErrBindingUnreadable, ib.ID, ib.SecretID, err)
		}
		return fmt.Errorf("%w: binding %s: its secret %s no longer exists", ErrInjectionRefused, ib.ID, ib.SecretID)
	}
	if !s.Kind.ProxyOnly() {
		return fmt.Errorf("%w: binding %s points at %s, a %s secret", ErrInjectionRefused, ib.ID, s.Name, s.Kind)
	}
	return nil
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
