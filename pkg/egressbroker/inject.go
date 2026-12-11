package egressbroker

// inject.go presents a proxy-only credential on a request (Task 20538).
//
// An egress_credential (pkg/secretbroker) is bound to a project and the
// destinations it may be presented to. The proxy asks the secret broker, per
// request, whether the request falls under one of the project's bindings —
// host, port, path prefix and method all matching — and, when it does, gets
// the credential back opened. What it does with it is here: it strips what the
// workload sent that could steer or read the credential, adds the credential,
// and remembers the values it presented, so the destination's answers are
// scrubbed of them (scrub.go) and the run's output and pushes are checked for
// them by the hub (Options.OnPresent).
//
// Stripped from every request a credential is presented on, whatever its
// scheme: Authorization, Proxy-Authorization, Cookie, and every header, query
// parameter and cookie the credential itself names. A workload that sends its
// own Authorization next to the proxy's could otherwise have a destination
// act on the workload's — or answer with whichever it read first — and one
// that sends a second api_key parameter could have the destination log or
// echo the pair. Nothing the workload sends survives under a name the
// credential uses.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// Injector is what the proxy asks about the proxy-only credentials of a
// session's project. *secretbroker.Broker implements it.
type Injector interface {
	// InjectionDestinations lists where the project's active bindings
	// present a credential. It opens nothing and writes no row.
	InjectionDestinations(ctx context.Context, projectID string) ([]secretbroker.Destination, error)
	// ProxyCredential returns the credential the project has bound to the
	// request's destination, opened, or secretbroker.ErrNoInjection.
	ProxyCredential(ctx context.Context, req secretbroker.InjectionRequest) (*secretbroker.Injection, error)
}

// WithInjector lets the broker's sessions present proxy-only credentials:
// plain HTTP through the proxy and, for a session redeemed with
// RedeemRequest.Intercept, TLS to a destination a credential is bound to.
func WithInjector(inj Injector) Option {
	return func(b *Broker) {
		if inj != nil {
			b.injector = inj
		}
	}
}

// PresentedSchemes are the schemes the proxy presents: the static ones, whose
// credential is a header, a query parameter or a cookie written as stored
// (Task 20538), and those it works out per request — a Digest answer, an OAuth
// 2.0 access token, an AWS SigV4 signature — or presents in its own TLS
// handshake, a client certificate (Task 20539; present.go). A binding of any
// other scheme, an SSH one, is refused before its payload is opened.
var PresentedSchemes = []secretbroker.AuthScheme{
	secretbroker.AuthBasic, secretbroker.AuthBearer, secretbroker.AuthHeader,
	secretbroker.AuthQuery, secretbroker.AuthCookie, secretbroker.AuthDigest,
	secretbroker.AuthOAuth2ClientCredentials, secretbroker.AuthOAuth2RefreshToken,
	secretbroker.AuthAWSSigV4, secretbroker.AuthMTLSClientCert,
}

// Presented is a credential the proxy presented on a session's behalf, for
// the hub to record with the run: its output is scrubbed of the values, and a
// push carrying one is refused. Told once per session for each binding, and
// again when the binding's values change (a secret renewed in place).
type Presented struct {
	SessionID  string
	RunID      string
	ProjectID  string
	ExecutorID string
	BindingID  string
	SecretName string
	// Values are the credential's secret values, in plaintext. They go to the
	// run's redaction and push scan and nowhere else: never a log, a row or a
	// workload.
	Values []string
}

// strippedHeaders are removed from every request a credential is presented on.
var strippedHeaders = []string{"Authorization", "Proxy-Authorization", "Cookie"}

// staticSchemes are the schemes presentCredential writes: a credential that is
// a header, a query parameter or a cookie written as stored.
var staticSchemes = []secretbroker.AuthScheme{
	secretbroker.AuthBasic, secretbroker.AuthBearer, secretbroker.AuthHeader,
	secretbroker.AuthQuery, secretbroker.AuthCookie,
}

// presentCredential strips what h and u carry under a static credential's
// names and adds the credential. It reports false for any other scheme —
// one worked out per request (present.go), or one the proxy does not
// present — having changed nothing.
func presentCredential(h http.Header, u *url.URL, c secretbroker.EgressCredential) bool {
	if !staticScheme(c.Scheme) {
		return false
	}
	names := append([]string(nil), strippedHeaders...)
	var params []string
	switch {
	case c.Header != nil:
		for _, nv := range c.Header.Headers {
			names = append(names, nv.Name)
		}
	case c.Query != nil:
		for _, nv := range c.Query.Params {
			params = append(params, nv.Name)
		}
	}
	deleteHeaders(h, names...)
	if len(params) > 0 {
		u.RawQuery = stripQueryParams(u.RawQuery, params)
	}
	switch {
	case c.Basic != nil:
		h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(c.Basic.Username+":"+c.Basic.Password)))
	case c.Bearer != nil:
		h.Set("Authorization", "Bearer "+c.Bearer.Token)
	case c.Header != nil:
		for _, nv := range c.Header.Headers {
			h.Set(nv.Name, nv.Value)
		}
	case c.Query != nil:
		parts := make([]string, 0, len(c.Query.Params)+1)
		if u.RawQuery != "" {
			parts = append(parts, u.RawQuery)
		}
		for _, nv := range c.Query.Params {
			parts = append(parts, url.QueryEscape(nv.Name)+"="+url.QueryEscape(nv.Value))
		}
		u.RawQuery = strings.Join(parts, "&")
		u.ForceQuery = false
	case c.Cookie != nil:
		pairs := make([]string, 0, len(c.Cookie.Cookies))
		for _, nv := range c.Cookie.Cookies {
			pairs = append(pairs, nv.Name+"="+nv.Value)
		}
		h.Set("Cookie", strings.Join(pairs, "; "))
	}
	return true
}

func staticScheme(s secretbroker.AuthScheme) bool {
	for _, p := range staticSchemes {
		if p == s {
			return true
		}
	}
	return false
}

// deleteHeaders removes every field named any of names, whatever case it was
// stored in: an HTTP/2 request's names are lower-case, and a header map built
// by hand need not be canonical.
func deleteHeaders(h http.Header, names ...string) {
	for k := range h {
		for _, n := range names {
			if strings.EqualFold(k, n) {
				delete(h, k)
				break
			}
		}
	}
}

// stripQueryParams removes from a raw query every parameter whose name,
// percent-decoded, is one of names in any case, and leaves the rest byte for
// byte. A ';' inside a parameter is read as a separator too, as some servers
// do, so "a=1;api_key=x" loses the whole parameter rather than keeping a
// second api_key.
func stripQueryParams(raw string, names []string) string {
	if raw == "" {
		return raw
	}
	drop := func(part string) bool {
		for _, sub := range strings.Split(part, ";") {
			key, _, _ := strings.Cut(sub, "=")
			candidates := []string{key}
			if dec, err := url.QueryUnescape(key); err == nil {
				candidates = append(candidates, dec)
			}
			for _, c := range candidates {
				for _, n := range names {
					if strings.EqualFold(strings.TrimSpace(c), n) {
						return true
					}
				}
			}
		}
		return false
	}
	parts := strings.Split(raw, "&")
	kept := parts[:0]
	for _, part := range parts {
		if part == "" || !drop(part) {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, "&")
}

// hostBound reports whether any of a project's bound destinations names host,
// on any scheme and port.
func hostBound(dests []secretbroker.Destination, host string) bool {
	for _, d := range dests {
		if d.NamesHost(host) {
			return true
		}
	}
	return false
}

// boundTo returns the destinations naming scheme://host:port, for any path and
// method.
func boundTo(dests []secretbroker.Destination, scheme, host string, port int) []secretbroker.Destination {
	var out []secretbroker.Destination
	for _, d := range dests {
		if d.Scheme == scheme && d.Port == port && d.NamesHost(host) {
			out = append(out, d)
		}
	}
	return out
}

// plainCredential decides a plain-HTTP request to host:port: the credential a
// binding accepting cleartext presents on it, nothing, or a refusal; and
// whether host is one a credential of the project is bound to, whose answer
// is relayed as such (answerOptions.bound). A bound host is refused plain
// HTTP unless one of its bindings names it as a cleartext destination on that
// port — then the request goes on, carrying the credential when it falls
// under the binding. A project whose bindings cannot be read is refused
// rather than guessed at.
func (p *Proxy) plainCredential(ctx context.Context, sess *Session, host string, port int, r *http.Request) (*secretbroker.Injection, bool, error) {
	inj := p.broker.injector
	if inj == nil || sess.ProjectID == "" {
		return nil, false, nil
	}
	dests, err := inj.InjectionDestinations(ctx, sess.ProjectID)
	if err != nil {
		return nil, false, fmt.Errorf("%w: the project's credential bindings could not be read: %v", ErrCredentialRefused, err)
	}
	if !hostBound(dests, host) {
		return nil, false, nil
	}
	if len(boundTo(dests, secretbroker.ProtocolHTTP, host, port)) == 0 {
		return nil, true, fmt.Errorf("%w: a credential of the project is bound to %s, and no binding accepts cleartext to it on port %d; use https",
			ErrCleartext, host, port)
	}
	if r.ProtoMajor != 1 || r.ProtoMinor != 1 {
		return nil, true, fmt.Errorf("%w: %s; the proxy presents credentials on HTTP/1.1 and HTTP/2 only", ErrProtocolRefused, r.Proto)
	}
	got, err := inj.ProxyCredential(ctx, secretbroker.InjectionRequest{
		ProjectID: sess.ProjectID, RunID: sess.RunID, ExecutorID: sess.ExecutorID, SessionID: sess.ID,
		Scheme: secretbroker.ProtocolHTTP, Host: host, Port: port,
		Path: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery, Method: r.Method, Header: r.Header,
		Schemes: PresentedSchemes, Record: sess.recordRow,
	})
	switch {
	case err == nil:
		return got, true, nil
	case errors.Is(err, secretbroker.ErrNoInjection):
		return nil, true, nil
	}
	return nil, true, fmt.Errorf("%w: %v", ErrCredentialRefused, err)
}
