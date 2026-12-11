package egressbroker

// present.go presents a proxy-only credential on one request, as its scheme
// does, and sends the request (Task 20539).
//
// The static schemes (inject.go) are a header, a query parameter or a cookie
// written into the request as stored. The others are worked out per request:
//
//   - digest answers the destination's 401 challenge and sends the request
//     again (digest.go), so its body is held whole;
//   - oauth2_client_credentials and oauth2_refresh_token present an access
//     token the proxy obtains from the credential's token endpoint and caches
//     per binding (oauth.go);
//   - aws_sigv4 signs the request, over the SHA-256 of its body unless the
//     credential signs an unsigned payload (sigv4.go);
//   - mtls_client_cert is presented in the TLS handshake the proxy makes to
//     the destination (intercept.go), and adds nothing to the request.
//
// Whatever the scheme, the workload's own Authorization, Proxy-Authorization
// and Cookie fields never go out beside a credential written into the request,
// and every value the proxy presents — and every value it worked out from the
// credential for one request, a Digest response or a signature — is scrubbed
// from the answer.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// exchange is one request the proxy sends to a destination: the request as
// built — the workload's, framed afresh, with no credential in it yet — the
// credential a binding presents on it, if any, and the client that sends it.
type exchange struct {
	p    *Proxy
	sess *Session
	out  *http.Request
	inj  *secretbroker.Injection
	rt   http.RoundTripper
	host string
	port int
	// tls says the request goes over TLS, for the Host field's default port.
	tls bool

	// held is the request's body when the scheme needed it whole.
	held *heldBody
	// extra are values worked out from the credential for this request that
	// its answer is scrubbed of as well: a Digest response, a signature.
	extra []string
	// rejected is the destination rejecting the credential presented. Its
	// answer is relayed, and the failure recorded once it has been.
	rejected error
	// tls13 records that the request's own connection was made with a TLS
	// 1.3 handshake, after which a destination refuses a client certificate
	// (see clientCertDropped).
	tls13 atomic.Bool

	scrubMu   sync.Mutex
	scrubBase *scrubber
	scrubAll  *scrubber
}

// close gives back what the exchange held.
func (x *exchange) close() {
	if x.held != nil {
		x.held.release()
	}
}

// authority is the destination as a Host field names it.
func (x *exchange) authority() string {
	if x.tls {
		return hostAuthority(x.host, x.port, 443)
	}
	return hostAuthority(x.host, x.port, 80)
}

// hostAuthority writes host and port as a Host field does: the port left out
// when it is the scheme's default, an IPv6 address in brackets.
func hostAuthority(host string, port, defaultPort int) string {
	if port == defaultPort {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// what names the credential for a refusal: its scheme and binding.
func (x *exchange) what() string {
	return fmt.Sprintf("the %s credential bound under %s", x.inj.Credential.Scheme, x.inj.BindingID)
}

// send presents the credential, as its scheme does, and sends the request. A
// failure of the scheme's own — a body too large to hold, no access token, a
// challenge it cannot answer — wraps one of the sentinels presentationErr
// recognises; any other error is the round trip's.
func (x *exchange) send(ctx context.Context) (*http.Response, error) {
	if x.inj == nil {
		return x.rt.RoundTrip(x.out)
	}
	switch x.inj.Credential.Scheme {
	case secretbroker.AuthBasic, secretbroker.AuthBearer, secretbroker.AuthHeader, secretbroker.AuthQuery,
		secretbroker.AuthCookie:
		x.p.presentOn(x.sess, x.out, x.inj)
		return x.rt.RoundTrip(x.out)
	case secretbroker.AuthMTLSClientCert:
		// The certificate is in the handshake rt makes; the request is the
		// workload's as it is, its own Authorization included.
		x.out.Trailer = nil
		x.p.recordPresented(x.sess, x.inj)
		x.out = x.out.WithContext(httptrace.WithClientTrace(x.out.Context(), &httptrace.ClientTrace{
			TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
				if err == nil && cs.Version == tls.VersionTLS13 {
					x.tls13.Store(true)
				}
			},
		}))
		return x.rt.RoundTrip(x.out)
	case secretbroker.AuthDigest:
		return x.digest(ctx)
	case secretbroker.AuthOAuth2ClientCredentials, secretbroker.AuthOAuth2RefreshToken:
		return x.oauth(ctx)
	case secretbroker.AuthAWSSigV4:
		return x.sigv4(ctx)
	}
	return nil, fmt.Errorf("%w: %s credentials are not presented by this proxy", ErrCredentialRefused,
		x.inj.Credential.Scheme)
}

// stripForCredential removes what the workload sent that a credential written
// into the request replaces or could be read beside.
func stripForCredential(out *http.Request) {
	deleteHeaders(out.Header, strippedHeaders...)
	// Trailers can be read by a destination as if they were headers.
	out.Trailer = nil
}

// recordPresented counts a credential presented on a request and records the
// values it presented with the session — its stored secret values, and extra
// ones such as an access token — so every answer the session gets is
// scrubbed of them, and the hub is told the new ones (Options.OnPresent).
func (p *Proxy) recordPresented(sess *Session, inj *secretbroker.Injection, extra ...string) {
	countInjection(inj.Credential.Scheme)
	values := append(inj.Credential.SecretValues(), extra...)
	if fresh := sess.present(inj.BindingID, values); len(fresh) > 0 && p.opts.OnPresent != nil {
		p.opts.OnPresent(Presented{
			SessionID: sess.ID, RunID: sess.RunID, ProjectID: sess.ProjectID, ExecutorID: sess.ExecutorID,
			BindingID: inj.BindingID, SecretName: inj.SecretName, Values: fresh,
		})
	}
}

// scrubber is what the exchange's answer is scrubbed with: everything the
// session presented, and the exchange's own extra values. Asked on every
// write of a streaming answer, so a value the session presents meanwhile is
// masked from then on.
func (x *exchange) scrubber() *scrubber {
	base := x.sess.scrubber()
	x.scrubMu.Lock()
	defer x.scrubMu.Unlock()
	if len(x.extra) == 0 {
		return base
	}
	if x.scrubAll == nil || x.scrubBase != base {
		x.scrubBase = base
		x.scrubAll = newScrubber(append(x.sess.presentedValues(), x.extra...))
	}
	return x.scrubAll
}

// addExtra adds values the answer is scrubbed of.
func (x *exchange) addExtra(vs ...string) {
	x.scrubMu.Lock()
	defer x.scrubMu.Unlock()
	x.extra = append(x.extra, vs...)
	x.scrubAll = nil
}

// recordRejected writes the destination's refusal of the credential to the
// trail and the counter, once its answer has been relayed — or abandoned by a
// workload that hung up, which does not make the refusal any less one.
func (x *exchange) recordRejected() {
	if x.rejected == nil {
		return
	}
	err := scrubErr(x.rejected, x.scrubber())
	countInjectionRefusal(err)
	x.p.broker.auditRequest(x.sess, secretbroker.ActionEgressRequest, x.host, x.port, err, "")
}

// presentationErr reports whether err is a scheme's own refusal, which goes to
// the workload as it is rather than as a failure to reach the destination.
func presentationErr(err error) bool {
	for _, s := range []error{ErrBodyTooLarge, ErrProxyBusy, ErrTokenEndpoint, ErrChallenge, ErrSigningRefused,
		ErrCredentialRefused, ErrInvalidRequest} {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

// discard drains a little of an answer the proxy does not relay, so its
// connection can be used again, and closes it.
func discard(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}

// replayable reports whether a request can be sent again: its body is held,
// or it has none. A request without a body still has a reader as Go's HTTP/2
// server and the plain-HTTP path frame it; its length of zero is what says
// there is nothing to read.
func (x *exchange) replayable() bool {
	return x.held != nil || x.out.Body == nil || x.out.Body == http.NoBody || x.out.ContentLength == 0
}
