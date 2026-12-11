package egressbroker

// answer.go relays a destination's answer, and a refusal, to a workload the
// proxy presents credentials for (Task 20538).

import (
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// errAnswerStarted marks a failure after an answer's status was written: the
// only way left to signal it is to cut the body short.
var errAnswerStarted = errors.New("egressbroker: the answer was cut short")

// answerOptions say how an answer is relayed.
type answerOptions struct {
	// scrub returns what the session's answers are scrubbed with now.
	scrub func() *scrubber
	// meter, when set, is charged for every body byte before it is written:
	// the plain-HTTP path's. A terminated connection meters its socket.
	meter func(int64) error
	// bound says the destination is one a credential of the session's
	// project is bound to. Its answer gives the workload no cookie — a
	// session the destination opens for the credential would be the
	// workload's to use on any path and method — and no partial content,
	// which can slice a value below what the scrubber recognises; and it is
	// always decoded and scrubbed.
	bound bool
	// scrubbing decodes and scrubs the answer although the destination is
	// not bound: the session has presented something, which any answer it
	// gets could carry.
	scrubbing bool
}

// writeAnswer relays a destination's answer: its status, its headers less the
// hop-by-hop ones, its body and its trailers, each scrubbed of what the
// session presented. An answer that is scrubbed is decoded from gzip or
// deflate first, and one in any other encoding is refused instead of
// relayed. An error before the status is written is returned for the caller
// to refuse with; one after it wraps errAnswerStarted, and the body is then
// cut short without what the scrubber was still holding back.
func writeAnswer(w http.ResponseWriter, method string, resp *http.Response, o answerOptions) error {
	if resp.StatusCode < 100 || resp.StatusCode > 599 {
		return fmt.Errorf("%w: the destination returned an out-of-range status %d", ErrInvalidRequest, resp.StatusCode)
	}
	h := sanitizeHeaders(resp.Header)
	scrubbing := o.bound || o.scrubbing || o.scrub() != nil
	if o.bound {
		// Authentication-Info answers the proxy's own Digest credential: its
		// rspauth is a hash of the password, which an offline guess at the
		// password starts from.
		deleteHeaders(h, boundAnswerDropped...)
		if resp.StatusCode == http.StatusPartialContent {
			return fmt.Errorf("%w: a partial answer from a destination a credential is bound to", ErrUnscrubbable)
		}
	}
	var body io.Reader = resp.Body
	if scrubbing && hasBody(method, resp.StatusCode) {
		enc, err := answerEncoding(resp.Header)
		if err != nil {
			return err
		}
		switch enc {
		case "":
		case "gzip", "x-gzip", "deflate":
			if resp.StatusCode == http.StatusPartialContent {
				return fmt.Errorf("%w: a range of a %s-encoded body cannot be decoded on its own", ErrUnscrubbable, enc)
			}
			var zr io.ReadCloser
			if enc == "deflate" {
				zr, err = zlib.NewReader(resp.Body)
			} else {
				zr, err = gzip.NewReader(resp.Body)
			}
			if err != nil {
				return fmt.Errorf("%w: the %s-encoded body does not decode", ErrUnscrubbable, enc)
			}
			defer zr.Close()
			body = zr
			deleteHeaders(h, "Content-Encoding", "Content-Length")
		default:
			return fmt.Errorf("%w: the answer is %q-encoded", ErrUnscrubbable, clipText(enc, 40))
		}
	}
	scrubHeader(h, o.scrub())
	copyHeaders(w.Header(), h)
	w.WriteHeader(resp.StatusCode)
	// The status and headers go now: an answer that streams — events, a
	// long poll — must not look hung until its first byte.
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	if !hasBody(method, resp.StatusCode) {
		return nil
	}
	var dst io.Writer = w
	var sw *scrubWriter
	if scrubbing {
		sw = newScrubWriter(w, o.scrub)
		dst = sw
	}
	var err error
	if o.meter != nil {
		_, err = copyMetered(dst, body, o.meter)
	} else {
		_, err = copyMetered(dst, body, func(int64) error { return nil })
	}
	if sw != nil {
		if err == nil {
			err = sw.Flush()
		} else {
			sw.Abort()
		}
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errAnswerStarted, err)
	}
	for k, vs := range resp.Trailer {
		if o.scrub().contains(k) {
			continue
		}
		// A trailer is a header that arrives late: what a bound answer may
		// not carry in its header it may not carry here either (RFC 7616
		// §3.5 sends Authentication-Info as a trailer for auth-int).
		if o.bound && namedAmong(k, boundAnswerDropped) {
			continue
		}
		for _, v := range vs {
			w.Header().Add(http.TrailerPrefix+k, o.scrub().String(v))
		}
	}
	return nil
}

// boundAnswerDropped are the fields an answer from a destination a credential
// is bound to never carries to the workload, as headers or as trailers: a
// session the destination opens for the credential, and the destination's
// answer to the proxy's own Digest credential.
var boundAnswerDropped = []string{"Set-Cookie", "Set-Cookie2", "Authentication-Info", "Proxy-Authentication-Info"}

// namedAmong reports whether name is one of names, in any case.
func namedAmong(name string, names []string) bool {
	for _, n := range names {
		if strings.EqualFold(name, n) {
			return true
		}
	}
	return false
}

// answerEncoding reads every Content-Encoding field of an answer. It returns
// the one encoding applied, "" for none, and refuses more than one: an
// answer encoded twice, or with the encoding split over two fields, is not
// one the proxy decodes.
func answerEncoding(h http.Header) (string, error) {
	var toks []string
	for _, v := range h.Values("Content-Encoding") {
		for _, t := range strings.Split(v, ",") {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" && t != "identity" {
				toks = append(toks, t)
			}
		}
	}
	switch len(toks) {
	case 0:
		return "", nil
	case 1:
		return toks[0], nil
	}
	return "", fmt.Errorf("%w: the answer is encoded %q", ErrUnscrubbable, clipText(strings.Join(toks, ", "), 60))
}

// hasBody reports whether an answer to method with status carries a body.
func hasBody(method string, status int) bool {
	return method != http.MethodHead && status >= 200 && status != http.StatusNoContent &&
		status != http.StatusNotModified
}

// writeRefusal writes a refusal's answer.
func writeRefusal(w http.ResponseWriter, status int, err error) {
	h := w.Header()
	for k := range h {
		delete(h, k)
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Cloop-Egress-Verdict", verdictOf(err))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, secretbroker.RedactString(err.Error())+"\n")
}

// interceptStatus maps a refusal on a terminated connection to its status.
func interceptStatus(err error) int {
	switch {
	case errors.Is(err, ErrTokenEndpoint):
		// A token endpoint the run's grant does not reach is a policy
		// refusal; one that failed is the upstream's.
		if errors.Is(err, ErrHostNotAllowed) || errors.Is(err, ErrPortNotAllowed) || errors.Is(err, ErrDestinationBlocked) {
			return http.StatusForbidden
		}
		return http.StatusBadGateway
	case errors.Is(err, ErrBodyTooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrProxyBusy):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrChallenge):
		return http.StatusBadGateway
	case errors.Is(err, ErrSigningRefused):
		return http.StatusBadRequest
	case errors.Is(err, ErrCredentialRejected):
		// Only refused, not relayed, when there is no answer to relay: a
		// client certificate refused in the TLS handshake.
		return http.StatusBadGateway
	case errors.Is(err, ErrMisdirected):
		return http.StatusMisdirectedRequest
	case errors.Is(err, ErrProtocolRefused):
		return http.StatusBadRequest
	case errors.Is(err, ErrCredentialRefused), errors.Is(err, ErrCleartext), errors.Is(err, ErrWebSocketRefused):
		return http.StatusForbidden
	case errors.Is(err, ErrConnectionLimit):
		return http.StatusTooManyRequests
	case errors.Is(err, ErrUpstreamUnverified), errors.Is(err, ErrUnscrubbable), errors.Is(err, ErrDialFailed):
		return http.StatusBadGateway
	}
	return statusFor(err)
}

// scrubbedError is an error whose text was scrubbed of what a session
// presented; its chain is the original's, so a sentinel still matches.
type scrubbedError struct {
	err error
	msg string
}

func (e *scrubbedError) Error() string { return e.msg }
func (e *scrubbedError) Unwrap() error { return e.err }

// scrubErr returns err with its text scrubbed, for a refusal that goes to the
// workload and into the trail: an error assembled from what a destination or
// a library said can quote the request back.
func scrubErr(err error, s *scrubber) error {
	if err == nil || s == nil {
		return err
	}
	msg := err.Error()
	if clean := s.String(msg); clean != msg {
		return &scrubbedError{err: err, msg: clean}
	}
	return err
}

// clipText shortens s to at most n bytes for a message, on a rune boundary.
func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
