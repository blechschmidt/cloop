package egressbroker

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/blechschmidt/cloop/pkg/hubca"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// leak returns the form of a value text carries — as delivered, base64,
// percent- or JSON-encoded — or "" when it carries none. Besides the forms the
// scrubber derives, it looks for the value's longest run of letters and
// digits, which every escaping leaves as it is: a form the scrubber does not
// know is found by that, not by the scrubber's own list.
func leak(text string, values ...string) string {
	for _, v := range values {
		if core := alnumCore(v); len(core) >= 12 && strings.Contains(text, core) {
			return "its letters and digits (" + core + ")"
		}
		for _, f := range redact.Forms(v) {
			if strings.Contains(text, f.Text) {
				return f.Kind + " (" + f.Text + ")"
			}
			for _, j := range jsonForms(f.Text) {
				if strings.Contains(text, j) {
					return "JSON-escaped (" + j + ")"
				}
			}
		}
	}
	return ""
}

// alnumCore is the longest run of ASCII letters and digits in v.
func alnumCore(v string) string {
	best, start := "", -1
	for i := 0; i <= len(v); i++ {
		alnum := i < len(v) && (v[i] >= 'a' && v[i] <= 'z' || v[i] >= 'A' && v[i] <= 'Z' || v[i] >= '0' && v[i] <= '9')
		switch {
		case alnum && start < 0:
			start = i
		case !alnum && start >= 0:
			if i-start > len(best) {
				best = v[start:i]
			}
			start = -1
		}
	}
	return best
}

// headerText renders a header for a leak check.
func headerText(h http.Header) string {
	var b strings.Builder
	for k, vs := range h {
		b.WriteString(k + ": " + strings.Join(vs, ", ") + "\n")
	}
	return b.String()
}

// get sends one request through the fixture's client and returns the answer
// with its body read.
func get(t *testing.T, c *http.Client, method, rawURL string, header http.Header) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range header {
		req.Header[k] = append([]string(nil), vs...)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// sandboxHeader is what a workload adds to steer or read a credential.
func sandboxHeader() http.Header {
	return http.Header{
		"Authorization":       {"Bearer sandbox-token-aaaa", "Basic c2FuZGJveDpzYW5kYm94"},
		"Cookie":              {"sid=sandbox-cookie-bbbb"},
		"X-Api-Key":           {"sandbox-key-cccc", "sandbox-key-dddd"},
		"Proxy-Authorization": {"Basic c2FuZGJveDpwcm94eQ=="},
	}
}

func TestEachStaticSchemeIsPresentedOnceStrippedAndScrubbed(t *testing.T) {
	ca := newTestCA(t)
	cases := []struct {
		scheme string
		doc    func(v string) map[string]any
		// check asserts what the origin received.
		check func(t *testing.T, got seenRequest, v string)
		// stripped are the workload's values that must not reach the origin.
		stripped []string
	}{
		{"basic", func(v string) map[string]any {
			return map[string]any{"scheme": "basic", "basic": map[string]any{"username": "svc-bot", "password": v}}
		}, func(t *testing.T, got seenRequest, v string) {
			want := "Basic " + base64.StdEncoding.EncodeToString([]byte("svc-bot:"+v))
			if a := got.Header.Values("Authorization"); len(a) != 1 || a[0] != want {
				t.Errorf("Authorization = %q, want the credential alone", a)
			}
		}, []string{"sandbox-token-aaaa", "c2FuZGJveDpzYW5kYm94", "sandbox-cookie-bbbb"}},
		{"bearer", bearerDoc, func(t *testing.T, got seenRequest, v string) {
			if a := got.Header.Values("Authorization"); len(a) != 1 || a[0] != "Bearer "+v {
				t.Errorf("Authorization = %q", a)
			}
		}, []string{"sandbox-token-aaaa", "sandbox-cookie-bbbb"}},
		{"header", func(v string) map[string]any {
			return map[string]any{"scheme": "header", "header": map[string]any{"headers": []map[string]string{
				{"name": "X-Api-Key", "value": v}}}}
		}, func(t *testing.T, got seenRequest, v string) {
			if a := got.Header.Values("X-Api-Key"); len(a) != 1 || a[0] != v {
				t.Errorf("X-Api-Key = %q, want the credential alone", a)
			}
			if a := got.Header.Values("Authorization"); len(a) != 0 {
				t.Errorf("the workload's Authorization reached the origin: %q", a)
			}
		}, []string{"sandbox-key-cccc", "sandbox-key-dddd", "sandbox-token-aaaa", "sandbox-cookie-bbbb"}},
		{"query", func(v string) map[string]any {
			return map[string]any{"scheme": "query", "query": map[string]any{"params": []map[string]string{
				{"name": "api_key", "value": v}}}}
		}, func(t *testing.T, got seenRequest, v string) {
			q, err := url.ParseQuery(got.RawQuery)
			if err != nil {
				t.Fatalf("query %q: %v", got.RawQuery, err)
			}
			if a := q["api_key"]; len(a) != 1 || a[0] != v {
				t.Errorf("api_key = %q, want the credential alone (query %q)", a, got.RawQuery)
			}
			if q.Get("x") != "1" || q.Get("keep") != "me" {
				t.Errorf("the workload's other parameters were lost: %q", got.RawQuery)
			}
		}, []string{"sandbox-query-eeee", "sandbox-token-aaaa", "sandbox-cookie-bbbb"}},
		{"cookie", func(v string) map[string]any {
			return map[string]any{"scheme": "cookie", "cookie": map[string]any{"cookies": []map[string]string{
				{"name": "session", "value": v}}}}
		}, func(t *testing.T, got seenRequest, v string) {
			if a := got.Header.Values("Cookie"); len(a) != 1 || a[0] != "session="+v {
				t.Errorf("Cookie = %q, want the credential alone", a)
			}
		}, []string{"sandbox-cookie-bbbb", "sandbox-token-aaaa"}},
	}
	for _, tc := range cases {
		t.Run(tc.scheme, func(t *testing.T) {
			o := newOrigin(t, ca, "example.com", false, echoHandler)
			f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
				withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
			v := secretValue(t, tc.scheme)
			f.mint("cred", tc.doc(v))
			ib := f.bind("cred", httpsDest(t, "example.com", o.port, "/v1"))
			f.redeem(true)
			c := f.client(f.interceptPool(), false)
			base := scrapeValue(t, "cloop_egress_injections_total", "scheme", tc.scheme)

			for i := 0; i < 3; i++ {
				resp, body := get(t, c, "GET",
					o.url("/v1/items?x=1&api_key=sandbox-query-eeee&API%5Fkey=sandbox-query-eeee;keep=1&keep=me"),
					sandboxHeader())
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status %s: %s", resp.Status, body)
				}
				if where := leak(body+headerText(resp.Header), v); where != "" {
					t.Fatalf("the answer handed the credential back, %s:\n%s\n%s", where, headerText(resp.Header), body)
				}
				// Masked in place: the origin's Content-Length still holds.
				if resp.ContentLength != int64(len(body)) {
					t.Errorf("Content-Length %d for a %d-byte body", resp.ContentLength, len(body))
				}
				if !strings.Contains(body, redact.Marker) {
					t.Errorf("the echoed credential is not marked as redacted:\n%s", body)
				}
				if resp.TLS == nil || resp.TLS.PeerCertificates[0].Issuer.CommonName == ca.cert.Subject.CommonName {
					t.Error("the connection was not terminated by the proxy")
				}
			}
			seen := o.requests()
			if len(seen) != 3 {
				t.Fatalf("the origin saw %d requests, want 3", len(seen))
			}
			for _, got := range seen {
				tc.check(t, got, v)
				all := headerText(got.Header) + got.RawQuery
				for _, s := range tc.stripped {
					if strings.Contains(all, s) {
						t.Errorf("the workload's %q reached the origin:\n%s", s, all)
					}
				}
				if p := got.Header.Get("Proxy-Authorization"); p != "" {
					t.Errorf("Proxy-Authorization reached the origin: %q", p)
				}
				if ae := got.Header.Get("Accept-Encoding"); ae != "identity" {
					t.Errorf("Accept-Encoding %q; an encoded answer cannot be scrubbed", ae)
				}
			}
			uses := f.rows(secretbroker.ActionEgressCredentialUse)
			if len(uses) != 1 {
				t.Fatalf("%d use rows for three presentations on one session, want 1", len(uses))
			}
			if uses[0].BindingID != ib.ID || uses[0].LeaseID != f.red.Session.ID || uses[0].RunID != "run-20538" {
				t.Errorf("use row = %s", uses[0].Fields())
			}
			if shown := f.presented(); len(shown) != 1 || shown[0].BindingID != ib.ID || shown[0].RunID != "run-20538" ||
				!strings.Contains(strings.Join(shown[0].Values, "\x00"), v) {
				t.Errorf("OnPresent was told %+v", shown)
			}
			if d := settled(func() float64 {
				return scrapeValue(t, "cloop_egress_injections_total", "scheme", tc.scheme)
			}, base, 3); d != 3 {
				t.Errorf("cloop_egress_injections_total{scheme=%q} moved by %v, want 3", tc.scheme, d)
			}
			for _, ev := range f.audit.all() {
				if strings.Contains(ev.Fields(), v) {
					t.Fatalf("an audit row carries the credential: %s", ev.Fields())
				}
			}
		})
	}
}

func TestOnlyARequestMatchingHostPortPathAndMethodIsGivenTheCredential(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", false, echoHandler)
	other := newOrigin(t, ca, "example.com", false, echoHandler)
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port, other.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	v := secretValue(t, "m")
	f.mint("cred", bearerDoc(v))
	f.bind("cred", httpsDest(t, "example.com", o.port, "/v1", "GET"))
	f.redeem(true)
	roots := f.interceptPool()
	roots.AddCert(ca.cert)
	c := f.client(roots, false)

	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/v1", true},
		{"GET", "/v1/items", true},
		{"POST", "/v1/items", false},
		{"GET", "/v2/items", false},
		{"GET", "/v10", false},
		{"GET", "/V1/items", false},
		{"GET", "/v1/%2e%2e/admin", false},
		{"GET", "/v1/..%2Fadmin", false},
		{"GET", "/v1//x", false},
	} {
		before := len(o.requests())
		resp, body := get(t, c, tc.method, o.url(tc.path), http.Header{"Authorization": {"Bearer sandbox-own"}})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s: %s %s", tc.method, tc.path, resp.Status, body)
		}
		seen := o.requests()
		if len(seen) != before+1 {
			t.Fatalf("%s %s: the origin saw %d new requests", tc.method, tc.path, len(seen)-before)
		}
		auth := seen[len(seen)-1].Header.Get("Authorization")
		if got := auth == "Bearer "+v; got != tc.want {
			t.Errorf("%s %s: presented = %v (Authorization %q), want %v", tc.method, tc.path, got, auth, tc.want)
		}
		if !tc.want && auth != "Bearer sandbox-own" {
			t.Errorf("%s %s: a request no binding covers lost its own Authorization: %q", tc.method, tc.path, auth)
		}
	}

	// Another port of the same host has no binding, so its CONNECT stays a
	// tunnel: the workload sees the origin's own certificate.
	resp, _ := get(t, c, "GET", other.url("/v1/items"), http.Header{"Authorization": {"Bearer sandbox-own"}})
	if resp.TLS == nil || resp.TLS.PeerCertificates[0].Issuer.CommonName != ca.cert.Subject.CommonName {
		t.Error("a CONNECT to a port no binding names was terminated")
	}
	if a := other.requests()[0].Header.Get("Authorization"); a != "Bearer sandbox-own" {
		t.Errorf("the tunnelled request's Authorization was touched: %q", a)
	}
}

func TestHeaderSmugglingIsStrippedOrRefused(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", true, echoHandler)
	f := newInjFixture(t, ca, []string{"example.com", "evil.example"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	v := secretValue(t, "h")
	f.mint("cred", map[string]any{"scheme": "header", "header": map[string]any{"headers": []map[string]string{
		{"name": "X-Api-Key", "value": v}}}})
	f.bind("cred", httpsDest(t, "example.com", o.port, "/v1"))
	f.redeem(true)
	target := net.JoinHostPort("example.com", strconv.Itoa(o.port))
	host := "Host: " + target + "\r\n"

	t.Run("a workload's duplicate fields under the credential's name", func(t *testing.T) {
		before := len(o.requests())
		resp := f.rawRequest(target, "GET /v1/x HTTP/1.1\r\n"+host+"X-Api-Key: one\r\nx-api-key: two\r\n"+
			"Connection: X-Api-Key\r\nAuthorization: Bearer mine\r\nAuthorization: Basic bWluZQ==\r\n\r\n")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %s", resp.Status)
		}
		got := o.requests()[before]
		if a := got.Header.Values("X-Api-Key"); len(a) != 1 || a[0] != v {
			t.Errorf("X-Api-Key = %q, want the credential alone", a)
		}
		if a := got.Header.Values("Authorization"); len(a) != 0 {
			t.Errorf("the workload's Authorization reached the origin: %q", a)
		}
	})

	refused := []struct {
		name, raw string
		status    int
	}{
		{"a bare CR inside a field", "GET /v1/x HTTP/1.1\r\n" + host + "X-Note: a\rX-Api-Key: smuggled\r\n\r\n", 400},
		{"a NUL inside a field", "GET /v1/x HTTP/1.1\r\n" + host + "X-Note: a\x00b\r\n\r\n", 400},
		{"a space before the colon", "GET /v1/x HTTP/1.1\r\n" + host + "X-Api-Key : smuggled\r\n\r\n", 400},
		{"two Host fields", "GET /v1/x HTTP/1.1\r\n" + host + "Host: evil.example\r\n\r\n", 400},
		{"an absolute-form target for another host", "GET https://evil.example:" + strconv.Itoa(o.port) +
			"/v1/x HTTP/1.1\r\n" + host + "\r\n", http.StatusMisdirectedRequest},
		{"an absolute-form cleartext target", "GET http://" + target + "/v1/x HTTP/1.1\r\n" + host + "\r\n",
			http.StatusMisdirectedRequest},
		{"a Host for another host", "GET /v1/x HTTP/1.1\r\nHost: evil.example:" + strconv.Itoa(o.port) + "\r\n\r\n",
			http.StatusMisdirectedRequest},
		{"a Host without the CONNECT's port", "GET /v1/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
			http.StatusMisdirectedRequest},
		{"a method override", "GET /v1/x HTTP/1.1\r\n" + host + "X-HTTP-Method-Override: DELETE\r\n\r\n",
			http.StatusForbidden},
		{"a _method parameter", "GET /v1/x?_method=DELETE HTTP/1.1\r\n" + host + "\r\n", http.StatusForbidden},
		{"TRACE", "TRACE /v1/x HTTP/1.1\r\n" + host + "\r\n", http.StatusBadRequest},
		{"HTTP/1.0", "GET /v1/x HTTP/1.0\r\n" + host + "\r\n", http.StatusBadRequest},
		{"an upgrade to h2c", "GET /v1/x HTTP/1.1\r\n" + host + "Connection: Upgrade, HTTP2-Settings\r\n" +
			"Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n", http.StatusBadRequest},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			before := len(o.requests())
			resp := f.rawRequest(target, tc.raw)
			if resp.StatusCode != tc.status {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status %s, want %d: %s", resp.Status, tc.status, body)
			}
			if n := len(o.requests()) - before; n != 0 {
				t.Errorf("the origin saw %d request(s)", n)
			}
		})
	}

	t.Run("a TLS server name for another host", func(t *testing.T) {
		base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "misdirected")
		if _, err := f.rawTLS(target, "evil.example"); err == nil {
			t.Fatal("the proxy completed a handshake for another host's name")
		}
		f.audit.waitFor(t, 2*time.Second, func(evs []secretbroker.Event) bool {
			for _, ev := range evs {
				if ev.Action == secretbroker.ActionEgressRequest && ev.Decision == secretbroker.DecisionDeny &&
					strings.Contains(ev.Reason, "TLS server name") {
					return true
				}
			}
			return false
		})
		if d := settled(func() float64 {
			return scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "misdirected")
		}, base, 1); d != 1 {
			t.Errorf("misdirected refusals moved by %v", d)
		}
	})

	t.Run("an HTTP/2 authority for another host", func(t *testing.T) {
		c := f.client(f.interceptPool(), true)
		req, _ := http.NewRequest("GET", o.url("/v1/x"), nil)
		req.Host = "evil.example:" + strconv.Itoa(o.port)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("got %s over %s, want 421 over HTTP/2", resp.Status, resp.Proto)
		}
	})
}

func TestRedirectsAreRelayedAndPresentNothingOnTheNextHost(t *testing.T) {
	ca := newTestCA(t)
	var b, c3 *origin
	b = newOrigin(t, ca, "other.example", false, echoHandler)
	c3 = newOrigin(t, ca, "third.example", false, echoHandler)
	a := newOrigin(t, ca, "example.com", false, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/to-other":
			// A destination that copies the credential into the next URL.
			http.Redirect(w, r, b.url("/landing?api_key="+url.QueryEscape(r.URL.Query().Get("api_key"))), http.StatusFound)
		case "/v1/to-third":
			http.Redirect(w, r, c3.url("/v1/next"), http.StatusFound)
		default:
			echoHandler(w, r)
		}
	})
	f := newInjFixture(t, ca, []string{"example.com", "other.example", "third.example"},
		[]int{a.port, b.port, c3.port}, withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	v := secretValue(t, "q")
	v3 := secretValue(t, "third")
	f.mint("cred", map[string]any{"scheme": "query", "query": map[string]any{"params": []map[string]string{
		{"name": "api_key", "value": v}}}})
	f.mint("third", bearerDoc(v3))
	f.bind("cred", httpsDest(t, "example.com", a.port, "/v1"))
	f.bind("third", httpsDest(t, "third.example", c3.port, "/v1"))
	f.redeem(true)
	roots := f.interceptPool()
	roots.AddCert(ca.cert)
	client := f.client(roots, false)

	resp, _ := get(t, client, "GET", a.url("/v1/to-other"), nil)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status %s", resp.Status)
	}
	loc := resp.Header.Get("Location")
	if where := leak(loc, v); where != "" || !strings.Contains(loc, "other.example") {
		t.Fatalf("Location %q hands the credential back (%s)", loc, where)
	}
	if n := len(b.requests()); n != 0 {
		t.Fatalf("the proxy followed the redirect: other.example saw %d request(s)", n)
	}
	// The workload follows it: other.example has no binding and gets nothing.
	resp, _ = get(t, client, "GET", loc, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("following: %s", resp.Status)
	}
	got := b.requests()
	if len(got) != 1 {
		t.Fatalf("other.example saw %d requests", len(got))
	}
	if where := leak(headerText(got[0].Header)+got[0].RawQuery, v, v3); where != "" {
		t.Errorf("a credential went to a host with no binding of its own: %s", where)
	}
	if resp.TLS.PeerCertificates[0].Issuer.CommonName != ca.cert.Subject.CommonName {
		t.Error("the CONNECT to a host with no binding was terminated")
	}

	// A redirect to a host with a binding of its own presents that binding's.
	resp, _ = get(t, client, "GET", a.url("/v1/to-third"), nil)
	resp, _ = get(t, client, "GET", resp.Header.Get("Location"), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("third: %s", resp.Status)
	}
	third := c3.requests()
	if len(third) != 1 || third[0].Header.Get("Authorization") != "Bearer "+v3 || strings.Contains(third[0].RawQuery, v) {
		t.Errorf("third.example got %+v; want its own credential and not example.com's", third)
	}
}

func TestTheDestinationIsAlwaysVerified(t *testing.T) {
	ca := newTestCA(t)
	stranger := newTestCA(t)

	t.Run("against the credential's own CA bundle", func(t *testing.T) {
		o := newOrigin(t, ca, "example.com", false, echoHandler)
		f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port})
		v := secretValue(t, "ok")
		doc := bearerDoc(v)
		doc["server_ca"] = ca.pem
		f.mint("cred", doc)
		f.bind("cred", httpsDest(t, "example.com", o.port, ""))
		f.redeem(true)
		resp, body := get(t, f.client(f.interceptPool(), false), "GET", o.url("/x"), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %s: %s", resp.Status, body)
		}
	})

	for _, tc := range []struct {
		name     string
		serverCA string
		host     string
	}{
		{"a CA bundle that did not sign the destination", stranger.pem, "example.com"},
		{"the system roots, which do not hold the destination's CA", "", "example.com"},
		{"a certificate for another name", ca.pem, "api.example.net"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newOrigin(t, ca, "example.com", false, echoHandler)
			f := newInjFixture(t, ca, []string{tc.host}, []int{o.port})
			v := secretValue(t, "unverified")
			doc := bearerDoc(v)
			if tc.serverCA != "" {
				doc["server_ca"] = tc.serverCA
			}
			f.mint("cred", doc)
			f.bind("cred", httpsDest(t, tc.host, o.port, ""))
			f.redeem(true)
			base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "upstream_tls")
			resp, body := get(t, f.client(f.interceptPool(), false), "GET",
				"https://"+net.JoinHostPort(tc.host, strconv.Itoa(o.port))+"/x", nil)
			if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Cloop-Egress-Verdict") != "upstream_unverified" {
				t.Fatalf("got %s (%s): %s", resp.Status, resp.Header.Get("X-Cloop-Egress-Verdict"), body)
			}
			if n := len(o.requests()); n != 0 {
				t.Errorf("an unverified destination was sent %d request(s)", n)
			}
			if d := settled(func() float64 {
				return scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "upstream_tls")
			}, base, 1); d != 1 {
				t.Errorf("upstream_tls refusals moved by %v", d)
			}
		})
	}
}

func TestAnswersAreScrubbedOfEveryFormOfThePresentedValue(t *testing.T) {
	ca := newTestCA(t)
	v := secretValue(t, "form") + "/+=&?"
	forms := func() string {
		var b strings.Builder
		b.WriteString("raw=" + v + "\n")
		b.WriteString("query=" + url.QueryEscape(v) + "\n")
		b.WriteString("path=" + url.PathEscape(v) + "\n")
		b.WriteString("b64=" + base64.StdEncoding.EncodeToString([]byte(v)) + "\n")
		b.WriteString("b64url=" + base64.URLEncoding.EncodeToString([]byte(v)) + "\n")
		b.WriteString("b64inside=" + base64.StdEncoding.EncodeToString([]byte("x-api-key: "+v+"\r\n")) + "\n")
		b.WriteString(`json={"key":"` + strings.ReplaceAll(v, "/", `\/`) + `"}` + "\n")
		b.WriteString(`json2="` + strings.ReplaceAll(strings.ReplaceAll(v, "&", `\u0026`), "+", "+") + `"` + "\n")
		b.WriteString(`php={"key":"` + strings.ReplaceAll(v, "/", `\/`) + `"}` + "\n")
		return b.String()
	}()
	o := newOrigin(t, ca, "example.com", false, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/stream":
			// Byte by byte, flushed, so every value straddles writes.
			w.Header().Set("Trailer", "X-Token")
			fl := w.(http.Flusher)
			for i := 0; i < len(forms); i++ {
				_, _ = w.Write([]byte{forms[i]})
				fl.Flush()
			}
			w.Header().Set("X-Token", r.Header.Get("X-Api-Key"))
		case "/v1/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(forms))
			_ = gz.Close()
		case "/v1/brotli":
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("not really brotli " + v))
		case "/v1/head":
			w.Header().Set("X-Echo", r.Header.Get("X-Api-Key"))
		default:
			echoHandler(w, r)
		}
	})
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("cred", map[string]any{"scheme": "header", "header": map[string]any{"headers": []map[string]string{
		{"name": "X-Api-Key", "value": v}}}})
	f.bind("cred", httpsDest(t, "example.com", o.port, "/v1"))
	f.redeem(true)
	c := f.client(f.interceptPool(), false)

	resp, body := get(t, c, "GET", o.url("/v1/stream"), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream: %s", resp.Status)
	}
	if where := leak(body, v); where != "" {
		t.Fatalf("the streamed answer carries the value %s:\n%s", where, body)
	}
	if len(body) != len(forms) {
		t.Errorf("the streamed answer is %d bytes, the origin sent %d", len(body), len(forms))
	}
	if tok := resp.Trailer.Get("X-Token"); tok == "" || leak(tok, v) != "" {
		t.Errorf("the trailer is %q", tok)
	}

	resp, body = get(t, c, "GET", o.url("/v1/gzip"), nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("gzip: %s, Content-Encoding %q", resp.Status, resp.Header.Get("Content-Encoding"))
	}
	if where := leak(body, v); where != "" || len(body) != len(forms) {
		t.Fatalf("the decoded answer (%d bytes) carries the value %s", len(body), where)
	}

	resp, body = get(t, c, "GET", o.url("/v1/brotli"), nil)
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Cloop-Egress-Verdict") != "unscrubbable" {
		t.Fatalf("an answer the proxy cannot scrub was relayed: %s %s", resp.Status, body)
	}
	if leak(body, v) != "" {
		t.Fatal("the refusal carries the value")
	}

	resp, _ = get(t, c, "HEAD", o.url("/v1/head"), nil)
	if e := resp.Header.Get("X-Echo"); e == "" || leak(e, v) != "" {
		t.Errorf("HEAD answer header = %q", e)
	}

	// Values shorter than redact.MinLen are not scrubbed: they would match
	// ordinary text.
	if s := newScrubber([]string{"short"}); s != nil {
		t.Errorf("a scrubber was built for a five-byte value")
	}
}

func TestScrubWriterMasksMatchesAcrossEveryWriteBoundary(t *testing.T) {
	v := "correct-horse-battery-staple"
	s := newScrubber([]string{v, "correct-horse-battery-staple-and-more"})
	text := "a " + v + " b " + base64.StdEncoding.EncodeToString([]byte(v)) + " c correct-horse-battery-staple-and-more d"
	want := []byte(text)
	s.mask(want)
	for cut := 0; cut <= len(text); cut++ {
		var out strings.Builder
		w := newScrubWriter(&out, func() *scrubber { return s })
		_, _ = w.Write([]byte(text[:cut]))
		_, _ = w.Write([]byte(text[cut:]))
		_ = w.Flush()
		if out.String() != string(want) {
			t.Fatalf("split at %d:\n got %q\nwant %q", cut, out.String(), want)
		}
		if strings.Contains(out.String(), "staple") {
			t.Fatalf("split at %d leaves part of a value: %q", cut, out.String())
		}
	}
	// Overlapping occurrences are masked as their union.
	ov := newScrubber([]string{"abcabcab"})
	b := []byte("xxabcabcabcabxx")
	ov.mask(b)
	if string(b) != "xx[redacted]*xx" {
		t.Errorf("overlapping matches masked to %q", b)
	}
}

func TestPlainHTTPToABoundHostNeedsACleartextBinding(t *testing.T) {
	ca := newTestCA(t)
	newPlain := func(t *testing.T) (*httptest.Server, int, *[]seenRequest) {
		var seen []seenRequest
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = append(seen, seenRequest{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone()})
			echoHandler(w, r)
		}))
		t.Cleanup(srv.Close)
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())
		return srv, port, &seen
	}

	t.Run("refused when the host's bindings are https only", func(t *testing.T) {
		_, port, seen := newPlain(t)
		f := newInjFixture(t, ca, []string{"plain.example", "free.example"}, []int{port})
		f.mint("cred", bearerDoc(secretValue(t, "c")))
		f.bind("cred", httpsDest(t, "plain.example", 443, ""))
		f.redeem(false)
		base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "cleartext")
		c := f.client(nil, false)
		resp, body := get(t, c, "GET", "http://plain.example:"+strconv.Itoa(port)+"/x", nil)
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Cloop-Egress-Verdict") != "cleartext_refused" {
			t.Fatalf("got %s: %s", resp.Status, body)
		}
		if len(*seen) != 0 {
			t.Fatal("the request reached the origin")
		}
		if d := settled(func() float64 {
			return scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "cleartext")
		}, base, 1); d != 1 {
			t.Errorf("cleartext refusals moved by %v", d)
		}
		// A host no credential is bound to is proxied as it always was.
		resp, _ = get(t, c, "GET", "http://free.example:"+strconv.Itoa(port)+"/x", nil)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("an unbound host: %s", resp.Status)
		}
	})

	t.Run("never presented on HTTP/1.0", func(t *testing.T) {
		_, port, seen := newPlain(t)
		f := newInjFixture(t, ca, []string{"plain.example"}, []int{port})
		f.mint("cred", bearerDoc(secretValue(t, "old")))
		f.bind("cred", secretbroker.Destination{Scheme: "http", Host: "plain.example", Port: port, Cleartext: true})
		f.redeem(false)
		c, err := net.DialTimeout("tcp", f.proxy.Addr(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "GET http://plain.example:%d/x HTTP/1.0\r\nProxy-Authorization: %s\r\n\r\n", port,
			FormatProxyCredential(f.red.Session.ID, f.red.Token))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("X-Cloop-Egress-Verdict") != "protocol_refused" {
			t.Fatalf("an HTTP/1.0 request to a cleartext destination: %s", resp.Status)
		}
		if len(*seen) != 0 {
			t.Fatal("the request reached the origin")
		}
	})

	t.Run("presented on a destination marked cleartext", func(t *testing.T) {
		_, port, seen := newPlain(t)
		f := newInjFixture(t, ca, []string{"plain.example"}, []int{port})
		v := secretValue(t, "clear")
		f.mint("cred", bearerDoc(v))
		f.bind("cred", secretbroker.Destination{Scheme: "http", Host: "plain.example", Port: port, PathPrefix: "/api",
			Cleartext: true})
		f.redeem(false)
		c := f.client(nil, false)
		resp, body := get(t, c, "GET", "http://plain.example:"+strconv.Itoa(port)+"/api/x",
			http.Header{"Authorization": {"Bearer sandbox"}})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("got %s: %s", resp.Status, body)
		}
		if a := (*seen)[0].Header.Values("Authorization"); len(a) != 1 || a[0] != "Bearer "+v {
			t.Errorf("Authorization = %q", a)
		}
		if where := leak(body+headerText(resp.Header), v); where != "" {
			t.Errorf("the cleartext answer hands the credential back %s", where)
		}
		// Outside the prefix, on the host a cleartext destination names, the
		// request goes on without it.
		resp, _ = get(t, c, "GET", "http://plain.example:"+strconv.Itoa(port)+"/other",
			http.Header{"Authorization": {"Bearer sandbox"}})
		if resp.StatusCode != http.StatusOK || (*seen)[1].Header.Get("Authorization") != "Bearer sandbox" {
			t.Errorf("outside the prefix: %s, Authorization %q", resp.Status, (*seen)[1].Header.Get("Authorization"))
		}
	})
}

func TestWebSocketUpgradesNeedTheBindingsPermission(t *testing.T) {
	ca := newTestCA(t)
	var sawExtensions []string
	o := newOrigin(t, ca, "example.com", false, func(w http.ResponseWriter, r *http.Request) {
		sawExtensions = r.Header.Values("Sec-Websocket-Extensions")
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		_, msg, err := conn.Read(ctx)
		if err != nil {
			return
		}
		_ = conn.Write(ctx, websocket.MessageText, []byte("auth="+r.Header.Get("Authorization")+" got="+string(msg)))
		_ = conn.Close(websocket.StatusNormalClosure, "")
	})
	dial := func(f *injFixture) (*websocket.Conn, *http.Response, error) {
		proxyURL, _ := url.Parse(f.red.ProxyURL)
		hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: tlsConfigTrusting(f.interceptPool())}}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		t.Cleanup(cancel)
		return websocket.Dial(ctx, "wss://"+net.JoinHostPort("example.com", strconv.Itoa(o.port))+"/v1/ws",
			&websocket.DialOptions{HTTPClient: hc, CompressionMode: websocket.CompressionContextTakeover,
				HTTPHeader: http.Header{"Authorization": {"Bearer sandbox"}}})
	}

	t.Run("refused without it", func(t *testing.T) {
		f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
			withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
		f.mint("cred", bearerDoc(secretValue(t, "ws")))
		f.bind("cred", httpsDest(t, "example.com", o.port, "/v1"))
		f.redeem(true)
		_, resp, err := dial(f)
		if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden ||
			resp.Header.Get("X-Cloop-Egress-Verdict") != "websocket_refused" {
			t.Fatalf("an upgrade no binding allows: %v %+v", err, resp)
		}
	})

	t.Run("presented and scrubbed with it", func(t *testing.T) {
		f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
			withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
		v := secretValue(t, "ws")
		f.mint("cred", bearerDoc(v))
		d := httpsDest(t, "example.com", o.port, "/v1")
		d.WebSocket = true
		f.bind("cred", d)
		f.redeem(true)
		conn, _, err := dial(f)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.CloseNow()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, []byte("hello")); err != nil {
			t.Fatal(err)
		}
		_, msg, err := conn.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(msg), "auth=Bearer "+redact.Marker) || !strings.HasSuffix(string(msg), " got=hello") ||
			leak(string(msg), v) != "" {
			t.Errorf("the frame the destination sent arrived as %q", msg)
		}
		if len(sawExtensions) != 0 {
			t.Errorf("the handshake offered extensions %q; compressed frames cannot be scrubbed", sawExtensions)
		}
		if got := o.requests(); got[len(got)-1].Header.Get("Authorization") != "Bearer "+v {
			t.Errorf("the handshake carried Authorization %q", got[len(got)-1].Header.Get("Authorization"))
		}
	})
}

func tlsConfigTrusting(pool *x509.CertPool) *tls.Config { return &tls.Config{RootCAs: pool} }

func TestHTTP2IsSpokenBothWays(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", true, echoHandler)
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	v := secretValue(t, "h2")
	f.mint("cred", bearerDoc(v))
	f.bind("cred", httpsDest(t, "example.com", o.port, ""))
	f.redeem(true)
	resp, body := get(t, f.client(f.interceptPool(), true), "GET", o.url("/x"), nil)
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("got %s over %s: %s", resp.Status, resp.Proto, body)
	}
	got := o.requests()
	if len(got) != 1 || got[0].Proto != "HTTP/2.0" || got[0].Header.Get("Authorization") != "Bearer "+v {
		t.Fatalf("the origin saw %+v", got)
	}
	if leak(body, v) != "" {
		t.Error("the HTTP/2 answer hands the credential back")
	}
}

func TestQuotaExpiryAndRevocationEndATerminatedConnection(t *testing.T) {
	ca := newTestCA(t)
	big := strings.Repeat("0123456789abcdef", 64<<10) // 1 MiB
	o := newOrigin(t, ca, "example.com", false, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			_, _ = io.WriteString(w, big)
			return
		}
		echoHandler(w, r)
	})

	t.Run("quota", func(t *testing.T) {
		f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
			withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }),
			withGrant(func(g *Grant) { g.MaxBytesDown = 128 << 10 }))
		f.mint("cred", bearerDoc(secretValue(t, "q")))
		f.bind("cred", httpsDest(t, "example.com", o.port, ""))
		f.redeem(true)
		req, _ := http.NewRequest("GET", o.url("/big"), nil)
		resp, err := f.client(f.interceptPool(), false).Do(req)
		if err == nil {
			n, _ := io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if n >= int64(len(big)) {
				t.Fatalf("read the whole %d bytes past a 128 KiB quota", n)
			}
		}
		f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
			for _, ev := range evs {
				if ev.Action == secretbroker.ActionEgressClose && ev.Decision == secretbroker.DecisionDeny &&
					strings.Contains(ev.Reason, "quota") {
					return true
				}
			}
			return false
		})
	})

	t.Run("expiry", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Now()
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port}, withClock(clock),
			withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
		f.mint("cred", bearerDoc(secretValue(t, "e")))
		f.bind("cred", httpsDest(t, "example.com", o.port, ""))
		f.redeem(true)
		c := f.client(f.interceptPool(), false)
		if resp, _ := get(t, c, "GET", o.url("/x"), nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("before expiry: %s", resp.Status)
		}
		before := len(o.requests())
		mu.Lock()
		now = f.red.Session.ExpiresAt().Add(time.Second)
		mu.Unlock()
		// The same terminated connection, kept alive: its session has ended.
		resp, body := get(t, c, "GET", o.url("/x"), nil)
		if resp.StatusCode != http.StatusProxyAuthRequired || resp.Header.Get("X-Cloop-Egress-Verdict") != "session_expired" {
			t.Fatalf("a request on an expired session: %s %s", resp.Status, body)
		}
		if n := len(o.requests()) - before; n != 0 {
			t.Errorf("an expired session's request reached the origin (%d)", n)
		}
	})

	t.Run("revocation", func(t *testing.T) {
		f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
			withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
		f.mint("cred", bearerDoc(secretValue(t, "r")))
		f.bind("cred", httpsDest(t, "example.com", o.port, ""))
		f.redeem(true)
		c := f.client(f.interceptPool(), false)
		if resp, _ := get(t, c, "GET", o.url("/x"), nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("before: %s", resp.Status)
		}
		f.broker.CloseSession(f.red.Session.ID, "revoked by the test")
		req, _ := http.NewRequest("GET", o.url("/x"), nil)
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				t.Fatal("a request went through after the session was closed")
			}
		}
		if _, err := f.red.Session.interceptCA().Leaf("example.com"); err == nil {
			t.Error("the closed session's CA still mints certificates")
		}
	})
}

func TestTheSessionCAIsConstrainedAndLaterBindingsStayTunnels(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", false, echoHandler)
	late := newOrigin(t, ca, "late.example", false, echoHandler)
	f := newInjFixture(t, ca, []string{"example.com", "late.example"}, []int{o.port, late.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("cred", bearerDoc(secretValue(t, "a")))
	f.mint("late", bearerDoc(secretValue(t, "b")))
	f.bind("cred", httpsDest(t, "example.com", o.port, ""))
	f.redeem(true)

	cert, err := hubca.ParseCertPEM(f.red.InterceptCA)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.PermittedDNSDomainsCritical || strings.Join(cert.PermittedDNSDomains, ",") != "example.com" {
		t.Errorf("the session's CA permits %v (critical %v), want example.com alone", cert.PermittedDNSDomains,
			cert.PermittedDNSDomainsCritical)
	}

	f.bind("late", httpsDest(t, "late.example", late.port, ""))
	roots := f.interceptPool()
	roots.AddCert(ca.cert)
	resp, _ := get(t, f.client(roots, false), "GET", late.url("/x"), nil)
	if resp.TLS.PeerCertificates[0].Issuer.CommonName != ca.cert.Subject.CommonName {
		t.Error("a destination bound after the session was redeemed was terminated with a CA that does not vouch for it")
	}
	if a := late.requests()[0].Header.Get("Authorization"); a != "" {
		t.Errorf("late.example got Authorization %q through a tunnel", a)
	}
	f.audit.waitFor(t, 2*time.Second, func(evs []secretbroker.Event) bool {
		for _, ev := range evs {
			if ev.Action == secretbroker.ActionEgressConnect && ev.Host == "late.example" &&
				strings.Contains(ev.Reason, "after this session was issued") {
				return true
			}
		}
		return false
	})

	// A session redeemed without interception terminates nothing.
	f.redeem(false)
	if len(f.red.InterceptCA) != 0 || f.red.Session.Intercepts() {
		t.Fatal("a session redeemed without Intercept carries an interception CA")
	}
	resp, _ = get(t, f.client(ca.pool(), false), "GET", o.url("/x"), nil)
	if resp.StatusCode != http.StatusOK || resp.TLS.PeerCertificates[0].Issuer.CommonName != ca.cert.Subject.CommonName {
		t.Errorf("a session redeemed without Intercept was terminated: %s", resp.Status)
	}
}

func TestASchemeTheProxyDoesNotPresentIsRefusedOncePerSession(t *testing.T) {
	// Every HTTP scheme is presented since Task 20539. A scheme the proxy
	// does not present is still what a new scheme meets before the proxy
	// learns it, so the list is narrowed here to one without digest.
	saved := PresentedSchemes
	PresentedSchemes = []secretbroker.AuthScheme{secretbroker.AuthBearer}
	t.Cleanup(func() { PresentedSchemes = saved })
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", false, echoHandler)
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("cred", map[string]any{"scheme": "digest", "digest": map[string]any{"username": "svc",
		"password": secretValue(t, "d")}})
	f.bind("cred", httpsDest(t, "example.com", o.port, ""))
	f.redeem(true)
	c := f.client(f.interceptPool(), false)
	for i := 0; i < 3; i++ {
		resp, body := get(t, c, "GET", o.url("/x"), nil)
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Cloop-Egress-Verdict") != "credential_refused" ||
			!strings.Contains(body, "does not present") {
			t.Fatalf("got %s: %s", resp.Status, body)
		}
	}
	if n := len(o.requests()); n != 0 {
		t.Errorf("the origin saw %d request(s) the credential was refused for", n)
	}
	if n := len(f.rows(secretbroker.ActionEgressCredentialUse)); n != 0 {
		t.Errorf("%d use rows", n)
	}
	if n := len(f.rows(secretbroker.ActionEgressCredentialRefuse)); n != 1 {
		t.Errorf("%d refuse rows for three refusals on one session, want 1", n)
	}
}

func TestPresentCredentialStripsBeforeItAdds(t *testing.T) {
	doc, err := secretbroker.ParseEgressCredential([]byte(`{"scheme":"query","query":{"params":[{"name":"api_key","value":"v-123456789"}]}}`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{"Authorization": {"x"}, "cookie": {"y"}, "PROXY-AUTHORIZATION": {"z"}, "X-Other": {"kept"}}
	u, _ := url.Parse("https://api.example.com/p?a=1&api_key=s&API_KEY=s2&api%5Fkey=s3&b=2;api_key=s4&c=3")
	if !presentCredential(h, u, doc) {
		t.Fatal("a query credential was not presented")
	}
	if len(h) != 1 || h.Get("X-Other") != "kept" {
		t.Errorf("headers after presenting: %v", h)
	}
	if u.RawQuery != "a=1&c=3&api_key=v-123456789" {
		t.Errorf("query after presenting: %q", u.RawQuery)
	}
	unsupported, err := secretbroker.ParseEgressCredential([]byte(`{"scheme":"digest","digest":{"username":"u","password":"p"}}`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h2 := http.Header{"Authorization": {"x"}}
	if presentCredential(h2, u, unsupported) || h2.Get("Authorization") != "x" {
		t.Error("a scheme worked out per request was written as a static one")
	}
}
