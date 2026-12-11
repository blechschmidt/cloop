package egressbroker

// AWS SigV4 credentials (Task 20539). The fake AWS endpoint verifies every
// signature the proxy makes by rebuilding the request from the headers the
// signature names and signing it again with the AWS SDK's own signer — the
// one AWS's clients sign with — so the proxy's canonicalisation is held to
// AWS's, not to itself. The SDK is used by the tests only.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

const (
	// testAKID is shaped like an access key id, written in two pieces so no
	// secret scanner takes the source for a leaked key.
	testAKID   = "AK" + "IAEXAMPLETESTKEY01"
	testRegion = "eu-central-1"
)

// awsKeys are a credential's secret key and session token, unique to a test.
type awsKeys struct{ secret, session string }

func newAWSKeys(t *testing.T) awsKeys {
	return awsKeys{secret: secretValue(t, "awssecretkey"), session: secretValue(t, "awssessiontoken")}
}

// awsServer verifies SigV4 signatures with the SDK's signer.
type awsServer struct {
	t       *testing.T
	keys    awsKeys
	service string

	mu       sync.Mutex
	verified int
	refusals []string
	seen     []*http.Request
	bodies   []string
}

// parseSigV4 reads an Authorization field: the credential, the signed
// headers and the signature.
func parseSigV4(v string) (cred, signed, sig string, ok bool) {
	rest, found := strings.CutPrefix(v, "AWS4-HMAC-SHA256 ")
	if !found {
		return "", "", "", false
	}
	for _, part := range strings.Split(rest, ",") {
		k, val, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "Credential":
			cred = val
		case "SignedHeaders":
			signed = val
		case "Signature":
			sig = val
		}
	}
	return cred, signed, sig, cred != "" && signed != "" && sig != ""
}

func (a *awsServer) verify(r *http.Request, body []byte) string {
	cred, signed, sig, ok := parseSigV4(r.Header.Get("Authorization"))
	if !ok {
		return "no SigV4 Authorization: " + r.Header.Get("Authorization")
	}
	amzDate := r.Header.Get("X-Amz-Date")
	when, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return "X-Amz-Date " + amzDate
	}
	if want := testAKID + "/" + amzDate[:8] + "/" + testRegion + "/" + a.service + "/aws4_request"; cred != want {
		return "credential " + cred + ", want " + want
	}
	if r.Header.Get("X-Amz-Security-Token") != a.keys.session {
		return "session token " + r.Header.Get("X-Amz-Security-Token")
	}
	payload := r.Header.Get("X-Amz-Content-Sha256")
	sum := sha256.Sum256(body)
	bodyHash := hex.EncodeToString(sum[:])
	switch {
	case payload == "":
		payload = bodyHash
	case strings.HasPrefix(payload, "UNSIGNED-") || strings.HasPrefix(payload, "STREAMING-"):
	case payload != bodyHash:
		return "the payload hash does not match the body"
	}
	// The request as the signature describes it: its signed headers alone.
	u := &url.URL{Scheme: "https", Host: r.Host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	rebuilt := &http.Request{Method: r.Method, URL: u, Host: r.Host, Header: http.Header{}}
	for _, h := range strings.Split(signed, ";") {
		if h == "host" {
			continue
		}
		rebuilt.Header[http.CanonicalHeaderKey(h)] = r.Header.Values(h)
	}
	signer := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = a.service == "s3" })
	if err := signer.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAKID,
		SecretAccessKey: a.keys.secret, SessionToken: a.keys.session}, rebuilt, payload, a.service, testRegion, when); err != nil {
		return "the SDK could not sign: " + err.Error()
	}
	_, wantSigned, wantSig, _ := parseSigV4(rebuilt.Header.Get("Authorization"))
	if wantSigned != signed || wantSig != sig {
		return fmt.Sprintf("signature mismatch: signed %s vs SDK %s", signed, wantSigned)
	}
	return ""
}

func (a *awsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	a.seen = append(a.seen, r.Clone(context.Background()))
	a.bodies = append(a.bodies, string(body))
	why := a.verify(r, body)
	if why != "" {
		a.refusals = append(a.refusals, why)
	} else {
		a.verified++
	}
	a.mu.Unlock()
	if why != "" {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<Error><Code>SignatureDoesNotMatch</Code><Message>"+why+"</Message></Error>")
		return
	}
	raw, _ := json.Marshal(map[string]any{"authorization": r.Header.Get("Authorization"),
		"token": r.Header.Get("X-Amz-Security-Token"), "bytes": len(body)})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (a *awsServer) stats() (int, []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.verified, append([]string(nil), a.refusals...)
}

func sigv4Doc(keys awsKeys, service string, unsigned bool) map[string]any {
	o := map[string]any{"access_key_id": testAKID, "secret_access_key": keys.secret, "session_token": keys.session,
		"region": testRegion, "service": service}
	if unsigned {
		o["unsigned_payload"] = true
	}
	return map[string]any{"scheme": "aws_sigv4", "aws_sigv4": o}
}

// sigv4Fixture serves an AWS endpoint for service on aws.example.com.
func sigv4Fixture(t *testing.T, service string, unsigned bool, opts ...injOption) (*injFixture, *origin, *awsServer) {
	t.Helper()
	ca := newTestCA(t)
	a := &awsServer{t: t, keys: newAWSKeys(t), service: service}
	o := newOrigin(t, ca, "aws.example.com", true, a.ServeHTTP)
	opts = append(opts, withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f := newInjFixture(t, ca, []string{"aws.example.com"}, []int{o.port}, opts...)
	f.mint("aws-cred", sigv4Doc(a.keys, service, unsigned))
	f.bind("aws-cred", httpsDest(t, "aws.example.com", o.port, ""))
	f.redeem(true)
	return f, o, a
}

// sandboxSigned is what a workload configured with a dummy key sends.
func sandboxSigned(req *http.Request) {
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIDSANDBOXDUMMY0000/20200101/us-east-1/s3/aws4_request, "+
		"SignedHeaders=host;x-amz-date, Signature=0000000000000000000000000000000000000000000000000000000000000000")
	req.Header.Set("X-Amz-Date", "20200101T000000Z")
	req.Header.Set("X-Amz-Security-Token", "sandbox-dummy-session-token")
}

func TestSigV4SignaturesVerifyWithTheAWSSigner(t *testing.T) {
	t.Run("s3 object put", func(t *testing.T) {
		f, o, a := sigv4Fixture(t, "s3", false)
		c := f.client(f.interceptPool(), true)
		u := o.url("/bucket/dir/key%20with%20space+plus.txt?tagging&x-id=PutObject" +
			"&X-Amz-Signature=deadbeef&X-Amz-Credential=AKIDSANDBOXDUMMY0000%2F20200101")
		req, _ := http.NewRequest("PUT", u, strings.NewReader("object body"))
		sandboxSigned(req)
		req.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
		req.Header.Set("X-Amz-Meta-Owner", "  team   blue ")
		req.Header.Set("Content-Type", "text/plain")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", resp.Status, body)
		}
		if l := leak(string(body)+headerText(resp.Header), a.keys.secret, a.keys.session); l != "" {
			t.Errorf("the answer carries the credential as %s", l)
		}
		seen := a.seen[0]
		// The destination echoes the Authorization it got: the signature the
		// proxy made is masked in what the workload sees.
		if _, _, sig, ok := parseSigV4(seen.Header.Get("Authorization")); !ok || strings.Contains(string(body), sig) {
			t.Errorf("the workload got the signature %q back: %s", sig, body)
		}
		if strings.Contains(seen.URL.RawQuery, "X-Amz-Signature") || strings.Contains(seen.URL.RawQuery, "X-Amz-Credential") ||
			!strings.Contains(seen.URL.RawQuery, "tagging") {
			t.Errorf("the destination got the query %q", seen.URL.RawQuery)
		}
		if got := seen.Header.Get("X-Amz-Content-Sha256"); got == "UNSIGNED-PAYLOAD" || len(got) != 64 {
			t.Errorf("a payload-signing credential sent X-Amz-Content-Sha256 %q", got)
		}
		if strings.Contains(seen.Header.Get("Authorization"), "SANDBOX") || seen.Header.Get("X-Amz-Date") == "20200101T000000Z" {
			t.Error("the sandbox's own signature reached the destination")
		}
	})

	t.Run("a service whose path is escaped twice", func(t *testing.T) {
		f, o, a := sigv4Fixture(t, "execute-api", false)
		c := f.client(f.interceptPool(), false)
		req, _ := http.NewRequest("GET", o.url("/prod/items/a%2Fb/c%20d?b=2&a=1&a=0&empty="), nil)
		sandboxSigned(req)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", resp.Status, body)
		}
		// Not an S3 request: no payload-hash field unless the workload sent one.
		if got := a.seen[0].Header.Get("X-Amz-Content-Sha256"); got != "" {
			t.Errorf("X-Amz-Content-Sha256 %q sent to a non-S3 service", got)
		}
	})

	t.Run("a POST over HTTP/1.1 with a JSON body", func(t *testing.T) {
		f, o, a := sigv4Fixture(t, "dynamodb", false)
		c := f.client(f.interceptPool(), false)
		req, _ := http.NewRequest("POST", o.url("/"), strings.NewReader(`{"TableName":"things"}`))
		req.Header.Set("X-Amz-Target", "DynamoDB_20120810.DescribeTable")
		req.Header.Set("Content-Type", "application/x-amz-json-1.0")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", resp.Status, body)
		}
		if verified, refusals := a.stats(); verified != 1 || len(refusals) != 0 {
			t.Errorf("verified %d, refused %v", verified, refusals)
		}
	})
}

func TestSigV4UnsignedPayloadStreamsBodiesLargerThanTheProxyHolds(t *testing.T) {
	f, o, a := sigv4Fixture(t, "s3", true, withProxyOptions(func(opt *Options) { opt.MaxHeldBody = 1024 }))
	c := f.client(f.interceptPool(), true)
	big := strings.Repeat("0123456789abcdef", 4096)
	resp, body := send(t, c, "PUT", o.url("/bucket/big.bin"), big)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"bytes":65536`) {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	if got := a.seen[0].Header.Get("X-Amz-Content-Sha256"); got != "UNSIGNED-PAYLOAD" {
		t.Errorf("X-Amz-Content-Sha256 = %q", got)
	}

	// An unsigned streaming payload with a trailer keeps its marker.
	req, _ := http.NewRequest("PUT", o.url("/bucket/chunked.bin"), strings.NewReader("5\r\nhello\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n"))
	req.Header.Set("X-Amz-Content-Sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
	req.Header.Set("Content-Encoding", "aws-chunked")
	req.Header.Set("X-Amz-Decoded-Content-Length", "5")
	req.Header.Set("X-Amz-Trailer", "x-amz-checksum-crc32")
	r2, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("an unsigned stream: %s: %s", r2.Status, b2)
	}
	if verified, refusals := a.stats(); verified != 2 || len(refusals) != 0 {
		t.Errorf("verified %d, refused %v", verified, refusals)
	}
}

func TestSigV4RefusesWhatItCannotSign(t *testing.T) {
	f, o, a := sigv4Fixture(t, "s3", false, withProxyOptions(func(opt *Options) { opt.MaxHeldBody = 1024 }))
	c := f.client(f.interceptPool(), false)
	for _, tc := range []struct {
		name, payload, body string
		status              int
		verdict, says       string
	}{
		{"a chunk-signed payload", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD", "x", http.StatusBadRequest, "signing_refused",
			"does not sign"},
		{"an unsigned stream on a credential that signs payloads", "STREAMING-UNSIGNED-PAYLOAD-TRAILER", "x",
			http.StatusBadRequest, "signing_refused", "set unsigned_payload"},
		{"a body larger than the proxy holds", "", strings.Repeat("x", 2048), http.StatusRequestEntityTooLarge,
			"body_too_large", "more than the 1 KiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest("PUT", o.url("/bucket/k"), strings.NewReader(tc.body))
			if tc.payload != "" {
				req.Header.Set("X-Amz-Content-Sha256", tc.payload)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.status || resp.Header.Get("X-Cloop-Egress-Verdict") != tc.verdict ||
				!strings.Contains(string(body), tc.says) {
				t.Fatalf("got %s %s: %s", resp.Status, resp.Header.Get("X-Cloop-Egress-Verdict"), body)
			}
		})
	}
	if n := len(a.seen); n != 0 {
		t.Errorf("the destination saw %d request(s) the proxy could not sign", n)
	}
}

func TestSigV4OnACleartextBinding(t *testing.T) {
	a := &awsServer{t: t, keys: newAWSKeys(t), service: "s3"}
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	ca := newTestCA(t)
	f := newInjFixture(t, ca, []string{"minio.example"}, []int{port})
	f.mint("aws-cred", sigv4Doc(a.keys, "s3", false))
	f.bind("aws-cred", secretbroker.Destination{Scheme: "http", Host: "minio.example", Port: port, Cleartext: true})
	f.redeem(false)
	resp, body := send(t, f.client(nil, false), "PUT", "http://minio.example:"+strconv.Itoa(port)+"/bucket/k", "data")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	if l := leak(body, a.keys.secret, a.keys.session); l != "" {
		t.Errorf("the answer carries the credential as %s", l)
	}
}

// TestSignSigV4MatchesTheAWSSigner compares the signer with the SDK's
// directly, over requests chosen for the corners of canonicalisation.
func TestSignSigV4MatchesTheAWSSigner(t *testing.T) {
	keys := newAWSKeys(t)
	when := time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		service, method, rawURL string
		header                  http.Header
		overTLS                 bool
	}{
		{"s3", "GET", "https://bucket.s3.eu-central-1.amazonaws.com:443/a%20b/c~d?list-type=2&prefix=x%2By&max-keys=10", nil, true},
		{"execute-api", "POST", "https://api.example.com/v1/a%2Fb/%E2%9C%93?z=1&a=2&a=1&b", http.Header{
			"Content-Type": {"application/json"}, "X-Amz-Target": {"Svc.Op"}, "X-Amz-Meta-Multi": {"one", " two  three "}}, true},
		{"s3", "PUT", "http://minio.local:9000/bucket/key", http.Header{"Content-Md5": {"1B2M2Y8AsgTpgAmY7PhCfg=="}}, false},
		{"sts", "GET", "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15", nil, true},
	} {
		req, err := http.NewRequest(tc.method, tc.rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, vs := range tc.header {
			req.Header[k] = vs
		}
		payload := hex.EncodeToString(func() []byte { s := sha256.Sum256(nil); return s[:] }())
		cred := secretbroker.AWSSigV4Auth{AccessKeyID: testAKID, SecretAccessKey: keys.secret, SessionToken: keys.session,
			Region: testRegion, Service: tc.service}
		ours, err := signSigV4(req, cred, payload, when, tc.overTLS)
		if err != nil {
			t.Fatalf("%s: %v", tc.rawURL, err)
		}
		_, signed, sig, _ := parseSigV4(req.Header.Get("Authorization"))
		if sig != ours {
			t.Fatalf("%s: the returned signature differs from the header's", tc.rawURL)
		}
		rebuilt := &http.Request{Method: req.Method, URL: req.URL, Host: req.Host, Header: http.Header{}}
		for _, h := range strings.Split(signed, ";") {
			if h != "host" {
				rebuilt.Header[http.CanonicalHeaderKey(h)] = req.Header.Values(h)
			}
		}
		signer := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = tc.service == "s3" })
		if err := signer.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAKID, SecretAccessKey: keys.secret,
			SessionToken: keys.session}, rebuilt, payload, tc.service, testRegion, when); err != nil {
			t.Fatal(err)
		}
		_, wantSigned, wantSig, _ := parseSigV4(rebuilt.Header.Get("Authorization"))
		if signed != wantSigned || sig != wantSig {
			t.Errorf("%s %s: signed %s → %s, the SDK signs %s → %s", tc.method, tc.rawURL, signed, sig, wantSigned, wantSig)
		}
		if strings.HasSuffix(req.Host, ":443") {
			t.Errorf("%s: the default port was left in the signed Host %q", tc.rawURL, req.Host)
		}
	}
}

func TestRevokedSigV4SecretMidSessionStopsSigning(t *testing.T) {
	f, o, a := sigv4Fixture(t, "s3", false)
	c := f.client(f.interceptPool(), false)
	if resp, body := send(t, c, "GET", o.url("/bucket/a"), ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	if err := f.sb.DeleteSecret(context.Background(), "aws-cred", "test"); err != nil {
		t.Fatal(err)
	}
	resp, body := send(t, c, "GET", o.url("/bucket/b"), "")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("after the secret was deleted: %s: %s", resp.Status, body)
	}
	a.mu.Lock()
	last := a.seen[len(a.seen)-1]
	a.mu.Unlock()
	if last.Header.Get("Authorization") != "" || last.Header.Get("X-Amz-Security-Token") != "" {
		t.Errorf("a request was signed after the secret was deleted: %v", last.Header)
	}
}
