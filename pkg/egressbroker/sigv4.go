package egressbroker

// sigv4.go signs a request with an aws_sigv4 credential (AWS Signature
// Version 4; Task 20539).
//
// A workload that talks to AWS signs its requests itself, with whatever key it
// was configured with — in a sandbox, a dummy one. The proxy throws that
// signature away and signs the request as it will be sent, with the stored key
// and the credential's region and service:
//
//   - removed first: the workload's Authorization, X-Amz-Date,
//     X-Amz-Security-Token and X-Amz-Content-Sha256 fields, and the
//     query-string signature of a presigned URL (X-Amz-Algorithm,
//     X-Amz-Credential, X-Amz-Date, X-Amz-Expires, X-Amz-SignedHeaders,
//     X-Amz-Signature, X-Amz-Security-Token);
//   - signed: the method, the path (escaped once more for every service but
//     S3, as AWS requires), the query, the Host field, every x-amz-* field,
//     Content-Type and Content-MD5, and the payload's SHA-256 — for which the
//     body is held whole — or UNSIGNED-PAYLOAD when the credential says so;
//   - added: X-Amz-Date, X-Amz-Security-Token for temporary credentials, and
//     X-Amz-Content-Sha256 where S3 needs it.
//
// A payload the workload signs chunk by chunk (STREAMING-AWS4-HMAC-SHA256-
// PAYLOAD and its kin) carries a signature in every chunk, made with the
// workload's key and chained from the one the proxy replaces; the proxy does
// not rewrite the body, so such a request is refused with 400. An unsigned
// streaming payload (STREAMING-UNSIGNED-PAYLOAD-TRAILER, what current AWS SDKs
// send S3 by default) is signed as it is when the credential signs unsigned
// payloads, and its body streams through untouched.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

const (
	sigV4Algorithm = "AWS4-HMAC-SHA256"
	// sigV4TimeFormat is X-Amz-Date's format.
	sigV4TimeFormat = "20060102T150405Z"
	// unsignedPayload is the payload hash of a body the signature does not
	// cover.
	unsignedPayload = "UNSIGNED-PAYLOAD"
	// unsignedStreamingTrailer is an aws-chunked body with a trailing
	// checksum and no chunk signatures.
	unsignedStreamingTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
)

// sigV4QueryParams are the query parameters of a presigned URL, which the
// proxy removes before it signs.
var sigV4QueryParams = []string{
	"X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-SignedHeaders",
	"X-Amz-Signature", "X-Amz-Security-Token",
}

// s3Services are the services whose paths are signed as sent, escaped once:
// every other service's path is escaped again.
var s3Services = map[string]bool{"s3": true, "s3-object-lambda": true, "s3express": true, "s3-outposts": true}

// sigv4 signs the request and sends it.
func (x *exchange) sigv4(ctx context.Context) (*http.Response, error) {
	cred := x.inj.Credential.AWSSigV4
	if cred == nil {
		return nil, fmt.Errorf("%w: %s holds no aws_sigv4 credential", ErrCredentialRefused, x.inj.SecretName)
	}
	declared := strings.TrimSpace(x.out.Header.Get("X-Amz-Content-Sha256"))
	stripForCredential(x.out)
	deleteHeaders(x.out.Header, "X-Amz-Date", "X-Amz-Security-Token", "X-Amz-Content-Sha256")
	x.out.URL.RawQuery = stripQueryParams(x.out.URL.RawQuery, sigV4QueryParams)

	var payloadHash string
	switch {
	case strings.HasPrefix(strings.ToUpper(declared), "STREAMING-"):
		if !strings.EqualFold(declared, unsignedStreamingTrailer) || !cred.UnsignedPayload {
			hint := "send the body in one piece (a single-part upload, or a client set to sign the whole payload)"
			if strings.EqualFold(declared, unsignedStreamingTrailer) {
				hint = "this credential signs the payload, so the body has to arrive in one piece; set " +
					"unsigned_payload on the credential to have it signed as an unsigned stream instead"
			}
			return nil, fmt.Errorf("%w: the payload is sent as %s, which %s does not sign; %s", ErrSigningRefused,
				clipText(declared, 60), x.what(), hint)
		}
		payloadHash = unsignedStreamingTrailer
	case cred.UnsignedPayload:
		payloadHash = unsignedPayload
	default:
		held, err := x.p.holdBody(x.sess, x.out.Body, x.out.ContentLength, x.what())
		if err != nil {
			return nil, err
		}
		x.held = held
		held.attach(x.out)
		sum := sha256.Sum256(held.data)
		payloadHash = hex.EncodeToString(sum[:])
	}
	// S3 reads the payload hash from this field, and must be told when it is
	// a marker rather than a hash; a workload that sent one gets it back.
	if declared != "" || hex64(payloadHash) == "" || s3Services[cred.Service] {
		x.out.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}

	signature, err := signSigV4(x.out, *cred, payloadHash, x.p.broker.now(), x.tls)
	if err != nil {
		return nil, err
	}
	x.addExtra(signature)
	x.p.recordPresented(x.sess, x.inj)
	return x.rt.RoundTrip(x.out)
}

// hex64 returns s when it is a hex SHA-256, "" otherwise: a payload hash that
// is not one is a marker S3 must be told about in X-Amz-Content-Sha256.
func hex64(s string) string {
	if len(s) != 64 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return s
}

// signSigV4 signs req in place with cred at t, over payloadHash, and returns
// the signature. req.Host is set to the authority the signature covers.
func signSigV4(req *http.Request, cred secretbroker.AWSSigV4Auth, payloadHash string, t time.Time, overTLS bool) (string, error) {
	t = t.UTC()
	amzDate := t.Format(sigV4TimeFormat)
	day := t.Format("20060102")

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	host = withoutDefaultPort(host, overTLS)
	req.Host = host

	req.Header.Set("X-Amz-Date", amzDate)
	if cred.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", cred.SessionToken)
	}

	query, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: its query string does not parse, so the signature could not say what it covers",
			ErrSigningRefused)
	}
	for k := range query {
		sort.Strings(query[k])
	}
	canonicalQuery := strings.ReplaceAll(query.Encode(), "+", "%20")

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	if !s3Services[cred.Service] {
		canonicalURI = escapeSigV4Path(canonicalURI)
	}

	names := []string{"host"}
	values := map[string][]string{"host": {host}}
	for k, vs := range req.Header {
		lk := strings.ToLower(k)
		if !(strings.HasPrefix(lk, "x-amz-") || lk == "content-type" || lk == "content-md5") {
			continue
		}
		if _, seen := values[lk]; !seen {
			names = append(names, lk)
		}
		values[lk] = append(values[lk], vs...)
	}
	sort.Strings(names)
	var canonicalHeaders strings.Builder
	for _, n := range names {
		canonicalHeaders.WriteString(n)
		canonicalHeaders.WriteByte(':')
		for i, v := range values[n] {
			if i > 0 {
				canonicalHeaders.WriteByte(',')
			}
			canonicalHeaders.WriteString(strings.TrimSpace(collapseSpaces(v)))
		}
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(names, ";")

	canonicalRequest := strings.Join([]string{
		req.Method, canonicalURI, canonicalQuery, canonicalHeaders.String(), signedHeaders, payloadHash,
	}, "\n")
	scope := day + "/" + cred.Region + "/" + cred.Service + "/aws4_request"
	sum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := sigV4Algorithm + "\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])

	key := hmacSHA256([]byte("AWS4"+cred.SecretAccessKey), day)
	key = hmacSHA256(key, cred.Region)
	key = hmacSHA256(key, cred.Service)
	key = hmacSHA256(key, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(key, stringToSign))

	req.Header.Set("Authorization", sigV4Algorithm+" Credential="+cred.AccessKeyID+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
	return signature, nil
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// withoutDefaultPort drops the scheme's default port from an authority, as
// the Host field AWS signs it carries none.
func withoutDefaultPort(authority string, overTLS bool) string {
	def := ":80"
	if overTLS {
		def = ":443"
	}
	if strings.HasSuffix(authority, def) {
		rest := strings.TrimSuffix(authority, def)
		// "[::1]:443" → "[::1]"; "::1:443" is an address, not a host and port.
		if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") || !strings.Contains(rest, ":") {
			return rest
		}
	}
	return authority
}

// escapeSigV4Path escapes every byte of an already escaped path but the
// unreserved characters and '/': the second encoding AWS's services other than
// S3 sign a path with.
func escapeSigV4Path(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' ||
			c == '_' || c == '~' || c == '/' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// collapseSpaces replaces every run of spaces in v with one.
func collapseSpaces(v string) string {
	if !strings.Contains(v, "  ") {
		return v
	}
	var b strings.Builder
	space := false
	for i := 0; i < len(v); i++ {
		if v[i] == ' ' {
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		b.WriteByte(v[i])
	}
	return b.String()
}
