package secretbroker

// The payload of an egress_credential secret (Task 20537).
//
// Every other kind's payload is something a workload eventually receives, so
// its shape is whatever the workload's tools read: a token, a kubeconfig, a
// docker config. This one is read by exactly one consumer, the hub's egress
// proxy, which presents it on a run's behalf and never hands it over. That is
// what lets the payload be a typed document rather than an opaque blob: the
// proxy has to know whether to send a header, sign a request or answer an SSH
// server's challenge, and the person minting it has to find out now — not in
// the middle of somebody's run — that a field is missing or a key does not
// match its certificate.
//
// The document names one scheme and carries exactly that scheme's fields:
//
//	{"scheme": "bearer", "bearer": {"token": "…"}}
//	{"scheme": "ssh_private_key",
//	 "ssh_private_key": {"username": "git", "private_key": "-----BEGIN …",
//	                     "known_hosts": "github.com ssh-ed25519 AAAA…"}}
//
// Decoding is strict: an unknown field, a second scheme's object, a field of
// another scheme, or trailing data is refused. A typo in a field name is a
// credential that silently lacks the field.
//
// Every SSH scheme carries a host pin, known_hosts or a single host key, and
// it is required: an SSH credential presented to a server whose key nobody
// checked is a credential handed to whoever answers first. HTTP schemes are
// authenticated by TLS against the system roots, or against server_ca when
// the destination is an internal service with a private CA.
//
// Nothing in this file quotes a credential back. Errors name the field and
// what is wrong with it; a header or parameter *name* is quoted, a value never
// is, and neither is a username.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // known_hosts hashes host names with HMAC-SHA1; this only reads them
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/blechschmidt/cloop/pkg/cloudmeta"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// AuthScheme names how an egress credential authenticates.
type AuthScheme string

// The HTTP schemes. Each is presented to an https destination.
const (
	// AuthBasic is RFC 7617 Basic: a username and a password.
	AuthBasic AuthScheme = "basic"
	// AuthBearer is an RFC 6750 bearer token.
	AuthBearer AuthScheme = "bearer"
	// AuthHeader is one or more custom request headers (X-Api-Key, or an
	// Authorization header with a scheme of the service's own).
	AuthHeader AuthScheme = "header"
	// AuthQuery is one or more query parameters added to the request URL.
	AuthQuery AuthScheme = "query"
	// AuthCookie is one or more cookies added to the request.
	AuthCookie AuthScheme = "cookie"
	// AuthDigest is RFC 7616 Digest: a username and password the proxy
	// answers the server's challenge with.
	AuthDigest AuthScheme = "digest"
	// AuthOAuth2ClientCredentials is an OAuth 2.0 client the proxy obtains
	// access tokens for with the client_credentials grant.
	AuthOAuth2ClientCredentials AuthScheme = "oauth2_client_credentials"
	// AuthOAuth2RefreshToken is an OAuth 2.0 refresh token the proxy obtains
	// access tokens with.
	AuthOAuth2RefreshToken AuthScheme = "oauth2_refresh_token"
	// AuthAWSSigV4 is an AWS access key the proxy signs requests with
	// (Signature Version 4).
	AuthAWSSigV4 AuthScheme = "aws_sigv4"
	// AuthMTLSClientCert is a TLS client certificate and its key, presented
	// in the handshake the proxy makes to the destination.
	AuthMTLSClientCert AuthScheme = "mtls_client_cert"
)

// The SSH schemes. Each is presented to an ssh destination, and each carries a
// host pin.
const (
	// AuthSSHPrivateKey is an SSH private key, with its passphrase when it
	// is encrypted.
	AuthSSHPrivateKey AuthScheme = "ssh_private_key"
	// AuthSSHPassword is an SSH password.
	AuthSSHPassword AuthScheme = "ssh_password"
	// AuthSSHCertificate is an OpenSSH user certificate and the private key
	// it certifies.
	AuthSSHCertificate AuthScheme = "ssh_certificate"
)

// The protocols a destination names. A binding's destination says which one,
// and an egress credential authenticates to exactly one of them.
const (
	// ProtocolHTTPS is HTTP over TLS. Cleartext HTTP is not a protocol a
	// credential is injected into: every hop between the hub and the
	// destination would read it.
	ProtocolHTTPS = "https"
	// ProtocolSSH is SSH.
	ProtocolSSH = "ssh"
	// ProtocolHTTP is cleartext HTTP (Task 20538). It is not a protocol a
	// scheme names: an HTTP scheme authenticates to ProtocolHTTPS, and a
	// binding presents it over http only to a destination marked Cleartext.
	ProtocolHTTP = "http"
)

// presentsOver reports whether a credential of scheme s may be presented to a
// destination of the given scheme: its own protocol, or cleartext http for an
// HTTP scheme that is not a client certificate, which only TLS carries.
func (s AuthScheme) presentsOver(destScheme string) bool {
	switch {
	case destScheme == s.Protocol():
		return true
	case destScheme == ProtocolHTTP:
		return s.Protocol() == ProtocolHTTPS && s != AuthMTLSClientCert
	}
	return false
}

// AuthSchemes returns every scheme, in the order the documentation lists them.
func AuthSchemes() []AuthScheme {
	return []AuthScheme{
		AuthBasic, AuthBearer, AuthHeader, AuthQuery, AuthCookie, AuthDigest,
		AuthOAuth2ClientCredentials, AuthOAuth2RefreshToken, AuthAWSSigV4, AuthMTLSClientCert,
		AuthSSHPrivateKey, AuthSSHPassword, AuthSSHCertificate,
	}
}

// Protocol returns the destination protocol a scheme authenticates to:
// ProtocolHTTPS, ProtocolSSH, or "" for an unknown scheme.
func (s AuthScheme) Protocol() string {
	switch s {
	case AuthBasic, AuthBearer, AuthHeader, AuthQuery, AuthCookie, AuthDigest,
		AuthOAuth2ClientCredentials, AuthOAuth2RefreshToken, AuthAWSSigV4, AuthMTLSClientCert:
		return ProtocolHTTPS
	case AuthSSHPrivateKey, AuthSSHPassword, AuthSSHCertificate:
		return ProtocolSSH
	}
	return ""
}

// Limits on a payload. Generous for any real credential, and small enough that
// a pasted file of the wrong kind is refused rather than stored.
const (
	// MaxEgressCredentialBytes bounds the whole document.
	MaxEgressCredentialBytes = 64 << 10
	maxNamedValues           = 16
	maxQueryParams           = 8
	maxOAuthScopes           = 64
	maxKnownHostsEntries     = 256
	maxServerCACerts         = 16
	minRSABits               = 2048
)

// EgressCredential is the decoded, validated payload of an egress_credential
// secret. Exactly one of the scheme objects is set, the one Scheme names.
//
// It holds the credential in plaintext, for the egress proxy to present. It
// formats and marshals as its scheme alone, so a %v, a %#v or a json.Marshal
// that reaches one prints no part of it; the scheme objects inside are read by
// field, by the proxy, and by nothing else (tests/arch/proxyonly_test.go names
// the packages that may hold one).
type EgressCredential struct {
	Scheme AuthScheme `json:"scheme"`

	Basic                   *BasicAuth               `json:"basic,omitempty"`
	Bearer                  *BearerAuth              `json:"bearer,omitempty"`
	Header                  *HeaderAuth              `json:"header,omitempty"`
	Query                   *QueryAuth               `json:"query,omitempty"`
	Cookie                  *CookieAuth              `json:"cookie,omitempty"`
	Digest                  *DigestAuth              `json:"digest,omitempty"`
	OAuth2ClientCredentials *OAuth2ClientCredentials `json:"oauth2_client_credentials,omitempty"`
	OAuth2RefreshToken      *OAuth2RefreshToken      `json:"oauth2_refresh_token,omitempty"`
	AWSSigV4                *AWSSigV4Auth            `json:"aws_sigv4,omitempty"`
	MTLSClientCert          *MTLSClientCert          `json:"mtls_client_cert,omitempty"`
	SSHPrivateKey           *SSHPrivateKeyAuth       `json:"ssh_private_key,omitempty"`
	SSHPassword             *SSHPasswordAuth         `json:"ssh_password,omitempty"`
	SSHCertificate          *SSHCertificateAuth      `json:"ssh_certificate,omitempty"`

	// ServerCA, for an HTTP scheme, is PEM-encoded certificates the proxy
	// verifies the destination against instead of the system roots: the
	// private CA of an internal service. Optional, and refused on an SSH
	// scheme, whose host pin does that job.
	ServerCA string `json:"server_ca,omitempty"`
}

// BasicAuth is the basic scheme's object.
type BasicAuth struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// BearerAuth is the bearer scheme's object.
type BearerAuth struct {
	Token string `json:"token"`
}

// NamedValue is one header, query parameter or cookie.
type NamedValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HeaderAuth is the header scheme's object.
type HeaderAuth struct {
	Headers []NamedValue `json:"headers"`
}

// QueryAuth is the query scheme's object.
type QueryAuth struct {
	Params []NamedValue `json:"params"`
}

// CookieAuth is the cookie scheme's object.
type CookieAuth struct {
	Cookies []NamedValue `json:"cookies"`
}

// DigestAuth is the digest scheme's object.
type DigestAuth struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// The ways an OAuth 2.0 client authenticates to its token endpoint.
const (
	// OAuthClientAuthBasic sends client_id and client_secret as HTTP Basic
	// (client_secret_basic).
	OAuthClientAuthBasic = "basic"
	// OAuthClientAuthPost sends them in the form body (client_secret_post).
	OAuthClientAuthPost = "post"
	// OAuthClientAuthNone is a public client: client_id in the body and no
	// secret. Only a refresh token may be used without one.
	OAuthClientAuthNone = "none"
)

// OAuth2ClientCredentials is the oauth2_client_credentials scheme's object.
type OAuth2ClientCredentials struct {
	TokenURL     string   `json:"token_url"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Scopes       []string `json:"scopes,omitempty"`
	Audience     string   `json:"audience,omitempty"`
	// ClientAuth is "basic" (the default) or "post".
	ClientAuth string `json:"client_auth,omitempty"`
}

// OAuth2RefreshToken is the oauth2_refresh_token scheme's object.
type OAuth2RefreshToken struct {
	TokenURL     string   `json:"token_url"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty"`
	RefreshToken string   `json:"refresh_token"`
	Scopes       []string `json:"scopes,omitempty"`
	// ClientAuth is "basic" or "post" with a client secret ("basic" when
	// unset), and "none" — the default — without one.
	ClientAuth string `json:"client_auth,omitempty"`
}

// AWSSigV4Auth is the aws_sigv4 scheme's object.
type AWSSigV4Auth struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
	Region          string `json:"region"`
	Service         string `json:"service"`
	// UnsignedPayload signs requests with the payload hash UNSIGNED-PAYLOAD
	// instead of the body's SHA-256 (Task 20539): the proxy streams the body
	// instead of holding it to hash it, which is what lets a run upload an
	// object larger than the proxy holds. Amazon S3 accepts it; most other
	// services refuse such a request, so leave it unset for them.
	UnsignedPayload bool `json:"unsigned_payload,omitempty"`
}

// MTLSClientCert is the mtls_client_cert scheme's object.
type MTLSClientCert struct {
	// Certificate is the PEM-encoded client certificate, leaf first, with any
	// intermediates after it.
	Certificate string `json:"certificate"`
	// PrivateKey is the leaf's PEM-encoded private key, unencrypted: the
	// secret store seals it, and a passphrase stored beside it would protect
	// nothing.
	PrivateKey string `json:"private_key"`
}

// SSHHostPin is the host verification every SSH scheme carries: exactly one of
// a known_hosts text or a single host key.
type SSHHostPin struct {
	// KnownHosts is OpenSSH known_hosts text: the hosts and their keys, plain
	// or hashed, @cert-authority lines included. Every ssh destination a
	// binding names must be covered by one of its entries.
	KnownHosts string `json:"known_hosts,omitempty"`
	// HostKey is one host key, as an authorized_keys line
	// ("ssh-ed25519 AAAA…") or as its SHA256 fingerprint ("SHA256:…"). It
	// pins every destination the credential is bound to.
	HostKey string `json:"host_key,omitempty"`
}

// SSHPrivateKeyAuth is the ssh_private_key scheme's object.
type SSHPrivateKeyAuth struct {
	Username   string `json:"username"`
	PrivateKey string `json:"private_key"`
	// Passphrase opens PrivateKey when it is encrypted. Given for a key that
	// is not, it is refused.
	Passphrase string `json:"passphrase,omitempty"`
	SSHHostPin
	// signer is the key validation opened, kept so the relay's login does
	// not open an encrypted key a second time (Task 20540).
	signer ssh.Signer
}

// SSHPasswordAuth is the ssh_password scheme's object.
type SSHPasswordAuth struct {
	Username string `json:"username"`
	Password string `json:"password"`
	SSHHostPin
}

// SSHCertificateAuth is the ssh_certificate scheme's object.
type SSHCertificateAuth struct {
	Username string `json:"username"`
	// Certificate is the OpenSSH user certificate, as ssh-keygen -s writes
	// it ("ssh-ed25519-cert-v01@openssh.com AAAA…").
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
	Passphrase  string `json:"passphrase,omitempty"`
	SSHHostPin
	// signer is the key validation opened, as SSHPrivateKeyAuth's.
	signer ssh.Signer
}

// String names the scheme and nothing else.
func (c EgressCredential) String() string {
	return "egress_credential(" + string(c.Scheme) + ")"
}

// GoString mirrors String so %#v prints no credential either.
func (c EgressCredential) GoString() string { return c.String() }

// MarshalJSON writes the scheme alone. The document is decoded from a sealed
// payload and is never encoded back into one, so the only marshal that can
// reach it is an accident — a log line, an API response — and that must carry
// nothing.
func (c EgressCredential) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Scheme AuthScheme `json:"scheme"`
	}{c.Scheme})
}

// Pin returns the SSH host pin of an SSH scheme, and false for an HTTP one.
func (c EgressCredential) Pin() (SSHHostPin, bool) {
	switch {
	case c.SSHPrivateKey != nil:
		return c.SSHPrivateKey.SSHHostPin, true
	case c.SSHPassword != nil:
		return c.SSHPassword.SSHHostPin, true
	case c.SSHCertificate != nil:
		return c.SSHCertificate.SSHHostPin, true
	}
	return SSHHostPin{}, false
}

// Summary describes the credential for an audit row: its scheme and the names
// of what it sets, never a value or a username.
func (c EgressCredential) Summary() string {
	names := func(vs []NamedValue) string {
		out := make([]string, 0, len(vs))
		for _, v := range vs {
			out = append(out, v.Name)
		}
		return strings.Join(out, ",")
	}
	switch {
	case c.Header != nil:
		return "header " + names(c.Header.Headers)
	case c.Query != nil:
		return "query " + names(c.Query.Params)
	case c.Cookie != nil:
		return "cookie " + names(c.Cookie.Cookies)
	case c.AWSSigV4 != nil:
		s := "aws_sigv4 " + c.AWSSigV4.Service + " in " + c.AWSSigV4.Region
		if c.AWSSigV4.UnsignedPayload {
			s += " (unsigned payload)"
		}
		return s
	case c.MTLSClientCert != nil:
		if end, ok := c.NotAfter(); ok {
			return "mtls_client_cert (certificate valid until " + end.UTC().Format(time.RFC3339) + ")"
		}
	}
	if pin, ok := c.Pin(); ok {
		if strings.TrimSpace(pin.HostKey) != "" {
			return string(c.Scheme) + " (host key pinned)"
		}
		return string(c.Scheme) + " (known_hosts)"
	}
	return string(c.Scheme)
}

// SecretValues returns the values in the document a destination must never
// hand back to a run (Task 20538): every password, token, key and header,
// parameter or cookie value, and for basic the user:password pair base64-
// encoded, as the Authorization header carries it. The egress proxy scrubs
// them, in every form redact.Forms knows, from what a destination answers,
// and records them with the run's output redaction and its push scan. Never a
// username, a name, a certificate or a URL: those are not secret, and
// scrubbing them would corrupt ordinary answers.
func (c EgressCredential) SecretValues() []string {
	var out []string
	add := func(vs ...string) {
		for _, v := range vs {
			if v != "" {
				out = append(out, v)
			}
		}
	}
	values := func(nv []NamedValue) {
		for _, v := range nv {
			add(v.Value)
		}
	}
	switch {
	case c.Basic != nil:
		add(c.Basic.Password, base64.StdEncoding.EncodeToString([]byte(c.Basic.Username+":"+c.Basic.Password)))
	case c.Bearer != nil:
		add(c.Bearer.Token)
	case c.Header != nil:
		values(c.Header.Headers)
		// "SSWS <token>", "Token <token>": an answer can repeat the token
		// without the word in front of it.
		for _, h := range c.Header.Headers {
			if parts := strings.Fields(h.Value); len(parts) > 1 {
				for _, part := range parts {
					if len(part) >= redact.MinLen {
						add(part)
					}
				}
			}
		}
	case c.Query != nil:
		values(c.Query.Params)
	case c.Cookie != nil:
		values(c.Cookie.Cookies)
	case c.Digest != nil:
		add(c.Digest.Password)
	case c.OAuth2ClientCredentials != nil:
		add(c.OAuth2ClientCredentials.ClientSecret)
	case c.OAuth2RefreshToken != nil:
		add(c.OAuth2RefreshToken.RefreshToken, c.OAuth2RefreshToken.ClientSecret)
	case c.AWSSigV4 != nil:
		add(c.AWSSigV4.SecretAccessKey, c.AWSSigV4.SessionToken)
	case c.MTLSClientCert != nil:
		add(c.MTLSClientCert.PrivateKey)
	case c.SSHPrivateKey != nil:
		add(c.SSHPrivateKey.PrivateKey, c.SSHPrivateKey.Passphrase)
	case c.SSHPassword != nil:
		add(c.SSHPassword.Password)
	case c.SSHCertificate != nil:
		add(c.SSHCertificate.PrivateKey, c.SSHCertificate.Passphrase)
	}
	return out
}

// CertificateExpiryWarning is how long before a stored certificate expires the
// hub starts saying so (Task 20539): on the mint's row and in the CLI's answer,
// in `cloop hub doctor` and the dashboard's hub health, and on the row the
// proxy writes when it first presents the credential to a session. A
// certificate past its end is refused outright, at mint and when presented.
const CertificateExpiryWarning = 30 * 24 * time.Hour

// NotAfter is when the certificate a credential carries stops being valid —
// a client certificate's leaf, or an SSH user certificate that has an end —
// and false for a credential that carries none.
func (c EgressCredential) NotAfter() (time.Time, bool) {
	switch {
	case c.MTLSClientCert != nil:
		block, _ := pem.Decode([]byte(c.MTLSClientCert.Certificate))
		if block == nil || block.Type != "CERTIFICATE" {
			return time.Time{}, false
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return time.Time{}, false
		}
		return leaf.NotAfter.UTC(), true
	case c.SSHCertificate != nil:
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.SSHCertificate.Certificate))
		if err != nil {
			return time.Time{}, false
		}
		cert, ok := pub.(*ssh.Certificate)
		if !ok || cert.ValidBefore == ssh.CertTimeInfinity || cert.ValidBefore > math.MaxInt64 {
			return time.Time{}, false
		}
		return time.Unix(int64(cert.ValidBefore), 0).UTC(), true
	}
	return time.Time{}, false
}

// CertificateExpiryNote says when a credential's certificate ends, for a row
// or a warning: that it has expired, that it expires within
// CertificateExpiryWarning of now, or "" when its end is further off.
func CertificateExpiryNote(end, now time.Time) string {
	if end.IsZero() {
		return ""
	}
	left := end.Sub(now)
	switch {
	case left <= 0:
		return "its certificate expired at " + end.UTC().Format(time.RFC3339)
	case left < CertificateExpiryWarning:
		return "its certificate expires at " + end.UTC().Format(time.RFC3339) + ", in " + roughDuration(left) +
			"; mint a renewed one and bind it before then"
	}
	return ""
}

// roughDuration renders d in whole days, hours or minutes.
func roughDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	case d >= 2*time.Minute:
		return fmt.Sprintf("%d minutes", int(d/time.Minute))
	}
	return "less than two minutes"
}

// ParseEgressCredential decodes and validates an egress_credential payload at
// time now.
//
// It is the single definition of a valid payload: Mint refuses what it
// refuses, and the egress proxy's accessor runs it again on the opened payload,
// so a credential that lapsed since it was minted — a certificate past its
// end — is refused at the moment it would have been presented.
func ParseEgressCredential(payload []byte, now time.Time) (EgressCredential, error) {
	if len(payload) == 0 {
		return EgressCredential{}, egressCredErr("the payload is empty")
	}
	if len(payload) > MaxEgressCredentialBytes {
		return EgressCredential{}, egressCredErr("the payload is %d bytes, more than the %d an egress credential may be",
			len(payload), MaxEgressCredentialBytes)
	}
	if !utf8.Valid(payload) {
		return EgressCredential{}, egressCredErr("the payload is not UTF-8 text")
	}

	var doc EgressCredential
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return EgressCredential{}, egressCredErr("the payload is not an egress credential document: %s", describeJSONError(err))
	}
	if _, err := dec.Token(); err != io.EOF {
		return EgressCredential{}, egressCredErr("the payload has data after the document")
	}

	set := doc.setSchemes()
	switch {
	case doc.Scheme == "":
		return EgressCredential{}, egressCredErr("the document names no scheme (want one of %s)", schemeList())
	case doc.Scheme.Protocol() == "":
		return EgressCredential{}, egressCredErr("unknown scheme %q (want one of %s)", clip(string(doc.Scheme), 40), schemeList())
	case len(set) == 0:
		return EgressCredential{}, egressCredErr("scheme %s needs its %q object", doc.Scheme, string(doc.Scheme))
	case len(set) > 1:
		return EgressCredential{}, egressCredErr("the document carries the objects of %s; it must carry %s's alone",
			joinSchemes(set), doc.Scheme)
	case set[0] != doc.Scheme:
		return EgressCredential{}, egressCredErr("scheme %s carries a %q object instead of its own", doc.Scheme, string(set[0]))
	}

	var err error
	switch doc.Scheme {
	case AuthBasic:
		err = doc.Basic.validate()
	case AuthBearer:
		err = doc.Bearer.validate()
	case AuthHeader:
		err = doc.Header.validate()
	case AuthQuery:
		err = doc.Query.validate()
	case AuthCookie:
		err = doc.Cookie.validate()
	case AuthDigest:
		err = doc.Digest.validate()
	case AuthOAuth2ClientCredentials:
		err = doc.OAuth2ClientCredentials.validate()
	case AuthOAuth2RefreshToken:
		err = doc.OAuth2RefreshToken.validate()
	case AuthAWSSigV4:
		err = doc.AWSSigV4.validate()
	case AuthMTLSClientCert:
		err = doc.MTLSClientCert.validate(now)
	case AuthSSHPrivateKey:
		err = doc.SSHPrivateKey.validate()
	case AuthSSHPassword:
		err = doc.SSHPassword.validate()
	case AuthSSHCertificate:
		err = doc.SSHCertificate.validate(now)
	}
	if err != nil {
		return EgressCredential{}, err
	}

	if strings.TrimSpace(doc.ServerCA) != "" {
		if doc.Scheme.Protocol() != ProtocolHTTPS {
			return EgressCredential{}, egressCredErr("server_ca applies to an HTTP scheme; %s verifies the server by its host pin", doc.Scheme)
		}
		if _, err := parseServerCA(doc.ServerCA); err != nil {
			return EgressCredential{}, err
		}
	}
	return doc, nil
}

// setSchemes lists the schemes whose objects the document carries.
func (c EgressCredential) setSchemes() []AuthScheme {
	var out []AuthScheme
	add := func(set bool, s AuthScheme) {
		if set {
			out = append(out, s)
		}
	}
	add(c.Basic != nil, AuthBasic)
	add(c.Bearer != nil, AuthBearer)
	add(c.Header != nil, AuthHeader)
	add(c.Query != nil, AuthQuery)
	add(c.Cookie != nil, AuthCookie)
	add(c.Digest != nil, AuthDigest)
	add(c.OAuth2ClientCredentials != nil, AuthOAuth2ClientCredentials)
	add(c.OAuth2RefreshToken != nil, AuthOAuth2RefreshToken)
	add(c.AWSSigV4 != nil, AuthAWSSigV4)
	add(c.MTLSClientCert != nil, AuthMTLSClientCert)
	add(c.SSHPrivateKey != nil, AuthSSHPrivateKey)
	add(c.SSHPassword != nil, AuthSSHPassword)
	add(c.SSHCertificate != nil, AuthSSHCertificate)
	return out
}

// ─── the HTTP schemes ──────────────────────────────────────────────────────

func (a *BasicAuth) validate() error {
	if err := checkText("basic.username", a.Username, 1, 1024); err != nil {
		return err
	}
	// RFC 7617: the user-id is everything before the first colon, so one in
	// the username would move the rest of it into the password.
	if strings.Contains(a.Username, ":") {
		return egressCredErr("basic.username contains a colon, which Basic authentication cannot carry")
	}
	if err := checkText("basic.password", a.Password, 0, 4096); err != nil {
		return err
	}
	return checkPresentable("basic.password", a.Password)
}

// checkPresentable refuses a value the egress proxy writes into a request
// that is too short to scrub from what a destination sends back: the proxy
// masks a presented value wherever an answer repeats it, and a value shorter
// than redact.MinLen would match ordinary text instead.
func checkPresentable(field, v string) error {
	if len(v) < redact.MinLen {
		return egressCredErr("%s is shorter than %d bytes, and the egress proxy could not keep a value that short out of "+
			"what a destination sends back", field, redact.MinLen)
	}
	return nil
}

func (a *BearerAuth) validate() error {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(a.Token)), "bearer ") {
		return egressCredErr("bearer.token starts with \"Bearer \"; give the token alone, the proxy writes the scheme")
	}
	if err := checkVisible("bearer.token", a.Token, 1, 16<<10); err != nil {
		return err
	}
	return checkPresentable("bearer.token", a.Token)
}

// forbiddenHeaders are the request headers the header scheme may not set,
// each with why. They are not credentials: they frame the request, route it,
// or belong to another scheme, and a stored credential that rewrites them
// changes what the request is rather than who sent it.
var forbiddenHeaders = map[string]string{
	"host":                "it routes the request",
	"content-length":      "it frames the request",
	"transfer-encoding":   "it frames the request",
	"content-type":        "it describes the body",
	"content-encoding":    "it describes the body",
	"connection":          "it is hop-by-hop",
	"keep-alive":          "it is hop-by-hop",
	"proxy-connection":    "it is hop-by-hop",
	"te":                  "it is hop-by-hop",
	"trailer":             "it is hop-by-hop",
	"upgrade":             "it is hop-by-hop",
	"expect":              "it changes how the request is sent",
	"proxy-authorization": "it authenticates to a proxy, not the destination",
	"proxy-authenticate":  "it is a response header",
	"cookie":              "cookies are the cookie scheme's",
	"set-cookie":          "it is a response header",
}

func (a *HeaderAuth) validate() error {
	if len(a.Headers) == 0 {
		return egressCredErr("header.headers is empty")
	}
	if len(a.Headers) > maxNamedValues {
		return egressCredErr("header.headers has %d headers, at most %d are allowed", len(a.Headers), maxNamedValues)
	}
	seen := map[string]bool{}
	for i, h := range a.Headers {
		field := fmt.Sprintf("header.headers[%d]", i)
		if err := checkToken(field+".name", h.Name, 128); err != nil {
			return err
		}
		lower := strings.ToLower(h.Name)
		if why, bad := forbiddenHeaders[lower]; bad {
			return egressCredErr("%s.name is %s, which the header scheme may not set: %s", field, h.Name, why)
		}
		if strings.HasPrefix(lower, "x-cloop-") {
			return egressCredErr("%s.name is %s; X-Cloop- headers are cloop's own", field, h.Name)
		}
		if seen[lower] {
			return egressCredErr("%s.name repeats %s", field, h.Name)
		}
		seen[lower] = true
		if err := checkHeaderValue(field+".value", h.Value, 8<<10); err != nil {
			return err
		}
		if err := checkPresentable(field+".value", h.Value); err != nil {
			return err
		}
	}
	return nil
}

func (a *QueryAuth) validate() error {
	if len(a.Params) == 0 {
		return egressCredErr("query.params is empty")
	}
	if len(a.Params) > maxQueryParams {
		return egressCredErr("query.params has %d parameters, at most %d are allowed", len(a.Params), maxQueryParams)
	}
	seen := map[string]bool{}
	for i, p := range a.Params {
		field := fmt.Sprintf("query.params[%d]", i)
		if p.Name == "" || len(p.Name) > 128 {
			return egressCredErr("%s.name must be 1 to 128 characters", field)
		}
		for j := 0; j < len(p.Name); j++ {
			c := p.Name[j]
			if !(isAlnum(c) || strings.IndexByte("-._~[]", c) >= 0) {
				return egressCredErr("%s.name may hold letters, digits and -._~[] only", field)
			}
		}
		if seen[p.Name] {
			return egressCredErr("%s.name repeats %s", field, p.Name)
		}
		seen[p.Name] = true
		if err := checkVisible(field+".value", p.Value, 1, 4096); err != nil {
			return err
		}
		if err := checkPresentable(field+".value", p.Value); err != nil {
			return err
		}
	}
	return nil
}

func (a *CookieAuth) validate() error {
	if len(a.Cookies) == 0 {
		return egressCredErr("cookie.cookies is empty")
	}
	if len(a.Cookies) > maxNamedValues {
		return egressCredErr("cookie.cookies has %d cookies, at most %d are allowed", len(a.Cookies), maxNamedValues)
	}
	seen := map[string]bool{}
	for i, c := range a.Cookies {
		field := fmt.Sprintf("cookie.cookies[%d]", i)
		if err := checkToken(field+".name", c.Name, 128); err != nil {
			return err
		}
		if seen[c.Name] {
			return egressCredErr("%s.name repeats %s", field, c.Name)
		}
		seen[c.Name] = true
		if err := checkPresentable(field+".value", c.Value); err != nil {
			return err
		}
		if len(c.Value) > 4096 {
			return egressCredErr("%s.value is longer than 4096 bytes", field)
		}
		// RFC 6265 cookie-octet: no whitespace, DQUOTE, comma, semicolon or
		// backslash, which would end the cookie or start another.
		for j := 0; j < len(c.Value); j++ {
			b := c.Value[j]
			if b < 0x21 || b > 0x7e || b == '"' || b == ',' || b == ';' || b == '\\' {
				return egressCredErr("%s.value holds a character a cookie cannot carry (whitespace, a quote, a comma, a semicolon, a backslash or a non-ASCII byte)", field)
			}
		}
	}
	return nil
}

func (a *DigestAuth) validate() error {
	if err := checkText("digest.username", a.Username, 1, 1024); err != nil {
		return err
	}
	if strings.ContainsAny(a.Username, "\"\\") {
		return egressCredErr("digest.username contains a quote or a backslash, which the Digest header would have to escape")
	}
	return checkText("digest.password", a.Password, 0, 4096)
}

func (a *OAuth2ClientCredentials) validate() error {
	if err := checkTokenURL("oauth2_client_credentials.token_url", a.TokenURL); err != nil {
		return err
	}
	if err := checkText("oauth2_client_credentials.client_id", a.ClientID, 1, 1024); err != nil {
		return err
	}
	if err := checkText("oauth2_client_credentials.client_secret", a.ClientSecret, 1, 4096); err != nil {
		return err
	}
	if err := checkScopes("oauth2_client_credentials.scopes", a.Scopes); err != nil {
		return err
	}
	if err := checkText("oauth2_client_credentials.audience", a.Audience, 0, 1024); err != nil {
		return err
	}
	switch a.ClientAuth {
	case "", OAuthClientAuthBasic, OAuthClientAuthPost:
		return nil
	case OAuthClientAuthNone:
		return egressCredErr("oauth2_client_credentials.client_auth is none; the client_credentials grant always authenticates the client (basic or post)")
	}
	return egressCredErr("oauth2_client_credentials.client_auth must be basic or post")
}

func (a *OAuth2RefreshToken) validate() error {
	if err := checkTokenURL("oauth2_refresh_token.token_url", a.TokenURL); err != nil {
		return err
	}
	if err := checkText("oauth2_refresh_token.client_id", a.ClientID, 1, 1024); err != nil {
		return err
	}
	if err := checkText("oauth2_refresh_token.client_secret", a.ClientSecret, 0, 4096); err != nil {
		return err
	}
	if err := checkVisible("oauth2_refresh_token.refresh_token", a.RefreshToken, 1, 16<<10); err != nil {
		return err
	}
	if err := checkScopes("oauth2_refresh_token.scopes", a.Scopes); err != nil {
		return err
	}
	secret := a.ClientSecret != ""
	switch a.ClientAuth {
	case "":
		return nil
	case OAuthClientAuthBasic, OAuthClientAuthPost:
		if !secret {
			return egressCredErr("oauth2_refresh_token.client_auth is %s but there is no client_secret to send", a.ClientAuth)
		}
		return nil
	case OAuthClientAuthNone:
		if secret {
			return egressCredErr("oauth2_refresh_token.client_auth is none but a client_secret is given; say basic or post, or drop the secret")
		}
		return nil
	}
	return egressCredErr("oauth2_refresh_token.client_auth must be basic, post or none")
}

// EffectiveClientAuth is how the client authenticates to the token endpoint
// once the default is applied.
func (a OAuth2RefreshToken) EffectiveClientAuth() string {
	switch {
	case a.ClientAuth != "":
		return a.ClientAuth
	case a.ClientSecret != "":
		return OAuthClientAuthBasic
	}
	return OAuthClientAuthNone
}

// EffectiveClientAuth is how the client authenticates to the token endpoint
// once the default is applied.
func (a OAuth2ClientCredentials) EffectiveClientAuth() string {
	if a.ClientAuth == "" {
		return OAuthClientAuthBasic
	}
	return a.ClientAuth
}

func (a *AWSSigV4Auth) validate() error {
	id := a.AccessKeyID
	if len(id) < 16 || len(id) > 128 {
		return egressCredErr("aws_sigv4.access_key_id must be 16 to 128 characters")
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return egressCredErr("aws_sigv4.access_key_id may hold upper-case letters and digits only")
		}
	}
	if err := checkVisible("aws_sigv4.secret_access_key", a.SecretAccessKey, 16, 256); err != nil {
		return err
	}
	if err := checkVisible("aws_sigv4.session_token", a.SessionToken, 0, 8<<10); err != nil {
		return err
	}
	// The session token goes into every signed request as it is stored
	// (X-Amz-Security-Token), so it must be long enough to scrub.
	if a.SessionToken != "" {
		if err := checkPresentable("aws_sigv4.session_token", a.SessionToken); err != nil {
			return err
		}
	}
	if !lowerSlug(a.Region, 32) {
		return egressCredErr("aws_sigv4.region must be a region name such as us-east-1 (lower-case letters, digits and dashes)")
	}
	if !lowerSlug(a.Service, 64) {
		return egressCredErr("aws_sigv4.service must be a service name such as s3 or execute-api (lower-case letters, digits and dashes)")
	}
	return nil
}

func (a *MTLSClientCert) validate(now time.Time) error {
	if strings.TrimSpace(a.Certificate) == "" {
		return egressCredErr("mtls_client_cert.certificate is empty")
	}
	if strings.TrimSpace(a.PrivateKey) == "" {
		return egressCredErr("mtls_client_cert.private_key is empty")
	}
	certs, err := pemBlocks("mtls_client_cert.certificate", a.Certificate, "CERTIFICATE")
	if err != nil {
		return err
	}
	if len(certs) == 0 {
		return egressCredErr("mtls_client_cert.certificate holds no PEM certificate")
	}
	keys, err := pemBlocks("mtls_client_cert.private_key", a.PrivateKey, "")
	if err != nil {
		return err
	}
	if len(keys) != 1 {
		return egressCredErr("mtls_client_cert.private_key must hold exactly one PEM block, not %d", len(keys))
	}
	switch k := keys[0]; {
	case k.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(k.Headers["Proc-Type"], "ENCRYPTED"):
		return egressCredErr("mtls_client_cert.private_key is encrypted; store it decrypted — the secret store seals it, and a passphrase kept beside it would protect nothing")
	case k.Type != "PRIVATE KEY" && k.Type != "RSA PRIVATE KEY" && k.Type != "EC PRIVATE KEY":
		return egressCredErr("mtls_client_cert.private_key is a %q block, not a private key", k.Type)
	}
	pair, err := tls.X509KeyPair([]byte(a.Certificate), []byte(a.PrivateKey))
	if err != nil {
		return egressCredErr("mtls_client_cert does not form a key pair: %s", tlsPairReason(err))
	}
	leaf := pair.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return egressCredErr("mtls_client_cert.certificate does not parse")
		}
	}
	if err := checkValidity("mtls_client_cert.certificate", leaf, now); err != nil {
		return err
	}
	if len(leaf.ExtKeyUsage) > 0 && !hasEKU(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) &&
		!hasEKU(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return egressCredErr("mtls_client_cert.certificate is not for client authentication (its extended key usage lacks clientAuth)")
	}
	if pub, ok := leaf.PublicKey.(*rsa.PublicKey); ok && pub.N.BitLen() < minRSABits {
		return egressCredErr("mtls_client_cert.certificate has a %d-bit RSA key; at least %d bits are required",
			pub.N.BitLen(), minRSABits)
	}
	return nil
}

// ─── the SSH schemes ───────────────────────────────────────────────────────

func (a *SSHPrivateKeyAuth) validate() error {
	if err := checkSSHUsername("ssh_private_key.username", a.Username); err != nil {
		return err
	}
	signer, err := parseSSHSigner("ssh_private_key", a.PrivateKey, a.Passphrase)
	if err != nil {
		return err
	}
	a.signer = signer
	return a.SSHHostPin.validate("ssh_private_key")
}

func (a *SSHPasswordAuth) validate() error {
	if err := checkSSHUsername("ssh_password.username", a.Username); err != nil {
		return err
	}
	if err := checkText("ssh_password.password", a.Password, 1, 4096); err != nil {
		return err
	}
	return a.SSHHostPin.validate("ssh_password")
}

func (a *SSHCertificateAuth) validate(now time.Time) error {
	if err := checkSSHUsername("ssh_certificate.username", a.Username); err != nil {
		return err
	}
	signer, err := parseSSHSigner("ssh_certificate", a.PrivateKey, a.Passphrase)
	if err != nil {
		return err
	}
	if strings.TrimSpace(a.Certificate) == "" {
		return egressCredErr("ssh_certificate.certificate is empty")
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(a.Certificate))
	if err != nil {
		return egressCredErr("ssh_certificate.certificate is not an OpenSSH certificate line")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return egressCredErr("ssh_certificate.certificate holds more than one line")
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return egressCredErr("ssh_certificate.certificate is a public key, not a certificate")
	}
	if cert.CertType != ssh.UserCert {
		return egressCredErr("ssh_certificate.certificate is a host certificate, not a user certificate")
	}
	if !bytes.Equal(cert.Key.Marshal(), signer.PublicKey().Marshal()) {
		return egressCredErr("ssh_certificate.certificate certifies another key than ssh_certificate.private_key")
	}
	unix := now.Unix()
	if unix < 0 || uint64(unix) < cert.ValidAfter {
		return egressCredErr("ssh_certificate.certificate is not valid until %s",
			time.Unix(int64(cert.ValidAfter), 0).UTC().Format(time.RFC3339))
	}
	if cert.ValidBefore != ssh.CertTimeInfinity && uint64(unix) >= cert.ValidBefore {
		return egressCredErr("ssh_certificate.certificate expired at %s",
			time.Unix(int64(cert.ValidBefore), 0).UTC().Format(time.RFC3339))
	}
	if len(cert.ValidPrincipals) > 0 && !hasString(cert.ValidPrincipals, a.Username) {
		return egressCredErr("ssh_certificate.certificate is not valid for ssh_certificate.username (it names %d other principal(s))",
			len(cert.ValidPrincipals))
	}
	a.signer = signer
	return a.SSHHostPin.validate("ssh_certificate")
}

// validate checks that exactly one pin is given and that it parses.
func (p SSHHostPin) validate(scheme string) error {
	kh, hk := strings.TrimSpace(p.KnownHosts), strings.TrimSpace(p.HostKey)
	switch {
	case kh == "" && hk == "":
		return egressCredErr("%s needs a host pin: known_hosts, or host_key — an SSH credential is never presented to a server nobody verified", scheme)
	case kh != "" && hk != "":
		return egressCredErr("%s carries both known_hosts and host_key; give one", scheme)
	case kh != "":
		_, err := parseKnownHostsPatterns(scheme+".known_hosts", p.KnownHosts)
		return err
	}
	return checkHostKeyPin(scheme+".host_key", hk)
}

// parseSSHSigner reads an SSH private key, opening it with passphrase when it
// is encrypted.
func parseSSHSigner(scheme, key, passphrase string) (ssh.Signer, error) {
	field := scheme + ".private_key"
	if strings.TrimSpace(key) == "" {
		return nil, egressCredErr("%s is empty", field)
	}
	raw, err := ssh.ParseRawPrivateKey([]byte(key))
	var missing *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &missing):
		if passphrase == "" {
			return nil, egressCredErr("%s is encrypted; give its passphrase in %s.passphrase", field, scheme)
		}
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase([]byte(key), []byte(passphrase))
		if err != nil {
			return nil, egressCredErr("%s.passphrase does not open %s", scheme, field)
		}
	case err != nil:
		return nil, egressCredErr("%s is not a private key SSH can read", field)
	case passphrase != "":
		return nil, egressCredErr("%s is not encrypted, so %s.passphrase opens nothing; drop it", field, scheme)
	}
	switch k := raw.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < minRSABits {
			return nil, egressCredErr("%s is a %d-bit RSA key; at least %d bits are required", field, k.N.BitLen(), minRSABits)
		}
	case *ecdsa.PrivateKey, ed25519.PrivateKey, *ed25519.PrivateKey:
	default:
		return nil, egressCredErr("%s is a %T key; use an Ed25519, ECDSA or RSA key", field, raw)
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, egressCredErr("%s cannot sign: %s", field, clip(err.Error(), 80))
	}
	return signer, nil
}

// sshDSSAlgo is the DSA key type. x/crypto no longer parses DSA keys, which
// refuses them already; the name is checked as well so the refusal says why.
const sshDSSAlgo = "ssh-dss"

// knownHostsEntry is the host side of one known_hosts line.
type knownHostsEntry struct {
	// Patterns are the line's comma-separated host patterns, plain or
	// hashed ("|1|salt|hash"), negations included.
	Patterns []string `json:"patterns"`
	// CA marks an @cert-authority line: it covers the hosts whose
	// certificates the key signed, matched by the same patterns.
	CA bool `json:"ca,omitempty"`
}

// parseKnownHostsPatterns reads known_hosts text and returns the host side of
// every entry that can verify a host: @revoked lines revoke a key and cover
// no host. At least one such entry is required.
func parseKnownHostsPatterns(field, text string) ([]knownHostsEntry, error) {
	rest := []byte(text)
	var out []knownHostsEntry
	revoked := 0
	for {
		marker, hosts, pub, _, next, err := ssh.ParseKnownHosts(rest)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, egressCredErr("%s has an entry that does not parse: %s", field, clip(err.Error(), 120))
		}
		rest = next
		if len(out)+revoked >= maxKnownHostsEntries {
			return nil, egressCredErr("%s has more than %d entries", field, maxKnownHostsEntries)
		}
		if pub.Type() == sshDSSAlgo {
			return nil, egressCredErr("%s pins an ssh-dss key; DSA host keys are refused", field)
		}
		switch marker {
		case "revoked":
			revoked++
			continue
		case "", "cert-authority":
		default:
			return nil, egressCredErr("%s has an entry marked @%s, which is not a known_hosts marker", field, clip(marker, 40))
		}
		for _, h := range hosts {
			if h == "" || strings.ContainsAny(h, " \t") {
				return nil, egressCredErr("%s has an entry with an empty host pattern", field)
			}
		}
		out = append(out, knownHostsEntry{Patterns: append([]string(nil), hosts...), CA: marker == "cert-authority"})
		if next == nil {
			break
		}
	}
	if len(out) == 0 {
		return nil, egressCredErr("%s holds no host key entry", field)
	}
	return out, nil
}

// checkHostKeyPin validates a host_key pin: an authorized_keys line or a
// SHA256 fingerprint.
func checkHostKeyPin(field, pin string) error {
	if fp, ok := strings.CutPrefix(pin, "SHA256:"); ok {
		raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(fp, "="))
		if err != nil || len(raw) != 32 {
			return egressCredErr("%s is not a SHA256 fingerprint (SHA256: and 43 base64 characters)", field)
		}
		return nil
	}
	if strings.HasPrefix(strings.ToUpper(pin), "MD5:") || looksLikeMD5Fingerprint(pin) {
		return egressCredErr("%s is an MD5 fingerprint; give the SHA256 one (ssh-keygen -lf, or ssh-keyscan)", field)
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(pin))
	if err != nil {
		return egressCredErr("%s is neither a host key (\"ssh-ed25519 AAAA…\") nor a SHA256 fingerprint", field)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return egressCredErr("%s holds more than one key; use known_hosts to pin several", field)
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		return egressCredErr("%s is a certificate; pin the host key, or its CA with an @cert-authority line in known_hosts", field)
	}
	if pub.Type() == sshDSSAlgo {
		return egressCredErr("%s is an ssh-dss key; DSA host keys are refused", field)
	}
	return nil
}

func looksLikeMD5Fingerprint(s string) bool {
	parts := strings.Split(s, ":")
	if len(parts) != 16 {
		return false
	}
	for _, p := range parts {
		if len(p) != 2 || !isHex(p[0]) || !isHex(p[1]) {
			return false
		}
	}
	return true
}

// knownHostsCovers reports whether a known_hosts entry list verifies host on
// port, with OpenSSH's matching: the candidate is "host" on port 22 and
// "[host]:port" elsewhere; a pattern matches it by glob (* and ?), a hashed
// pattern by its HMAC; and a negated pattern that matches rules the entry out.
func knownHostsCovers(entries []knownHostsEntry, host string, port int) bool {
	candidate := host
	if port != 22 {
		candidate = "[" + host + "]:" + strconv.Itoa(port)
	}
	for _, e := range entries {
		matched, negated := false, false
		for _, p := range e.Patterns {
			neg := strings.HasPrefix(p, "!")
			p = strings.TrimPrefix(p, "!")
			if !knownHostsPatternMatches(p, candidate) {
				continue
			}
			if neg {
				negated = true
			} else {
				matched = true
			}
		}
		if matched && !negated {
			return true
		}
	}
	return false
}

func knownHostsPatternMatches(pattern, candidate string) bool {
	if strings.HasPrefix(pattern, "|1|") {
		parts := strings.Split(pattern[3:], "|")
		if len(parts) != 2 {
			return false
		}
		salt, err1 := base64.StdEncoding.DecodeString(parts[0])
		want, err2 := base64.StdEncoding.DecodeString(parts[1])
		if err1 != nil || err2 != nil {
			return false
		}
		mac := hmac.New(sha1.New, salt)
		mac.Write([]byte(candidate))
		return hmac.Equal(mac.Sum(nil), want)
	}
	return globMatch(strings.ToLower(pattern), strings.ToLower(candidate))
}

// globMatch is OpenSSH's match_pattern: * matches any run of characters, ?
// any one, and every other character — "[" included, which is how a
// "[host]:port" entry is written — only itself.
func globMatch(pattern, s string) bool {
	px, sx := 0, 0
	star, mark := -1, 0
	for sx < len(s) {
		switch {
		case px < len(pattern) && (pattern[px] == '?' || pattern[px] == s[sx]):
			px++
			sx++
		case px < len(pattern) && pattern[px] == '*':
			star, mark = px, sx
			px++
		case star >= 0:
			px = star + 1
			mark++
			sx = mark
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

// ─── server CA ─────────────────────────────────────────────────────────────

// parseServerCA reads server_ca into a certificate pool.
func parseServerCA(text string) (*x509.CertPool, error) {
	blocks, err := pemBlocks("server_ca", text, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return nil, egressCredErr("server_ca holds no PEM certificate")
	}
	if len(blocks) > maxServerCACerts {
		return nil, egressCredErr("server_ca holds %d certificates, at most %d are allowed", len(blocks), maxServerCACerts)
	}
	pool := x509.NewCertPool()
	for i, b := range blocks {
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, egressCredErr("server_ca certificate %d does not parse", i+1)
		}
		pool.AddCert(c)
	}
	return pool, nil
}

// ServerCAPool returns the trust anchors a destination is verified against,
// or nil for the system roots.
func (c EgressCredential) ServerCAPool() (*x509.CertPool, error) {
	if strings.TrimSpace(c.ServerCA) == "" {
		return nil, nil
	}
	return parseServerCA(c.ServerCA)
}

// ─── metadata ──────────────────────────────────────────────────────────────

// The metadata an egress_credential secret carries, derived from its payload
// at mint and never taken from the caller: a binding is validated against it
// without opening the payload, so it has to say what the payload says.
const (
	// MetaEgressScheme is the credential's scheme.
	MetaEgressScheme = "egress_credential.scheme"
	// MetaEgressSSHPin is the kind of host pin an SSH credential carries:
	// "known_hosts" or "host_key".
	MetaEgressSSHPin = "egress_credential.ssh_pin"
	// MetaEgressSSHHosts is, for a known_hosts pin, the host side of its
	// entries (JSON), which a binding's ssh destinations must be covered by.
	// Host names and their hashes, never a key.
	MetaEgressSSHHosts = "egress_credential.ssh_hosts"
	// MetaEgressTokenEndpoint is, for an OAuth 2.0 scheme, the host and port
	// of its token endpoint, which the project's runs must reach.
	MetaEgressTokenEndpoint = "egress_credential.token_endpoint"
	// MetaEgressNotAfter is, for a credential that carries a certificate (a
	// client certificate, an SSH user certificate with an end), when it stops
	// being valid, RFC 3339 in UTC (Task 20539): what hub doctor warns about
	// without opening the payload.
	MetaEgressNotAfter = "egress_credential.not_after"
	// MetaEgressChangedAt is when the sealed value last changed, RFC 3339 in
	// UTC (Task 20542): its mint, or the egress proxy storing a refresh token
	// its token endpoint rotated. The dashboard shows it, and a fingerprint,
	// in place of the value, which nothing ever shows.
	MetaEgressChangedAt = "egress_credential.changed_at"
	metaEgressPrefix    = "egress_credential."
)

// withEgressChangedAt returns a copy of meta stamped as changed at t.
func withEgressChangedAt(meta map[string]string, t time.Time) map[string]string {
	out := make(map[string]string, len(meta)+1)
	for k, v := range meta {
		out[k] = v
	}
	out[MetaEgressChangedAt] = t.UTC().Format(time.RFC3339)
	return out
}

// EgressCredentialChangedAt returns when an egress_credential secret's value
// last changed, read from its metadata without opening it: the stamp its mint
// or a refresh-token rotation wrote, else — for one minted before Task 20542
// recorded it — when it was created.
func EgressCredentialChangedAt(s Secret) time.Time {
	if s.Kind == KindEgressCredential {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s.Metadata[MetaEgressChangedAt])); err == nil {
			if t.After(s.CreatedAt) {
				return t.UTC()
			}
		}
	}
	return s.CreatedAt.UTC()
}

// withEgressCredentialMetadata returns meta with every egress_credential key
// replaced by what doc says, or removed when doc is nil — so no caller, of any
// kind, can write one of its own.
func withEgressCredentialMetadata(meta map[string]string, doc *EgressCredential) map[string]string {
	has := false
	for k := range meta {
		if strings.HasPrefix(k, metaEgressPrefix) {
			has = true
			break
		}
	}
	if !has && doc == nil {
		return meta
	}
	out := make(map[string]string, len(meta)+3)
	for k, v := range meta {
		if !strings.HasPrefix(k, metaEgressPrefix) {
			out[k] = v
		}
	}
	if doc == nil {
		return out
	}
	out[MetaEgressScheme] = string(doc.Scheme)
	if end, ok := doc.NotAfter(); ok {
		out[MetaEgressNotAfter] = end.UTC().Format(time.RFC3339)
	}
	if ep, ok := doc.TokenEndpoint(); ok {
		if n, err := ep.Normalize(); err == nil {
			out[MetaEgressTokenEndpoint] = n.String()
		}
	}
	if pin, ok := doc.Pin(); ok {
		if strings.TrimSpace(pin.HostKey) != "" {
			out[MetaEgressSSHPin] = "host_key"
		} else {
			out[MetaEgressSSHPin] = "known_hosts"
			entries, err := parseKnownHostsPatterns("known_hosts", pin.KnownHosts)
			if err == nil {
				if raw, merr := json.Marshal(entries); merr == nil {
					out[MetaEgressSSHHosts] = string(raw)
				}
			}
		}
	}
	return out
}

// EgressCredentialScheme returns the scheme an egress_credential secret was
// minted with, read from its metadata without opening it.
func EgressCredentialScheme(s Secret) (AuthScheme, error) {
	if s.Kind != KindEgressCredential {
		return "", fmt.Errorf("%w: %s is a %s secret, not %s", ErrInvalidKind, s.Name, s.Kind, KindEgressCredential)
	}
	scheme := AuthScheme(strings.TrimSpace(s.Metadata[MetaEgressScheme]))
	if scheme.Protocol() == "" {
		return "", fmt.Errorf("%w: %s records no scheme it was minted with; mint it again", ErrMalformedPayload, s.Name)
	}
	return scheme, nil
}

// EgressCredentialNotAfter returns when the certificate an egress_credential
// secret carries stops being valid, read from its metadata without opening it,
// and false for one that carries none or was minted before Task 20539
// recorded it.
func EgressCredentialNotAfter(s Secret) (time.Time, bool) {
	if s.Kind != KindEgressCredential {
		return time.Time{}, false
	}
	raw := strings.TrimSpace(s.Metadata[MetaEgressNotAfter])
	if raw == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// tokenEndpointOf reads an OAuth 2.0 credential's token endpoint from its
// metadata, for a binding to check the project reaches it.
func tokenEndpointOf(s Secret) (Destination, error) {
	raw := strings.TrimSpace(s.Metadata[MetaEgressTokenEndpoint])
	if raw == "" {
		return Destination{}, fmt.Errorf("%w: %s records no token endpoint; mint it again", ErrMalformedPayload, s.Name)
	}
	return ParseDestination(raw)
}

// sshPinCovers reports, from a secret's metadata, whether its SSH host pin
// verifies host on port. A host_key pin covers every host: it is the one key
// any of them must present.
func sshPinCovers(s Secret, host string, port int) (bool, error) {
	switch strings.TrimSpace(s.Metadata[MetaEgressSSHPin]) {
	case "host_key":
		return true, nil
	case "known_hosts":
		var entries []knownHostsEntry
		if err := json.Unmarshal([]byte(s.Metadata[MetaEgressSSHHosts]), &entries); err != nil || len(entries) == 0 {
			return false, fmt.Errorf("%w: %s records no known_hosts entries; mint it again", ErrMalformedPayload, s.Name)
		}
		return knownHostsCovers(entries, host, port), nil
	}
	return false, fmt.Errorf("%w: %s records no SSH host pin; mint it again", ErrMalformedPayload, s.Name)
}

// ─── field checks ──────────────────────────────────────────────────────────

// ErrInvalidEgressCredential: an egress_credential payload is not a valid
// document. It wraps ErrMalformedPayload.
var ErrInvalidEgressCredential = fmt.Errorf("%w: egress credential", ErrMalformedPayload)

func egressCredErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidEgressCredential, fmt.Sprintf(format, args...))
}

// checkText accepts UTF-8 text without control characters, of length
// [min, max] bytes.
func checkText(field, v string, min, max int) error {
	if len(v) < min {
		if min == 1 {
			return egressCredErr("%s is empty", field)
		}
		return egressCredErr("%s is shorter than %d bytes", field, min)
	}
	if len(v) > max {
		return egressCredErr("%s is longer than %d bytes", field, max)
	}
	if !utf8.ValidString(v) {
		return egressCredErr("%s is not UTF-8", field)
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return egressCredErr("%s contains a control character", field)
		}
	}
	return nil
}

// checkVisible accepts printable ASCII without spaces (0x21–0x7e), of length
// [min, max]: what a token, a key or a refresh token is.
func checkVisible(field, v string, min, max int) error {
	if len(v) < min {
		if min <= 1 {
			return egressCredErr("%s is empty", field)
		}
		return egressCredErr("%s is shorter than %d characters", field, min)
	}
	if len(v) > max {
		return egressCredErr("%s is longer than %d characters", field, max)
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x21 || c > 0x7e {
			return egressCredErr("%s holds whitespace, a control character or a non-ASCII byte", field)
		}
	}
	return nil
}

// checkHeaderValue accepts an HTTP field value the proxy can write as is:
// printable ASCII, spaces and tabs inside, none at either end.
func checkHeaderValue(field, v string, max int) error {
	if v == "" {
		return egressCredErr("%s is empty", field)
	}
	if len(v) > max {
		return egressCredErr("%s is longer than %d bytes", field, max)
	}
	if strings.TrimSpace(v) != v {
		return egressCredErr("%s starts or ends with whitespace", field)
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 0x20 && c != '\t') || c > 0x7e {
			return egressCredErr("%s holds a control character or a non-ASCII byte", field)
		}
	}
	return nil
}

// checkToken accepts an RFC 9110 token: a header or cookie name.
func checkToken(field, v string, max int) error {
	if v == "" {
		return egressCredErr("%s is empty", field)
	}
	if len(v) > max {
		return egressCredErr("%s is longer than %d characters", field, max)
	}
	for i := 0; i < len(v); i++ {
		if !isTokenChar(v[i]) {
			return egressCredErr("%s is not a valid name (letters, digits and !#$%%&'*+-.^_`|~)", field)
		}
	}
	return nil
}

func isTokenChar(c byte) bool {
	return isAlnum(c) || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// lowerSlug accepts lower-case letters, digits and inner dashes, 1..max long.
func lowerSlug(v string, max int) bool {
	if v == "" || len(v) > max || v[0] == '-' || v[len(v)-1] == '-' {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// checkSSHUsername accepts a login name: letters, digits and ._@+- , not
// starting with a dash.
func checkSSHUsername(field, v string) error {
	if v == "" {
		return egressCredErr("%s is empty", field)
	}
	if len(v) > 256 {
		return egressCredErr("%s is longer than 256 characters", field)
	}
	if v[0] == '-' {
		return egressCredErr("%s starts with a dash", field)
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; !isAlnum(c) && strings.IndexByte("._@+-", c) < 0 {
			return egressCredErr("%s may hold letters, digits and ._@+- only", field)
		}
	}
	return nil
}

// checkScopes accepts OAuth 2.0 scope tokens (RFC 6749 §3.3), each once.
func checkScopes(field string, scopes []string) error {
	if len(scopes) > maxOAuthScopes {
		return egressCredErr("%s has %d scopes, at most %d are allowed", field, len(scopes), maxOAuthScopes)
	}
	seen := map[string]bool{}
	for i, s := range scopes {
		if s == "" || len(s) > 256 {
			return egressCredErr("%s[%d] must be 1 to 256 characters", field, i)
		}
		for j := 0; j < len(s); j++ {
			if c := s[j]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
				return egressCredErr("%s[%d] holds a character a scope cannot carry", field, i)
			}
		}
		if seen[s] {
			return egressCredErr("%s[%d] repeats a scope", field, i)
		}
		seen[s] = true
	}
	return nil
}

// checkTokenURL accepts an OAuth token endpoint: https, a host, no userinfo,
// no fragment, and not an address the hub must never send a client secret to
// — its own loopback, a link-local or multicast address, a cloud metadata
// service. The fetch itself goes through the proxy's dial guard as well; this
// refuses what can be refused before anything is stored.
func checkTokenURL(field, raw string) error {
	if raw == "" {
		return egressCredErr("%s is empty", field)
	}
	if len(raw) > 2048 {
		return egressCredErr("%s is longer than 2048 characters", field)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return egressCredErr("%s is not a URL", field)
	}
	if u.Scheme != "https" {
		return egressCredErr("%s must be an https URL; a client secret is never sent in cleartext", field)
	}
	if u.User != nil {
		return egressCredErr("%s carries userinfo; put the client in client_id and client_secret", field)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return egressCredErr("%s has a fragment", field)
	}
	host := u.Hostname()
	if host == "" {
		return egressCredErr("%s names no host", field)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return egressCredErr("%s has an invalid port", field)
		}
	}
	if why := refusedAddressHost(host); why != "" {
		return egressCredErr("%s names %s, %s", field, host, why)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		if err := checkDNSName(strings.ToLower(strings.TrimSuffix(host, "."))); err != nil {
			return egressCredErr("%s names a host that is not a host name: %s", field, err.Error())
		}
	}
	return nil
}

// TokenEndpoint is where an OAuth 2.0 scheme obtains access tokens, as an
// https destination, and false for every other scheme. The proxy reaches it
// on the run's behalf, so a binding needs the project's runs to reach it too.
func (c EgressCredential) TokenEndpoint() (Destination, bool) {
	raw := ""
	switch {
	case c.OAuth2ClientCredentials != nil:
		raw = c.OAuth2ClientCredentials.TokenURL
	case c.OAuth2RefreshToken != nil:
		raw = c.OAuth2RefreshToken.TokenURL
	default:
		return Destination{}, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Destination{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	return Destination{Scheme: ProtocolHTTPS, Host: u.Hostname(), Port: port}, true
}

// refusedAddressHost says why a host is one no credential is sent to — the
// hub's own loopback, an unspecified, link-local or multicast address, a cloud
// metadata service — or "" when it is none of those. Names other than the
// localhost family are left to the resolver-time checks.
func refusedAddressHost(host string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return "which is the hub's own loopback"
	}
	addr, err := netip.ParseAddr(strings.Trim(h, "[]"))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if svc, ok := cloudmeta.Lookup(addr); ok {
		return "which is " + svc.Name
	}
	switch {
	case addr.IsLoopback():
		return "which is a loopback address"
	case addr.IsUnspecified():
		return "which is the unspecified address"
	case addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast():
		return "which is a link-local address"
	case addr.IsMulticast(), addr.IsInterfaceLocalMulticast():
		return "which is a multicast address"
	}
	return ""
}

// pemBlocks decodes every PEM block in text, refusing anything else between
// them; wantType, when set, is the only block type accepted.
func pemBlocks(field, text, wantType string) ([]*pem.Block, error) {
	rest := []byte(text)
	var out []*pem.Block
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			if len(bytes.TrimSpace(rest)) > 0 {
				return nil, egressCredErr("%s holds text that is not PEM", field)
			}
			return out, nil
		}
		if wantType != "" && block.Type != wantType {
			return nil, egressCredErr("%s holds a %q block; only %s blocks belong there", field, clip(block.Type, 40), wantType)
		}
		out = append(out, block)
		rest = next
	}
}

// checkValidity refuses a certificate outside its validity window at now.
func checkValidity(field string, c *x509.Certificate, now time.Time) error {
	if now.Before(c.NotBefore) {
		return egressCredErr("%s is not valid until %s", field, c.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(c.NotAfter) {
		return egressCredErr("%s expired at %s", field, c.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

func hasEKU(list []x509.ExtKeyUsage, want x509.ExtKeyUsage) bool {
	for _, u := range list {
		if u == want {
			return true
		}
	}
	return false
}

// tlsPairReason turns tls.X509KeyPair's error into a sentence. The standard
// library's messages name no key material, but they are shortened anyway: an
// error string is where a payload leaks from.
func tlsPairReason(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "does not match"):
		return "the private key does not match the certificate"
	case strings.Contains(msg, "failed to parse private key"):
		return "the private key does not parse"
	}
	return clip(strings.TrimPrefix(msg, "tls: "), 120)
}

// describeJSONError says where a document failed to decode without quoting it.
func describeJSONError(err error) string {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return fmt.Sprintf("invalid JSON at byte %d", syn.Offset)
	case errors.As(err, &typ):
		return fmt.Sprintf("field %s has the wrong type (want %s)", clip(typ.Field, 80), typ.Type)
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return "unknown field " + clip(strings.TrimPrefix(err.Error(), "json: unknown field "), 80)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the document ends early"
	}
	return "it does not decode"
}

func schemeList() string {
	return joinSchemes(AuthSchemes())
}

func joinSchemes(in []AuthScheme) string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, string(s))
	}
	return strings.Join(out, ", ")
}

// clip shortens s to at most n bytes on a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
