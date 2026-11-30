package paypal

// webhook.go: PayPal's notifications, verified before anything in them is
// read.
//
// PayPal signs each delivery with a key of its own and sends, besides the
// event, five headers:
//
//	PAYPAL-TRANSMISSION-ID     the delivery's ID
//	PAYPAL-TRANSMISSION-TIME   when PayPal sent it (RFC 3339)
//	PAYPAL-TRANSMISSION-SIG    base64 SHA256withRSA signature
//	PAYPAL-CERT-URL            where PayPal's certificate is
//	PAYPAL-AUTH-ALGO           SHA256withRSA
//
// The signature is over "<transmission id>|<transmission time>|<webhook
// id>|<CRC32 of the body, unsigned decimal>", so it binds the body to the
// webhook PayPal sent it to: a delivery to another webhook — another hub's,
// another app's — does not verify as one to this hub's.
//
// The hub checks what costs nothing first — the headers are there and sane,
// the transmission time is within DefaultMaxAge of its clock and not ahead of
// it, the certificate is on PayPal's own host, the body is an event — and
// then the signature: by asking PayPal's verify-webhook-signature API
// (VerifyAPI, the default), or itself (VerifyLocal), against the certificate
// fetched from PayPal's host, its chain checked against the system's roots
// and its name against PayPal's. A delivery replayed is refused by its event
// ID (pkg/billing), and once the hub no longer remembers the ID, by its age.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// The headers PayPal sends with a delivery, as net/http canonicalises them.
const (
	HeaderTransmissionID   = "Paypal-Transmission-Id"
	HeaderTransmissionTime = "Paypal-Transmission-Time"
	HeaderTransmissionSig  = "Paypal-Transmission-Sig"
	HeaderCertURL          = "Paypal-Cert-Url"
	HeaderAuthAlgo         = "Paypal-Auth-Algo"
)

// AuthAlgo is the one signature algorithm PayPal signs with.
const AuthAlgo = "SHA256withRSA"

// CertPath is where on PayPal's host its signing certificates are.
const CertPath = "/v1/notifications/certs/"

// Bounds on what a delivery's headers may hold, so a crafted one costs
// nothing.
const (
	maxHeader    = 2048
	maxCertBytes = 64 << 10
	certTTL      = 24 * time.Hour
	maxCerts     = 16
)

// statusEvents are the event types that can change an account's standing: an
// invoice paid, cancelled, refunded or changed, and anything that happens to
// a subscription.
var statusEvents = map[string]bool{
	"INVOICING.INVOICE.PAID":      true,
	"INVOICING.INVOICE.CANCELLED": true,
	"INVOICING.INVOICE.REFUNDED":  true,
	"INVOICING.INVOICE.UPDATED":   true,
}

const subscriptionEvents = "BILLING.SUBSCRIPTION."

// StatusEvents lists the event types the webhook acts on, for the webhook's
// configuration at PayPal.
func StatusEvents() []string {
	out := make([]string, 0, len(statusEvents)+8)
	for t := range statusEvents {
		out = append(out, t)
	}
	for _, s := range []string{"CREATED", "ACTIVATED", "UPDATED", "EXPIRED", "CANCELLED", "SUSPENDED", "PAYMENT.FAILED"} {
		out = append(out, subscriptionEvents+s)
	}
	sort.Strings(out)
	return out
}

func affectsStatus(t string) bool { return statusEvents[t] || strings.HasPrefix(t, subscriptionEvents) }

// delivery is a delivery's signature headers, checked for shape.
type delivery struct {
	transmissionID, transmissionTime, sig, certURL, algo string
}

// refused wraps a reason as billing's refusal.
func refused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", billing.ErrWebhookRefused, fmt.Sprintf(format, args...))
}

// readDelivery checks what a delivery's headers say before any signature is
// looked at.
func (p *Provider) readDelivery(header http.Header, now time.Time) (delivery, error) {
	d := delivery{transmissionID: header.Get(HeaderTransmissionID), transmissionTime: header.Get(HeaderTransmissionTime),
		sig: header.Get(HeaderTransmissionSig), certURL: header.Get(HeaderCertURL), algo: header.Get(HeaderAuthAlgo)}
	for name, v := range map[string]string{HeaderTransmissionID: d.transmissionID,
		HeaderTransmissionTime: d.transmissionTime, HeaderTransmissionSig: d.sig, HeaderCertURL: d.certURL,
		HeaderAuthAlgo: d.algo} {
		switch {
		case strings.TrimSpace(v) == "":
			return d, refused("no %s header", strings.ToUpper(name))
		case len(v) > maxHeader || strings.IndexFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0:
			return d, refused("the %s header is malformed", strings.ToUpper(name))
		}
	}
	if !strings.EqualFold(strings.TrimSpace(d.algo), AuthAlgo) {
		return d, refused("the signature algorithm %q is not %s", truncate(d.algo, 40), AuthAlgo)
	}
	sent, err := time.Parse(time.RFC3339, strings.TrimSpace(d.transmissionTime))
	if err != nil {
		return d, refused("the transmission time is not an RFC 3339 time")
	}
	switch age := now.Sub(sent); {
	case age > p.maxAge:
		return d, refused("sent %s ago, longer ago than the %s a delivery is taken for", age.Truncate(time.Second),
			p.maxAge)
	case -age > maxAhead:
		return d, refused("sent %s ahead of the hub's clock", (-age).Truncate(time.Second))
	}
	u, err := url.Parse(strings.TrimSpace(d.certURL))
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!p.certHost(u) || !strings.HasPrefix(u.Path, CertPath) || strings.Contains(u.Path, "..") {
		return d, refused("the certificate is not on PayPal's host")
	}
	return d, nil
}

// certHost reports whether u is on a host certificates are fetched from: one
// of CertHosts on the standard port, or a host and port named as such — a
// fake PayPal's, in tests.
func (p *Provider) certHost(u *url.URL) bool {
	if p.certHosts[strings.ToLower(u.Host)] {
		return true
	}
	return (u.Port() == "" || u.Port() == "443") && p.certHosts[strings.ToLower(u.Hostname())]
}

// eventEnvelope is PayPal's event.
type eventEnvelope struct {
	ID           string          `json:"id"`
	Type         string          `json:"event_type"`
	CreateTime   string          `json:"create_time"`
	ResourceType string          `json:"resource_type"`
	Resource     json.RawMessage `json:"resource"`
}

// PrecheckWebhook refuses a delivery for what costs nothing to check: the
// signature headers' presence and shape, the transmission time, the
// certificate's host, the body being an event. HandleWebhook makes the same
// checks; a caller that bounds what may cost a request to PayPal makes them
// first.
func (p *Provider) PrecheckWebhook(header http.Header, body []byte, now time.Time) error {
	_, _, err := p.precheck(header, body, now)
	return err
}

func (p *Provider) precheck(header http.Header, body []byte, now time.Time) (delivery, eventEnvelope, error) {
	if p.webhookID == "" {
		return delivery{}, eventEnvelope{}, errors.New("paypal: billing.paypal.webhook_id names no webhook: " +
			"notifications cannot be verified")
	}
	d, err := p.readDelivery(header, now)
	if err != nil {
		return d, eventEnvelope{}, err
	}
	var env eventEnvelope
	if !json.Valid(body) || json.Unmarshal(body, &env) != nil || strings.TrimSpace(env.ID) == "" ||
		strings.TrimSpace(env.Type) == "" {
		return d, env, refused("the body is not a PayPal event")
	}
	return d, env, nil
}

// HandleWebhook verifies a delivery and reads its event. The signature is
// checked over the body exactly as it came: PayPal's CRC32 is of its bytes.
func (p *Provider) HandleWebhook(ctx context.Context, header http.Header, body []byte, now time.Time) (billing.WebhookEvent, error) {
	d, env, err := p.precheck(header, body, now)
	if err != nil {
		return billing.WebhookEvent{}, err
	}
	switch p.verification {
	case VerifyLocal:
		err = p.verifyLocal(ctx, d, body, now)
	default:
		err = p.verifyAPI(ctx, d, body)
	}
	if err != nil {
		return billing.WebhookEvent{}, err
	}
	ev := billing.WebhookEvent{ID: strings.TrimSpace(env.ID), Type: env.Type, AffectsStatus: affectsStatus(env.Type)}
	if t, err := time.Parse(time.RFC3339, env.CreateTime); err == nil {
		ev.Created = t.UTC()
	}
	ev.CustomerRef, ev.SubscriptionRef = resourceRefs(env)
	return ev, nil
}

// resourceRefs reads whose account an event concerns: an invoice's
// reference, a subscription's custom_id, and the subscription.
func resourceRefs(env eventEnvelope) (customer, subscription string) {
	if len(env.Resource) == 0 {
		return "", ""
	}
	switch {
	case strings.HasPrefix(env.Type, "INVOICING."):
		var wrapped struct {
			Invoice *invoiceObject `json:"invoice"`
		}
		var inv invoiceObject
		if json.Unmarshal(env.Resource, &wrapped) == nil && wrapped.Invoice != nil {
			inv = *wrapped.Invoice
		} else if json.Unmarshal(env.Resource, &inv) != nil {
			return "", ""
		}
		return strings.TrimSpace(inv.Detail.Reference), ""
	case strings.HasPrefix(env.Type, subscriptionEvents):
		var s subscriptionObject
		if json.Unmarshal(env.Resource, &s) != nil {
			return "", ""
		}
		return strings.TrimSpace(s.CustomID), strings.TrimSpace(s.ID)
	}
	return "", ""
}

// verifyAPI asks PayPal whether the delivery is its own. The event goes back
// exactly as it came, as PayPal asks: the body's bytes, not a re-encoding —
// whitespace around the JSON value aside, which the request's JSON could not
// carry as the event's.
func (p *Provider) verifyAPI(ctx context.Context, d delivery, body []byte) error {
	body = bytes.TrimSpace(body)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]string{"auth_algo": d.algo, "cert_url": d.certURL, "transmission_id": d.transmissionID,
		"transmission_sig": d.sig, "transmission_time": d.transmissionTime, "webhook_id": p.webhookID})
	head := bytes.TrimSuffix(bytes.TrimSpace(buf.Bytes()), []byte("}"))
	payload := make([]byte, 0, len(head)+len(body)+20)
	payload = append(payload, head...)
	payload = append(payload, []byte(`,"webhook_event":`)...)
	payload = append(payload, body...)
	payload = append(payload, '}')
	var out struct {
		VerificationStatus string `json:"verification_status"`
	}
	err := p.call(ctx, request{op: "verify notification", method: http.MethodPost,
		path: "/v1/notifications/verify-webhook-signature", raw: payload}, &out)
	if err != nil {
		if be, ok := billing.AsError(err); ok && !be.Retry && !be.Auth && be.StatusCode >= 400 && be.StatusCode < 500 {
			return refused("PayPal refused to verify it: %s", redact.Scrub(be.Message))
		}
		// PayPal could not be asked now, or refused the hub's credential:
		// not the delivery's fault. PayPal delivers it again.
		return fmt.Errorf("paypal: the notification cannot be verified now: %w", err)
	}
	if out.VerificationStatus != "SUCCESS" {
		return refused("PayPal says its signature does not verify (%s)", truncate(out.VerificationStatus, 40))
	}
	return nil
}

// verifyLocal checks the delivery's signature against PayPal's certificate.
func (p *Provider) verifyLocal(ctx context.Context, d delivery, body []byte, now time.Time) error {
	cert, err := p.certs.get(ctx, p, strings.TrimSpace(d.certURL), now)
	if err != nil {
		return err
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return refused("PayPal's certificate holds no RSA key")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(d.sig))
	if err != nil || len(sig) == 0 {
		return refused("the signature is not base64")
	}
	msg := d.transmissionID + "|" + d.transmissionTime + "|" + p.webhookID + "|" +
		strconv.FormatUint(uint64(crc32.ChecksumIEEE(body)), 10)
	sum := sha256.Sum256([]byte(msg))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return refused("the signature does not verify against PayPal's certificate for this webhook")
	}
	return nil
}

// certCache keeps PayPal's signing certificates, verified, by URL — and the
// URLs that held none, for a while, so that deliveries naming bogus ones do
// not make the hub fetch each again.
type certCache struct {
	mu      sync.Mutex
	entries map[string]cachedCert
	refused map[string]refusedCert
}

type cachedCert struct {
	cert    *x509.Certificate
	fetched time.Time
}

type refusedCert struct {
	err error
	at  time.Time
}

// refusedTTL is how long a URL that held no usable certificate is refused
// without fetching it again.
const refusedTTL = time.Hour

// get returns the certificate at rawURL — a URL readDelivery checked is on
// PayPal's host — fetched and verified when not kept.
func (c *certCache) get(ctx context.Context, p *Provider, rawURL string, now time.Time) (*x509.Certificate, error) {
	c.mu.Lock()
	if e, ok := c.entries[rawURL]; ok && now.Sub(e.fetched) < certTTL && !now.Before(e.fetched) {
		c.mu.Unlock()
		return e.cert, nil
	}
	if r, ok := c.refused[rawURL]; ok && now.Sub(r.at) < refusedTTL && !now.Before(r.at) {
		c.mu.Unlock()
		return nil, r.err
	}
	c.mu.Unlock()
	cert, err := p.fetchCert(ctx, rawURL, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		if errors.Is(err, billing.ErrWebhookRefused) {
			if c.refused == nil {
				c.refused = map[string]refusedCert{}
			}
			evictOldest(c.refused, func(r refusedCert) time.Time { return r.at })
			c.refused[rawURL] = refusedCert{err: err, at: now}
		}
		return nil, err
	}
	if c.entries == nil {
		c.entries = map[string]cachedCert{}
	}
	evictOldest(c.entries, func(e cachedCert) time.Time { return e.fetched })
	c.entries[rawURL] = cachedCert{cert: cert, fetched: now}
	delete(c.refused, rawURL)
	return cert, nil
}

// evictOldest makes room for one more entry in m, bounded by maxCerts.
func evictOldest[V any](m map[string]V, at func(V) time.Time) {
	for len(m) >= maxCerts {
		oldest := ""
		for u, v := range m {
			if oldest == "" || at(v).Before(at(m[oldest])) {
				oldest = u
			}
		}
		delete(m, oldest)
	}
}

// fetchCert fetches the certificate chain at rawURL and verifies it: its
// chain against the roots, its name against PayPal's.
func (p *Provider) fetchCert(ctx context.Context, rawURL string, now time.Time) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, refused("the certificate's address cannot be fetched")
	}
	req.Header.Set("User-Agent", userAgent)
	// Where PayPal's host sends the hub is not followed: the certificate is
	// taken from the host checked, or not at all.
	client := *p.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("paypal: fetch PayPal's certificate: %s", redact.Scrub(err.Error()))
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCertBytes+1))
	switch {
	case err != nil || resp.StatusCode >= 500:
		return nil, fmt.Errorf("paypal: fetch PayPal's certificate: HTTP %d", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, refused("PayPal has no certificate at that address (HTTP %d)", resp.StatusCode)
	case len(data) > maxCertBytes:
		return nil, refused("the certificate is larger than %d bytes", maxCertBytes)
	}
	var chain []*x509.Certificate
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, refused("the certificate does not parse")
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, refused("no certificate at that address")
	}
	leaf := chain[0]
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: p.certRoots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, refused("PayPal's certificate does not chain to a trusted root: %s", truncate(err.Error(), 200))
	}
	if leaf.Subject.CommonName != p.certName && leaf.VerifyHostname(p.certName) != nil {
		return nil, refused("the certificate is issued to %q, not %s", truncate(leaf.Subject.CommonName, 80), p.certName)
	}
	return leaf, nil
}
