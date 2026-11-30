package serviceprovider_test

// billing_test.go: the billing systems the hub bills through — the Stripe and
// PayPal fakes of pkg/billing, served on this host's address on the cluster
// network with a certificate of the suite's CA — and the gate that holds a
// request a test wants the hub to die in the middle of.

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing/paypal/paypaltest"
	"github.com/blechschmidt/cloop/pkg/billing/stripe/stripetest"
	"github.com/blechschmidt/cloop/pkg/secretbroker/secretbrokertest"
)

// tlsServing serves leaf.
func tlsServing(leaf secretbrokertest.Leaf) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{leaf.TLS}, MinVersion: tls.VersionTLS12}
}

// billingClock is the time the hub's billing and the billing systems keep:
// the wall clock and an offset, which a restart of the hub may move on.
type billingClock struct{ offset atomic.Int64 }

func (c *billingClock) set(d time.Duration) { c.offset.Store(int64(d)) }
func (c *billingClock) get() time.Duration  { return time.Duration(c.offset.Load()) }
func (c *billingClock) now() time.Time      { return time.Now().Add(c.get()) }

// holdGate lets the fake behind it apply one request that matches, and then
// withholds the answer until the connection goes: the hub that sent it is
// killed while it waits, after the billing system did what it asked and
// before the hub could record that it had.
type holdGate struct {
	mu      sync.Mutex
	method  string
	path    string
	armed   bool
	applied chan struct{}
	// key is the held request's Idempotency-Key (Stripe) or
	// PayPal-Request-Id; status the answer the fake gave it.
	key    string
	status int
	body   string
}

// arm holds the next request of method to a path that starts with path.
func (g *holdGate) arm(method, path string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.method, g.path, g.armed, g.applied = method, path, true, make(chan struct{})
	g.key, g.status, g.body = "", 0, ""
}

// held is closed once a request was applied and held.
func (g *holdGate) held() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.applied
}

// heldRequest is what the held request was and what the fake answered it.
func (g *holdGate) heldRequest() (key string, status int, body string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.key, g.status, g.body
}

func (g *holdGate) take(r *http.Request) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.armed || r.Method != g.method || !strings.HasPrefix(r.URL.Path, g.path) {
		return false
	}
	g.armed = false
	return true
}

// wrap is the fake's handler behind the gate.
func (g *holdGate) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !g.take(r) {
			next.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		g.mu.Lock()
		g.key = r.Header.Get("Idempotency-Key")
		if g.key == "" {
			g.key = r.Header.Get("PayPal-Request-Id")
		}
		g.status, g.body = rec.Code, rec.Body.String()
		close(g.applied)
		g.mu.Unlock()
		// The answer is never written: the hub dies waiting for it.
		<-r.Context().Done()
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	})
}

// billingFakes are the billing systems.
type billingFakes struct {
	stripe     *stripetest.Server
	paypal     *paypaltest.Server
	stripeGate *holdGate
	paypalGate *holdGate
}

// The meters the hub reports to, as Stripe names them.
const (
	meterExecutorHours = "cloop_executor_hours"
	meterModelSpend    = "cloop_model_spend"
	meterModelTokens   = "cloop_model_tokens"
)

func newBillingFakes(t *testing.T, addr string, leaf secretbrokertest.Leaf, clock *billingClock) *billingFakes {
	t.Helper()
	b := &billingFakes{stripeGate: &holdGate{}, paypalGate: &holdGate{}}
	cert := leaf.TLS
	b.stripe = stripetest.NewWith(t, stripetest.Options{Listener: listenOn(t, addr), Certificate: &cert,
		Wrap: b.stripeGate.wrap})
	b.stripe.SetNow(clock.now)
	b.stripe.SetMeters(meterExecutorHours, meterModelSpend, meterModelTokens)
	// PayPal's deliveries name its signing certificate on PayPal's own host,
	// the only one the hub takes; the hub verifies by PayPal's API, which the
	// fake answers, and never fetches it.
	b.paypal = paypaltest.NewWith(t, paypaltest.Options{Listener: listenOn(t, addr), Certificate: &cert,
		Wrap: b.paypalGate.wrap, CertHost: "api.sandbox.paypal.com"})
	b.paypal.SetNow(clock.now)
	return b
}

// stripeDelivery is a Stripe notification as Stripe sends it: the body and
// the Stripe-Signature header over it.
type stripeDelivery struct {
	Body      []byte
	Signature string
}

// signedStripe signs ev's body at the billing clock's now.
func (b *billingFakes) signedStripe(ev stripetest.Event, at time.Time) stripeDelivery {
	body := ev.Body()
	return stripeDelivery{Body: body, Signature: b.stripe.Signature(body, at)}
}

func (d stripeDelivery) header() http.Header {
	h := http.Header{}
	h.Set("Stripe-Signature", d.Signature)
	return h
}
