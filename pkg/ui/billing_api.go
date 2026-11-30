package ui

// billing_api.go: the routes of billing through a billing system (Task 20528).
//
//	POST   /api/billing/stripe/webhook              Stripe's notifications: public, signed
//	POST   /api/billing/paypal/webhook              PayPal's notifications: public, signed (Task 20529)
//	GET    /api/billing                             a hub administrator reads the setup and the journal's state
//	PUT    /api/billing/stripe                      a hub administrator sets Stripe up: credentials, meters, prices
//	DELETE /api/billing/stripe                      a hub administrator turns it off
//	PUT    /api/billing/paypal                      a hub administrator sets PayPal up: credentials, webhook, invoices
//	DELETE /api/billing/paypal                      a hub administrator turns it off
//	GET    /api/billing/journal                     a hub administrator lists the journal
//	POST   /api/billing/journal/resolve             a hub administrator settles a report the hub could not
//	GET    /api/customers/{id}/billing/account      the customer's account at the billing system
//	POST   /api/customers/{id}/billing/account      a hub administrator links the customer to an account
//	DELETE /api/customers/{id}/billing/account      a hub administrator stops billing the customer
//	GET    /api/customers/{id}/billing/invoices     the customer's invoices
//	POST   /api/customers/{id}/billing/checkout     the customer subscribes, on Stripe's page
//	POST   /api/customers/{id}/billing/portal       the customer manages its account, on Stripe's page
//
// Everything that changes billing is a hub administrator's, from a recent
// sign-in on a hub with single sign-on: the credentials, the links — and with
// a link, which billing system the customer is billed through — the
// journal. A customer's own administrators read their account and invoices,
// and open the billing system's pages — never a card detail through the hub.
//
// # The webhook
//
// Stripe holds no session and no token of the hub's, so the webhook is served
// before the hub's authentication (servedBeforeAuth) and past the check that
// a state-changing request comes from the hub's own pages (crossSiteWritable):
// it authenticates every delivery itself, by the Stripe-Signature HMAC over
// the body with the endpoint's signing secret, within a tolerance of the hub's
// clock, and takes each event once by its ID. Its body is held to a megabyte,
// and what authenticates to a rate of its own, so that forgeries cannot spend
// the rate Stripe's deliveries need; the hub's per-address limit bounds the
// rest.
//
// PayPal's webhook is the same route for PayPal: each delivery's
// SHA256withRSA signature over its transmission, the hub's webhook ID and the
// body's CRC32 is verified — by PayPal's verify-webhook-signature API, or
// against PayPal's certificate — before anything is read from it, after the
// checks that cost nothing (pkg/billing/paypal). Verifying by the API costs a
// request to PayPal, so the deliveries that may ask are bounded by a rate of
// their own besides.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/billing/paypal"
	"github.com/blechschmidt/cloop/pkg/billing/stripe"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/provision"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	// billingWebhookPath is where Stripe delivers its notifications: the
	// endpoint URL configured at Stripe is the hub's address followed by it.
	billingWebhookPath = "/api/billing/stripe/webhook"
	// payPalWebhookPath is where PayPal delivers its notifications.
	payPalWebhookPath = "/api/billing/paypal/webhook"
	// billingWebhookBodyLimit bounds a notification. Stripe's events are a
	// few kilobytes; an invoice's carries its first lines.
	billingWebhookBodyLimit = 1 << 20
	// billingBodyLimit bounds the settings routes' bodies.
	billingBodyLimit = 64 << 10
	// billingSecretPrefix names the shared env secrets Settings → Billing
	// stores Stripe's credentials in.
	billingSecretPrefix = "billing-stripe-"
	billingSecretKey    = "STRIPE_SECRET_KEY"
	billingWebhookKey   = "STRIPE_WEBHOOK_SECRET"
	// payPalSecretPrefix names the shared env secrets PayPal's client
	// credentials are stored in.
	payPalSecretPrefix = "billing-paypal-"
	payPalClientIDKey  = "PAYPAL_CLIENT_ID"
	payPalSecretKey    = "PAYPAL_CLIENT_SECRET"
	// billingPageTimeout bounds opening a hosted page or reading invoices.
	billingPageTimeout = 30 * time.Second
)

// isBillingWebhook reports whether r is a delivery to a billing webhook:
// Stripe's or PayPal's.
func isBillingWebhook(r *http.Request) bool {
	return (r.URL.Path == billingWebhookPath || r.URL.Path == payPalWebhookPath) && r.Method == http.MethodPost
}

func (s *Server) billingRoutes() []routeSpec {
	const (
		public    = authz.PermPublic
		userMgmt  = authz.PermUserManage
		viewPrefs = authz.PermViewPrefs
	)
	return []routeSpec{
		// Public to the gate: the handlers authenticate the delivery's
		// signature — Stripe's HMAC, PayPal's RSA — and nothing else
		// (isBillingWebhook).
		{Pattern: "POST " + billingWebhookPath, Handler: s.handleStripeWebhook, Perm: public, Scope: scopeGlobal},
		{Pattern: "POST " + payPalWebhookPath, Handler: s.handlePayPalWebhook, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /api/billing", Handler: s.handleBillingSettings, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "PUT /api/billing/stripe", Handler: s.handleBillingStripeSave, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/billing/stripe", Handler: s.handleBillingStripeClear, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "PUT /api/billing/paypal", Handler: s.handleBillingPayPalSave, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/billing/paypal", Handler: s.handleBillingPayPalClear, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "GET /api/billing/journal", Handler: s.handleBillingJournal, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "POST /api/billing/journal/resolve", Handler: s.handleBillingJournalResolve, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "GET /api/customers/{id}/billing/account", Handler: s.handleCustomerBillingAccount, Perm: viewPrefs, Scope: scopeCustomer},
		{Pattern: "POST /api/customers/{id}/billing/account", Handler: s.handleCustomerBillingLink, Perm: userMgmt, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "DELETE /api/customers/{id}/billing/account", Handler: s.handleCustomerBillingUnlink, Perm: userMgmt, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "GET /api/customers/{id}/billing/invoices", Handler: s.handleCustomerInvoices, Perm: viewPrefs, Scope: scopeCustomer},
		{Pattern: "POST /api/customers/{id}/billing/checkout", Handler: s.handleCustomerCheckout, Perm: viewPrefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "POST /api/customers/{id}/billing/portal", Handler: s.handleCustomerPortal, Perm: viewPrefs, Scope: scopeCustomer, Sudo: sudoWrites},
	}
}

// ── the webhook ─────────────────────────────────────────────────────────────

// billingLimiter is the webhook's rate limiter at perMinute.
func (s *Server) billingLimiter(perMinute int) *provision.RateLimiter {
	st := &s.billing
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.limiter == nil || st.limiterRate != perMinute {
		st.limiter, st.limiterRate = provision.NewRateLimiter(perMinute), perMinute
	}
	return st.limiter
}

// billingVerifyLimiters are the limiters of the deliveries that may cost a
// request to the billing system to verify: perMinute from each address, and
// four times that from all together. Their own, so that they and the
// webhook's never share a bucket — or, at their different rates, make each
// other anew.
func (s *Server) billingVerifyLimiters(perMinute int) (perAddress, all *provision.RateLimiter) {
	st := &s.billing
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.verifier == nil || st.verifierAll == nil || st.verifierRate != perMinute {
		st.verifier, st.verifierAll = provision.NewRateLimiter(perMinute), provision.NewRateLimiter(perMinute*4)
		st.verifierRate = perMinute
	}
	return st.verifier, st.verifierAll
}

// allowVerification admits a delivery to a verification that asks the
// billing system, or says how long to wait: one address cannot spend what the
// others' deliveries need, and all of them together not the hub's standing
// with the billing system.
func (s *Server) allowVerification(r *http.Request, processor string, perMinute int) (bool, time.Duration) {
	perAddress, all := s.billingVerifyLimiters(perMinute)
	if ok, wait := perAddress.Allow(verifyRateKey(processor) + "|" + s.clientIP(r)); !ok {
		return false, wait
	}
	return all.Allow(verifyRateKey(processor))
}

// handleStripeWebhook serves POST /api/billing/stripe/webhook.
func (s *Server) handleStripeWebhook(w http.ResponseWriter, r *http.Request) {
	s.handleBillingWebhook(w, r, config.BillingStripe)
}

// handlePayPalWebhook serves POST /api/billing/paypal/webhook.
func (s *Server) handlePayPalWebhook(w http.ResponseWriter, r *http.Request) {
	s.handleBillingWebhook(w, r, config.BillingPayPal)
}

// verifyRateKey is the limiter's key for the deliveries of processor that may
// ask the billing system whether they are its own.
func verifyRateKey(processor string) string { return processor + ":verify" }

// handleBillingWebhook takes a notification from processor.
func (s *Server) handleBillingWebhook(w http.ResponseWriter, r *http.Request, processor string) {
	who := billingDisplayName(processor)
	cfg, err := s.loadHubConfig()
	if err != nil || cfg == nil || !cfg.Billing.HasProvider(processor) {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "this hub takes no "+who+" notifications"))
		return
	}
	body, refusal := jsonbody.Read(w, r, jsonbody.Options{Limit: billingWebhookBodyLimit})
	if refusal != nil {
		if refusal.Code == apierror.CodePayloadTooLarge {
			hubmetrics.BillingWebhookEvents.Inc(processor, hubmetrics.BillingWebhookTooLarge)
		} else {
			hubmetrics.BillingWebhookEvents.Inc(processor, hubmetrics.BillingWebhookRefused)
		}
		apierror.WriteError(w, refusal)
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		hubmetrics.BillingWebhookEvents.Inc(processor, hubmetrics.BillingWebhookError)
		w.Header().Set("Retry-After", "60")
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	e, _, err := s.billingEngineFor(db, processor)
	if err != nil {
		hubmetrics.BillingWebhookEvents.Inc(processor, hubmetrics.BillingWebhookError)
		s.billingWarn("billing: the " + who + " webhook cannot act on notifications: " + err.Error())
		w.Header().Set("Retry-After", "60")
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "billing is not set up on this hub"))
		return
	}
	// The signature first: what does not authenticate is refused for that
	// before it can spend the rate the webhook allows the billing system, so
	// nobody can turn its own deliveries away by sending forgeries. Checking
	// Stripe's costs an HMAC over at most a megabyte, which the hub's
	// per-address limit already bounds, and so does checking PayPal's against
	// its certificate. Asking PayPal's API costs a request to PayPal: the
	// deliveries that get that far — past every check that costs nothing — are
	// bounded per address and in all (allowVerification).
	err = e.PrecheckWebhook(r.Header, body)
	if err == nil && e.VerifiesRemotely() {
		if ok, wait := s.allowVerification(r, processor, cfg.Billing.EffectiveWebhookRate()); !ok {
			hubmetrics.BillingWebhookEvents.Inc(processor, hubmetrics.BillingWebhookLimited)
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			apierror.WriteError(w, apierror.New(apierror.CodeRateLimited,
				"too many notifications; "+who+" delivers this one again later"))
			return
		}
	}
	var ev billing.WebhookEvent
	if err == nil {
		vctx, vcancel := context.WithTimeout(context.WithoutCancel(r.Context()), billingPageTimeout)
		defer vcancel()
		ev, err = e.VerifyWebhook(vctx, r.Header, body)
	}
	if err != nil {
		if errors.Is(err, billing.ErrWebhookRefused) {
			hubmetrics.BillingWebhookEvents.Inc(processor, hubmetrics.BillingWebhookRefused)
			s.recordBillingRefusal(r, processor, err)
			apierror.WriteError(w, apierror.New(apierror.CodeUnauthorized,
				"the notification is refused: "+strings.TrimPrefix(err.Error(), billing.ErrWebhookRefused.Error()+": ")))
			return
		}
		hubmetrics.BillingWebhookEvents.Inc(processor, hubmetrics.BillingWebhookError)
		s.billingWarn("billing: the webhook cannot verify notifications: " + redact.Scrub(err.Error()))
		w.Header().Set("Retry-After", "60")
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the notification cannot be verified now"))
		return
	}
	if ok, wait := s.billingLimiter(cfg.Billing.EffectiveWebhookRate()).Allow(processor); !ok {
		hubmetrics.BillingWebhookEvents.Inc(processor, hubmetrics.BillingWebhookLimited)
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		apierror.WriteError(w, apierror.New(apierror.CodeRateLimited,
			"too many notifications; "+who+" delivers this one again later"))
		return
	}
	// The billing system waits for the answer, and retries what it does not
	// get: the account's standing is read back within the request, bounded.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), billingPageTimeout)
	defer cancel()
	out, err := e.ProcessWebhook(ctx, ev)
	if err != nil {
		hubmetrics.BillingWebhookEvents.Inc(processor, hubmetrics.BillingWebhookError)
		s.log().Warn("billing", 0, "a notification could not be acted on; "+who+" delivers it again", map[string]interface{}{
			"event": ev.ID, "type": ev.Type, "error": redact.Scrub(err.Error())})
		w.Header().Set("Retry-After", "60")
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the notification could not be acted on now"))
		return
	}
	hubmetrics.BillingWebhookEvents.Inc(processor, out.Outcome)
	if out.Applied.BillingChanged {
		// The customer's billing status moved: hold or release its runs now.
		s.nudgeBudgetWatch()
	}
	if out.Outcome == hubmetrics.BillingWebhookApplied && out.CustomerID != "" {
		s.billingChanged(out.CustomerID)
	}
	if out.Outcome == hubmetrics.BillingWebhookApplied {
		s.log().Info("billing", 0, "a customer's billing account changed", map[string]interface{}{
			"provider": processor, "customer": out.CustomerID, "event": out.Event.ID, "type": out.Event.Type,
			"change": out.Note})
	}
	jsonOK(w, map[string]any{"received": true, "outcome": out.Outcome})
}

// recordBillingRefusal audits a refused notification, at most thirty rows a
// minute: a flood of forged deliveries is counted by the metric, not written
// to the trail one by one.
func (s *Server) recordBillingRefusal(r *http.Request, processor string, cause error) {
	ok, suppressed := s.billing.refusals.admit(time.Now())
	if !ok {
		return
	}
	payload := map[string]any{"provider": processor, "remote": s.clientIP(r),
		"reason": strings.TrimPrefix(cause.Error(), billing.ErrWebhookRefused.Error()+": ")}
	if suppressed > 0 {
		payload["suppressed"] = suppressed
	}
	s.emitAudit(&statedb.AuditEvent{Actor: "anonymous", EventType: string(auditaction.ActionBillingWebhookRefuse),
		EntityType: "billing", EntityID: processor, Payload: statedb.MarshalAuditPayload(payload)})
}

// emitAudit appends ev to the control plane's audit trail. Best effort, as
// every emitter here: a wedged journal must not stop the request.
func (s *Server) emitAudit(ev *statedb.AuditEvent) {
	db, err := s.controlPlaneDB()
	if err != nil {
		s.log().Warn("billing", 0, "audit: open the control plane", map[string]interface{}{"error": err.Error(),
			"action": ev.EventType})
		return
	}
	defer db.Close()
	if err := db.AppendAuditEvents([]*statedb.AuditEvent{ev}); err != nil {
		s.log().Warn("billing", 0, "audit: append", map[string]interface{}{"error": err.Error(),
			"action": ev.EventType})
		return
	}
	s.broadcastAuditAppend(ev.EventType)
}

// loopbackName reports whether host is this machine's: a hub reached there
// may hand Stripe an http address, as a test does.
func loopbackName(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ── settings ────────────────────────────────────────────────────────────────

type billingMeterView struct {
	Kind      string  `json:"kind"`
	EventName string  `json:"event_name"`
	DivideBy  float64 `json:"divide_by,omitempty"`
}

type billingPriceView struct {
	Price    string `json:"price"`
	Quantity int64  `json:"quantity,omitempty"`
}

type stripeSettingsView struct {
	SecretKeyRef            string             `json:"secret_key_ref,omitempty"`
	WebhookSecretRef        string             `json:"webhook_secret_ref,omitempty"`
	SecretKeyStored         bool               `json:"secret_key_stored"`
	WebhookSecretStored     bool               `json:"webhook_secret_stored"`
	Mode                    string             `json:"mode,omitempty"`
	APIBase                 string             `json:"api_base,omitempty"`
	APIVersion              string             `json:"api_version"`
	Meters                  []billingMeterView `json:"meters"`
	CheckoutPrices          []billingPriceView `json:"checkout_prices"`
	Prices                  []string           `json:"prices"`
	PortalConfiguration     string             `json:"portal_configuration,omitempty"`
	WebhookToleranceSeconds int                `json:"webhook_tolerance_seconds"`
}

// payPalSettingsView is billing.paypal as the settings route shows it: the
// names of the secrets, never their values.
type payPalSettingsView struct {
	Environment         string   `json:"environment"`
	APIBase             string   `json:"api_base,omitempty"`
	ClientIDRef         string   `json:"client_id_ref,omitempty"`
	ClientSecretRef     string   `json:"client_secret_ref,omitempty"`
	ClientIDStored      bool     `json:"client_id_stored"`
	ClientSecretStored  bool     `json:"client_secret_stored"`
	WebhookID           string   `json:"webhook_id,omitempty"`
	WebhookVerification string   `json:"webhook_verification"`
	WebhookURL          string   `json:"webhook_url"`
	WebhookEvents       []string `json:"webhook_events"`
	PaymentTerm         string   `json:"payment_term"`
	InvoiceDelayHours   int      `json:"invoice_delay_hours"`
	InvoicePrefix       string   `json:"invoice_prefix"`
	InvoiceKinds        []string `json:"invoice_kinds"`
	SuspendAfterDays    int      `json:"suspend_after_days"`
	PlanID              string   `json:"plan_id,omitempty"`
	BrandName           string   `json:"brand_name,omitempty"`
	Note                string   `json:"note,omitempty"`
}

type billingEventView struct {
	Provider   string    `json:"provider"`
	ID         string    `json:"id"`
	Type       string    `json:"type"`
	State      string    `json:"state"`
	Outcome    string    `json:"outcome,omitempty"`
	CustomerID string    `json:"customer_id,omitempty"`
	ReceivedAt time.Time `json:"received_at"`
	Attempts   int       `json:"attempts"`
	LastError  string    `json:"last_error,omitempty"`
}

// billingSettingsView is GET /api/billing.
type billingSettingsView struct {
	// Provider is the billing system a customer is linked to by default;
	// Enabled every one the hub bills through, and Providers every one it
	// can.
	Provider              string              `json:"provider"`
	Enabled               []string            `json:"enabled"`
	Providers             []string            `json:"providers"`
	Currency              string              `json:"currency"`
	PassThrough           bool                `json:"pass_through"`
	CloudCost             string              `json:"cloud_cost,omitempty"`
	ReportIntervalMinutes int                 `json:"report_interval_minutes"`
	UsageLookbackHours    int                 `json:"usage_lookback_hours"`
	WebhookRatePerMinute  int                 `json:"webhook_rate_per_minute"`
	Stripe                *stripeSettingsView `json:"stripe,omitempty"`
	PayPal                *payPalSettingsView `json:"paypal,omitempty"`
	WebhookURL            string              `json:"webhook_url"`
	WebhookEvents         []string            `json:"webhook_events"`
	MeterKinds            []string            `json:"meter_kinds"`
	Journal               map[string]int      `json:"journal"`
	OldestPending         time.Time           `json:"oldest_pending,omitzero"`
	Accounts              int                 `json:"accounts"`
	Linked                int                 `json:"linked"`
	Notifications         []billingEventView  `json:"notifications"`
	Problem               string              `json:"problem,omitempty"`
}

// billingBaseURL is the hub's public address, for the webhook's URL and the
// hosted pages' return addresses: as an invitation link's.
func (s *Server) billingBaseURL(r *http.Request) string { return s.inviteBaseURL(r) }

// billingAdmin refuses a caller who is not a hub administrator.
func (s *Server) billingAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !s.callerIsHubAdministrator(r) {
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"billing is kept by the hub's administrators: an oidc.admin_emails identity, or one holding the admin "+
				"role hub-wide that belongs to no customer"))
		return false
	}
	return true
}

// handleBillingSettings serves GET /api/billing.
func (s *Server) handleBillingSettings(w http.ResponseWriter, r *http.Request) {
	if !s.billingAdmin(w, r) {
		return
	}
	cfg, err := s.loadHubConfig()
	if err != nil || cfg == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's configuration cannot be read"))
		return
	}
	jsonOK(w, s.billingSettingsOf(r, cfg))
}

func (s *Server) billingSettingsOf(r *http.Request, cfg *config.Config) billingSettingsView {
	b := cfg.Billing
	v := billingSettingsView{Provider: b.ProviderName(), Enabled: b.ProviderNames(), Providers: config.BillingProviders(),
		Currency: b.CurrencyCode(), PassThrough: b.PassThroughOn(), CloudCost: cfg.CloudCost.ProviderName(),
		ReportIntervalMinutes: int(b.EffectiveReportInterval().Minutes()),
		UsageLookbackHours:    int(b.EffectiveUsageLookback().Hours()), WebhookRatePerMinute: b.EffectiveWebhookRate(),
		WebhookURL: s.billingBaseURL(r) + billingWebhookPath, WebhookEvents: stripe.StatusEvents(),
		MeterKinds: billing.MeterableKinds(), Journal: map[string]int{}, Notifications: []billingEventView{}}
	if v.Enabled == nil {
		v.Enabled = []string{}
	}
	if b.HasProvider(config.BillingStripe) || strings.TrimSpace(b.Stripe.SecretKeyRef) != "" {
		sc := b.Stripe
		sv := &stripeSettingsView{SecretKeyRef: sc.SecretKeyRef, WebhookSecretRef: sc.WebhookSecretRef,
			APIBase: sc.APIBase, APIVersion: sc.APIVersion, Prices: append([]string{}, sc.Prices...),
			PortalConfiguration: sc.PortalConfiguration, Meters: []billingMeterView{},
			CheckoutPrices: []billingPriceView{}, WebhookToleranceSeconds: int(sc.EffectiveWebhookTolerance().Seconds())}
		if sv.APIVersion == "" {
			sv.APIVersion = stripe.DefaultAPIVersion
		}
		for _, m := range sc.Meters {
			sv.Meters = append(sv.Meters, billingMeterView{Kind: m.Kind, EventName: m.EventName, DivideBy: m.DivideBy})
		}
		for _, p := range sc.CheckoutPrices {
			sv.CheckoutPrices = append(sv.CheckoutPrices, billingPriceView{Price: p.Price, Quantity: p.Quantity})
		}
		if bs, err := s.openBrokers(); err == nil {
			if bs.secret != nil {
				sv.SecretKeyStored, sv.Mode = billingSecretStored(bs.secret, sc.SecretKeyRef)
				sv.WebhookSecretStored, _ = billingSecretStored(bs.secret, sc.WebhookSecretRef)
			} else {
				v.Problem = bs.status.Reason
			}
			bs.close()
		}
		v.Stripe = sv
	}
	if b.HasProvider(config.BillingPayPal) || strings.TrimSpace(b.PayPal.ClientSecretRef) != "" {
		pc := b.PayPal
		pv := &payPalSettingsView{Environment: "live", APIBase: pc.APIBase, ClientIDRef: pc.ClientIDRef,
			ClientSecretRef: pc.ClientSecretRef, WebhookID: pc.WebhookID, WebhookVerification: paypal.VerifyAPI,
			WebhookURL: s.billingBaseURL(r) + payPalWebhookPath, WebhookEvents: paypal.StatusEvents(),
			PaymentTerm: paypal.DefaultPaymentTerm, InvoiceDelayHours: int(pc.EffectiveInvoiceDelay().Hours()),
			InvoicePrefix: billing.DefaultInvoicePrefix, InvoiceKinds: append([]string{}, pc.InvoiceKinds...),
			SuspendAfterDays: int(pc.EffectiveSuspendAfter().Hours() / 24), PlanID: pc.PlanID, BrandName: pc.BrandName,
			Note: pc.Note}
		if pc.Sandbox() {
			pv.Environment = "sandbox"
		}
		if v := strings.ToLower(strings.TrimSpace(pc.WebhookVerification)); v != "" {
			pv.WebhookVerification = v
		}
		if t := strings.ToUpper(strings.TrimSpace(pc.PaymentTerm)); t != "" {
			pv.PaymentTerm = t
		}
		if p := strings.TrimSpace(pc.InvoicePrefix); p != "" {
			pv.InvoicePrefix = p
		}
		if len(pv.InvoiceKinds) == 0 {
			pv.InvoiceKinds = billing.InvoiceableKinds()
		}
		if bs, err := s.openBrokers(); err == nil {
			if bs.secret != nil {
				pv.ClientIDStored, _ = billingSecretStored(bs.secret, pc.ClientIDRef)
				pv.ClientSecretStored, _ = billingSecretStored(bs.secret, pc.ClientSecretRef)
			} else if v.Problem == "" {
				v.Problem = bs.status.Reason
			}
			bs.close()
		}
		v.PayPal = pv
	}
	if db, err := s.controlPlaneDB(); err == nil {
		if sum, err := db.SummarizeBillingSync("", ""); err == nil {
			v.Journal, v.OldestPending = sum.Counts, sum.OldestPendingCreated
		}
		if accts, err := db.ListBillingAccounts(""); err == nil {
			v.Accounts = len(accts)
			for _, a := range accts {
				if a.Linked() {
					v.Linked++
				}
			}
		}
		if evs, err := db.ListBillingWebhookEvents("", 20); err == nil {
			for _, e := range evs {
				v.Notifications = append(v.Notifications, billingEventView{Provider: e.Provider, ID: e.EventID, Type: e.Type,
					State: e.State, Outcome: e.Outcome, CustomerID: e.CustomerID, ReceivedAt: e.ReceivedAt,
					Attempts: e.Attempts, LastError: e.LastError})
			}
		}
		_ = db.Close()
	}
	return v
}

// billingSecretStored reports whether ref names a stored secret holding the
// key it names, and the mode recorded on it — without opening it.
func billingSecretStored(b *secretbroker.Broker, ref string) (bool, string) {
	name, _ := config.SplitSecretRef(strings.TrimSpace(ref))
	if name == "" {
		return false, ""
	}
	sec, err := b.DescribeSecret(name)
	if err != nil {
		return false, ""
	}
	return true, sec.Metadata["mode"]
}

// billingStripeRequest is the body of PUT /api/billing/stripe. A credential
// left out keeps the one stored; everything else is set as given.
type billingStripeRequest struct {
	SecretKey               string             `json:"secret_key"`
	WebhookSecret           string             `json:"webhook_secret"`
	Meters                  []billingMeterView `json:"meters"`
	CheckoutPrices          []billingPriceView `json:"checkout_prices"`
	Prices                  []string           `json:"prices"`
	PortalConfiguration     string             `json:"portal_configuration"`
	APIVersion              string             `json:"api_version"`
	PassThrough             *bool              `json:"pass_through"`
	ReportIntervalMinutes   int                `json:"report_interval_minutes"`
	UsageLookbackHours      int                `json:"usage_lookback_hours"`
	WebhookToleranceSeconds int                `json:"webhook_tolerance_seconds"`
	// Default makes Stripe the billing system a customer is linked to unless
	// its link names another; the first one set up is anyway.
	Default bool `json:"default"`
}

// addBillingProvider makes b bill through name besides what it bills through
// already, as the default when asked or when there is none.
func addBillingProvider(b *config.BillingConfig, name string, makeDefault bool) {
	names := b.ProviderNames()
	listed := false
	for _, n := range names {
		listed = listed || n == name
	}
	if !listed {
		names = append(names, name)
	}
	if makeDefault || strings.TrimSpace(b.Provider) == "" {
		b.Provider = name
	}
	b.Provider = strings.ToLower(strings.TrimSpace(b.Provider))
	b.Providers = names
}

// removeBillingProvider stops b billing through name; the default moves to
// the first one left.
func removeBillingProvider(b *config.BillingConfig, name string) {
	var left []string
	for _, n := range b.ProviderNames() {
		if n != name {
			left = append(left, n)
		}
	}
	b.Provider, b.Providers = "", nil
	if len(left) > 0 {
		b.Provider = left[0]
	}
	if len(left) > 1 {
		b.Providers = left
	}
}

// validStripeSecretKey checks a pasted secret key's shape, without saying
// anything of the value.
func validStripeSecretKey(k string) (mode string, err error) {
	if len(k) > 512 || strings.IndexFunc(k, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return "", errors.New("secret_key is not a Stripe secret key: it is too long or holds a space or a control character")
	}
	switch {
	case strings.HasPrefix(k, "sk_live_"), strings.HasPrefix(k, "rk_live_"):
		mode = "live"
	case strings.HasPrefix(k, "sk_test_"), strings.HasPrefix(k, "rk_test_"):
		mode = "test"
	case strings.HasPrefix(k, "pk_"):
		return "", errors.New("secret_key is a publishable key (pk_…); the hub needs the secret key (sk_…) or a " +
			"restricted key (rk_…)")
	default:
		return "", errors.New("secret_key is not a Stripe secret key: it starts neither sk_live_, sk_test_, rk_live_ " +
			"nor rk_test_")
	}
	if len(k) < 20 {
		return "", errors.New("secret_key is too short for a Stripe secret key")
	}
	return mode, nil
}

func validStripeWebhookSecret(k string) error {
	if len(k) > 512 || strings.IndexFunc(k, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return errors.New("webhook_secret is not a signing secret: it is too long or holds a space or a control character")
	}
	if !strings.HasPrefix(k, "whsec_") || len(k) < 20 {
		return errors.New("webhook_secret is not a Stripe signing secret (whsec_…): copy it from the endpoint's " +
			"page in Stripe's dashboard")
	}
	return nil
}

// handleBillingStripeSave serves PUT /api/billing/stripe: Stripe's
// credentials into the hub's secret store, the rest into the configuration.
func (s *Server) handleBillingStripeSave(w http.ResponseWriter, r *http.Request) {
	if !s.billingAdmin(w, r) {
		return
	}
	var req billingStripeRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: billingBodyLimit, Strict: true}) {
		return
	}
	secretKey, webhookSecret := strings.TrimSpace(req.SecretKey), strings.TrimSpace(req.WebhookSecret)
	mode := ""
	if secretKey != "" {
		m, err := validStripeSecretKey(secretKey)
		if err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
			return
		}
		mode = m
	}
	if webhookSecret != "" {
		if err := validStripeWebhookSecret(webhookSecret); err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
			return
		}
	}

	hubConfigMu.Lock()
	defer hubConfigMu.Unlock()
	save, err := s.beginHubSettingsSave()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	b := save.Config.Billing
	prev := b
	addBillingProvider(&b, config.BillingStripe, req.Default)
	b.PassThrough = req.PassThrough
	b.ReportIntervalMinutes, b.UsageLookbackHours = req.ReportIntervalMinutes, req.UsageLookbackHours
	st := b.Stripe
	st.SecretKey, st.WebhookSecret = "", ""
	st.Meters, st.CheckoutPrices = nil, nil
	for _, m := range req.Meters {
		st.Meters = append(st.Meters, config.StripeMeterConfig{Kind: strings.TrimSpace(m.Kind),
			EventName: strings.TrimSpace(m.EventName), DivideBy: m.DivideBy})
	}
	for _, p := range req.CheckoutPrices {
		st.CheckoutPrices = append(st.CheckoutPrices, config.StripeCheckoutPrice{Price: strings.TrimSpace(p.Price),
			Quantity: p.Quantity})
	}
	st.Prices = nil
	for _, p := range req.Prices {
		if p = strings.TrimSpace(p); p != "" {
			st.Prices = append(st.Prices, p)
		}
	}
	st.PortalConfiguration, st.APIVersion = strings.TrimSpace(req.PortalConfiguration), strings.TrimSpace(req.APIVersion)
	st.WebhookToleranceSeconds = req.WebhookToleranceSeconds
	b.Stripe = st

	// The credentials: a new shared secret holding both — the one given and
	// the one stored before — then the configuration naming it, then the old
	// secret gone. A failure on the way leaves the configuration naming a
	// secret that exists.
	if secretKey == "" && strings.TrimSpace(prev.Stripe.SecretKeyRef) == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"secret_key is required: the hub has no Stripe secret key stored yet"))
		return
	}
	var minted, retired string
	if secretKey != "" || webhookSecret != "" {
		var hasWebhook bool
		minted, retired, hasWebhook, err = s.storeStripeCredentials(r, prev.Stripe, secretKey, webhookSecret, mode)
		if err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
			return
		}
		b.Stripe.SecretKeyRef, b.Stripe.WebhookSecretRef = minted+"#"+billingSecretKey, ""
		if hasWebhook {
			b.Stripe.WebhookSecretRef = minted + "#" + billingWebhookKey
		}
	}
	if err := config.ValidateBilling(b); err != nil {
		s.dropMintedBillingSecret(r, minted)
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}
	save.Config.Billing = b
	if err := save.commit(func(overlay string) error { return config.SaveUIInstanceBilling(overlay, b) }); err != nil {
		s.dropMintedBillingSecret(r, minted)
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, "save the hub's configuration: "+err.Error()))
		return
	}
	if retired != "" {
		s.dropMintedBillingSecret(r, retired)
	}
	meters := map[string]string{}
	for _, m := range b.Stripe.Meters {
		meters[m.Kind] = m.EventName
	}
	s.emitAudit(&statedb.AuditEvent{Actor: s.auditActor(r), EventType: string(auditaction.ActionBillingConfigure),
		EntityType: "billing", EntityID: config.BillingStripe, Payload: statedb.MarshalAuditPayload(map[string]any{
			"via": "api", "provider": config.BillingStripe, "secret_key_set": secretKey != "",
			"webhook_secret_set": webhookSecret != "", "meters": meters, "checkout_prices": len(b.Stripe.CheckoutPrices),
			"pass_through": b.PassThroughOn(), "mode": mode, "default": b.ProviderName() == config.BillingStripe})})
	s.billing.mu.Lock()
	s.billing.forgetProviders()
	s.billing.mu.Unlock()
	s.nudgeBilling()
	jsonOK(w, s.billingSettingsOf(r, save.Config))
}

// storeStripeCredentials mints a shared env secret holding Stripe's secret key
// and the webhook's signing secret — the ones given, and for one not given the
// one prev names — and returns its name, and the name of the secret it
// replaces when that was one Settings → Billing minted.
func (s *Server) storeStripeCredentials(r *http.Request, prev config.StripeBillingConfig, secretKey, webhookSecret, mode string) (name, retired string, hasWebhook bool, err error) {
	bs, err := s.openBrokers()
	if err != nil {
		return "", "", false, err
	}
	defer bs.close()
	if bs.secret == nil {
		return "", "", false, fmt.Errorf("the secret store is not available: %s %s", bs.status.Reason,
			bs.status.Remediation)
	}
	payload := map[string]string{}
	if secretKey != "" {
		payload[billingSecretKey] = secretKey
	} else if ref := strings.TrimSpace(prev.SecretKeyRef); ref != "" {
		v, err := bs.secret.HubCredential(ref)
		if err != nil {
			return "", "", false, fmt.Errorf("the stored secret key (%s) cannot be opened; give it again: %s", ref,
				redact.Scrub(err.Error()))
		}
		payload[billingSecretKey] = string(v)
		if mode == "" {
			mode, _ = validStripeSecretKey(string(v))
		}
		clear(v)
	} else {
		return "", "", false, errors.New("secret_key is required: the hub has no Stripe secret key stored yet")
	}
	if webhookSecret != "" {
		payload[billingWebhookKey] = webhookSecret
	} else if ref := strings.TrimSpace(prev.WebhookSecretRef); ref != "" {
		v, err := bs.secret.HubCredential(ref)
		if err != nil {
			return "", "", false, fmt.Errorf("the stored webhook signing secret (%s) cannot be opened; give it "+
				"again: %s", ref, redact.Scrub(err.Error()))
		}
		payload[billingWebhookKey] = string(v)
		clear(v)
	}
	_, hasWebhook = payload[billingWebhookKey]
	raw, err := json.Marshal(payload)
	clear(payload)
	if err != nil {
		return "", "", false, err
	}
	name = billingSecretPrefix + strconv.FormatInt(time.Now().UTC().UnixNano(), 36)
	if _, err := bs.secret.Mint(context.WithoutCancel(r.Context()), secretbroker.MintRequest{Name: name,
		Kind: secretbroker.KindEnv, Payload: raw, Actor: s.auditActor(r),
		Metadata: map[string]string{"purpose": "billing", "provider": config.BillingStripe, "mode": mode}}); err != nil {
		return "", "", false, fmt.Errorf("store Stripe's credentials: %w", err)
	}
	s.broadcastAuditAppend(string(secretbroker.ActionMint))
	s.broadcastSecretsUpdate("secret_created", name)
	if oldName, _ := config.SplitSecretRef(strings.TrimSpace(prev.SecretKeyRef)); strings.HasPrefix(oldName, billingSecretPrefix) {
		retired = oldName
	}
	return name, retired, hasWebhook, nil
}

// billingSecretInUse reports whether any configuration file in the hub's
// directory still names the secret: config.yaml, which every dashboard there
// reads, or another member's overlay. A file that cannot be read counts as
// naming it.
func (s *Server) billingSecretInUse(name string) bool {
	ports, err := config.UIInstancePorts(s.WorkDir)
	if err != nil {
		return true
	}
	own := s.hubConfigOverlay()
	for _, port := range append([]int{0}, ports...) {
		if port != 0 && config.UIInstanceConfigPath(s.WorkDir, port) == own {
			continue // the file just saved: it names the new secret
		}
		if port == 0 && own == "" {
			continue // config.yaml is the file just saved
		}
		cfg, err := loadHubConfigAt(s.WorkDir, port)
		if err != nil || cfg == nil {
			return true
		}
		for _, ref := range []string{cfg.Billing.Stripe.SecretKeyRef, cfg.Billing.Stripe.WebhookSecretRef,
			cfg.Billing.PayPal.ClientIDRef, cfg.Billing.PayPal.ClientSecretRef} {
			if n, _ := config.SplitSecretRef(strings.TrimSpace(ref)); n == name {
				return true
			}
		}
	}
	return false
}

// dropMintedBillingSecret deletes a secret Settings → Billing minted, unless
// another configuration file in the directory still names it.
func (s *Server) dropMintedBillingSecret(r *http.Request, name string) {
	if name == "" || (!strings.HasPrefix(name, billingSecretPrefix) && !strings.HasPrefix(name, payPalSecretPrefix)) {
		return
	}
	if s.billingSecretInUse(name) {
		s.log().Info("billing", 0, "kept a billing secret another configuration file still names",
			map[string]interface{}{"secret": name})
		return
	}
	bs, err := s.openBrokers()
	if err != nil || bs.secret == nil {
		if bs != nil {
			bs.close()
		}
		return
	}
	defer bs.close()
	if err := bs.secret.DeleteSecret(context.WithoutCancel(r.Context()), name, s.auditActor(r)); err != nil &&
		!errors.Is(err, secretbroker.ErrSecretNotFound) {
		s.log().Warn("billing", 0, "could not remove a billing secret", map[string]interface{}{"secret": name,
			"error": err.Error()})
		return
	}
	s.broadcastSecretsUpdate("secret_deleted", name)
}

// handleBillingStripeClear serves DELETE /api/billing/stripe: billing through
// Stripe off, and the credentials Settings → Billing stored removed. The
// journal and the links stay, for a provider turned on again.
func (s *Server) handleBillingStripeClear(w http.ResponseWriter, r *http.Request) {
	if !s.billingAdmin(w, r) {
		return
	}
	hubConfigMu.Lock()
	defer hubConfigMu.Unlock()
	save, err := s.beginHubSettingsSave()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	b := save.Config.Billing
	old, _ := config.SplitSecretRef(strings.TrimSpace(b.Stripe.SecretKeyRef))
	removeBillingProvider(&b, config.BillingStripe)
	b.Stripe = config.StripeBillingConfig{}
	save.Config.Billing = b
	if err := save.commit(func(overlay string) error { return config.SaveUIInstanceBilling(overlay, b) }); err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, "save the hub's configuration: "+err.Error()))
		return
	}
	s.dropMintedBillingSecret(r, old)
	s.emitAudit(&statedb.AuditEvent{Actor: s.auditActor(r), EventType: string(auditaction.ActionBillingClear),
		EntityType: "billing", EntityID: config.BillingStripe, Payload: statedb.MarshalAuditPayload(map[string]any{
			"via": "api", "provider": config.BillingStripe})})
	s.billing.mu.Lock()
	s.billing.forgetProviders()
	s.billing.mu.Unlock()
	jsonOK(w, s.billingSettingsOf(r, save.Config))
}

// ── the journal ─────────────────────────────────────────────────────────────

type billingSyncView struct {
	Key            string    `json:"key"`
	CustomerID     string    `json:"customer_id"`
	Kind           string    `json:"kind"`
	Subject        string    `json:"subject,omitempty"`
	PeriodStart    time.Time `json:"period_start,omitzero"`
	PeriodEnd      time.Time `json:"period_end,omitzero"`
	Revision       int       `json:"revision"`
	Quantity       float64   `json:"quantity"`
	Currency       string    `json:"currency,omitempty"`
	State          string    `json:"state"`
	Attempts       int       `json:"attempts"`
	FirstAttemptAt time.Time `json:"first_attempt_at,omitzero"`
	LastAttemptAt  time.Time `json:"last_attempt_at,omitzero"`
	NextAttemptAt  time.Time `json:"next_attempt_at,omitzero"`
	UncertainSince time.Time `json:"uncertain_since,omitzero"`
	ProviderRef    string    `json:"provider_ref,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	DoneAt         time.Time `json:"done_at,omitzero"`
	ResolvedBy     string    `json:"resolved_by,omitempty"`
}

func billingSyncViewOf(r statedb.BillingSyncRow) billingSyncView {
	return billingSyncView{Key: r.Key, CustomerID: r.CustomerID, Kind: r.Kind, Subject: r.Subject,
		PeriodStart: r.PeriodStart, PeriodEnd: r.PeriodEnd, Revision: r.Revision, Quantity: r.Quantity,
		Currency: r.Currency, State: r.State, Attempts: r.Attempts, FirstAttemptAt: r.FirstAttemptAt,
		LastAttemptAt: r.LastAttemptAt, NextAttemptAt: r.NextAttemptAt, UncertainSince: r.UncertainSince,
		ProviderRef: r.ProviderRef, LastError: r.LastError, CreatedAt: r.CreatedAt, DoneAt: r.DoneAt,
		ResolvedBy: r.ResolvedBy}
}

// handleBillingJournal serves GET /api/billing/journal?state=&customer=&kind=&limit=.
func (s *Server) handleBillingJournal(w http.ResponseWriter, r *http.Request) {
	if !s.billingAdmin(w, r) {
		return
	}
	q := r.URL.Query()
	state, kind := strings.TrimSpace(q.Get("state")), strings.TrimSpace(q.Get("kind"))
	if state != "" {
		known := false
		for _, s := range statedb.BillingSyncStates() {
			known = known || s == state
		}
		if !known {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
				"state must be one of "+strings.Join(statedb.BillingSyncStates(), ", ")))
			return
		}
	}
	limit := 200
	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "limit must be between 1 and 1000"))
			return
		}
		limit = n
	}
	customerID := ""
	if c := strings.TrimSpace(q.Get("customer")); c != "" {
		store := s.customerStore()
		if store == nil {
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "there is no customer "+c+" on this hub"))
			return
		}
		cu, ok := store.Get(c)
		if !ok {
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "there is no customer "+c+" on this hub"))
			return
		}
		customerID = cu.ID
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	rows, err := db.ListBillingSync(statedb.BillingSyncFilter{CustomerID: customerID, Kind: kind, State: state,
		Limit: limit})
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the billing journal cannot be read"))
		return
	}
	out := make([]billingSyncView, 0, len(rows))
	for _, row := range rows {
		out = append(out, billingSyncViewOf(row))
	}
	jsonOK(w, map[string]any{"rows": out})
}

// billingResolveRequest is the body of POST /api/billing/journal/resolve.
type billingResolveRequest struct {
	Key         string `json:"key"`
	Action      string `json:"action"`
	ProviderRef string `json:"provider_ref"`
}

// handleBillingJournalResolve serves POST /api/billing/journal/resolve.
func (s *Server) handleBillingJournalResolve(w http.ResponseWriter, r *http.Request) {
	if !s.billingAdmin(w, r) {
		return
	}
	var req billingResolveRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: billingBodyLimit, Strict: true}) {
		return
	}
	if len(req.Key) > 1024 || len(req.ProviderRef) > 255 || strings.TrimSpace(req.Key) == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "key is required, and at most 1024 bytes"))
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	key := strings.TrimSpace(req.Key)
	existing, found, err := db.GetBillingSync(key)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the billing journal cannot be read"))
		return
	}
	if !found {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "there is no such row in the billing journal"))
		return
	}
	// Settled by the engine of the billing system the row is for: its audit
	// rows name it.
	e, _, err := s.billingEngineFor(db, existing.Provider)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, err.Error()))
		return
	}
	row, err := e.Resolve(key, strings.TrimSpace(req.Action), req.ProviderRef, s.auditActor(r), "api")
	switch {
	case errors.Is(err, statedb.ErrBillingSyncNotFound):
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "there is no such row in the billing journal"))
		return
	case err != nil:
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, strings.TrimPrefix(
			strings.TrimPrefix(err.Error(), "statedb: "), "billing: ")))
		return
	}
	s.broadcastAuditAppend(string(auditaction.ActionBillingJournalResolve))
	if row.State == statedb.BillingSyncPending {
		s.nudgeBilling()
	}
	jsonOK(w, billingSyncViewOf(row))
}

// ── a customer's account ────────────────────────────────────────────────────

type billingAccountView struct {
	Provider           string    `json:"provider"`
	ProviderCustomerID string    `json:"provider_customer_id,omitempty"`
	State              string    `json:"state"`
	Status             string    `json:"status,omitempty"`
	StatusDetail       string    `json:"status_detail,omitempty"`
	SubscriptionID     string    `json:"subscription_id,omitempty"`
	StatusAt           time.Time `json:"status_at,omitzero"`
	ReportFrom         time.Time `json:"report_from,omitzero"`
	LinkedAt           time.Time `json:"linked_at,omitzero"`
	LinkedBy           string    `json:"linked_by,omitempty"`
	LinkError          string    `json:"link_error,omitempty"`
}

// customerBillingView is GET /api/customers/{id}/billing/account.
type customerBillingView struct {
	Customer customerView `json:"customer"`
	// Provider is the billing system a link names by default; Providers the
	// ones the hub bills through, which a hub administrator may link the
	// customer to.
	Provider  string              `json:"provider"`
	Providers []string            `json:"providers"`
	Account   *billingAccountView `json:"account"`
	// Journal counts the customer's reports by state; hub administrators
	// only.
	Journal map[string]int `json:"journal,omitempty"`
	Manager string         `json:"manager"`
	MayLink bool           `json:"may_link"`
}

func (s *Server) customerBillingViewOf(db *statedb.DB, c customerView, id string, m customerManager) (customerBillingView, error) {
	v := customerBillingView{Customer: c, Manager: m.kind(), MayLink: m.hub, Providers: []string{}}
	if cfg, err := s.loadHubConfig(); err == nil && cfg != nil {
		v.Provider = cfg.Billing.ProviderName()
		if names := cfg.Billing.ProviderNames(); names != nil {
			v.Providers = names
		}
	}
	a, found, err := db.GetBillingAccount(id)
	if err != nil {
		return v, err
	}
	if found {
		av := &billingAccountView{Provider: a.Provider, ProviderCustomerID: a.ProviderCustomerID, State: a.State,
			Status: a.Status, StatusDetail: a.StatusDetail, SubscriptionID: a.SubscriptionID, StatusAt: a.StatusAt,
			ReportFrom: a.ReportFrom, LinkedAt: a.LinkedAt, LinkedBy: a.LinkedBy}
		// Why a link is still pending is the billing system's own words, which
		// may name what the customer's people must not see — another
		// customer's account, say: hub administrators only.
		if !a.Linked() && m.hub {
			if rows, err := db.ListBillingSync(statedb.BillingSyncFilter{CustomerID: id, Kind: statedb.BillingSyncCustomer,
				Limit: 1}); err == nil && len(rows) > 0 {
				av.LinkError = rows[0].LastError
			}
		}
		v.Account = av
	}
	if m.hub {
		if sum, err := db.SummarizeBillingSync("", id); err == nil {
			v.Journal = sum.Counts
		}
	}
	return v, nil
}

// handleCustomerBillingAccount serves GET /api/customers/{id}/billing/account.
func (s *Server) handleCustomerBillingAccount(w http.ResponseWriter, r *http.Request) {
	c, m, ok := s.customerAdminAccess(w, r, false, "billing", "")
	if !ok {
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	v, err := s.customerBillingViewOf(db, customerViewOf(c, true, nil, ""), c.ID, m)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the customer's billing account cannot be read"))
		return
	}
	jsonOK(w, v)
}

// billingLinkRequest is the body of POST /api/customers/{id}/billing/account.
type billingLinkRequest struct {
	// Provider is the billing system to bill the customer through: one of
	// billing.providers; empty is the default (billing.provider).
	Provider string `json:"provider"`
	// ProviderCustomerID links an account that exists at the billing system
	// instead of creating one: Stripe's customer (cus_…), or the reference
	// the customer's PayPal invoices carry.
	ProviderCustomerID string `json:"provider_customer_id"`
	// ReportFrom is the first hour whose usage is reported, RFC 3339; empty
	// is now. At most the usage lookback in the past.
	ReportFrom string `json:"report_from"`
}

// handleCustomerBillingLink serves POST /api/customers/{id}/billing/account.
func (s *Server) handleCustomerBillingLink(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	c, ok := s.customerAt(w, r, store)
	if !ok {
		return
	}
	var req billingLinkRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: billingBodyLimit, Optional: true, Strict: true}) {
		return
	}
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	switch provider {
	case "", config.BillingStripe, config.BillingPayPal:
	default:
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, errNoSuchProvider.Error()))
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	e, cfg, err := s.billingEngineFor(db, provider)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, err.Error()))
		return
	}
	ref := strings.TrimSpace(req.ProviderCustomerID)
	var from time.Time
	if v := strings.TrimSpace(req.ReportFrom); v != "" {
		from, err = time.Parse(time.RFC3339, v)
		if err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "report_from is not an RFC 3339 time"))
			return
		}
	}
	if err := s.checkBillingLink(e, cfg, ref, from); err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), billingPageTimeout)
	defer cancel()
	a, err := e.Link(ctx, billing.LinkRequest{CustomerID: c.ID, ExistingRef: ref, ReportFrom: from,
		By: s.auditActor(r), Via: "api", Leaving: s.billingLeaving(db)})
	if err != nil {
		writeBillingError(w, err)
		return
	}
	s.broadcastAuditAppend(string(auditaction.ActionBillingAccountLink))
	s.billingChanged(c.ID)
	if a.Linked() {
		s.nudgeBilling()
		s.nudgeBudgetWatch()
	}
	v, err := s.customerBillingViewOf(db, customerViewOf(c, true, nil, ""), c.ID, customerManager{hub: true,
		key: s.callerMemberKey(r)})
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the customer's billing account cannot be read"))
		return
	}
	jsonOK(w, v)
}

// checkBillingLink refuses a link request the billing system e could not
// take: an existing account's reference in the wrong shape for it, or a first
// reported hour outside the usage lookback. A zero from is now.
func (s *Server) checkBillingLink(e *billing.Engine, cfg *config.Config, ref string, from time.Time) error {
	switch e.Provider().Name() {
	case config.BillingStripe:
		if ref != "" && (len(ref) > 255 || !strings.HasPrefix(ref, "cus_") || strings.ContainsAny(ref, "/?#% \t\n")) {
			return errors.New("provider_customer_id is not a Stripe customer ID (cus_…)")
		}
	case config.BillingPayPal:
		if ref != "" && (len(ref) > 120 || strings.IndexFunc(ref, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0) {
			return errors.New("provider_customer_id is not a reference a PayPal invoice carries: up to 120 printable " +
				"characters, no spaces")
		}
	}
	if !from.IsZero() {
		now := s.billingNow()
		if from.After(now.Add(24*time.Hour)) || from.Before(now.Add(-cfg.Billing.EffectiveUsageLookback())) {
			return fmt.Errorf("report_from must lie within the usage lookback (%s back) and at most a day ahead",
				cfg.Billing.EffectiveUsageLookback())
		}
	}
	return nil
}

// billingLeaving is what a link does to the billing system the customer is
// linked to now: one that bills by invoice is sent a closing invoice of what
// it has not invoiced yet before the link moves, or the link does not. One the
// hub no longer bills through bills nothing more.
func (s *Server) billingLeaving(db *statedb.DB) func(statedb.BillingAccount) error {
	return func(prev statedb.BillingAccount) error {
		old, _, err := s.billingEngineFor(db, prev.Provider)
		if err != nil {
			return nil
		}
		_, err = old.CloseInvoice(prev.CustomerID)
		return err
	}
}

// handleCustomerBillingUnlink serves DELETE /api/customers/{id}/billing/account.
func (s *Server) handleCustomerBillingUnlink(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	c, ok := s.customerAt(w, r, store)
	if !ok {
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	// Unlinking asks the billing system nothing: it works whichever billing
	// system the customer was linked to, and whether or not the hub still
	// bills through it. When it does, its engine unlinks — and a billing
	// system that bills by invoice is left a closing invoice first.
	var removed bool
	if e, _, eerr := s.billingEngineOf(db, c.ID); eerr == nil {
		removed, err = e.Unlink(c.ID, s.auditActor(r), "api")
	} else {
		removed, err = billing.UnlinkAccount(db, c.ID, s.billingNow(), s.auditActor(r), "api")
	}
	if err != nil {
		writeBillingError(w, err)
		return
	}
	if !removed {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, c.Label()+" is not billed through a billing system"))
		return
	}
	s.broadcastAuditAppend(string(auditaction.ActionBillingAccountUnlink))
	s.billingChanged(c.ID)
	v, err := s.customerBillingViewOf(db, customerViewOf(c, true, nil, ""), c.ID, customerManager{hub: true,
		key: s.callerMemberKey(r)})
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the customer's billing account cannot be read"))
		return
	}
	jsonOK(w, v)
}

// writeBillingError reports a refused or failed billing request. A billing
// system's own refusal is a 502: the hub asked, and was refused.
func writeBillingError(w http.ResponseWriter, err error) {
	msg := redact.Scrub(err.Error())
	for _, prefix := range []string{"billing: ", "statedb: "} {
		msg = strings.ReplaceAll(msg, prefix, "")
	}
	switch {
	case errors.Is(err, billing.ErrNotLinked):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, msg+": a hub administrator links it first"))
	case errors.Is(err, billing.ErrAlreadySubscribed), errors.Is(err, billing.ErrLinkedElsewhere),
		errors.Is(err, billing.ErrLinkPending), errors.Is(err, errBillingProviderOff), errors.Is(err, errBillingOff),
		errors.Is(err, billing.ErrCannotBill), errors.Is(err, billing.ErrCannotClose),
		errors.Is(err, billing.ErrNoHostedPages), errors.Is(err, statedb.ErrCustomerClosed),
		errors.Is(err, statedb.ErrBillingCustomerTaken):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, msg))
	case errors.Is(err, statedb.ErrCustomerNotFound):
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, msg))
	default:
		if _, ok := billing.AsError(err); ok {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": msg, "code": "billing_provider"})
			return
		}
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, msg))
	}
}

// ── invoices and hosted pages ───────────────────────────────────────────────

// handleCustomerInvoices serves GET /api/customers/{id}/billing/invoices.
func (s *Server) handleCustomerInvoices(w http.ResponseWriter, r *http.Request) {
	c, _, ok := s.customerAdminAccess(w, r, false, "billing", "")
	if !ok {
		return
	}
	limit := 24
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "limit must be between 1 and 100"))
			return
		}
		limit = n
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	e, _, err := s.billingEngineOf(db, c.ID)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, err.Error()))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), billingPageTimeout)
	defer cancel()
	invs, err := e.Invoices(ctx, c.ID, limit)
	if err != nil {
		writeBillingError(w, err)
		return
	}
	if invs == nil {
		invs = []billing.Invoice{}
	}
	jsonOK(w, map[string]any{"invoices": invs})
}

// billingPageRequest is the body of the hosted-page routes.
type billingPageRequest struct {
	// ReturnPath is where on the hub the page sends the person back to: a
	// path on the hub, "/" when empty.
	ReturnPath string `json:"return_path"`
}

// returnURL joins the hub's address and a path on it, refusing anything that
// would leave the hub: an open redirect through Stripe's page is still one.
func returnURL(base, path string, params ...string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		path = "/"
	}
	if len(path) > 512 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") ||
		strings.HasPrefix(path, "/\\") || strings.IndexFunc(path, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", errors.New("return_path must be a path on the hub, starting with a single /")
	}
	u, err := url.Parse(path)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "", errors.New("return_path must be a path on the hub, starting with a single /")
	}
	q := u.Query()
	for i := 0; i+1 < len(params); i += 2 {
		q.Set(params[i], params[i+1])
	}
	u.RawQuery = q.Encode()
	return strings.TrimRight(base, "/") + u.String(), nil
}

// openBillingPage serves the two hosted-page routes.
func (s *Server) openBillingPage(w http.ResponseWriter, r *http.Request, kind string) {
	c, m, ok := s.customerAdminAccess(w, r, true, "billing", "it cannot change its billing")
	if !ok {
		return
	}
	var req billingPageRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: billingBodyLimit, Optional: true, Strict: true}) {
		return
	}
	base := s.billingBaseURL(r)
	if o, err := url.Parse(base); err != nil || (o.Scheme != "https" && !loopbackName(o.Hostname())) {
		apierror.WriteError(w, apierror.New(apierror.CodeConflict,
			"the billing system returns people only to an https address: set ui.external_url to the hub's https address"))
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	e, _, err := s.billingEngineOf(db, c.ID)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, err.Error()))
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), billingPageTimeout)
	defer cancel()
	var sess billing.HostedSession
	switch kind {
	case "checkout":
		done, err1 := returnURL(base, req.ReturnPath, "billing", "checkout_done", "customer", c.ID)
		canceled, err2 := returnURL(base, req.ReturnPath, "billing", "checkout_canceled", "customer", c.ID)
		if err1 != nil || err2 != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, errors.Join(err1, err2).Error()))
			return
		}
		sess, err = e.Checkout(ctx, c.ID, done, canceled)
	default:
		back, perr := returnURL(base, req.ReturnPath)
		if perr != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, perr.Error()))
			return
		}
		sess, err = e.Portal(ctx, c.ID, back)
	}
	if err != nil {
		writeBillingError(w, err)
		return
	}
	row, _ := db.GetCustomer(c.ID)
	via := "api"
	if !m.hub {
		via = "customer"
	}
	s.emitAudit(billing.SessionAuditRow(s.auditActor(r), via, e.Provider().Name(), kind, row, s.clientIP(r)))
	// The page's address acts for the customer until it expires: it goes
	// to the person who asked, and nowhere else.
	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, sess)
}

// handleCustomerCheckout serves POST /api/customers/{id}/billing/checkout.
func (s *Server) handleCustomerCheckout(w http.ResponseWriter, r *http.Request) {
	s.openBillingPage(w, r, "checkout")
}

// handleCustomerPortal serves POST /api/customers/{id}/billing/portal.
func (s *Server) handleCustomerPortal(w http.ResponseWriter, r *http.Request) {
	s.openBillingPage(w, r, "portal")
}
