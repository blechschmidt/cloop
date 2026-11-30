package ui

// billing_paypal.go: setting PayPal up as a billing system (Task 20529).
//
//	PUT    /api/billing/paypal    a hub administrator sets PayPal up: client credentials, webhook, invoices
//	DELETE /api/billing/paypal    a hub administrator turns it off
//
// The REST app's client ID and secret go into the hub's secret store, as one
// shared env secret, and the configuration names it — as Stripe's keys do.
// Neither is ever answered, logged or audited: the settings route shows the
// secret's name, and whether it is stored.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// billingPayPalRequest is the body of PUT /api/billing/paypal. A credential
// left out keeps the one stored; everything else is set as given.
type billingPayPalRequest struct {
	ClientID            string   `json:"client_id"`
	ClientSecret        string   `json:"client_secret"`
	Environment         string   `json:"environment"`
	WebhookID           string   `json:"webhook_id"`
	WebhookVerification string   `json:"webhook_verification"`
	PaymentTerm         string   `json:"payment_term"`
	InvoiceDelayHours   int      `json:"invoice_delay_hours"`
	InvoicePrefix       string   `json:"invoice_prefix"`
	InvoiceKinds        []string `json:"invoice_kinds"`
	SuspendAfterDays    int      `json:"suspend_after_days"`
	PlanID              string   `json:"plan_id"`
	BrandName           string   `json:"brand_name"`
	Note                string   `json:"note"`
	// Default makes PayPal the billing system a customer is linked to unless
	// its link names another; the first one set up is anyway.
	Default bool `json:"default"`
}

// validPayPalCredential checks a pasted client ID or secret's shape, without
// saying anything of the value.
func validPayPalCredential(field, v string) error {
	if len(v) < 10 || len(v) > 256 {
		return fmt.Errorf("%s is not a PayPal REST app credential: it is not 10 to 256 characters", field)
	}
	if strings.IndexFunc(v, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
	}) >= 0 {
		return fmt.Errorf("%s is not a PayPal REST app credential: it holds something other than letters, digits, "+
			"'-', '_' and '.'", field)
	}
	return nil
}

// handleBillingPayPalSave serves PUT /api/billing/paypal: PayPal's client
// credentials into the hub's secret store, the rest into the configuration.
func (s *Server) handleBillingPayPalSave(w http.ResponseWriter, r *http.Request) {
	if !s.billingAdmin(w, r) {
		return
	}
	var req billingPayPalRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: billingBodyLimit, Strict: true}) {
		return
	}
	clientID, clientSecret := strings.TrimSpace(req.ClientID), strings.TrimSpace(req.ClientSecret)
	for _, c := range []struct{ field, v string }{{"client_id", clientID}, {"client_secret", clientSecret}} {
		if c.v == "" {
			continue
		}
		if err := validPayPalCredential(c.field, c.v); err != nil {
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
	addBillingProvider(&b, config.BillingPayPal, req.Default)
	pc := b.PayPal
	pc.ClientID, pc.ClientSecret = "", ""
	pc.Environment = strings.ToLower(strings.TrimSpace(req.Environment))
	pc.WebhookID = strings.TrimSpace(req.WebhookID)
	pc.WebhookVerification = strings.ToLower(strings.TrimSpace(req.WebhookVerification))
	pc.PaymentTerm = strings.ToUpper(strings.TrimSpace(req.PaymentTerm))
	pc.InvoiceDelayHours, pc.SuspendAfterDays = req.InvoiceDelayHours, req.SuspendAfterDays
	pc.InvoicePrefix = strings.ToUpper(strings.TrimSpace(req.InvoicePrefix))
	pc.InvoiceKinds = nil
	for _, k := range req.InvoiceKinds {
		if k = strings.TrimSpace(k); k != "" {
			pc.InvoiceKinds = append(pc.InvoiceKinds, k)
		}
	}
	pc.PlanID, pc.BrandName, pc.Note = strings.TrimSpace(req.PlanID), strings.TrimSpace(req.BrandName), req.Note
	b.PayPal = pc

	if (clientID == "") != (clientSecret == "") && (strings.TrimSpace(prev.PayPal.ClientIDRef) == "" ||
		strings.TrimSpace(prev.PayPal.ClientSecretRef) == "") {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"client_id and client_secret are both required: the hub has no PayPal credentials stored yet"))
		return
	}
	if clientID == "" && clientSecret == "" && strings.TrimSpace(prev.PayPal.ClientSecretRef) == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"client_id and client_secret are required: the hub has no PayPal credentials stored yet"))
		return
	}
	var minted, retired string
	if clientID != "" || clientSecret != "" {
		minted, retired, err = s.storePayPalCredentials(r, prev.PayPal, clientID, clientSecret, pc.Environment)
		if err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
			return
		}
		b.PayPal.ClientIDRef, b.PayPal.ClientSecretRef = minted+"#"+payPalClientIDKey, minted+"#"+payPalSecretKey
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
	verification := b.PayPal.WebhookVerification
	if verification == "" {
		verification = "api"
	}
	s.emitAudit(&statedb.AuditEvent{Actor: s.auditActor(r), EventType: string(auditaction.ActionBillingConfigure),
		EntityType: "billing", EntityID: config.BillingPayPal, Payload: statedb.MarshalAuditPayload(map[string]any{
			"via": "api", "provider": config.BillingPayPal, "client_id_set": clientID != "",
			"client_secret_set": clientSecret != "", "webhook_id": b.PayPal.WebhookID,
			"environment":  map[bool]string{true: "sandbox", false: "live"}[b.PayPal.Sandbox()],
			"verification": verification, "plan": b.PayPal.PlanID, "pass_through": b.PassThroughOn(),
			"default": b.ProviderName() == config.BillingPayPal})})
	s.billing.mu.Lock()
	s.billing.forgetProviders()
	s.billing.mu.Unlock()
	s.nudgeBilling()
	jsonOK(w, s.billingSettingsOf(r, save.Config))
}

// storePayPalCredentials mints a shared env secret holding PayPal's client ID
// and secret — the ones given, and for one not given the one prev names — and
// returns its name, and the name of the secret it replaces when that was one
// Settings → Billing minted.
func (s *Server) storePayPalCredentials(r *http.Request, prev config.PayPalBillingConfig, clientID, clientSecret, environment string) (name, retired string, err error) {
	bs, err := s.openBrokers()
	if err != nil {
		return "", "", err
	}
	defer bs.close()
	if bs.secret == nil {
		return "", "", fmt.Errorf("the secret store is not available: %s %s", bs.status.Reason, bs.status.Remediation)
	}
	payload := map[string]string{}
	for _, c := range []struct {
		key, given, ref, what string
	}{{payPalClientIDKey, clientID, prev.ClientIDRef, "client ID"},
		{payPalSecretKey, clientSecret, prev.ClientSecretRef, "client secret"}} {
		if c.given != "" {
			payload[c.key] = c.given
			continue
		}
		ref := strings.TrimSpace(c.ref)
		if ref == "" {
			return "", "", fmt.Errorf("the hub has no PayPal %s stored yet: give it", c.what)
		}
		v, err := bs.secret.HubCredential(ref)
		if err != nil {
			return "", "", fmt.Errorf("the stored PayPal %s (%s) cannot be opened; give it again: %s", c.what, ref,
				redact.Scrub(err.Error()))
		}
		payload[c.key] = string(v)
		clear(v)
	}
	raw, err := json.Marshal(payload)
	clear(payload)
	if err != nil {
		return "", "", err
	}
	if environment == "" {
		environment = "live"
	}
	name = payPalSecretPrefix + strconv.FormatInt(time.Now().UTC().UnixNano(), 36)
	if _, err := bs.secret.Mint(context.WithoutCancel(r.Context()), secretbroker.MintRequest{Name: name,
		Kind: secretbroker.KindEnv, Payload: raw, Actor: s.auditActor(r),
		Metadata: map[string]string{"purpose": "billing", "provider": config.BillingPayPal, "mode": environment}}); err != nil {
		clear(raw)
		return "", "", fmt.Errorf("store PayPal's credentials: %w", err)
	}
	clear(raw)
	s.broadcastAuditAppend(string(secretbroker.ActionMint))
	s.broadcastSecretsUpdate("secret_created", name)
	if oldName, _ := config.SplitSecretRef(strings.TrimSpace(prev.ClientSecretRef)); strings.HasPrefix(oldName, payPalSecretPrefix) {
		retired = oldName
	}
	return name, retired, nil
}

// handleBillingPayPalClear serves DELETE /api/billing/paypal: billing through
// PayPal off, and the credentials Settings → Billing stored removed. The
// journal and the links stay, for PayPal set up again: a customer linked to
// it is billed by nothing meanwhile, which hub doctor names.
func (s *Server) handleBillingPayPalClear(w http.ResponseWriter, r *http.Request) {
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
	old, _ := config.SplitSecretRef(strings.TrimSpace(b.PayPal.ClientSecretRef))
	removeBillingProvider(&b, config.BillingPayPal)
	b.PayPal = config.PayPalBillingConfig{}
	save.Config.Billing = b
	if err := save.commit(func(overlay string) error { return config.SaveUIInstanceBilling(overlay, b) }); err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, "save the hub's configuration: "+err.Error()))
		return
	}
	s.dropMintedBillingSecret(r, old)
	s.emitAudit(&statedb.AuditEvent{Actor: s.auditActor(r), EventType: string(auditaction.ActionBillingClear),
		EntityType: "billing", EntityID: config.BillingPayPal, Payload: statedb.MarshalAuditPayload(map[string]any{
			"via": "api", "provider": config.BillingPayPal})})
	s.billing.mu.Lock()
	s.billing.forgetProviders()
	s.billing.mu.Unlock()
	jsonOK(w, s.billingSettingsOf(r, save.Config))
}

// errNoSuchProvider is the link route's refusal of a billing system cloop
// does not know.
var errNoSuchProvider = errors.New("provider is neither stripe nor paypal")
