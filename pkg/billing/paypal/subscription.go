package paypal

// subscription.go: the optional base plan — a subscription a customer takes
// out on PayPal's page — and its part in the account's standing.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/blechschmidt/cloop/pkg/billing"
)

type subscriptionObject struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	PlanID      string `json:"plan_id"`
	CustomID    string `json:"custom_id"`
	BillingInfo *struct {
		OutstandingBalance  *money `json:"outstanding_balance"`
		FailedPaymentsCount int    `json:"failed_payments_count"`
	} `json:"billing_info"`
	Links []struct {
		Href   string `json:"href"`
		Rel    string `json:"rel"`
		Method string `json:"method"`
	} `json:"links"`
}

// subscriptionStatus reads a PayPal subscription into billing's model. A
// subscription PayPal suspended — it stopped trying to collect, or someone
// paused it — is unpaid; one awaiting the customer's approval says nothing
// yet.
func subscriptionStatus(s subscriptionObject) (billing.Status, string) {
	switch s.Status {
	case "ACTIVE":
		if bi := s.BillingInfo; bi != nil && bi.FailedPaymentsCount > 0 && bi.OutstandingBalance != nil {
			if owed, ok := minorOf(*bi.OutstandingBalance); ok && owed > 0 {
				return billing.StatusPastDue, fmt.Sprintf("subscription %s is ACTIVE with %d failed payments, %s "+
					"outstanding", s.ID, bi.FailedPaymentsCount, billing.FormatMinor(owed, bi.OutstandingBalance.CurrencyCode))
			}
		}
		return billing.StatusActive, "subscription " + s.ID + " is ACTIVE"
	case "SUSPENDED":
		return billing.StatusUnpaid, "subscription " + s.ID + " is SUSPENDED"
	case "CANCELLED", "EXPIRED":
		return billing.StatusCanceled, "subscription " + s.ID + " is " + s.Status
	case "APPROVAL_PENDING", "APPROVED":
		return "", "subscription " + s.ID + " awaits the customer's approval"
	}
	return "", ""
}

// subscriptionStanding reads the subscriptions the account is known by — the
// one its standing was read from, and one a notification just named — and
// returns the best standing among those that are the customer's.
func (p *Provider) subscriptionStanding(ctx context.Context, ref string, ids ...string) (billing.AccountState, error) {
	var best billing.AccountState
	found := false
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] || !subscriptionIDOK(id) {
			continue
		}
		seen[id] = true
		var s subscriptionObject
		err := p.call(ctx, request{op: "read subscription", method: http.MethodGet,
			path: "/v1/billing/subscriptions/" + url.PathEscape(id)}, &s)
		if be, ok := billing.AsError(err); ok && be.StatusCode == http.StatusNotFound {
			continue // gone, or never this account's: forgotten
		}
		if err != nil {
			return billing.AccountState{}, err
		}
		if s.CustomID != ref {
			continue // another customer's: a notification cannot make it this one's
		}
		st, detail := subscriptionStatus(s)
		if !found || (st != "" && (best.Status == "" || billing.Better(best.Status, st) == st && st != best.Status)) {
			best = billing.AccountState{Status: st, Detail: detail, SubscriptionID: s.ID}
			found = true
		}
	}
	return best, nil
}

// subscriptionIDOK reports whether s may be a PayPal subscription ID: I- and
// capitals and digits.
func subscriptionIDOK(s string) bool {
	if len(s) < 3 || len(s) > 50 || !strings.HasPrefix(s, "I-") {
		return false
	}
	for _, r := range s[2:] {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// pageRequestID is the PayPal-Request-Id of a page opened for a person: a page
// opened twice is two pages.
func pageRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// approveURL is the page a subscription is approved on, from its links.
func approveURL(s subscriptionObject) string {
	for _, l := range s.Links {
		if l.Rel != "approve" {
			continue
		}
		if u, err := url.Parse(l.Href); err == nil && u.Scheme == "https" && u.Host != "" {
			return l.Href
		}
	}
	return ""
}

// Checkout opens PayPal's page where the customer approves a subscription to
// the base plan. The subscription is the customer's by its custom_id, the
// customer's reference. A customer whose known subscription is live is
// subscribed already; one whose subscription awaits approval is sent to that
// one's page rather than given a second.
func (p *Provider) Checkout(ctx context.Context, spec billing.CheckoutSpec) (billing.HostedSession, error) {
	if p.planID == "" {
		return billing.HostedSession{}, fmt.Errorf("%w: billing.paypal.plan_id names no base plan to subscribe to",
			billing.ErrNoHostedPages)
	}
	if id := strings.TrimSpace(spec.SubscriptionID); id != "" && subscriptionIDOK(id) {
		var s subscriptionObject
		err := p.call(ctx, request{op: "read subscription", method: http.MethodGet,
			path: "/v1/billing/subscriptions/" + url.PathEscape(id)}, &s)
		be, _ := billing.AsError(err)
		switch {
		case err != nil && (be == nil || be.StatusCode != http.StatusNotFound):
			return billing.HostedSession{}, err
		case err == nil && s.CustomID == spec.CustomerRef:
			switch s.Status {
			case "ACTIVE", "SUSPENDED":
				return billing.HostedSession{}, billing.ErrAlreadySubscribed
			case "APPROVAL_PENDING":
				if u := approveURL(s); u != "" {
					return billing.HostedSession{ID: s.ID, URL: u, SubscriptionID: s.ID}, nil
				}
			}
		}
	}
	appCtx := map[string]any{"user_action": "SUBSCRIBE_NOW", "shipping_preference": "NO_SHIPPING",
		"return_url": spec.SuccessURL, "cancel_url": spec.CancelURL}
	if p.brand != "" {
		appCtx["brand_name"] = truncate(p.brand, 127)
	}
	body := map[string]any{"plan_id": p.planID, "custom_id": spec.CustomerRef, "application_context": appCtx}
	var s subscriptionObject
	if err := p.call(ctx, request{op: "open checkout", method: http.MethodPost, path: "/v1/billing/subscriptions",
		body: body, requestID: pageRequestID(), prefer: true}, &s); err != nil {
		return billing.HostedSession{}, err
	}
	approve := approveURL(s)
	if s.ID == "" || approve == "" {
		return billing.HostedSession{}, &billing.Error{Provider: Name, Op: "open checkout",
			Message: "PayPal's answer names no subscription to approve"}
	}
	return billing.HostedSession{ID: s.ID, URL: approve, SubscriptionID: s.ID}, nil
}

// Portal is refused: PayPal hosts no customer portal. A customer pays each
// invoice from PayPal's page for it (ListInvoices), and manages a
// subscription in its own PayPal account.
func (p *Provider) Portal(context.Context, billing.PortalSpec) (billing.HostedSession, error) {
	return billing.HostedSession{}, fmt.Errorf("%w: PayPal hosts no customer portal; each invoice is paid from PayPal's "+
		"page for it, and a subscription is managed in the payer's PayPal account", billing.ErrNoHostedPages)
}
