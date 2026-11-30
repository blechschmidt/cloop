package quota

// customer.go: the customer half of admission (Task 20527).
//
// Everything above is keyed by identity: how many projects, runs, sessions and
// how much spend one person may have. A hub a provider runs for several
// customers has a second question to answer before a run starts: may this
// customer's work run at all? Its provider and its own administrators set it
// monthly budgets (pkg/customerbudget), it may have bought credit in advance,
// and its billing account may be in arrears. This file is the rule that turns
// that standing into a yes or a typed refusal — the one every dispatch path,
// every task boundary of a running run and the executor-pool feed ask — so
// that they cannot disagree about whether a customer is held.

import (
	"fmt"
	"strings"
	"time"
)

// Billing statuses a customer's billing account can be in, as the billing
// system (or a hub administrator) records them.
const (
	// BillingActive is an account in good standing: nothing is held for it.
	BillingActive = "active"
	// BillingPastDue is an account with an invoice overdue. New runs are
	// held until it is settled.
	BillingPastDue = "past_due"
	// BillingSuspended is an account the provider stopped. New runs are held
	// until it is reactivated.
	BillingSuspended = "suspended"
)

// BillingStatuses lists every billing status, in the order they are worse.
func BillingStatuses() []string { return []string{BillingActive, BillingPastDue, BillingSuspended} }

// ValidBillingStatus reports whether s is one of BillingStatuses.
func ValidBillingStatus(s string) bool {
	for _, known := range BillingStatuses() {
		if s == known {
			return true
		}
	}
	return false
}

// CustomerHoldCode names why a customer's runs are held. The string values
// are part of the API: never rename one.
type CustomerHoldCode string

const (
	// HoldBillingSuspended: the customer's billing account is suspended.
	HoldBillingSuspended CustomerHoldCode = "billing_suspended"
	// HoldBillingPastDue: the customer's billing account is past due.
	HoldBillingPastDue CustomerHoldCode = "billing_past_due"
	// HoldCreditExhausted: the customer's prepaid credit is used up.
	HoldCreditExhausted CustomerHoldCode = "credit_exhausted"
	// HoldBudgetCap: a monthly cap that stops runs was reached — the
	// provider's, in hard-stop mode, or one the customer's administrators
	// set for themselves. The one hold that lifts on its own: at the start of
	// the next budget period.
	HoldBudgetCap CustomerHoldCode = "budget_cap"
)

// CustomerHoldCodes lists every hold code, the most severe first.
func CustomerHoldCodes() []CustomerHoldCode {
	return []CustomerHoldCode{HoldBillingSuspended, HoldBillingPastDue, HoldCreditExhausted, HoldBudgetCap}
}

// CustomerHold is the typed refusal of a run because of its customer's
// standing. It carries what the HTTP answer, the project's pause and the audit
// row each need.
type CustomerHold struct {
	// CustomerID is the customer's ID; Customer its slug, for messages.
	CustomerID string `json:"customer_id"`
	Customer   string `json:"customer"`
	// Code is the most severe reason the customer is held; Reasons every
	// reason that holds it now, the most severe first, so that a customer
	// both past due and over its cap is not resumed when only one of them
	// clears.
	Code    CustomerHoldCode   `json:"code"`
	Reasons []CustomerHoldCode `json:"reasons"`
	// Detail is one operator-facing sentence naming the causes.
	Detail string `json:"detail"`
	// Period is the budget period the hold was decided in, "2006-01".
	Period string `json:"period"`
	// ResumesAt is when the hold lifts by itself: the start of the next
	// budget period, for a hold made of reached caps alone. Zero for a hold
	// a person or the billing system has to lift — credit bought, an invoice
	// paid, an account reactivated.
	ResumesAt time.Time `json:"resumes_at,omitzero"`
}

func (h *CustomerHold) Error() string {
	if h == nil {
		return ""
	}
	return h.Detail
}

// LiftsAtPeriodEnd reports whether the hold lifts on its own when the budget
// period rolls over.
func (h *CustomerHold) LiftsAtPeriodEnd() bool { return h != nil && !h.ResumesAt.IsZero() }

// CustomerStanding is what admission reads of a customer: its billing status,
// the caps that stop runs it has reached, and its prepaid credit.
type CustomerStanding struct {
	// BillingStatus is one of BillingStatuses; empty is BillingActive.
	BillingStatus string
	// CapsReached names each reached cap that stops runs, in words and
	// without its amounts: "its monthly model budget". The detail goes
	// wherever a held project's pause goes — to everybody who may read the
	// project — while the figures are for those who may read the budget.
	CapsReached []string
	// CreditExhausted says the customer's prepaid credit is used up.
	CreditExhausted bool
	// Unevaluable says why the customer's caps or credit, which would stop
	// its runs, cannot be read now — the hub has no rate into the currency
	// they are in, say. Admission fails closed on it: a hold whose reason
	// is a cap nobody can check, lifted when the cause is fixed and never by
	// the calendar.
	Unevaluable string
	// Period is the budget period ("2006-01") and PeriodEnd its end, which
	// is when a hold of reached caps lifts.
	Period    string
	PeriodEnd time.Time
}

// DecideCustomerHold is admission's rule for a customer: held while its
// billing account is suspended or past due, while its prepaid credit is used
// up, or while it has reached a monthly cap that stops runs; otherwise nil.
// label names the customer in the detail.
//
// A suspended or past-due account and exhausted credit are lifted by a person
// or the billing system, never by the calendar, so a hold with any of them
// among its reasons has no ResumesAt even when a reached cap is among them too:
// resuming at the new month would only meet the same refusal.
func DecideCustomerHold(customerID, label string, st CustomerStanding) *CustomerHold {
	var reasons []CustomerHoldCode
	var parts []string
	switch strings.TrimSpace(st.BillingStatus) {
	case BillingSuspended:
		reasons = append(reasons, HoldBillingSuspended)
		parts = append(parts, "its billing account is suspended")
	case BillingPastDue:
		reasons = append(reasons, HoldBillingPastDue)
		parts = append(parts, "its billing account is past due")
	}
	if st.CreditExhausted {
		reasons = append(reasons, HoldCreditExhausted)
		parts = append(parts, "its prepaid credit is used up")
	}
	if len(st.CapsReached) > 0 || strings.TrimSpace(st.Unevaluable) != "" {
		reasons = append(reasons, HoldBudgetCap)
		if len(st.CapsReached) > 0 {
			parts = append(parts, "it reached "+strings.Join(st.CapsReached, " and "))
		}
		if u := strings.TrimSpace(st.Unevaluable); u != "" {
			parts = append(parts, "its budget cannot be checked ("+u+")")
		}
	}
	if len(reasons) == 0 {
		return nil
	}
	if label = strings.TrimSpace(label); label == "" {
		label = customerID
	}
	h := &CustomerHold{CustomerID: customerID, Customer: label, Code: reasons[0], Reasons: reasons, Period: st.Period}
	detail := label + "'s runs are held: " + joinParts(parts)
	if len(reasons) == 1 && reasons[0] == HoldBudgetCap && strings.TrimSpace(st.Unevaluable) == "" &&
		!st.PeriodEnd.IsZero() {
		h.ResumesAt = st.PeriodEnd.UTC()
		detail += fmt.Sprintf("; the hold lifts when the budget period ends, %s", h.ResumesAt.Format("2006-01-02 15:04 UTC"))
	} else {
		detail += "; " + liftedBy(reasons)
	}
	h.Detail = detail
	return h
}

// joinParts joins clauses as prose: "a", "a and b", "a, b and c".
func joinParts(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// liftedBy says who lifts a hold that the calendar does not.
func liftedBy(reasons []CustomerHoldCode) string {
	var what []string
	for _, r := range reasons {
		switch r {
		case HoldBillingSuspended:
			what = append(what, "the billing account is reactivated")
		case HoldBillingPastDue:
			what = append(what, "the overdue invoice is settled")
		case HoldCreditExhausted:
			what = append(what, "credit is added")
		case HoldBudgetCap:
			what = append(what, "the budget can be checked and no cap that stops runs is reached")
		}
	}
	return "the hold lifts once " + joinParts(what)
}
