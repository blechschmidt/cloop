package customerbudget

// read.go: gathering a customer's budget, standing and usage from the control
// plane, and the conversions between the stored rows and this package's
// types.

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Rates says what the hub knows of currencies: its billing currency and how
// many units of it a US dollar buys (pkg/config's BillingConfig).
type Rates struct {
	Currency string
	USDRate  float64
}

// RateInto returns how many units of currency one US dollar buys, as far as
// the hub knows: 1 for USD, the hub's rate for its billing currency, 0 for any
// other.
func (r Rates) RateInto(currency string) float64 {
	switch {
	case currency == "usd":
		return 1
	case currency == r.HubCurrency() && r.USDRate > 0:
		return r.USDRate
	}
	return 0
}

// HubCurrency returns the hub's billing currency, "usd" when none is set.
func (r Rates) HubCurrency() string {
	if c := strings.ToLower(strings.TrimSpace(r.Currency)); c != "" {
		return c
	}
	return "usd"
}

// BudgetFromRow converts a stored budget.
func BudgetFromRow(r statedb.CustomerBudgetRow) Budget {
	b := Budget{CustomerID: r.CustomerID, Currency: r.Currency, Mode: Mode(r.Mode), Caps: Caps{}, InternalCaps: Caps{},
		Thresholds: append([]int{}, r.Thresholds...), CreatedAt: r.CreatedAt, CreatedBy: r.CreatedBy,
		UpdatedAt: r.UpdatedAt, UpdatedBy: r.UpdatedBy, InternalUpdatedAt: r.InternalUpdatedAt,
		InternalUpdatedBy: r.InternalUpdatedBy}
	for k, v := range r.Caps {
		b.Caps[Scope(k)] = v
	}
	for k, v := range r.InternalCaps {
		b.InternalCaps[Scope(k)] = v
	}
	if b.Mode == "" {
		b.Mode = ModeHardStop
	}
	return b
}

// RowFromBudget converts a budget for storing.
func RowFromBudget(b Budget) statedb.CustomerBudgetRow {
	r := statedb.CustomerBudgetRow{CustomerID: b.CustomerID, Currency: b.Currency, Mode: string(b.Mode),
		Caps: map[string]float64{}, InternalCaps: map[string]float64{}, Thresholds: append([]int{}, b.Thresholds...),
		UpdatedBy: b.UpdatedBy, UpdatedAt: b.UpdatedAt}
	for k, v := range b.Caps {
		r.Caps[string(k)] = v
	}
	for k, v := range b.InternalCaps {
		r.InternalCaps[string(k)] = v
	}
	return r
}

// GrantFromRow converts a stored credit grant.
func GrantFromRow(r statedb.CustomerCreditGrantRow) CreditGrant {
	return CreditGrant{ID: r.ID, Amount: r.Amount, Currency: r.Currency, Note: r.Note, GrantedAt: r.GrantedAt,
		GrantedBy: r.GrantedBy}
}

// BillingFromRow converts a stored billing status.
func BillingFromRow(r statedb.CustomerBillingRow) Billing {
	return Billing{Status: r.Status, Reason: r.Reason, Source: r.Source, ChangedAt: r.ChangedAt, ChangedBy: r.ChangedBy}
}

// Read evaluates customerID's budget from the control plane at now. label
// names the customer in messages; empty reads the customer's slug.
//
// A customer with no budget, no credit and an active billing account reads
// nothing from the usage ledger and is never held.
func Read(db *statedb.DB, customerID, label string, rates Rates, now time.Time) (Status, error) {
	if db == nil {
		return Status{}, errors.New("customerbudget: no control plane to read")
	}
	customerID = strings.TrimSpace(customerID)
	if customerID == "" {
		return Status{}, errors.New("customerbudget: no customer")
	}
	now = now.UTC()
	if strings.TrimSpace(label) == "" {
		if c, err := db.GetCustomer(customerID); err == nil {
			label = c.Slug
		} else if !errors.Is(err, statedb.ErrCustomerNotFound) {
			return Status{}, fmt.Errorf("customerbudget: read customer %s: %w", customerID, err)
		}
	}
	in := Input{CustomerID: customerID, Label: label, Now: now, HubCurrency: rates.HubCurrency(),
		HubRate: rates.RateInto(rates.HubCurrency()), USDRate: rates.RateInto(rates.HubCurrency())}
	row, found, err := db.GetCustomerBudget(customerID)
	if err != nil {
		return Status{}, fmt.Errorf("customerbudget: %w", err)
	}
	if found {
		b := BudgetFromRow(row)
		in.Budget = &b
		in.USDRate = rates.RateInto(b.Currency)
	}
	billing, _, err := db.GetCustomerBilling(customerID)
	if err != nil {
		return Status{}, fmt.Errorf("customerbudget: %w", err)
	}
	in.Billing = BillingFromRow(billing)
	grants, err := db.ListCustomerCreditGrants(customerID)
	if err != nil {
		return Status{}, fmt.Errorf("customerbudget: %w", err)
	}
	for _, g := range grants {
		in.Credit = append(in.Credit, GrantFromRow(g))
	}
	if in.Budget == nil && len(in.Credit) == 0 {
		// Nothing to measure spend against: the period's usage is read only
		// for a customer with a budget, so a hub whose customers have none
		// opens no part of the ledger to answer a dispatch.
		return Evaluate(in), nil
	}
	period := PeriodAt(now)
	if in.PeriodUsage, err = usageBetween(db, customerID, period.Start, now); err != nil {
		return Status{}, err
	}
	if len(in.Credit) > 0 {
		if in.CreditUsage, err = usageBetween(db, customerID, in.Credit[0].GrantedAt, now); err != nil {
			return Status{}, err
		}
	}
	return Evaluate(in), nil
}

// usageBetween reads a customer's usage over [from, to) by kind and unit.
// The ledger is read in whole hours, from's hour included: a credit granted at
// 10:40 is drawn down by the spend of 10:00 on, which favours the provider by
// less than an hour.
func usageBetween(db *statedb.DB, customerID string, from, to time.Time) ([]metering.KindUsage, error) {
	if !to.After(from) {
		return nil, nil
	}
	rep, err := metering.BuildReport(db, metering.Query{CustomerID: customerID, From: from, To: to}, to)
	if errors.Is(err, metering.ErrEmptyPeriod) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("customerbudget: read the usage of customer %s: %w", customerID, err)
	}
	for _, c := range rep.Customers {
		if c.CustomerID == customerID {
			return c.Usage, nil
		}
	}
	return nil, nil
}

// Customers returns the IDs of every customer something here applies to: a
// budget, a billing status that is not active, a hold on record, or runs a
// hold stopped that wait to be resumed. What the cluster leader evaluates on
// each pass.
func Customers(db *statedb.DB) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		if id = strings.TrimSpace(id); id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	budgets, err := db.ListCustomerBudgets()
	if err != nil {
		return nil, err
	}
	for _, b := range budgets {
		add(b.CustomerID)
	}
	billing, err := db.ListCustomerBilling()
	if err != nil {
		return nil, err
	}
	for _, b := range billing {
		if b.Status != statedb.CustomerBillingActive {
			add(b.CustomerID)
		}
	}
	holds, err := db.ListCustomerBudgetHolds()
	if err != nil {
		return nil, err
	}
	for _, h := range holds {
		add(h.CustomerID)
	}
	stopped, err := db.ListCustomerBudgetStopped("")
	if err != nil {
		return nil, err
	}
	for _, s := range stopped {
		add(s.CustomerID)
	}
	return out, nil
}

// HoldRow is the hold row a status records, nil for none.
func HoldRow(st Status, by string) *statedb.CustomerBudgetHoldRow {
	h := st.Hold
	if h == nil {
		return nil
	}
	reasons := make([]string, len(h.Reasons))
	for i, r := range h.Reasons {
		reasons[i] = string(r)
	}
	return &statedb.CustomerBudgetHoldRow{CustomerID: st.CustomerID, Code: string(h.Code), Reasons: reasons,
		Detail: h.Detail, Period: h.Period, ResumesAt: h.ResumesAt, Since: st.EvaluatedAt, UpdatedAt: st.EvaluatedAt,
		UpdatedBy: by}
}
