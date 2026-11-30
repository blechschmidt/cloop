package ui

// billing_host.go: a customer's billing account as `cloop customer billing`
// reaches it on the hub's host, with no hub in its process (Task 20530).
//
// Linking a customer to Stripe or PayPal and reading its invoices ask the
// billing system, with the hub's own credentials from its secret store: the
// same engine a hub's routes use, built from the hub's configuration (its
// overlay for port included). Like the rest of `cloop customer`, whoever runs
// these can already read the hub's database and its sealing key, so they
// check no role and stand for a hub administrator; the link records its audit
// row as any link does, via "cli".

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// HostBillingLink is what LinkCustomerBilling is asked to do.
type HostBillingLink struct {
	// WorkDir and Port name the hub: its directory, and the port whose
	// overlay applies (0 for none).
	WorkDir string
	Port    int
	// CustomerID is the customer's ID.
	CustomerID string
	// Provider is stripe or paypal; "" is the hub's default.
	Provider string
	// Ref links an account that exists at the billing system instead of
	// creating one.
	Ref string
	// ReportFrom is the first hour whose usage is reported; zero is now.
	ReportFrom time.Time
	// By is who asked, for the audit row.
	By string
}

// openHostBilling opens the hub's control plane and a server that reads the
// hub's configuration and secrets as the hub does.
func openHostBilling(workDir string, port int) (*Server, *statedb.DB, error) {
	db, err := statedb.Open(state.DBPath(workDir))
	if err != nil {
		return nil, nil, fmt.Errorf("open the hub's database: %w", err)
	}
	return &Server{WorkDir: workDir, Port: port}, db, nil
}

// LinkCustomerBilling links a customer to an account at a billing system: a
// new one there, or the one Ref names.
func LinkCustomerBilling(ctx context.Context, q HostBillingLink) (statedb.BillingAccount, error) {
	s, db, err := openHostBilling(q.WorkDir, q.Port)
	if err != nil {
		return statedb.BillingAccount{}, err
	}
	defer db.Close()
	provider := strings.ToLower(strings.TrimSpace(q.Provider))
	e, cfg, err := s.billingEngineFor(db, provider)
	if err != nil {
		return statedb.BillingAccount{}, err
	}
	ref := strings.TrimSpace(q.Ref)
	if err := s.checkBillingLink(e, cfg, ref, q.ReportFrom); err != nil {
		return statedb.BillingAccount{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, billingPageTimeout)
	defer cancel()
	a, err := e.Link(ctx, billing.LinkRequest{CustomerID: q.CustomerID, ExistingRef: ref, ReportFrom: q.ReportFrom,
		By: q.By, Via: "cli", Leaving: s.billingLeaving(db)})
	if err != nil {
		return a, err
	}
	// Running hubs push the customer's figures and evaluate its budget again.
	if err := AnnounceBillingChange(db, "cli", q.CustomerID); err != nil {
		return a, fmt.Errorf("linked, but running hubs were not told: %w", err)
	}
	if err := AnnounceBudgetChange(db, "cli", q.CustomerID); err != nil {
		return a, fmt.Errorf("linked, but running hubs were not told: %w", err)
	}
	return a, nil
}

// CustomerInvoices lists a customer's invoices at the billing system it is
// billed through, newest first, at most limit (1-100) of them.
func CustomerInvoices(ctx context.Context, workDir string, port int, customerID string, limit int) ([]billing.Invoice, error) {
	if limit < 1 || limit > 100 {
		return nil, errors.New("the limit is between 1 and 100")
	}
	s, db, err := openHostBilling(workDir, port)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	e, _, err := s.billingEngineOf(db, customerID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, billingPageTimeout)
	defer cancel()
	invs, err := e.Invoices(ctx, customerID, limit)
	if invs == nil {
		invs = []billing.Invoice{}
	}
	return invs, err
}

// BillingErrorText words a billing system's refusal for a terminal, as the
// routes word it for a dashboard.
func BillingErrorText(err error) string {
	if err == nil {
		return ""
	}
	msg := redact.Scrub(err.Error())
	for _, prefix := range []string{"billing: ", "statedb: "} {
		msg = strings.ReplaceAll(msg, prefix, "")
	}
	if errors.Is(err, billing.ErrNotLinked) {
		msg += ": link it first (cloop customer billing connect)"
	}
	return msg
}
