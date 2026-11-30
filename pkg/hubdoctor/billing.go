package hubdoctor

// Billing through a billing system (Task 20528): whether customers' usage
// reaches it, and whether its word on their accounts reaches the hub.
//
// With billing.provider set, the cluster leader reports usage and the cloud
// cost passed through from the billing journal, and the billing system's
// signed notifications move customers' billing status. What goes wrong is
// quiet: a secret key the hub cannot open fails every report, a webhook with
// no signing secret refuses every notification, and a report sent without an
// answer longer ago than the billing system keeps idempotency keys waits for a
// person while the invoices go out without it.

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// billingNow is the clock the check reads, for tests.
var billingNow = time.Now

// billingPendingWarn is how long a report may wait before the check warns:
// a pass runs every few minutes and retries back off to an hour, so a row
// pending this long has failed for hours.
const billingPendingWarn = 6 * time.Hour

// checkID names a check of provider: Stripe's keep the names they had before
// a hub could bill through PayPal too (billing.credential …), PayPal's say so
// (billing.paypal.credential …).
func checkID(provider, check string) string {
	if provider == config.BillingStripe {
		return "billing." + check
	}
	return "billing." + provider + "." + check
}

func checkBilling(dir string, cfg *config.Config, add addFn) {
	const title = "Billing"
	for _, r := range cfg.LoadRepairs() {
		if r.SwitchedOff == "billing" {
			add(Finding{
				Check: "billing.config", Title: title, Severity: SeverityFail,
				Message: fmt.Sprintf("billing.provider in %s was %s: no usage is reported and no billing system's "+
					"notification is taken", r.File, r.Detail),
				Remediation: fmt.Sprintf("Correct the section in %s, or set billing up again in Settings → Billing", r.File),
				Details:     map[string]any{"file": r.File},
			})
			return
		}
		if provider, ok := strings.CutPrefix(r.SwitchedOff, "billing."); ok {
			// One billing system's section refused: the others bill on, and
			// are checked below.
			add(Finding{
				Check: checkID(provider, "config"), Title: title, Severity: SeverityFail,
				Message: fmt.Sprintf("%s in %s was %s: its customers are billed by nothing", r.SwitchedOff, r.File,
					r.Detail),
				Remediation: fmt.Sprintf("Correct the section in %s, or set it up again in Settings → Billing", r.File),
				Details:     map[string]any{"file": r.File, "provider": provider},
			})
		}
	}
	b := cfg.Billing
	if !b.ProviderEnabled() {
		add(Finding{Check: "billing.config", Title: title, Severity: SeverityPass,
			Message: "off: the hub reports usage to no billing system"})
	}
	for _, provider := range b.ProviderNames() {
		switch provider {
		case config.BillingStripe:
			checkStripe(dir, b, add)
		case config.BillingPayPal:
			checkPayPal(dir, b, add)
		}
	}
	dbPath := state.DBPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		return // no database is checkStorage's finding
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		if b.ProviderEnabled() {
			add(Finding{Check: "billing.journal", Title: title, Severity: SeverityWarn,
				Message:     fmt.Sprintf("the billing journal could not be read: %v", err),
				Remediation: "Check the storage findings above"})
		}
		return
	}
	defer func() { _ = db.Close() }()
	for _, provider := range b.ProviderNames() {
		checkBillingJournal(db, provider, add)
	}
	checkStrandedAccounts(db, b, add)
}

// checkStripe checks Stripe's credentials.
func checkStripe(dir string, b config.BillingConfig, add addFn) {
	const title = "Billing"
	details := map[string]any{"provider": config.BillingStripe}
	if problem := hubCredentialProblem(dir, []string{b.Stripe.SecretKeyRef}); problem != "" {
		add(Finding{
			Check: "billing.credential", Title: title, Severity: SeverityFail,
			Message: fmt.Sprintf("Stripe's secret key cannot be presented: %s — every report and every reading of "+
				"an account fails", problem),
			Remediation: "Give the secret key again in Settings → Billing (PUT /api/billing/stripe)",
			Details:     details,
		})
	}
	switch hook := strings.TrimSpace(b.Stripe.WebhookSecretRef); {
	case hook == "":
		add(Finding{
			Check: "billing.webhook", Title: title, Severity: SeverityWarn,
			Message: "no webhook signing secret is stored: every notification Stripe sends is refused, so a customer " +
				"whose payment fails is not held, and one who pays is not released",
			Remediation: "Add the endpoint " + "/api/billing/stripe/webhook in Stripe's dashboard and give its signing " +
				"secret in Settings → Billing",
			Details: details,
		})
	default:
		if problem := hubCredentialProblem(dir, []string{hook}); problem != "" {
			add(Finding{
				Check: "billing.webhook", Title: title, Severity: SeverityFail,
				Message:     fmt.Sprintf("the webhook's signing secret cannot be presented: %s — every notification is refused", problem),
				Remediation: "Give the signing secret again in Settings → Billing",
				Details:     details,
			})
		}
	}
}

// checkPayPal checks PayPal's client credentials and webhook (Task 20529).
func checkPayPal(dir string, b config.BillingConfig, add addFn) {
	const title = "Billing"
	details := map[string]any{"provider": config.BillingPayPal}
	if problem := hubCredentialProblem(dir, []string{b.PayPal.ClientIDRef, b.PayPal.ClientSecretRef}); problem != "" {
		add(Finding{
			Check: checkID(config.BillingPayPal, "credential"), Title: title, Severity: SeverityFail,
			Message: fmt.Sprintf("PayPal's client credentials cannot be presented: %s — no invoice is made, and no "+
				"account's standing read", problem),
			Remediation: "Give the client ID and secret again in Settings → Billing (PUT /api/billing/paypal)",
			Details:     details,
		})
	}
	if strings.TrimSpace(b.PayPal.WebhookID) == "" {
		add(Finding{
			Check: checkID(config.BillingPayPal, "webhook"), Title: title, Severity: SeverityWarn,
			Message: "no PayPal webhook ID is set: every notification PayPal sends is refused, so an invoice paid " +
				"releases its customer only when the leader next reads the account, up to six hours later",
			Remediation: "Add a webhook for /api/billing/paypal/webhook in the REST app's settings at PayPal and give its " +
				"ID in Settings → Billing",
			Details: details,
		})
	}
}

// checkBillingJournal checks the journal of provider: what waits, and what
// waits for a person.
func checkBillingJournal(db *statedb.DB, provider string, add addFn) {
	const title = "Billing"
	check := checkID(provider, "journal")
	details := map[string]any{"provider": provider}
	sum, err := db.SummarizeBillingSync(provider, "")
	if err != nil {
		add(Finding{Check: check, Title: title, Severity: SeverityWarn,
			Message:     fmt.Sprintf("the billing journal could not be read: %v", err),
			Remediation: "Check the storage findings above", Details: details})
		return
	}
	for state, n := range sum.Counts {
		details[state] = n
	}
	now := billingNow().UTC()
	switch {
	case sum.Counts[statedb.BillingSyncUnconfirmed] > 0:
		add(Finding{
			Check: check, Title: title, Severity: SeverityFail,
			Message: fmt.Sprintf("%d reports were sent without an answer longer ago than %s keeps idempotency keys; "+
				"sending them again could bill them twice, so the hub stopped and a person must settle them",
				sum.Counts[statedb.BillingSyncUnconfirmed], provider),
			Remediation: "List them with GET /api/billing/journal?state=unconfirmed, look each up in the billing " +
				"system, and settle it: POST /api/billing/journal/resolve with delivered, resend or skip",
			Details: details,
		})
	case !sum.OldestPendingCreated.IsZero() && now.Sub(sum.OldestPendingCreated) > billingPendingWarn:
		add(Finding{
			Check: check, Title: title, Severity: SeverityWarn,
			Message: fmt.Sprintf("a report to %s has waited %s to be sent: the billing system refuses it or cannot "+
				"be reached, and the invoices it closes meanwhile will lack it", provider,
				humanDuration(now.Sub(sum.OldestPendingCreated))),
			Remediation: "GET /api/billing/journal?state=pending names each one's last error",
			Details:     details,
		})
	default:
		add(Finding{Check: check, Title: title, Severity: SeverityPass,
			Message: fmt.Sprintf("reporting to %s: %d reports sent, %d waiting", provider,
				sum.Counts[statedb.BillingSyncSent], sum.Counts[statedb.BillingSyncPending]),
			Details: details})
	}
}

// checkStrandedAccounts warns of customers linked to a billing system the
// hub no longer bills through: nothing is reported for them, and nothing
// their billing system says reaches the hub.
func checkStrandedAccounts(db *statedb.DB, b config.BillingConfig, add addFn) {
	accts, err := db.ListBillingAccounts("")
	if err != nil {
		return
	}
	stranded := map[string]int{}
	var providers []string
	for _, a := range accts {
		if b.HasProvider(a.Provider) {
			continue
		}
		if stranded[a.Provider] == 0 {
			providers = append(providers, a.Provider)
		}
		stranded[a.Provider]++
	}
	if len(providers) == 0 {
		return
	}
	var parts []string
	details := map[string]any{}
	for _, p := range providers {
		parts = append(parts, fmt.Sprintf("%d to %s", stranded[p], p))
		details[p] = stranded[p]
	}
	add(Finding{
		Check: "billing.accounts", Title: "Billing", Severity: SeverityWarn,
		Message: fmt.Sprintf("customers are linked to a billing system this hub does not bill through (%s): their "+
			"usage is billed nowhere, and their standing is not read", strings.Join(parts, ", ")),
		Remediation: "Set the billing system up again in Settings → Billing, or link each customer to one the hub " +
			"bills through (POST /api/customers/{id}/billing/account with a provider)",
		Details: details,
	})
}
