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

func checkBilling(dir string, cfg *config.Config, add addFn) {
	const title = "Billing"
	for _, r := range cfg.LoadRepairs() {
		if r.SwitchedOff != "billing" {
			continue
		}
		add(Finding{
			Check: "billing.config", Title: title, Severity: SeverityFail,
			Message: fmt.Sprintf("billing.provider in %s was %s: no usage is reported and no billing system's "+
				"notification is taken", r.File, r.Detail),
			Remediation: fmt.Sprintf("Correct the section in %s, or set billing up again in Settings → Billing", r.File),
			Details:     map[string]any{"file": r.File},
		})
		return
	}
	b := cfg.Billing
	if !b.ProviderEnabled() {
		add(Finding{Check: "billing.config", Title: title, Severity: SeverityPass,
			Message: "off: the hub reports usage to no billing system"})
		return
	}
	provider := b.ProviderName()
	details := map[string]any{"provider": provider}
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
	dbPath := state.DBPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		return // no database is checkStorage's finding
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		add(Finding{Check: "billing.journal", Title: title, Severity: SeverityWarn,
			Message:     fmt.Sprintf("the billing journal could not be read: %v", err),
			Remediation: "Check the storage findings above", Details: details})
		return
	}
	defer func() { _ = db.Close() }()
	sum, err := db.SummarizeBillingSync(provider, "")
	if err != nil {
		add(Finding{Check: "billing.journal", Title: title, Severity: SeverityWarn,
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
			Check: "billing.journal", Title: title, Severity: SeverityFail,
			Message: fmt.Sprintf("%d reports were sent without an answer longer ago than %s keeps idempotency keys; "+
				"sending them again could bill them twice, so the hub stopped and a person must settle them",
				sum.Counts[statedb.BillingSyncUnconfirmed], provider),
			Remediation: "List them with GET /api/billing/journal?state=unconfirmed, look each up in the billing " +
				"system, and settle it: POST /api/billing/journal/resolve with delivered, resend or skip",
			Details: details,
		})
	case !sum.OldestPendingCreated.IsZero() && now.Sub(sum.OldestPendingCreated) > billingPendingWarn:
		add(Finding{
			Check: "billing.journal", Title: title, Severity: SeverityWarn,
			Message: fmt.Sprintf("a report has waited %s to be sent: the billing system refuses it or cannot be "+
				"reached, and the invoices it closes meanwhile will lack it", humanDuration(now.Sub(sum.OldestPendingCreated))),
			Remediation: "GET /api/billing/journal?state=pending names each one's last error",
			Details:     details,
		})
	default:
		add(Finding{Check: "billing.journal", Title: title, Severity: SeverityPass,
			Message: fmt.Sprintf("reporting to %s: %d reports sent, %d waiting", provider,
				sum.Counts[statedb.BillingSyncSent], sum.Counts[statedb.BillingSyncPending]),
			Details: details})
	}
}
