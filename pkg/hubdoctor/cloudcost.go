package hubdoctor

// Cloud cost pass-through (Task 20526): whether the cloud's bill for
// customer-dedicated nodes reaches the usage ledger.
//
// With cloud_cost on, the cluster leader estimates the nodes' hours as they run
// and, once a day, replaces the estimates with the cloud's billed figures. The
// estimates keep coming whatever the cloud's billing does, so a sync that
// stopped working is easy to miss: the customers' figures go on looking
// plausible while none of them is what the cloud billed. A sync that has not
// succeeded for StaleAfter (48 hours, two of the default interval) fails the
// hub; one whose last attempt failed while the last success is recent warns.

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/cloudcost"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// cloudCostNow is the clock the check reads, for tests.
var cloudCostNow = time.Now

func checkCloudCost(dir string, cfg *config.Config, add addFn) {
	const title = "Cloud cost pass-through"
	for _, r := range cfg.LoadRepairs() {
		if r.SwitchedOff != "cloud_cost" {
			continue
		}
		add(Finding{
			Check: "cloudcost.config", Title: title, Severity: SeverityFail,
			Message: fmt.Sprintf("cloud_cost in %s was %s: no cloud cost is estimated or synced, so customers' "+
				"dedicated nodes are billed to nobody", r.File, r.Detail),
			Remediation: fmt.Sprintf("Correct the section in %s; it stays off until it loads", r.File),
			Details:     map[string]any{"file": r.File},
		})
		return
	}
	cc := cfg.CloudCost
	if !cc.Enabled() {
		add(Finding{Check: "cloudcost.config", Title: title, Severity: SeverityPass,
			Message: "off: no cloud bill is passed through, and the hub asks no cloud for prices or cost"})
		return
	}
	scope := cc.Azure.NormalizedScope()
	details := map[string]any{"provider": cc.ProviderName(), "scope": scope, "auth": cc.Azure.AuthMode()}
	if cc.Azure.AuthMode() == config.CloudCostAuthClientSecret {
		if problem := hubCredentialProblem(dir, []string{cc.Azure.ClientSecretRef}); problem != "" {
			add(Finding{
				Check: "cloudcost.credential", Title: title, Severity: SeverityFail,
				Message: fmt.Sprintf("the client secret cannot be presented: %s — every sync of %s fails to sign in",
					problem, scope),
				Remediation: "Store the application's client secret as a shared env secret (cloop secret mint <name> " +
					"--kind env) and name it in cloud_cost.azure.client_secret_ref",
				Details: details,
			})
		}
	}
	dbPath := state.DBPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		return // no database is checkStorage's finding
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		add(Finding{Check: "cloudcost.sync", Title: title, Severity: SeverityWarn,
			Message:     fmt.Sprintf("the record of the cloud cost syncs could not be read: %v", err),
			Remediation: "Check the storage findings above", Details: details})
		return
	}
	defer func() { _ = db.Close() }()
	now := cloudCostNow().UTC()
	st, ok, err := db.GetCloudCostSync(cc.ProviderName(), scope)
	switch {
	case err != nil:
		add(Finding{Check: "cloudcost.sync", Title: title, Severity: SeverityWarn,
			Message:     fmt.Sprintf("the record of the cloud cost syncs could not be read: %v", err),
			Remediation: "Check the storage findings above", Details: details})
		return
	case !ok:
		add(Finding{
			Check: "cloudcost.sync", Title: title, Severity: SeverityWarn,
			Message: fmt.Sprintf("on for %s, and no sync of the billed cost has run yet: the cluster leader starts the "+
				"first a minute after it starts", scope),
			Remediation: "Wait for the leader, or run `cloop cost cloud sync` in the hub's directory to see what it does",
			Details:     details,
		})
		return
	}
	age := cloudcost.SyncAge(st, now)
	details["last_success_at"], details["last_attempt_at"] = st.LastSuccessAt, st.LastAttemptAt
	details["age_seconds"] = int64(age.Seconds())
	lastError := strings.TrimSpace(st.LastError)
	if lastError != "" {
		details["last_error"] = lastError
	}
	unattributed := cloudCostMonthOverhead(db, cc.ProviderName(), now)
	if unattributed != "" {
		details["unattributed_this_month"] = unattributed
	}
	switch {
	case age > cloudcost.StaleAfter:
		since := "its last successful sync was " + humanDuration(age) + " ago"
		if st.LastSuccessAt.IsZero() {
			since = "no sync has succeeded since the first attempt " + humanDuration(age) + " ago"
		}
		msg := fmt.Sprintf("the billed cost of %s is stale: %s, past the %s a sync may lag, so the customers' "+
			"cloud cost is estimates the cloud's figures have not replaced", scope, since, humanDuration(cloudcost.StaleAfter))
		if lastError != "" {
			msg += "; the last attempt failed: " + lastError
		}
		add(Finding{Check: "cloudcost.sync", Title: title, Severity: SeverityFail, Message: msg,
			Remediation: "Run `cloop cost cloud sync` in the hub's directory to see the error; the identity needs " +
				"Cost Management Reader on the scope",
			Details: details})
	case lastError != "" && st.LastAttemptAt.After(st.LastSuccessAt):
		add(Finding{
			Check: "cloudcost.sync", Title: title, Severity: SeverityWarn,
			Message: fmt.Sprintf("the last sync of %s failed (%s); the last successful one was %s ago, and the "+
				"leader tries again within the hour", scope, lastError, humanDuration(age)),
			Remediation: "Run `cloop cost cloud sync` in the hub's directory to see the error",
			Details:     details,
		})
	default:
		msg := fmt.Sprintf("the billed cost of %s was synced %s ago, for %s to %s", scope, humanDuration(age),
			st.LastFrom.Format("2006-01-02"), st.LastTo.AddDate(0, 0, -1).Format("2006-01-02"))
		if unattributed != "" {
			msg += "; attributed to no customer this month: " + unattributed
		}
		add(Finding{Check: "cloudcost.sync", Title: title, Severity: SeverityPass, Message: msg, Details: details})
	}
}

// cloudCostMonthOverhead renders the provider's overhead this UTC month, ""
// when there is none.
func cloudCostMonthOverhead(db *statedb.DB, provider string, now time.Time) string {
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	totals, err := db.CloudPostedTotals(provider, metering.OverheadBucket, metering.KindCloudCostActual, month,
		month.AddDate(0, 1, 0))
	if err != nil || len(totals) == 0 {
		return ""
	}
	var parts []string
	for _, cur := range sortedKeys(totals) {
		parts = append(parts, cloudcost.FormatMoney(cur, totals[cur]))
	}
	return strings.Join(parts, ", ")
}

func sortedKeys(m map[string]float64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// humanDuration renders d for a sync's age: minutes, hours, then days.
func humanDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour:
		return fmt.Sprintf("%d minute(s)", int(d.Minutes()))
	case d <= 48*time.Hour:
		return fmt.Sprintf("%d hour(s)", int(d.Hours()))
	}
	return fmt.Sprintf("%.1f days", d.Hours()/24)
}
