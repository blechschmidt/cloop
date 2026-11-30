package hubdoctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func billingFindings(dir string, cfg *config.Config) map[string]Finding {
	out := map[string]Finding{}
	checkBilling(dir, cfg, func(f Finding) { out[f.Check] = f })
	return out
}

// billingDir is a hub directory whose billing journal holds rows planned at
// planned in the states given.
func billingDir(t *testing.T, planned time.Time, states ...string) string {
	t.Helper()
	dir := statedbtest.Dir(t)
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i, st := range states {
		key := "usage/stripe/c/model_cost_usd/" + string(rune('a'+i))
		if _, err := db.PlanBillingSync([]statedb.BillingSyncRow{{Key: key, Provider: "stripe", CustomerID: "c",
			Kind: statedb.BillingSyncUsage, IdempotencyKey: "k" + key, CreatedAt: planned,
			PeriodStart: planned.Truncate(time.Hour)}}); err != nil {
			t.Fatal(err)
		}
		if st == statedb.BillingSyncPending {
			continue
		}
		if _, err := db.SettleBillingSync(key, st, "", "test", "test", planned, nil); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestBillingDoctor: off passes; a section refused at load fails; a report
// held for a person fails; a report waiting for hours warns; a webhook with no
// signing secret warns.
func TestBillingDoctor(t *testing.T) {
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	prev := billingNow
	billingNow = func() time.Time { return now }
	t.Cleanup(func() { billingNow = prev })

	if f := billingFindings(statedbtest.Dir(t), &config.Config{})["billing.config"]; f.Severity != SeverityPass {
		t.Fatalf("off: %+v", f)
	}
	on := &config.Config{Billing: config.BillingConfig{Provider: "stripe", Stripe: config.StripeBillingConfig{
		SecretKeyRef: "billing-stripe-x#STRIPE_SECRET_KEY"}}}

	got := billingFindings(billingDir(t, now.Add(-time.Hour), statedb.BillingSyncSent, statedb.BillingSyncPending), on)
	if f := got["billing.journal"]; f.Severity != SeverityPass || !strings.Contains(f.Message, "1 reports sent, 1 waiting") {
		t.Fatalf("healthy journal: %+v", f)
	}
	if f := got["billing.webhook"]; f.Severity != SeverityWarn {
		t.Fatalf("no signing secret: %+v", f)
	}
	if f := got["billing.credential"]; f.Severity != SeverityFail {
		t.Fatalf("a secret key the store does not hold: %+v", f)
	}
	got = billingFindings(billingDir(t, now.Add(-7*time.Hour), statedb.BillingSyncPending), on)
	if f := got["billing.journal"]; f.Severity != SeverityWarn || !strings.Contains(f.Message, "waited") {
		t.Fatalf("a report waiting for hours: %+v", f)
	}
	got = billingFindings(billingDir(t, now.Add(-time.Hour), statedb.BillingSyncUnconfirmed), on)
	if f := got["billing.journal"]; f.Severity != SeverityFail || !strings.Contains(f.Message, "1 reports") {
		t.Fatalf("an unconfirmed report: %+v", f)
	}

	// A section refused at load is reported as such, without the credential
	// that got it refused.
	dir := statedbtest.Dir(t)
	body := "billing:\n  provider: stripe\n  stripe:\n    secret_key_ref: x#K\n    webhook_secret: whsec_" +
		strings.Repeat("a", 24) + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if f := billingFindings(dir, loaded)["billing.config"]; f.Severity != SeverityFail || strings.Contains(f.Message, "whsec_") {
		t.Fatalf("refused at load: %+v", f)
	}
}

// TestBillingDoctorChecksEveryProvider (Task 20529): PayPal's credentials and
// webhook ID are checked beside Stripe's, each journal on its own, and
// customers linked to a billing system the hub no longer bills through are
// named.
func TestBillingDoctorChecksEveryProvider(t *testing.T) {
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	prev := billingNow
	billingNow = func() time.Time { return now }
	t.Cleanup(func() { billingNow = prev })

	both := &config.Config{Billing: config.BillingConfig{Provider: "stripe", Providers: []string{"stripe", "paypal"},
		Stripe: config.StripeBillingConfig{SecretKeyRef: "billing-stripe-x#STRIPE_SECRET_KEY"},
		PayPal: config.PayPalBillingConfig{ClientIDRef: "billing-paypal-x#PAYPAL_CLIENT_ID",
			ClientSecretRef: "billing-paypal-x#PAYPAL_CLIENT_SECRET"}}}
	dir := billingDir(t, now.Add(-time.Hour), statedb.BillingSyncSent)
	got := billingFindings(dir, both)
	for check, want := range map[string]Severity{"billing.credential": SeverityFail, "billing.journal": SeverityPass,
		"billing.paypal.credential": SeverityFail, "billing.paypal.webhook": SeverityWarn,
		"billing.paypal.journal": SeverityPass} {
		if f := got[check]; f.Severity != want {
			t.Errorf("%s: %+v, want %s", check, f, want)
		}
	}
	if _, ok := got["billing.accounts"]; ok {
		t.Fatalf("no customer is stranded: %+v", got["billing.accounts"])
	}

	// acme linked to Stripe, and Stripe turned off: acme is billed nowhere.
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateCustomer(statedb.CustomerRow{ID: "c-acme", Slug: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RequestBillingLink(statedb.BillingLinkRequest{CustomerID: "c-acme", Provider: "stripe", At: now},
		func(a statedb.BillingAccount) statedb.BillingSyncRow {
			return statedb.BillingSyncRow{Key: "customer/stripe/c-acme/1", Provider: "stripe", CustomerID: "c-acme",
				Kind: statedb.BillingSyncCustomer, Revision: a.LinkGen, IdempotencyKey: "k"}
		}, nil); err != nil {
		t.Fatal(err)
	}
	db.Close()
	paypalOnly := &config.Config{Billing: config.BillingConfig{Providers: []string{"paypal"}, PayPal: both.Billing.PayPal}}
	got = billingFindings(dir, paypalOnly)
	if f := got["billing.accounts"]; f.Severity != SeverityWarn || !strings.Contains(f.Message, "1 to stripe") {
		t.Fatalf("stranded: %+v", f)
	}
	if _, ok := got["billing.credential"]; ok {
		t.Fatal("Stripe's credentials were checked on a hub that does not bill through it")
	}
}

// TestBillingDoctorNamesABillingSystemSwitchedOffAlone: one provider's
// section refused at load fails its own finding, and the others are checked.
func TestBillingDoctorNamesABillingSystemSwitchedOffAlone(t *testing.T) {
	dir := statedbtest.Dir(t)
	body := "billing:\n  currency: huf\n  usd_rate: 350\n  providers: [stripe, paypal]\n  stripe:\n    secret_key_ref: s#K\n" +
		"  paypal:\n    client_id_ref: p#ID\n    client_secret_ref: p#S\n"
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := billingFindings(dir, loaded)
	if f := got["billing.paypal.config"]; f.Severity != SeverityFail || !strings.Contains(f.Message, "billed by nothing") {
		t.Fatalf("paypal switched off: %+v", f)
	}
	if f, ok := got["billing.credential"]; !ok || f.Severity != SeverityFail {
		t.Fatalf("Stripe was not checked: %+v", got)
	}
}
