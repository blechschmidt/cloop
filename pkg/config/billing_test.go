package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBillingCurrency (Task 20527): USD by default, another ISO currency only
// with a rate from USD; a broken section falls back to USD at load.
func TestBillingCurrency(t *testing.T) {
	if b := (BillingConfig{}); b.CurrencyCode() != "usd" || b.RateFromUSD() != 1 || ValidateBilling(b) != nil {
		t.Fatalf("default: %q %v %v", b.CurrencyCode(), b.RateFromUSD(), ValidateBilling(b))
	}
	eur := BillingConfig{Currency: "EUR", USDRate: 0.92}
	if eur.CurrencyCode() != "eur" || eur.RateFromUSD() != 0.92 || ValidateBilling(eur) != nil {
		t.Fatalf("eur: %q %v %v", eur.CurrencyCode(), eur.RateFromUSD(), ValidateBilling(eur))
	}
	for _, bad := range []BillingConfig{{Currency: "euro", USDRate: 1}, {Currency: "eur"}, {USDRate: -1},
		{Currency: "gbp", USDRate: 2e6}} {
		if ValidateBilling(bad) == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte("billing:\n  currency: chf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Billing.CurrencyCode() != "usd" {
		t.Fatalf("a currency with no rate was kept: %+v", cfg.Billing)
	}
}

// TestAWebhookOfCustomers: customers makes a webhook a channel of those
// customers', by slug or ID; a malformed or repeated entry is refused.
func TestAWebhookOfCustomers(t *testing.T) {
	w := NotificationWebhook{Name: "acme", Type: NotifyJSON, URL: "https://hooks.example.com/x",
		Customers: []string{"acme", "cus_aaaaaaaaaaaaaaaaaaaaaaaa"}}
	if err := ValidateNotificationWebhook(w); err != nil {
		t.Fatal(err)
	}
	if !w.ForCustomers() || !w.NamesCustomer("cus_x", "ACME") || !w.NamesCustomer("cus_aaaaaaaaaaaaaaaaaaaaaaaa", "") ||
		w.NamesCustomer("cus_b", "bolt") {
		t.Fatal("NamesCustomer")
	}
	for _, bad := range [][]string{{"acme", "acme"}, {"a b"}, {""}, {strings.Repeat("x", 65)}} {
		w.Customers = bad
		if err := ValidateNotificationWebhook(w); err == nil {
			t.Errorf("customers %q accepted", bad)
		}
	}
	if !IsNotificationEvent(NotifyEventBudgetThreshold) || !(NotificationWebhook{}).Wants(NotifyEventBudgetThreshold) {
		t.Fatal("budget.threshold is not an event every webhook hears")
	}
}
