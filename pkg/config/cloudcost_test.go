package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validCloudCost() CloudCostConfig {
	return CloudCostConfig{Provider: "azure", Azure: AzureCostConfig{
		Scope: "/subscriptions/00000000-0000-0000-0000-0000000000aa", Auth: CloudCostAuthClientSecret,
		TenantID: "11111111-1111-1111-1111-111111111111", ClientID: "22222222-2222-2222-2222-222222222222",
		ClientSecretRef: "azure-cost#AZURE_CLIENT_SECRET"}}
}

func TestValidateCloudCost(t *testing.T) {
	if err := ValidateCloudCost(CloudCostConfig{}); err != nil {
		t.Fatalf("off: %v", err)
	}
	if err := ValidateCloudCost(validCloudCost()); err != nil {
		t.Fatalf("valid: %v", err)
	}
	wi := validCloudCost()
	wi.Azure.Auth, wi.Azure.ClientSecretRef, wi.Azure.TenantID, wi.Azure.ClientID = CloudCostAuthWorkloadIdentity, "", "", ""
	if err := ValidateCloudCost(wi); err != nil {
		t.Fatalf("workload identity from the environment: %v", err)
	}
	for _, scope := range []string{
		"/subscriptions/00000000-0000-0000-0000-0000000000aa/resourceGroups/MC_rg_aks_westeurope",
		"/providers/Microsoft.Management/managementGroups/platform",
		"/providers/Microsoft.Billing/billingAccounts/1234567:abcd_2019-05-31",
	} {
		c := validCloudCost()
		c.Azure.Scope = scope
		if err := ValidateCloudCost(c); err != nil {
			t.Errorf("scope %s: %v", scope, err)
		}
	}
	cases := map[string]func(*CloudCostConfig){
		"provider":      func(c *CloudCostConfig) { c.Provider = "aws" },
		"scope":         func(c *CloudCostConfig) { c.Azure.Scope = "/subscriptions/nope" },
		"no scope":      func(c *CloudCostConfig) { c.Azure.Scope = "" },
		"auth":          func(c *CloudCostConfig) { c.Azure.Auth = "managed-identity" },
		"tenant":        func(c *CloudCostConfig) { c.Azure.TenantID = "" },
		"client":        func(c *CloudCostConfig) { c.Azure.ClientID = "app" },
		"no secret ref": func(c *CloudCostConfig) { c.Azure.ClientSecretRef = "" },
		"http endpoint": func(c *CloudCostConfig) { c.Azure.ARMEndpoint = "http://management.azure.com" },
		"metadata":      func(c *CloudCostConfig) { c.Azure.AuthorityHost = "https://169.254.169.254/" },
		"query":         func(c *CloudCostConfig) { c.Azure.PricesEndpoint = "https://prices.azure.com/api?x=1" },
		"interval":      func(c *CloudCostConfig) { c.SyncInterval = "5m" },
		"requery":       func(c *CloudCostConfig) { c.RequeryDays = 30 },
		"backfill":      func(c *CloudCostConfig) { c.BackfillDays = 400 },
		"markup":        func(c *CloudCostConfig) { c.MarkupPercent = map[string]float64{"acme": -1} },
		"cost type":     func(c *CloudCostConfig) { c.Azure.CostType = "Usage2" },
		"api version":   func(c *CloudCostConfig) { c.Azure.APIVersion = "latest" },
		"wi secret ref": func(c *CloudCostConfig) { c.Azure.Auth = CloudCostAuthWorkloadIdentity },
		"relative tokens": func(c *CloudCostConfig) {
			c.Azure.Auth, c.Azure.ClientSecretRef, c.Azure.TokenFile = CloudCostAuthWorkloadIdentity, "", "token"
		},
	}
	for name, mutate := range cases {
		c := validCloudCost()
		mutate(&c)
		if err := ValidateCloudCost(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestASecretInCloudCostIsRefusedWithoutBeingRepeated checks both ways a
// client secret can land in the file: in the field that refuses it, and
// pasted into the secret reference — refused without echoing it either way.
func TestASecretInCloudCostIsRefusedWithoutBeingRepeated(t *testing.T) {
	const secret = "Q8x8Q~Very.Secret_Value~123"
	c := validCloudCost()
	c.Azure.ClientSecret = secret
	err := ValidateCloudCost(c)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("client_secret: %v", err)
	}
	c = validCloudCost()
	c.Azure.ClientSecretRef = secret
	err = ValidateCloudCost(c)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("client_secret_ref holding the secret: %v", err)
	}
	// Off, a secret in the file is refused all the same.
	off := CloudCostConfig{Azure: AzureCostConfig{ClientSecret: secret}}
	if err := ValidateCloudCost(off); err == nil {
		t.Fatal("a secret in a section that is off was accepted")
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	yaml := "cloud_cost:\n  provider: azure\n  azure:\n    scope: /subscriptions/00000000-0000-0000-0000-0000000000aa\n" +
		"    auth: client-secret\n    tenant_id: 11111111-1111-1111-1111-111111111111\n" +
		"    client_id: 22222222-2222-2222-2222-222222222222\n    client_secret: " + secret + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CloudCost.Enabled() || cfg.CloudCost.Azure.ClientSecret != "" {
		t.Fatalf("the section with a secret in it loaded: %+v", cfg.CloudCost)
	}
	found := false
	for _, r := range cfg.LoadRepairs() {
		if r.SwitchedOff == "cloud_cost" {
			found = true
			if strings.Contains(r.Detail, secret) {
				t.Errorf("the repair repeats the secret: %s", r.Detail)
			}
		}
	}
	if !found {
		t.Fatal("no repair records cloud_cost switched off")
	}
}

func TestCloudCostDefaults(t *testing.T) {
	c := validCloudCost()
	if !c.EstimatesOn() || c.EffectiveRequeryDays() != 3 || c.EffectiveBackfillDays() != 31 ||
		c.EffectiveSyncInterval().Hours() != 24 || c.Azure.EffectiveCostType() != CloudCostActual ||
		c.Azure.NormalizedScope() != "/subscriptions/00000000-0000-0000-0000-0000000000aa" {
		t.Fatalf("defaults: %+v", c)
	}
	off := false
	c.Estimates = &off
	if c.EstimatesOn() {
		t.Fatal("estimates: false left estimates on")
	}
}

func TestSetMarkupForKeepsEveryKeyOfTheCustomerAgreeing(t *testing.T) {
	names := []string{"cus_aaaaaaaaaaaaaaaaaaaaaaaa", "acme"}
	got := SetMarkupFor(map[string]float64{"ACME": 10, "globex": 5}, names, 12.5, nil)
	if len(got) != 2 || got["ACME"] != 12.5 || got["globex"] != 5 {
		t.Fatalf("a slug key takes the new value: %v", got)
	}
	got = SetMarkupFor(map[string]float64{"acme": 10, "cus_aaaaaaaaaaaaaaaaaaaaaaaa": 10}, names, 20, nil)
	if got["acme"] != 20 || got["cus_aaaaaaaaaaaaaaaaaaaaaaaa"] != 20 {
		t.Fatalf("both keys take it, or the customer is charged none: %v", got)
	}
	got = SetMarkupFor(map[string]float64{"globex": 5}, names, 7, nil)
	if got["cus_aaaaaaaaaaaaaaaaaaaaaaaa"] != 7 || got["globex"] != 5 || len(got) != 2 {
		t.Fatalf("a customer named nowhere is added by its first name: %v", got)
	}
	got = SetMarkupFor(map[string]float64{"acme": 10, "cus_aaaaaaaaaaaaaaaaaaaaaaaa": 10, "globex": 5}, names, 0,
		map[string]bool{"acme": true})
	if v, ok := got["acme"]; !ok || v != 0 {
		t.Fatalf("a key a file underneath states is set to 0, not dropped: %v", got)
	}
	if _, ok := got["cus_aaaaaaaaaaaaaaaaaaaaaaaa"]; ok || got["globex"] != 5 {
		t.Fatalf("the rest of the customer's keys go: %v", got)
	}
	if got := SetMarkupFor(nil, names, 0, nil); len(got) != 0 {
		t.Fatalf("no markup set, none removed: %v", got)
	}
}

func TestSaveUIInstanceMarkupKeysWritesOnlyTheKeysItIsGiven(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, ".cloop", "config.yaml")
	if err := os.WriteFile(base, []byte("cloud_cost:\n  markup_percent:\n    acme: 10\n    globex: 5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay := UIInstanceConfigPath(dir, 8081)
	if err := os.WriteFile(overlay, []byte("# kept\nui:\n  port: 8081\ncloud_cost:\n  markup_percent:\n    initech: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	merged, _, err := LoadUIInstance(dir, 8081)
	if err != nil {
		t.Fatal(err)
	}
	next := SetMarkupFor(merged.CloudCost.MarkupPercent, []string{"cus_aaaaaaaaaaaaaaaaaaaaaaaa", "acme"}, 0,
		map[string]bool{"acme": true, "globex": true, "initech": true})
	if err := SaveUIInstanceMarkupKeys(overlay, map[string]float64{"acme": next["acme"]}); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := LoadUIInstance(dir, 8081)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.CloudCost.MarkupPercent; got["acme"] != 0 || got["globex"] != 5 || got["initech"] != 3 {
		t.Fatalf("the merged markup: %v", got)
	}
	raw, err := os.ReadFile(overlay)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "# kept") || !strings.Contains(string(raw), "port: 8081") ||
		!strings.Contains(string(raw), "initech: 3") {
		t.Fatalf("the overlay's other keys:\n%s", raw)
	}
	if strings.Contains(string(raw), "globex") {
		t.Fatalf("another customer's markup was copied into the overlay:\n%s", raw)
	}
	// config.yaml's later word on another customer is the hub's.
	if err := os.WriteFile(base, []byte("cloud_cost:\n  markup_percent:\n    acme: 10\n    globex: 8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, _, err = LoadUIInstance(dir, 8081); err != nil {
		t.Fatal(err)
	}
	if got := cfg.CloudCost.MarkupPercent; got["globex"] != 8 || got["acme"] != 0 {
		t.Fatalf("after config.yaml changed globex: %v", got)
	}
	if err := SaveUIInstanceMarkupKeys(filepath.Join(dir, "absent.yaml"), map[string]float64{"acme": 4}); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "absent.yaml")); err != nil || !strings.Contains(string(raw), "acme: 4") {
		t.Fatalf("an overlay that did not exist: %v\n%s", err, raw)
	}
}
