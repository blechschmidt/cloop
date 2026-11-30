package approvalnotify

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/config"
)

// budgetNotice is a budget alert as the hub's watch records it (Task 20527).
func budgetNotice() Notice {
	return Notice{Event: config.NotifyEventBudgetThreshold, At: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC),
		AlertKey: "cus_a:2026-11:provider:model:80@100", CustomerID: "cus_aaaaaaaaaaaaaaaaaaaaaaaa", Customer: "acme",
		CustomerName: "Acme", Period: "2026-11", BudgetSource: "provider", BudgetScope: "model",
		BudgetMode: "hard_stop", Threshold: 80, Cap: 100, Spent: 81.5, Currency: "usd",
		Recipients: []string{"ada@acme.example"}}
}

// TestABudgetAlertGoesToTheHubsChannelsAndItsCustomersOwn: a webhook of the
// hub's hears every customer's alert; a webhook of particular customers'
// hears only theirs, and none of the hub's approvals.
func TestABudgetAlertGoesToTheHubsChannelsAndItsCustomersOwn(t *testing.T) {
	n := budgetNotice()
	hub := config.NotificationWebhook{Name: "finance"}
	acme := config.NotificationWebhook{Name: "acme", Customers: []string{"ACME"}}
	byID := config.NotificationWebhook{Name: "acme-id", Customers: []string{"cus_aaaaaaaaaaaaaaaaaaaaaaaa"}}
	bolt := config.NotificationWebhook{Name: "bolt", Customers: []string{"bolt"}}
	optIn := config.NotificationWebhook{Name: "tests", Events: []string{config.NotifyEventRequirementRegression}}
	for _, c := range []struct {
		w    config.NotificationWebhook
		n    Notice
		want bool
	}{
		{hub, n, true}, {acme, n, true}, {byID, n, true}, {bolt, n, false}, {optIn, n, false},
		{acme, Notice{Event: config.NotifyEventRequestFiled, RequestID: "req"}, false},
		{hub, Notice{Event: config.NotifyEventRequestFiled, RequestID: "req"}, true},
	} {
		if got := SentTo(c.w, c.n); got != c.want {
			t.Errorf("SentTo(%s, %s) = %v, want %v", c.w.Name, c.n.Event, got, c.want)
		}
	}
	if n.Key() != config.NotifyEventBudgetThreshold+":"+n.AlertKey {
		t.Errorf("key %q", n.Key())
	}
}

// TestABudgetAlertRendersForEveryWebhookType: every type renders it, says
// whose budget and how far, and the JSON body carries the budget object.
func TestABudgetAlertRendersForEveryWebhookType(t *testing.T) {
	n := budgetNotice()
	for _, kind := range config.NotificationTypes() {
		body, err := Render(kind, n, "https://hub.example.com/?approvals=1", n.At)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if !strings.Contains(string(body), "Acme") || !strings.Contains(string(body), "80%") ||
			!strings.Contains(string(body), "81.50 USD") {
			t.Errorf("%s does not say whose budget and how far: %s", kind, body)
		}
	}
	body, _ := Render(config.NotifyJSON, n, "", n.At)
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	b, _ := out["budget"].(map[string]any)
	if out["kind"] != "budget" || b["threshold"] != float64(80) || b["scope"] != "model" || b["customer"] != "acme" {
		t.Fatalf("json: %s", body)
	}
	if r, _ := b["recipients"].([]any); len(r) != 1 || r[0] != "ada@acme.example" {
		t.Fatalf("recipients: %v", b["recipients"])
	}
	credit := n
	credit.BudgetSource, credit.Threshold = "credit", 100
	body, _ = Render(config.NotifySlack, credit, "", n.At)
	if !strings.Contains(string(body), "prepaid credit") {
		t.Fatalf("the credit's alert: %s", body)
	}
}
