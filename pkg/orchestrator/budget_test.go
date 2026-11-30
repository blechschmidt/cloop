package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/knowledgerun"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/state"
)

// TestBudgetBoundaryPausesTheRunWhenItsCustomerIsHeld (Task 20527): a run of a
// customer's project asks the hub at every task boundary, the first included,
// and stops there, paused customer_budget with the hub's reason and the
// period's end, when its customer is held. It carries on while the customer
// is not.
func TestBudgetBoundaryPausesTheRunWhenItsCustomerIsHeld(t *testing.T) {
	end := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	const token = knowledgerun.TokenPrefix + "abcdefabcdefabcdefabcdef.secret"
	var held atomic.Bool
	var calls atomic.Int32
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		resp := knowledgerun.BudgetResponse{}
		if held.Load() {
			resp = knowledgerun.BudgetResponse{Held: true, Code: "budget_cap", ResumesAt: end,
				Detail: "acme's runs are held: it reached its monthly total budget of 100.00 USD"}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()
	env := map[string]string{knowledgerun.EnvBudgetURL: srv.URL + knowledgerun.MountPath, knowledgerun.EnvBudgetToken: token}
	b := newBudgetAccess(func(k string) string { return env[k] })
	if b == nil {
		t.Fatal("no budget access from the run's environment")
	}
	o := &Orchestrator{budget: b}
	s := boundaryProject(t)
	if stop, err := o.atBudgetBoundary(context.Background(), s); stop || err != nil || calls.Load() != 1 {
		t.Fatalf("the first boundary: stop=%v err=%v asked %d time(s); want it asked once", stop, err, calls.Load())
	}
	if stop, err := o.atBudgetBoundary(context.Background(), s); stop || err != nil {
		t.Fatalf("not held: stop=%v err=%v", stop, err)
	}
	if gotAuth != "Bearer "+token || gotPath != knowledgerun.MountPath+knowledgerun.PathBudget {
		t.Fatalf("the hub was asked %s with %q", gotPath, gotAuth)
	}
	held.Store(true)
	stop, err := o.atBudgetBoundary(context.Background(), s)
	if !stop || err != nil {
		t.Fatalf("held: stop=%v err=%v; want the run to stop", stop, err)
	}
	if !s.PausedFor(pausereason.CodeCustomerBudget) || s.PauseReason.ResumesAt == nil ||
		!s.PauseReason.ResumesAt.Equal(end) || s.PauseReason.Detail == "" {
		t.Fatalf("the pause: %+v", s.PauseReason)
	}
	saved, err := state.LoadLite(s.WorkDir)
	if err != nil || !saved.PausedFor(pausereason.CodeCustomerBudget) {
		t.Fatalf("the pause was not saved: %+v %v", saved, err)
	}
	if !saved.PauseReason.ResumedByHub() {
		t.Fatal("the hub would not resume the pause at the period's end")
	}
}

// TestBudgetBoundaryCarriesOnWhenTheHubCannotAnswer: a question the hub could
// not answer — it is restarting between two tasks — does not stop the run;
// the hub refuses every new run of a held customer at dispatch itself.
func TestBudgetBoundaryCarriesOnWhenTheHubCannotAnswer(t *testing.T) {
	var calls atomic.Int32
	b := &budgetAccess{check: func(context.Context) (*knowledgerun.BudgetResponse, error) {
		calls.Add(1)
		return nil, errors.New("connection refused")
	}}
	o := &Orchestrator{budget: b}
	s := boundaryProject(t)
	if stop, err := o.atBudgetBoundary(context.Background(), s); stop || err != nil {
		t.Fatalf("stop=%v err=%v; want the run to carry on", stop, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("asked %d time(s), want twice (once more after a pause)", calls.Load())
	}
	if s.Status != "running" {
		t.Fatalf("status %q", s.Status)
	}
	// A run of a project no customer owns asks nothing.
	if newBudgetAccess(func(string) string { return "" }) != nil {
		t.Fatal("a run with no budget session asks about a budget")
	}
	if stop, _ := (&Orchestrator{}).atBudgetBoundary(context.Background(), s); stop {
		t.Fatal("a run with no budget access stopped")
	}
}
