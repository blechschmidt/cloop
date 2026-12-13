package orchestrator

// A provider that reports what a call cost (OpenRouter, Task 20549) has that
// figure booked: in the cost ledger the budgets read, and in the metrics.
// Without it a router's models, which pkg/cost's table does not price, would
// be booked as free and no budget would ever bind on them.

import (
	"context"
	"math"
	"testing"

	"github.com/blechschmidt/cloop/pkg/cost"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/provider"
)

func TestRunPM_BooksTheCostTheProviderReported(t *testing.T) {
	dir := tempDir(t)
	s := initState(t, dir, "goal", 0)
	s.PMMode = true
	s.Plan = &pm.Plan{Goal: "goal", Tasks: []*pm.Task{
		{ID: 1, Title: "priced by the provider", Priority: 1, Status: pm.TaskPending},
		{ID: 2, Title: "priced from the table", Priority: 2, Status: pm.TaskPending},
		{ID: 3, Title: "a free model", Priority: 3, Status: pm.TaskPending},
	}}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	prov := &mockProvider{name: "openrouter", results: []*provider.Result{
		{Output: "done\nTASK_DONE", Provider: "openrouter", Model: "anthropic/claude-opus-5.5",
			InputTokens: 1000, OutputTokens: 100, CostUSD: 0.4321, CostReported: true},
		{Output: "done\nTASK_DONE", Provider: "anthropic", Model: "claude-opus-5-5",
			InputTokens: 1_000_000},
		{Output: "done\nTASK_DONE", Provider: "openrouter", Model: "anthropic/claude-opus-5.5",
			InputTokens: 1_000_000, CostUSD: 0, CostReported: true},
	}}
	o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true}, prov)
	if err := o.runPM(context.Background()); err != nil {
		t.Fatalf("runPM: %v", err)
	}

	entries, err := cost.ReadLedger(dir)
	if err != nil {
		t.Fatalf("ReadLedger: %v", err)
	}
	booked := map[int]cost.LedgerEntry{}
	for _, e := range entries {
		booked[e.TaskID] = e
	}
	for id, want := range map[int]float64{
		1: 0.4321, // what OpenRouter said
		2: 4.00,   // a million input tokens of Opus 5.5 at the table's $4
		3: 0,      // a reported zero is a zero, not "price the tokens"
	} {
		e, ok := booked[id]
		if !ok {
			t.Fatalf("task %d has no ledger entry: %+v", id, entries)
		}
		if math.Abs(e.EstimatedUSD-want) > 1e-9 {
			t.Errorf("task %d booked $%v, want $%v", id, e.EstimatedUSD, want)
		}
	}
	if m := booked[1].Model; m != "anthropic/claude-opus-5.5" {
		t.Errorf("task 1 booked on model %q", m)
	}
}

func TestCallCost(t *testing.T) {
	if usd, ok := callCost("claude-opus-5-5", 1_000_000, 0, 0.5, true); !ok || usd != 0.5 {
		t.Errorf("reported: %v %v", usd, ok)
	}
	if usd, ok := callCost("claude-opus-5-5", 1_000_000, 0, 0, false); !ok || math.Abs(usd-4) > 1e-9 {
		t.Errorf("estimated: %v %v", usd, ok)
	}
	if _, ok := callCost("someone/unpriced-model", 10, 10, 0, false); ok {
		t.Error("an unpriced model without a report has no cost")
	}
}
