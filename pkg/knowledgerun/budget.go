package knowledgerun

// budget.go: a run's question about its customer's budget (Task 20527),
// asked with its run session at every task boundary.
//
//	POST <EnvBudgetURL>/budget   {}   may the run start another task?
//
// A run of a project that belongs to a customer is dispatched with
// EnvBudgetURL and EnvBudgetToken. Its customer's budget may hold it while it
// runs — a cap that stops runs reached, its prepaid credit used up, its
// billing account past due or suspended — and a held run stops at its next
// task boundary rather than in the middle of a task: the orchestrator asks
// before each task starts and pauses itself when the hub says so.

import (
	"context"
	"strings"
	"time"
)

// The variables a run of a customer's project is dispatched with: the same
// run session as EnvURL's, for the budget question.
const (
	EnvBudgetURL   = "CLOOP_BUDGET_URL"
	EnvBudgetToken = "CLOOP_BUDGET_TOKEN"
)

// PathBudget is the budget question, under EnvBudgetURL.
const PathBudget = "/budget"

// BudgetResponse is the hub's answer: whether the run's customer is held now,
// and if so why and until when.
type BudgetResponse struct {
	// Held says the run must not start another task.
	Held bool `json:"held"`
	// Code is the hold's most severe reason (pkg/quota's CustomerHoldCode).
	Code string `json:"code,omitempty"`
	// Detail is one sentence naming the customer and every cause.
	Detail string `json:"detail,omitempty"`
	// ResumesAt is when the hold lifts by itself — the end of the budget
	// period, for a hold of reached caps alone — zero when a person or the
	// billing system has to lift it.
	ResumesAt time.Time `json:"resumes_at,omitzero"`
}

// BudgetFromEnv returns a client for the budget question: nil and
// ErrNotConfigured for a run dispatched without one — a run of a project no
// customer owns — and an error naming the variable when one is malformed.
func BudgetFromEnv(getenv func(string) string) (*Client, error) {
	base, token := strings.TrimSpace(getenv(EnvBudgetURL)), strings.TrimSpace(getenv(EnvBudgetToken))
	if base == "" || token == "" {
		return nil, ErrNotConfigured
	}
	return New(base, token)
}

// Budget asks whether the run's customer holds it now.
func (c *Client) Budget(ctx context.Context) (*BudgetResponse, error) {
	var out BudgetResponse
	if err := c.call(ctx, PathBudget, struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
