package orchestrator

// budget.go: a run's customer's budget (Task 20527).
//
// A run of a project that belongs to a customer is dispatched with a session
// to ask the hub, at every task boundary, whether its customer holds it now:
// a monthly cap that stops runs reached, its prepaid credit used up, its
// billing account past due or suspended. A held run stops there — before its
// next task starts, never in the middle of one — paused customer_budget with
// the hub's reason and, for a hold the end of the budget period lifts, that
// moment as its ResumesAt, which the hub resumes it at.
//
// A question the hub cannot answer does not stop the run: the hub refuses
// every new run of a held customer at dispatch, stops at once a run that has
// no way to ask, and stops a run still going an hour into its customer's hold,
// so carrying on with a hub that is restarting between two tasks costs at most
// a task.

import (
	"context"
	"errors"
	"time"

	"github.com/blechschmidt/cloop/pkg/knowledgerun"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/fatih/color"
)

// budgetCheckTimeout bounds one boundary's question, and budgetRetryWait the
// pause before it is asked once more.
// The retry waits longer than the hub's budget bucket takes to refill one
// question (five seconds), so a failed answer for want of rate is not met again.
const (
	budgetCheckTimeout = 15 * time.Second
	budgetRetryWait    = 6 * time.Second
)

// budgetAccess is the run's way to ask about its customer's budget.
//
// Unlike the readers question, the first boundary — before the first task —
// is asked too, though the dispatch decided the same moments before: a run
// that a build handover re-executed starts over there, and the hub learns
// early that this run asks at all.
type budgetAccess struct {
	check     func(ctx context.Context) (*knowledgerun.BudgetResponse, error)
	retryWait time.Duration
}

// newBudgetAccess reads the run's environment: nil for a run of a project no
// customer owns, which the hub gives no budget session.
func newBudgetAccess(getenv func(string) string) *budgetAccess {
	client, err := knowledgerun.BudgetFromEnv(getenv)
	if err != nil {
		if !errors.Is(err, knowledgerun.ErrNotConfigured) {
			color.New(color.FgYellow).Printf("  customer budget: %v; this run cannot be told when its customer is held\n", err)
		}
		return nil
	}
	return &budgetAccess{check: client.Budget, retryWait: budgetRetryWait}
}

// ask asks the hub, once more after a pause when the first answer failed.
func (b *budgetAccess) ask(ctx context.Context) (*knowledgerun.BudgetResponse, error) {
	var resp *knowledgerun.BudgetResponse
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(b.retryWait):
			}
		}
		cctx, cancel := context.WithTimeout(ctx, budgetCheckTimeout)
		resp, err = b.check(cctx)
		cancel()
		if err == nil {
			return resp, nil
		}
		var apiErr *knowledgerun.APIError
		if errors.As(err, &apiErr) && apiErr.Status < 500 && apiErr.Status != 429 {
			break
		}
	}
	return nil, err
}

// atBudgetBoundary asks the hub, at a task boundary, whether the run's
// customer holds it. It returns stop when the run must end here, paused
// customer_budget; the error is a pause that could not be saved.
func (o *Orchestrator) atBudgetBoundary(ctx context.Context, s *state.ProjectState) (stop bool, err error) {
	b := o.budget
	if b == nil || ctx.Err() != nil {
		return false, nil
	}
	resp, cerr := b.ask(ctx)
	if ctx.Err() != nil {
		return false, nil
	}
	if cerr != nil {
		color.New(color.FgYellow).Printf("  customer budget: the hub could not say whether this run may go on (%s); "+
			"carrying on\n", oneLine(cerr.Error()))
		return false, nil
	}
	if resp == nil || !resp.Held {
		return false, nil
	}
	detail := oneLine(resp.Detail)
	if detail == "" {
		detail = "the customer's budget holds this run"
	}
	s.SetPaused(pausereason.NewUntil(pausereason.CodeCustomerBudget, detail, resp.ResumesAt))
	if err := o.persist(s, "the pause (the customer's budget holds the run)"); err != nil {
		return true, err
	}
	color.New(color.FgYellow).Printf("⏸ %s. The run stops before its next task.\n", detail)
	return true, nil
}
