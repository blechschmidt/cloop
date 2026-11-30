package ui

// budget_run_api.go: a run's question about its customer's budget (Task
// 20527), asked with its run session at every task boundary.
//
//	POST /api/run/knowledge/budget   {}   →   {"held": false}
//	                                     →   {"held": true, "code": …, "detail": …, "resumes_at": …}
//
// The session names the run's project, recorded when it was minted; the
// customer is the one that owns that project now, and its hold is read from
// the control plane at the request — the same decision every dispatch makes.
// A session minted for no customer's project, or one whose scope does not say
// it may ask, gets the 404 a route it may not use gets.

import (
	"net/http"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/knowledgerun"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// The budget question's own rate per run session: what an orchestrator asks
// between tasks, with room to ask again after a failed answer.
var (
	runBudgetRate  = 0.2
	runBudgetBurst = 5.0
)

// runOfCustomerProject reports whether workDir's project belongs to a
// customer: a run of it is given a session to ask about the customer's budget.
func runOfCustomerProject(db *statedb.DB, workDir string) bool {
	if db == nil || strings.TrimSpace(workDir) == "" || !dispatchMayMeetCustomers() {
		return false
	}
	id, err := db.ProjectCustomer(policyProjectPath(workDir))
	// Unreadable is a customer's: the session is given, and the question it
	// asks is answered from the control plane when it is readable again.
	return err != nil || id != ""
}

// handleRunBudget serves POST /api/run/knowledge/budget.
func (s *Server) handleRunBudget(w http.ResponseWriter, r *http.Request) {
	call, ok := s.openRunKnowledgeCall(w, r)
	if !ok {
		return
	}
	defer call.close()
	var req struct{}
	if !call.decode(w, r, &req) {
		return
	}
	if !call.scope().Budget {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "this run's session asks about no customer's budget"))
		return
	}
	// A bucket of its own, so a run whose agent spends the session's rate on
	// knowledge searches is still answered at its task boundary.
	if !allowRunBucket(call.row.SessionID+":budget", runBudgetRate, runBudgetBurst, time.Now()) {
		w.Header().Set("Retry-After", "5")
		apierror.WriteError(w, apierror.New(apierror.CodeRateLimited,
			"this run asks about its customer's budget too often: at most once in five seconds, in bursts of five"))
		return
	}
	dir := call.workDir
	if dir == "" {
		dir = call.row.ProjectID
	}
	project := policyProjectPath(dir)
	id, err := call.db.ProjectCustomer(project)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
			"the hub could not read which customer the project belongs to; ask again"))
		return
	}
	if id == "" {
		// The project left its customer while the run went on: nothing of
		// a customer's holds it.
		jsonOK(w, knowledgerun.BudgetResponse{})
		return
	}
	slug := id
	if c, err := call.db.GetCustomer(id); err == nil {
		slug = c.Slug
		if c.Status != statedb.CustomerStatusActive {
			// A suspended customer's run is the customer boundary's, which
			// starts nothing of it; at the boundary it stops like a held one
			// — and, like a run its budget stopped, is resumed once the
			// customer is active again and nothing else holds it.
			recordBudgetStopped(call.db, dir, id, runKnowledgeActor(call.row))
			jsonOK(w, knowledgerun.BudgetResponse{Held: true, Code: "customer_" + c.Status,
				Detail: (&customerHoldError{Project: project, Customer: c.Slug, Status: c.Status}).Error()})
			return
		}
	}
	hold, err := customerBudgetHold(call.db, id, slug)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
			"the hub could not read the customer's budget; ask again"))
		return
	}
	if hold == nil {
		jsonOK(w, knowledgerun.BudgetResponse{})
		return
	}
	// The run stops itself on this answer: on record, so the hub resumes it
	// once the hold lifts.
	recordBudgetStopped(call.db, dir, id, runKnowledgeActor(call.row))
	call.s.auditBudgetRun(dir, hold, "paused", runKnowledgeActor(call.row))
	jsonOK(w, knowledgerun.BudgetResponse{Held: true, Code: string(hold.Code), Detail: hold.Detail,
		ResumesAt: hold.ResumesAt})
}
