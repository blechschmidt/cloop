package ui

// ci_sandbox.go: executors that run the payload of CI/CD pipelines, and only
// theirs (Task 20548).
//
// An administrator associates a sandbox with the pipelines a rule on the CI/CD
// pipelines panel admits by putting the rule on the executor's access list.
// The association works in both directions:
//
//   - The executor runs what those pipelines start. A run a pipeline starts
//     (ci_runs.go) acts for no person — the pipeline is its principal — and is
//     dispatched only to an executor that isolates from the hub's host and
//     whose list names the pipeline's rule. An unrestricted executor is open to
//     people, never to a pipeline.
//   - The pipelines run there. A rule with sandboxes gets no Anthropic relay of
//     its own (ciSandboxedRule): its pipelines cannot run an agent on the
//     runner with the hub's credential, only start runs in the sandboxes.
//
// An executor whose list names pipelines and nobody else is reserved for them:
// no dashboard run, schedule, resume, failover or dashboard model call of
// anybody lands on it. That is checked where every dispatch passes —
// startWorkloadAs and runWorkloadEnvFor — rather than at the handlers that
// start them, so a dispatch path added later cannot forget it.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// pipelineReservationError is a dispatch the pipelines on an executor's
// access list refuse.
type pipelineReservationError struct {
	Executor string
	// Rule is the pipeline rule the dispatch acted for, "" for none.
	Rule string
	// Reason is one of the pipelineRefusal* constants.
	Reason string
	// Cause is why the list could not be read, for pipelineRefusalUnreadable.
	Cause error
}

const (
	// pipelineRefusalReserved: a dispatch for no pipeline, to an executor
	// reserved for pipelines.
	pipelineRefusalReserved = "reserved"
	// pipelineRefusalNotNamed: a pipeline's dispatch, to an executor whose
	// list does not name its rule.
	pipelineRefusalNotNamed = "not_named"
	// pipelineRefusalShared: a pipeline's dispatch, to an executor whose list
	// names people as well, whose runs would carry its task out.
	pipelineRefusalShared = "shared"
	// pipelineRefusalHost: a pipeline's dispatch, to an executor that shares
	// the hub's host.
	pipelineRefusalHost = "host"
	// pipelineRefusalUnreadable: the executor's list could not be read.
	pipelineRefusalUnreadable = "unreadable"
)

func (e *pipelineReservationError) Error() string {
	switch e.Reason {
	case pipelineRefusalReserved:
		return fmt.Sprintf("executor %s is reserved for CI/CD pipelines and runs only work they start", e.Executor)
	case pipelineRefusalNotNamed:
		return fmt.Sprintf("executor %s does not run the payload of this CI/CD pipeline: its access list "+
			"does not name the pipeline's rule", e.Executor)
	case pipelineRefusalHost:
		return fmt.Sprintf("executor %s does not isolate its runs from the hub's host, and a CI/CD pipeline's "+
			"payload runs only in a sandbox that does", e.Executor)
	case pipelineRefusalShared:
		return fmt.Sprintf("executor %s is shared with people, and a CI/CD pipeline's payload runs only in a "+
			"sandbox reserved for pipelines", e.Executor)
	}
	cause := ""
	if e.Cause != nil {
		cause = ": " + e.Cause.Error()
	}
	return fmt.Sprintf("cannot tell whether executor %s is reserved for CI/CD pipelines%s", e.Executor, cause)
}

// Code is the refusal's machine-readable code.
func (e *pipelineReservationError) Code() string {
	switch e.Reason {
	case pipelineRefusalReserved:
		return "executor_reserved_for_pipelines"
	case pipelineRefusalNotNamed:
		return "pipeline_not_on_executor"
	case pipelineRefusalHost:
		return "pipeline_needs_sandbox"
	case pipelineRefusalShared:
		return "pipeline_sandbox_shared"
	}
	return "executor_audience_unavailable"
}

// Remediation is what an administrator changes to let the dispatch through.
func (e *pipelineReservationError) Remediation() string {
	switch e.Reason {
	case pipelineRefusalReserved:
		return "bind the project to another executor: this one runs only what CI/CD pipelines start, until " +
			"they are taken off its access list (Executors → the executor → Access)"
	case pipelineRefusalNotNamed:
		return "pick this executor among the sandboxes of the pipeline's rule (Settings → CI/CD pipelines), or " +
			"put the rule on the executor's access list (Executors → the executor → Access)"
	case pipelineRefusalHost:
		return "bind the project to an executor that isolates its runs — a container, a virtual executor, " +
			"a device or a Kubernetes cluster — and name the pipeline's rule on that one"
	case pipelineRefusalShared:
		return "take the people off the executor's access list, or name the rule on an executor of its own"
	}
	return "retry; if it persists, check the hub's control-plane database"
}

// httpStatus is the status the refusal is answered with.
func (e *pipelineReservationError) httpStatus() int {
	switch e.Reason {
	case pipelineRefusalReserved, pipelineRefusalNotNamed:
		return 403
	case pipelineRefusalHost, pipelineRefusalShared:
		return 409
	}
	return 503
}

// asPipelineReservation unwraps a pipelineReservationError.
func asPipelineReservation(err error) (*pipelineReservationError, bool) {
	var e *pipelineReservationError
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// pipelineOnly reports whether a list names CI/CD pipelines and nobody else:
// the executor is reserved for them.
func pipelineOnly(members []authz.AudienceMember) bool {
	if len(members) == 0 {
		return false
	}
	for _, m := range members {
		if m.Kind != authz.ClaimPipeline {
			return false
		}
	}
	return true
}

// pipelineSandboxVerdict is why a pipeline of rule ruleID may not run on ex,
// "" when it may: ex isolates from the hub's host and its access list names
// the rule and pipelines alone. A list that also names people would let their
// runs carry the pipeline's tasks out on their accounts; the hub keeps access
// lists to one or the other, and refuses a pipeline a list that is not.
func pipelineSandboxVerdict(ex executor.Executor, members []authz.AudienceMember, ruleID string) string {
	switch {
	case !executor.IsolatesFromHost(ex):
		return pipelineRefusalHost
	case !authz.AdmitsPipeline(members, ruleID):
		return pipelineRefusalNotNamed
	case !pipelineOnly(members):
		return pipelineRefusalShared
	}
	return ""
}

// checkPipelineReservation holds a dispatch to ex to what ex's access list
// says about CI/CD pipelines: a pipeline's dispatch lands only on an executor
// that isolates from the hub's host and whose list names the pipeline's rule
// and no person, and an executor whose list names pipelines and nobody else
// takes no other.
//
// A list that cannot be read refuses, whoever the dispatch is for: whether the
// executor is reserved is the question, and "the database did not answer" is
// not "no".
func checkPipelineReservation(ex executor.Executor, clear *harnessClearance) error {
	if ex == nil {
		return nil
	}
	rule := clear.pipeline()
	entries, err := executorAudience(ex.ID())
	if err != nil {
		return &pipelineReservationError{Executor: ex.ID(), Rule: rule, Reason: pipelineRefusalUnreadable, Cause: err}
	}
	members := audienceMembers(entries)
	if rule == "" {
		if pipelineOnly(members) {
			return &pipelineReservationError{Executor: ex.ID(), Reason: pipelineRefusalReserved}
		}
		return nil
	}
	if why := pipelineSandboxVerdict(ex, members, rule); why != "" {
		return &pipelineReservationError{Executor: ex.ID(), Rule: rule, Reason: why}
	}
	return nil
}

// pipelineResumeAccount is resumeAccountFor for a run a CI/CD pipeline started:
// whether workDir's last run was one, and if so the account an automatic
// resume or a failover of it acts for — the pipeline, held to its rule as the
// rule stands now. A record that cannot be read is left to resumeAccountFor,
// whose dispatch the executor's reservation then refuses if it is reserved.
func (s *Server) pipelineResumeAccount(workDir string) (*resumeAccount, bool) {
	dir := controlPlaneDir()
	if dir == "" || workDir == "" {
		return nil, false
	}
	dbPath := state.DBPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, false
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, false
	}
	defer db.Close() //nolint:errcheck
	rec, ok, err := readHarnessInitiator(db, workDir)
	if err != nil || !ok || rec.Pipeline == "" || rec.Stale {
		return nil, false
	}
	if describes, err := recordDescribesPausedRun(rec, workDir); err != nil || !describes {
		return nil, false
	}
	acct := &resumeAccount{workDir: workDir, who: s.harnessWhoForPipeline(rec.Pipeline), basis: actedForStarter}
	if reason, cause, transient := s.ciRuleStanding(db, rec.Pipeline); reason != "" {
		acct.unavailable = &starterUnavailableError{Basis: acct.basis, Reason: reason, Cause: cause,
			AnyExecutor: true, Transient: transient, Pipeline: rec.Pipeline}
	}
	return acct, true
}

// ciRuleStanding says why runs of CI/CD pipeline rule ruleID may no longer be
// carried on, "" when they may: the rule is gone, disabled or no longer
// compiles, or this hub instance has federation switched off — the switch an
// operator reaches for to stop every pipeline at once. transient: the rule
// could not be read just now.
func (s *Server) ciRuleStanding(db *statedb.DB, ruleID string) (reason, cause string, transient bool) {
	row, err := db.GetCIPipelineRule(ruleID)
	switch {
	case errors.Is(err, statedb.ErrCIPipelineRuleNotFound):
		return reasonPipelineGone, "rule " + ruleID + " was deleted", false
	case err != nil:
		return reasonUnread, err.Error(), true
	}
	rule := ciRuleFromRow(row)
	if !rule.Enabled {
		return reasonPipelineGone, "rule " + ruleID + " is disabled", false
	}
	if err := rule.Prepare(); err != nil {
		return reasonPipelineGone, "rule " + ruleID + " no longer compiles: " + err.Error(), false
	}
	if !s.ciEnabled() {
		return reasonPipelineGone, "CI federation is switched off on this hub instance", false
	}
	return "", "", false
}

// pipelineSandboxError is an executor that cannot be a CI/CD pipeline's
// sandbox, as an administrator who named one is told.
type pipelineSandboxError struct {
	Executor string
	Status   int
	Code     string
	Message  string
	Fix      string
}

func (e *pipelineSandboxError) Error() string { return e.Message }

// write answers the request with the refusal.
func (e *pipelineSandboxError) write(w http.ResponseWriter) {
	writeJSONStatus(w, e.Status, map[string]any{
		"error": e.Message, "code": e.Code, "remediation": e.Fix, "executor_id": e.Executor,
	})
}

// pipelineSandboxRefusal says why executor id cannot run a CI/CD pipeline's
// payload, nil when it can: it must exist and be one the caller reaches, take
// work by name (not an executor pool or a pool's runner) and isolate from the
// hub's host. An executor that cannot ever run a pipeline's payload is refused
// when it is named, rather than reserved and then found useless.
func (s *Server) pipelineSandboxRefusal(r *http.Request, id string) *pipelineSandboxError {
	id = strings.TrimSpace(id)
	if _, isPool := executor.PoolOf(id); isPool {
		return &pipelineSandboxError{Executor: id, Status: http.StatusConflict, Code: "pipeline_sandbox_is_pool",
			Message: fmt.Sprintf("%s is an executor pool, and a CI/CD pipeline's runs go to an executor by name", id),
			Fix:     "name an executor, a virtual executor or a device instead"}
	}
	ex, err := executor.Get(id)
	if err == nil && !s.callerReachesExecutor(r, id) {
		err = fmt.Errorf("%w: %q", executor.ErrExecutorNotFound, id)
	}
	if err != nil {
		return &pipelineSandboxError{Executor: id, Status: http.StatusNotFound, Code: "executor_not_found",
			Message: fmt.Sprintf("no executor %q on this hub", id), Fix: "pick one from the Executors tab"}
	}
	if executor.IsEphemeral(ex) {
		return &pipelineSandboxError{Executor: id, Status: http.StatusConflict, Code: "executor_is_pool_runner",
			Message: fmt.Sprintf("executor %q is an executor pool's runner", id),
			Fix:     "name an executor that takes work by name"}
	}
	if !executor.IsolatesFromHost(ex) {
		return &pipelineSandboxError{Executor: id, Status: http.StatusConflict, Code: "pipeline_needs_sandbox",
			Message: fmt.Sprintf("executor %q does not isolate its runs from the hub's host, and a CI/CD "+
				"pipeline's payload runs only in a sandbox that does", id),
			Fix: "name a container, a virtual executor, a device or a Kubernetes cluster"}
	}
	return nil
}

// serveExecutorPipelineWrite puts CI/CD pipeline rule ruleID on executor id's
// access list (POST) or takes it off (DELETE), from the executor's Access
// dialog (Task 20548). The CI/CD pipelines panel changes the same rows from
// the rule's side.
//
// Putting one on an executor nobody restricted reserves the executor for
// pipelines — every person loses it — so it must be confirmed with reserve.
// Whatever changes, the rule's live sessions end: whether its pipelines may
// relay to Anthropic from the runner depends on it having sandboxes, and a
// session minted under the other answer would keep it.
func (s *Server) serveExecutorPipelineWrite(w http.ResponseWriter, r *http.Request, id, ruleID string, reserve bool) {
	db, err := s.controlPlaneDB()
	if err != nil {
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer db.Close() //nolint:errcheck
	before, err := db.ExecutorAudience(id)
	if err != nil {
		jsonErr(w, "read access list: "+err.Error(), http.StatusInternalServerError)
		return
	}
	had := false
	for _, e := range before {
		if rid, ok := e.PipelineRule(); ok && rid == ruleID {
			had = true
		}
	}
	action, ruleName := "withdraw", ""
	if r.Method == http.MethodPost {
		action = "admit"
		row, err := db.GetCIPipelineRule(ruleID)
		switch {
		case errors.Is(err, statedb.ErrCIPipelineRuleNotFound):
			jsonErr(w, fmt.Sprintf("no CI/CD pipeline rule %q", ruleID), http.StatusNotFound)
			return
		case err != nil:
			jsonErr(w, "read the pipeline rule: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		ruleName = row.Name
		// Whether a rule's pipelines run in sandboxes is the rule's to say,
		// with the rule's permission: this dialog adds a sandbox to a rule
		// that runs in them, and never stops a rule's pipelines relaying.
		if !row.Sandboxed {
			writeJSONStatus(w, http.StatusConflict, map[string]any{
				"error": fmt.Sprintf("the CI/CD pipeline rule %q relays: pick its sandboxes on its rule first "+
					"(Settings → CI/CD pipelines)", row.Name),
				"code": "ci_rule_not_sandboxed", "executor_id": id,
			})
			return
		}
		// Its pipelines add tasks to the rule's project and run it, which
		// whoever puts it here must be allowed to do themselves.
		if path := s.ciRuleProjectPath(r, row.Project); path == "" || !s.callerRunsProject(r, path) {
			writeJSONStatus(w, http.StatusForbidden, map[string]any{
				"error": fmt.Sprintf("you may not add tasks to or start runs of the project of rule %q, so you "+
					"cannot let its pipelines do either here", row.Name),
				"code": "ci_rule_project_denied", "executor_id": id,
			})
			return
		}
		if refusal := s.pipelineSandboxRefusal(r, id); refusal != nil {
			refusal.write(w)
			return
		}
		if len(before) > 0 && !pipelineOnly(audienceMembers(before)) {
			writeExecutorSharedWithPeople(w, id)
			return
		}
		if len(before) == 0 && !reserve {
			writeJSONStatus(w, http.StatusConflict, map[string]any{
				"error": fmt.Sprintf("executor %q is open to everyone; putting the CI/CD pipeline %q on its access "+
					"list reserves it: from then on it runs what that pipeline starts and nothing else", id, row.Name),
				"code":        "executor_reservation_unconfirmed",
				"executor_id": id,
				"remediation": "confirm the reservation (reserve: true), or pick an executor nobody else needs: " +
					"one that runs pipelines runs nothing else",
			})
			return
		}
		if err := db.AddExecutorPipeline(id, ruleID, s.auditActor(r)); err != nil {
			if errors.Is(err, statedb.ErrDBLocked) {
				jsonErr(w, "the control plane is busy; retry: "+err.Error(), http.StatusServiceUnavailable)
				return
			}
			jsonErr(w, "admit pipeline: "+err.Error(), http.StatusInternalServerError)
			return
		}
	} else if err := db.RemoveExecutorPipeline(id, ruleID); err != nil {
		jsonErr(w, "withdraw pipeline: "+err.Error(), http.StatusInternalServerError)
		return
	}
	after, err := db.ExecutorAudience(id)
	if err != nil {
		jsonErr(w, "read access list: "+err.Error(), http.StatusInternalServerError)
		return
	}
	revoked := 0
	if had != (r.Method == http.MethodPost) {
		revoked = s.closeCISessionsForRule(ruleID, "the rule's sandboxes changed")
	}
	members := audienceMembers(after)
	s.auditExecutorAction(r, "audience", id, map[string]any{
		"action":           action,
		"principal_kind":   string(authz.ClaimPipeline),
		"principal_value":  ruleID,
		"rule_name":        ruleName,
		"restricted":       len(after) > 0,
		"members":          len(after),
		"pipelines_only":   pipelineOnly(members),
		"revoked_sessions": revoked,
	})
	s.broadcastExecutorUpdate("audience", id)
	s.renderExecutorAudience(w, r, db, id)
}

// ciRuleSandboxIDs is the executors whose access list names CI/CD pipeline
// rule ruleID, sorted.
func (s *Server) ciRuleSandboxIDs(ruleID string) ([]string, error) {
	db, err := s.controlPlaneDB()
	if err != nil {
		return nil, err
	}
	defer db.Close() //nolint:errcheck
	return db.PipelineSandboxes(ruleID)
}

// resumePayer is whom a run the hub carries on by itself is billed to: the
// pipeline, for a run a CI/CD pipeline started (Task 20548), as its first
// dispatch was; else the project's owner, as before.
func (s *Server) resumePayer(workDir string, acct *resumeAccount) string {
	if acct != nil && acct.who.pipeline != "" {
		return pipelinePayer(acct.who.pipeline)
	}
	return s.runIdentity(nil, workDir)
}

// executorReservedForPipelines reports whether executor id's access list
// names CI/CD pipelines and nobody else. A list that cannot be read is not:
// it decides no access, only what is said or allowed beside the gate.
func (s *Server) executorReservedForPipelines(id string) bool {
	entries, err := executorAudience(id)
	return err == nil && pipelineOnly(audienceMembers(entries))
}
