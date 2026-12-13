package ui

// ci_runs.go: a CI/CD pipeline runs its agent in a cloop sandbox reserved for
// it, never on its runner (Task 20548).
//
// A pipeline admitted by a rule that names sandboxes exchanges its OIDC token
// for a runs session (handleCIExchange with "runs": true), which relays
// nothing to Anthropic. With it the pipeline hands the hub a task:
//
//	POST /api/ci/runs        {"title": …, "description": …}
//	GET  /api/ci/runs/{id}   what became of it
//
// The hub adds the task to the rule's project and starts the project's run in
// the project's sandbox — only if that executor isolates from the hub's host
// and its access list names the rule — acting for the pipeline and for no
// person: no personal credential, no person's quota, and no person may start
// that executor's work. Whatever the agent commits and pushes goes where the
// project's grants let it (the git proxy), and the pipeline reads the task's
// outcome back.
//
// The run is the project's run, carried out as any other: the gates a person's
// Run meets, the same dispatch primitive (startWorkloadAs, which checks the
// reservation again), resumed for the pipeline after a usage cap or a failover
// (pipelineResumeAccount), handed to the hub member holding the project's
// device. It runs the project's whole plan, so a project a pipeline uses is
// best given to that pipeline alone.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/budget"
	"github.com/blechschmidt/cloop/pkg/claudeproxy"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/globalbudget"
	"github.com/blechschmidt/cloop/pkg/hubcluster"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// ciRunsPath is where a pipeline starts runs, and ciRunsPath + "/{id}" where
// it reads one back.
const ciRunsPath = "/api/ci/runs"

// ciRunHandler labels a run a pipeline started, as "run" labels a person's.
const ciRunHandler = "ci"

// ciRunsKeep and ciRunsMinAge bound ci_runs: a run older than a day is
// pruned unless it is among the newest ciRunsKeep. A day outlives the longest
// session (ciauth.MaxTTL), so a session's count of its runs, and a pipeline
// still reading one back, never lose a row.
const (
	ciRunsKeep   = 2000
	ciRunsMinAge = 24 * time.Hour
)

// maxCIRunBody bounds a run request: a title and a description.
const maxCIRunBody = 64 << 10

// What became of a pipeline's run (ci_runs.decision).
const (
	ciRunStarted = "started"
	ciRunJoined  = "joined"
	ciRunHanded  = "handed"
	ciRunHeld    = "held"
	ciRunRefused = "refused"
	ciRunFailed  = "failed"
)

// ciRunDecision is a pipeline run's decision.
type ciRunDecision struct {
	Decision string `json:"run"`
	Reason   string `json:"reason,omitempty"`
	Executor string `json:"executor_id,omitempty"`
}

// ciRunsURL is the runs endpoint as a pipeline reaches it.
func (s *Server) ciRunsURL(r *http.Request) string {
	return strings.TrimSuffix(s.ciBaseURL(r), ciMountPath) + ciRunsPath
}

// isCIRunsEndpoint reports whether r is one of the two runs endpoints, which
// authenticate a pipeline's runs session themselves.
func isCIRunsEndpoint(r *http.Request) bool {
	switch p := r.URL.Path; {
	case p == ciRunsPath:
		return r.Method == http.MethodPost
	case strings.HasPrefix(p, ciRunsPath+"/"):
		rest := strings.TrimPrefix(p, ciRunsPath+"/")
		return (r.Method == http.MethodGet || r.Method == http.MethodHead) && rest != "" && !strings.Contains(rest, "/")
	}
	return false
}

// ciRunErr answers a runs request with a refusal in the hub's own shape.
func ciRunErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSONStatus(w, status, map[string]any{"error": msg, "code": code})
}

// ciRunSession authenticates a runs request's session token, as the relay
// does: a session another member serves is forwarded there, one recorded and
// served by nobody is restored here. It answers the request itself when the
// token is not accepted or the request went elsewhere.
func (s *Server) ciRunSession(w http.ResponseWriter, r *http.Request) (*ciService, *claudeproxy.Session, bool) {
	svc, err := s.ciSvc()
	if err != nil {
		ciRunErr(w, http.StatusServiceUnavailable, "ci_unavailable", "CI federation is not available on this hub")
		return nil, nil, false
	}
	token := ciPresentedToken(r)
	if id, ok := svc.reg.SessionIDOf(token); ok && !svc.reg.Known(id) {
		if s.ciRelayFallback(w, r, svc, id) {
			return nil, nil, false
		}
	}
	sess, err := svc.reg.Authenticate(token)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="cloop-ci"`)
		ciRunErr(w, http.StatusUnauthorized, "ci_session_invalid",
			"the session token was not accepted: it expired, was revoked, or was never this hub's")
		return nil, nil, false
	}
	if !sess.Policy.RunsOnly {
		ciRunErr(w, http.StatusForbidden, "ci_session_kind",
			"this session relays to Anthropic: its rule's pipelines run their agent on the runner, so it starts no runs")
		return nil, nil, false
	}
	return svc, sess, true
}

// ciRunRequest is POST /api/ci/runs's body.
type ciRunRequest struct {
	Title       string `json:"title"`
	Description string `json:"description"`
}

// ciRunView is a pipeline's run as the pipeline reads it back.
type ciRunView struct {
	ID        string `json:"id"`
	Project   string `json:"project"`
	TaskID    int    `json:"task_id"`
	Run       string `json:"run"`
	Reason    string `json:"reason,omitempty"`
	Executor  string `json:"executor_id,omitempty"`
	StatusURL string `json:"status_url"`
	// Status is the task's: pending, in_progress, done, failed, skipped or
	// timed_out. Finished says it will not change again.
	Status   string `json:"status,omitempty"`
	Finished bool   `json:"finished"`
	// Result is what the agent reported, bounded.
	Result string `json:"result,omitempty"`
	// Running says the project's run is in progress.
	Running bool `json:"running"`
}

// maxCIRunResult bounds the result a pipeline reads back.
const maxCIRunResult = 16 << 10

// handleCIRunCreate serves POST /api/ci/runs: a pipeline hands the hub a task
// to run in a sandbox reserved for it.
func (s *Server) handleCIRunCreate(w http.ResponseWriter, r *http.Request) {
	_, sess, ok := s.ciRunSession(w, r)
	if !ok {
		return
	}
	var req ciRunRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCIRunBody}) {
		return
	}
	req.Title = strings.TrimSpace(req.Title)
	switch {
	case req.Title == "":
		ciRunErr(w, http.StatusBadRequest, "invalid_input", "a run needs a title: what the agent should do")
		return
	case len(req.Title) > statedb.MaxPipelineTaskTitle:
		ciRunErr(w, http.StatusBadRequest, "invalid_input",
			fmt.Sprintf("the title is %d bytes, at most %d", len(req.Title), statedb.MaxPipelineTaskTitle))
		return
	case len(req.Description) > statedb.MaxPipelineTaskDescription:
		ciRunErr(w, http.StatusBadRequest, "invalid_input",
			fmt.Sprintf("the description is %d bytes, at most %d", len(req.Description), statedb.MaxPipelineTaskDescription))
		return
	}

	cp, err := s.controlPlaneDB()
	if err != nil {
		ciRunErr(w, http.StatusServiceUnavailable, "ci_unavailable", "the hub's control plane cannot be read just now")
		return
	}
	defer cp.Close() //nolint:errcheck
	row, err := cp.GetCIPipelineRule(sess.RuleID)
	switch {
	case errors.Is(err, statedb.ErrCIPipelineRuleNotFound):
		ciRunErr(w, http.StatusForbidden, "ci_rule_gone", "the rule that admitted this pipeline no longer exists")
		return
	case err != nil:
		ciRunErr(w, http.StatusServiceUnavailable, "ci_unavailable", "the pipeline's rule cannot be read just now")
		return
	}
	// The rule decides whether its pipelines run in sandboxes, and a
	// session outlives no change of it (edits revoke); this holds if one did.
	if !row.Sandboxed {
		ciRunErr(w, http.StatusForbidden, "ci_session_kind",
			"the rule that admitted this pipeline no longer runs its pipelines in sandboxes")
		return
	}
	project := strings.TrimSpace(row.Project)
	if project == "" || !s.isRegisteredProject(project) {
		ciRunErr(w, http.StatusConflict, "ci_rule_project_missing",
			"the pipeline's rule names no project registered on this hub, so there is nowhere to run its task")
		return
	}
	// The sandbox, checked before the task exists, so a pipeline whose
	// project cannot run where it may is told so and leaves nothing behind.
	if code, msg := s.ciRunPreflight(project, row.ID); code != "" {
		status := http.StatusConflict
		if code == "pipeline_not_on_executor" {
			status = http.StatusForbidden
		}
		ciRunErr(w, status, code, msg)
		return
	}

	// The run is recorded before its task exists, and counted against the
	// session as it is: a session starts at most its rule's request budget
	// of runs, however many requests arrive at once, so a token that leaked
	// from a job starts no more than the job could have.
	pipeline := ciSessionLabel(sess)
	run := statedb.CIRunRow{ID: newCIRunID(), SessionID: sess.ID, RuleID: row.ID, RuleName: row.Name,
		Project: project, Pipeline: pipeline, Repository: sess.Repository, RunURL: sess.RunURL,
		CreatedAt: time.Now().UTC()}
	if err := cp.ReserveCIRun(run, sess.Policy.MaxRequests); err != nil {
		if errors.Is(err, statedb.ErrCIRunsSpent) {
			ciRunErr(w, http.StatusTooManyRequests, "ci_runs_spent",
				fmt.Sprintf("this session has started its %d runs; federate again for more", sess.Policy.MaxRequests))
			return
		}
		ciRunErr(w, http.StatusServiceUnavailable, "ci_unavailable", "the run could not be recorded: "+err.Error())
		return
	}
	_, _ = cp.PruneCIRuns(time.Now().Add(-ciRunsMinAge), ciRunsKeep)
	pdb, err := openScheduleProject(project)
	if err != nil {
		_ = cp.DecideCIRun(run.ID, "", ciRunFailed, "the project's database could not be opened")
		ciRunErr(w, http.StatusServiceUnavailable, "ci_unavailable", "the project's database cannot be opened just now")
		return
	}
	task, err := pdb.AddPipelineTask(statedb.PipelineTask{RunID: run.ID, Title: req.Title,
		Description: req.Description, Pipeline: pipeline, RunURL: sess.RunURL, Rule: row.Name}, "ci:"+row.Name)
	_ = pdb.Close()
	if err != nil {
		_ = cp.DecideCIRun(run.ID, "", ciRunFailed, "the task could not be added")
		ciRunErr(w, http.StatusServiceUnavailable, "ci_unavailable", "the task could not be added: "+err.Error())
		return
	}
	run.TaskID = task.ID
	if err := cp.SetCIRunTask(run.ID, task.ID); err != nil {
		// The task stands with a record nobody could read it back by: set
		// it aside rather than let a later run take it up.
		s.skipPipelineTask(project, task.ID, run.ID, "the hub could not record the pipeline's run")
		ciRunErr(w, http.StatusServiceUnavailable, "ci_unavailable", "the run could not be recorded: "+err.Error())
		return
	}
	s.auditCIRun(cp, auditaction.ActionCIRunRequested, run, "")
	s.announcePipelineTask(project, task)

	dec := s.decidePipelineRun(run, true)
	s.settlePipelineDecision(cp, &run, dec)
	jsonOK(w, s.ciRunViewOf(r, run))
}

// handleCIRunStatus serves GET /api/ci/runs/{id}: what became of a run this
// session started. Another session's run is not found, whoever asks.
func (s *Server) handleCIRunStatus(w http.ResponseWriter, r *http.Request) {
	_, sess, ok := s.ciRunSession(w, r)
	if !ok {
		return
	}
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, ciRunsPath+"/"))
	cp, err := s.controlPlaneDB()
	if err != nil {
		ciRunErr(w, http.StatusServiceUnavailable, "ci_unavailable", "the hub's control plane cannot be read just now")
		return
	}
	defer cp.Close() //nolint:errcheck
	run, err := cp.GetCIRun(id)
	if err != nil || run.SessionID != sess.ID {
		if err != nil && !errors.Is(err, statedb.ErrCIRunNotFound) {
			ciRunErr(w, http.StatusServiceUnavailable, "ci_unavailable", "the run cannot be read just now")
			return
		}
		ciRunErr(w, http.StatusNotFound, "not_found", "this session started no run "+id)
		return
	}
	jsonOK(w, s.ciRunViewOf(r, run))
}

// ciRunViewOf is run as its pipeline reads it: the decision, and the task's
// status and result as the project's database has them.
func (s *Server) ciRunViewOf(r *http.Request, run statedb.CIRunRow) ciRunView {
	v := ciRunView{ID: run.ID, Project: filepath.Base(run.Project), TaskID: run.TaskID, Run: run.Decision,
		Reason: run.Reason, Executor: run.ExecutorID, StatusURL: s.ciRunsURL(r) + "/" + run.ID}
	if name := s.projectNameForPath(run.Project); name != "" {
		v.Project = name
	}
	if run.TaskID > 0 {
		if pdb, err := openScheduleProject(run.Project); err == nil {
			// The task must still be the run's: a deleted task's id can be
			// a person's task now (statedb.IsPipelineTaskOf).
			if t, err := pdb.LoadTask(run.TaskID); err == nil && statedb.IsPipelineTaskOf(t, run.ID) {
				v.Status = string(t.Status)
				v.Finished = t.Status == pm.TaskDone || t.Status == pm.TaskFailed || t.Status == pm.TaskSkipped ||
					t.Status == pm.TaskTimedOut
				v.Result = clipRunes(t.Result, maxCIRunResult)
			} else if err == nil || errors.Is(err, statedb.ErrTaskNotFound) {
				// Deleted, or the id is somebody else's task now: the run's
				// task is gone, and will not come back.
				v.Status, v.Finished = "gone", true
			}
			_ = pdb.Close()
		}
	}
	v.Running = s.projectRunActive(run.Project)
	return v
}

// projectRunIsTheRules reports whether the run workDir has in progress was
// started for a CI/CD pipeline of rule ruleID, as the control plane recorded at
// its dispatch (harnessInitiator.Pipeline). A run nobody recorded, or one this
// process cannot read the record of, is not.
func (s *Server) projectRunIsTheRules(workDir, ruleID string) bool {
	dir := controlPlaneDir()
	if dir == "" {
		return false
	}
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		return false
	}
	defer db.Close() //nolint:errcheck
	rec, ok, err := readHarnessInitiator(db, workDir)
	if err != nil || !ok || rec.Stale || rec.Pipeline == "" || rec.Pipeline != ruleID {
		return false
	}
	describes, err := recordDescribesPausedRun(rec, workDir)
	return err == nil && describes
}

// clipRunes cuts s to at most n bytes on a rune boundary.
func clipRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && n < len(s) && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n] + "…"
}

// ciSessionLabel says who a session's pipeline is: repository@ref (workflow).
func ciSessionLabel(sess *claudeproxy.Session) string {
	label := sess.Repository
	if label == "" {
		label = sess.Subject
	}
	if sess.Ref != "" {
		label += "@" + sess.Ref
	}
	if sess.Workflow != "" {
		label += " (" + sess.Workflow + ")"
	}
	return label
}

// newCIRunID mints a run's public id.
func newCIRunID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("r%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// ciRunPreflight is why project's run could not land anywhere a pipeline of
// rule ruleID may run, as a code and a sentence, or "" when it could: checked
// before the pipeline's task exists. decidePipelineRun and the dispatch
// primitive check again.
func (s *Server) ciRunPreflight(project, ruleID string) (code, msg string) {
	if _, bound := s.poolOfProject(project); bound {
		return "pipeline_sandbox_is_pool", "the rule's project runs on an executor pool, and a pipeline's run goes " +
			"to an executor by name: bind the project to one of the rule's sandboxes"
	}
	registerBuiltinExecutors()
	ex, err := executor.ResolveBinding(project)
	if err != nil || ex == nil {
		return "pipeline_no_executor", "the rule's project has no executor to run on"
	}
	entries, err := executorAudience(ex.ID())
	if err != nil {
		return "ci_unavailable", "the executor's access list cannot be read just now"
	}
	switch pipelineSandboxVerdict(ex, audienceMembers(entries), ruleID) {
	case pipelineRefusalHost:
		return "pipeline_needs_sandbox", fmt.Sprintf("the rule's project runs on executor %s, which does not isolate "+
			"its runs from the hub's host, and a pipeline's payload runs only in a sandbox: bind the project to one "+
			"of the rule's sandboxes", ex.ID())
	case pipelineRefusalNotNamed:
		return "pipeline_not_on_executor", fmt.Sprintf("the rule's project runs on executor %s, which is not one of "+
			"the rule's sandboxes", ex.ID())
	case pipelineRefusalShared:
		return "pipeline_sandbox_shared", fmt.Sprintf("the rule's project runs on executor %s, which is shared with "+
			"people, and a pipeline's payload runs only in a sandbox reserved for pipelines", ex.ID())
	}
	return "", ""
}

// decidePipelineRun decides run's run: none while a review gate stops the
// project's plan first or a run is in progress, else one started acting for
// the pipeline — here, or by the member holding the project's device when
// handOff allows asking it.
func (s *Server) decidePipelineRun(run statedb.CIRunRow, handOff bool) ciRunDecision {
	workDir := run.Project
	if !s.isRegisteredProject(workDir) {
		return ciRunDecision{Decision: ciRunRefused, Reason: "the project is no longer registered on this hub"}
	}
	if ps, err := state.LoadLite(workDir); err == nil && ps != nil && ps.Plan != nil {
		if g := ps.Plan.WaitingGate(); g != nil {
			return ciRunDecision{Decision: ciRunHeld,
				Reason: fmt.Sprintf("review gate #%d (%s) waits for approval ahead of the task", g.ID, g.Title)}
		}
	}
	if s.projectRunActive(workDir) {
		// The task waits its turn in that run only when a pipeline of the
		// same rule started it: that run acts for no person, in a sandbox
		// whose list names the rule. Any other run — a person's, another
		// rule's, or one nobody can name — would carry the task out on
		// somebody else's account, or where the rule never sent it.
		if !s.projectRunIsTheRules(workDir, run.RuleID) {
			return ciRunDecision{Decision: ciRunRefused,
				Reason: "the project is running work this pipeline's rule did not start; run the pipeline again once it ends"}
		}
		return ciRunDecision{Decision: ciRunJoined}
	}
	acct := s.pipelineAccount(run.RuleID)
	if acct.unavailable != nil {
		return ciRunDecision{Decision: ciRunRefused, Reason: acct.unavailable.Error()}
	}
	refusal, ex, err := s.pipelineRunRefusal(workDir, acct)
	exID := ""
	if ex != nil {
		exID = ex.ID()
	}
	switch {
	case err != nil:
		return ciRunDecision{Decision: ciRunFailed, Reason: err.Error(), Executor: exID}
	case refusal != "":
		return ciRunDecision{Decision: ciRunRefused, Reason: refusal, Executor: exID}
	}
	// A project on a device whose connection another member holds: that
	// member checks everything again and starts it.
	if m, ok := s.dispatchMember(workDir); ok {
		if !handOff {
			return ciRunDecision{Decision: ciRunFailed, Executor: exID,
				Reason: "the project's device is connected to another hub member, which was asked already"}
		}
		return s.handOffPipelineRun(m, run, exID)
	}
	dec := s.startPipelineRun(workDir, run, acct)
	if dec.Executor == "" {
		dec.Executor = exID
	}
	return dec
}

// pipelineAccount is the account a run of CI/CD pipeline rule ruleID acts
// for: the pipeline and no person, held to its rule as the rule stands now.
func (s *Server) pipelineAccount(ruleID string) *resumeAccount {
	acct := &resumeAccount{who: s.harnessWhoForPipeline(ruleID), basis: actedForStarter}
	cp, err := s.controlPlaneDB()
	if err != nil {
		acct.unavailable = &starterUnavailableError{Basis: acct.basis, Reason: reasonUnread, Cause: err.Error(),
			AnyExecutor: true, Transient: true, Pipeline: ruleID}
		return acct
	}
	defer cp.Close() //nolint:errcheck
	if reason, cause, transient := s.ciRuleStanding(cp, ruleID); reason != "" {
		acct.unavailable = &starterUnavailableError{Basis: acct.basis, Reason: reason, Cause: cause,
			AnyExecutor: true, Transient: transient, Pipeline: ruleID}
	}
	return acct
}

// pipelineRunRefusal is why a run of workDir acting for acct's pipeline is
// refused, "" when nothing refuses it, with the executor it would go to: what
// a person's Run is held to, with the pipeline in the person's place — where
// the project lives and its customer, a move, the executor's policy and its
// reservation, the harness credential the sandbox gets, the project's and
// the host's daily budgets and the disk floor. err: a check that could not be
// made just now.
func (s *Server) pipelineRunRefusal(workDir string, acct *resumeAccount) (string, executor.Executor, error) {
	acct.workDir = workDir
	if err := checkDispatchConfinement(workDir); err != nil {
		return err.Error(), nil, nil
	}
	if err := checkCustomerAdmitsRun(workDir); err != nil {
		if _, held := asCustomerHold(err); held {
			return err.Error(), nil, nil
		}
		var hold *customerHoldError
		if errors.As(err, &hold) {
			return err.Error(), nil, nil
		}
		return "", nil, err
	}
	if err := checkNoOpenMove(workDir); err != nil {
		var moving *projectMovingError
		if errors.As(err, &moving) {
			return err.Error(), nil, nil
		}
		return "", nil, err
	}
	if _, bound := s.poolOfProject(workDir); bound {
		return "the project runs on an executor pool, and a pipeline's run goes to an executor by name", nil, nil
	}
	registerBuiltinExecutors()
	ex, err := executor.Resolve(workDir)
	if err != nil {
		return err.Error(), nil, nil
	}
	if err := checkFeatureExecutor(workDir, ex); err != nil {
		return err.Error(), ex, nil
	}
	if err := checkCustomerExecutor(workDir, ex); err != nil {
		return err.Error(), ex, nil
	}
	clear := newResumeClearance(acct)
	if err := checkPipelineReservation(ex, clear); err != nil {
		if res, ok := asPipelineReservation(err); ok && res.Reason == pipelineRefusalUnreadable {
			return "", ex, err
		}
		return err.Error(), ex, nil
	}
	if _, err := clear.settle(ex, workDir); err != nil {
		if su, ok := errStarterUnavailable(err); ok && su.Transient {
			return "", ex, err
		}
		return err.Error(), ex, nil
	}
	cfg, err := s.governingConfig(workDir)
	if err != nil || cfg == nil {
		cfg = config.Default()
	}
	global, _ := globalbudget.Load()
	if err := budget.Exceeded(workDir, cfg.Budget, global); err != nil {
		return err.Error(), ex, nil
	}
	if why := s.scheduleDiskRefusal(workDir, cfg, ex); why != "" {
		return why, ex, nil
	}
	return "", ex, nil
}

// pipelinePayer is whom a pipeline's run is billed to on the hub's ledger:
// the pipeline, by its rule.
func pipelinePayer(ruleID string) string { return "ci-pipeline:" + ruleID }

// startPipelineRun starts workDir's run on this member, acting for run's
// pipeline: what handleRun does after its gates, with the pipeline in place of
// the person and no person's concurrency slot.
func (s *Server) startPipelineRun(workDir string, run statedb.CIRunRow, acct *resumeAccount) ciRunDecision {
	if _, err := s.claimRun(workDir, ciRunHandler); err != nil {
		if errors.Is(err, errRunOwnedElsewhere) || errors.Is(err, errRunStarting) {
			// Someone started a run between the check and the claim: it
			// takes the task up.
			return ciRunDecision{Decision: ciRunJoined}
		}
		return ciRunDecision{Decision: ciRunFailed, Reason: err.Error()}
	}
	payer := pipelinePayer(run.RuleID)
	s.openSpendCursor(workDir, payer)
	ex, handle, err := startWorkloadAs(acct.envFor, newResumeClearance(acct), payer, workDir,
		[]string{s.selfExe(), "run"}, map[string]string{"handler": ciRunHandler},
		s.recordingRunHolding(workDir, ciRunHandler, nil))
	if err != nil {
		s.releaseRunClaim(workDir)
		d := workloadDecision(err)
		out := ciRunDecision{Decision: ciRunFailed, Reason: err.Error()}
		if d.Run == "refused" {
			out.Decision = ciRunRefused
		}
		if res, ok := asPipelineReservation(err); ok {
			out.Executor = res.Executor
		}
		return out
	}
	s.liveLogStartRun(workDir)
	streamCtx, cancelStream := context.WithCancel(context.Background())
	s.trackRunWithCancel(workDir, ex, handle.ID, cancelStream)
	s.broadcastRunState(workDir, true, true)
	s.publishRunState(workDir, true)
	s.log().Info(logger.EventSessionStart, 0, "ci: started a run for a pipeline's task",
		map[string]interface{}{"component": "ci", "project": workDir, "run": run.ID, "rule": run.RuleID,
			"task": run.TaskID, "executor": ex.ID()})
	lines, streamErr := ex.Stream(streamCtx, handle.ID)
	if streamErr != nil {
		// As handleRun: a run nobody can watch is not left marked running.
		cancelStream()
		s.liveLogSetRunning(workDir, false)
		s.untrackRun(workDir)
		s.broadcastRunState(workDir, false, true)
		s.publishRunState(workDir, false)
		return ciRunDecision{Decision: ciRunStarted, Executor: ex.ID(),
			Reason: "the run started, and its output cannot be followed: " + streamErr.Error()}
	}
	go s.consumeRunOutput(workDir, ex, handle.ID, lines, nil)
	return ciRunDecision{Decision: ciRunStarted, Executor: ex.ID()}
}

// settlePipelineDecision records dec as run's, audits it, and sets the task
// aside when no run will take it: a task left pending would run in whatever
// run starts next, long after the pipeline that sent it stopped waiting.
func (s *Server) settlePipelineDecision(cp *statedb.DB, run *statedb.CIRunRow, dec ciRunDecision) {
	run.Decision, run.Reason, run.ExecutorID, run.DecidedAt = dec.Decision, dec.Reason, dec.Executor, time.Now().UTC()
	if err := cp.DecideCIRun(run.ID, dec.Executor, dec.Decision, dec.Reason); err != nil {
		s.log().Warn(logger.EventAuthz, 0, "ci: record a pipeline run's decision",
			map[string]interface{}{"run": run.ID, "error": err.Error()})
	}
	s.auditCIRun(cp, auditaction.ActionCIRunDecided, *run, "")
	switch dec.Decision {
	case ciRunRefused, ciRunFailed:
		s.skipPipelineTask(run.Project, run.TaskID, run.ID, "not run: "+dec.Reason)
	}
}

// skipPipelineTask sets run runID's task aside if it still waits.
func (s *Server) skipPipelineTask(project string, taskID int, runID, why string) {
	pdb, err := openScheduleProject(project)
	if err != nil {
		return
	}
	skipped, err := pdb.SkipPendingPipelineTask(taskID, runID, why)
	_ = pdb.Close()
	if err == nil && skipped {
		if ps, err := state.LoadLite(project); err == nil && ps != nil {
			s.broadcastStateDiff(project, ps)
		}
	}
}

// announcePipelineTask tells dashboards watching project of the task a
// pipeline added, as an added task is told of.
func (s *Server) announcePipelineTask(project string, task *pm.Task) {
	if ps, err := state.LoadLite(project); err == nil && ps != nil {
		s.broadcastStateDiff(project, ps)
	}
	if raw, err := json.Marshal(map[string]any{"task": task}); err == nil {
		s.broadcastToProject(project, wsMessage{Type: "task_added", Data: raw})
	}
	state.LogEvent(project, state.EventRow{
		Type: state.EventTaskAdded, TaskID: task.ID, TaskTitle: task.Title, Step: state.NoStep,
		Message: fmt.Sprintf("Task #%d added by a CI/CD pipeline: %s", task.ID, task.Title),
	})
}

// auditCIRun writes a pipeline run's audit row.
func (s *Server) auditCIRun(cp *statedb.DB, action auditaction.Action, run statedb.CIRunRow, detail string) {
	payload, err := json.Marshal(map[string]any{
		"run_id": run.ID, "session_id": run.SessionID, "rule_id": run.RuleID, "rule_name": run.RuleName,
		"project": run.Project, "task_id": run.TaskID, "pipeline": run.Pipeline, "run_url": run.RunURL,
		"executor_id": run.ExecutorID, "decision": run.Decision, "reason": firstNonEmpty(run.Reason, detail),
	})
	if err != nil {
		payload = []byte(`{}`)
	}
	if err := cp.AppendAuditEvent(&statedb.AuditEvent{
		Timestamp: time.Now().UTC(), Actor: "ci:" + run.Pipeline, EventType: string(action),
		EntityType: "ci_run", EntityID: run.ID, Payload: string(payload),
	}); err != nil {
		s.log().Warn(logger.EventAuthz, 0, "ci: audit a pipeline run",
			map[string]interface{}{"run": run.ID, "error": err.Error()})
	}
}

// ── a run that ended without taking a joined task ──────────────────────────

// queuePipelineRedecide hands workDir, whose run just ended, to
// watchPipelineRedecide, unless it is not running or is backed up.
func (s *Server) queuePipelineRedecide(workDir string) {
	s.pipelineRedecideMu.Lock()
	ch := s.pipelineRedecide
	s.pipelineRedecideMu.Unlock()
	select {
	case ch <- workDir:
	default:
	}
}

// watchPipelineRedecide decides again the runs of pipeline tasks that joined
// a run of a project that has since ended (redecideJoinedPipelineRuns).
func (s *Server) watchPipelineRedecide(ctx context.Context) {
	defer recoverGoroutine("watchPipelineRedecide")
	s.pipelineRedecideMu.Lock()
	if s.pipelineRedecide == nil {
		s.pipelineRedecide = make(chan string, resumeNowBacklog)
	}
	ch := s.pipelineRedecide
	s.pipelineRedecideMu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return
		case workDir := <-ch:
			s.redecideJoinedPipelineRuns(workDir)
		}
	}
}

// redecideJoinedPipelineRuns decides again, once workDir's run has ended, the
// run of each pipeline task that joined it and still waits: the run had
// already found nothing left to do as the task was added (the case Task 20547
// found for schedules). The oldest such task's pipeline starts the next run.
func (s *Server) redecideJoinedPipelineRuns(workDir string) {
	if strings.TrimSpace(workDir) == "" {
		return
	}
	cp, err := s.controlPlaneDB()
	if err != nil {
		return
	}
	defer cp.Close() //nolint:errcheck
	runs, err := cp.WaitingCIRuns(filepath.Clean(workDir))
	if err != nil || len(runs) == 0 {
		return
	}
	pdb, err := openScheduleProject(workDir)
	if err != nil {
		return
	}
	waiting := make([]statedb.CIRunRow, 0, len(runs))
	for _, run := range runs {
		t, err := pdb.LoadTask(run.TaskID)
		switch {
		case err != nil || !statedb.IsPipelineTaskOf(t, run.ID):
			_ = cp.DecideCIRun(run.ID, run.ExecutorID, ciRunFailed, "the task is no longer in the project")
		case t.Status == pm.TaskPending:
			waiting = append(waiting, run)
		default:
			// The run took it: it is the run's now, however it ended.
			_ = cp.DecideCIRun(run.ID, run.ExecutorID, ciRunStarted, "")
		}
	}
	_ = pdb.Close()
	for i, run := range waiting {
		dec := s.decidePipelineRun(run, true)
		s.settlePipelineDecision(cp, &waiting[i], dec)
		switch dec.Decision {
		case ciRunStarted, ciRunHanded, ciRunJoined:
			// One run takes every waiting task; the rest joined it.
			for j := i + 1; j < len(waiting); j++ {
				_ = cp.DecideCIRun(waiting[j].ID, dec.Executor, ciRunJoined, "")
			}
			return
		case ciRunHeld:
			// The gate holds every waiting task alike; each stays held.
			return
		}
	}
}

// ── the cluster hand-off ───────────────────────────────────────────────────

// clusterAPICIRun asks the member holding a project's device to decide a
// pipeline's run (Task 20548).
const clusterAPICIRun = clusterAPIPrefix + "ci-run"

// handOffPipelineRun asks member m to decide run's run, and reports what it
// decided: a run it started is recorded as handed to it.
func (s *Server) handOffPipelineRun(m hubcluster.Member, run statedb.CIRunRow, exID string) ciRunDecision {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var reply ciRunDecision
	if err := s.clusterNode().Call(ctx, m, http.MethodPost, clusterAPICIRun,
		map[string]string{"run_id": run.ID}, &reply); err != nil {
		return ciRunDecision{Decision: ciRunFailed, Executor: exID,
			Reason: "the hub member holding the project's device (" + m.ID + ") could not be asked to start it: " +
				err.Error()}
	}
	if reply.Decision == ciRunStarted {
		reply.Decision = ciRunHanded
	}
	if reply.Executor == "" {
		reply.Executor = exID
	}
	return reply
}

// handleClusterCIRun serves clusterAPICIRun: another member asks this one,
// which holds the project's device, to decide a pipeline's run. Everything is
// read again from the shared database — the run, its task, which must still
// wait, and its rule — and every gate applied here.
func (s *Server) handleClusterCIRun(w http.ResponseWriter, r *http.Request) {
	var call struct {
		RunID string `json:"run_id"`
	}
	if !jsonbody.Decode(w, r, &call, jsonbody.Options{Limit: 4 << 10}) {
		return
	}
	cp, err := s.controlPlaneDB()
	if err != nil {
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer cp.Close() //nolint:errcheck
	run, err := cp.GetCIRun(strings.TrimSpace(call.RunID))
	if err != nil {
		jsonErr(w, err.Error(), http.StatusNotFound)
		return
	}
	if !s.isRegisteredProject(run.Project) {
		jsonErr(w, "not a registered project", http.StatusNotFound)
		return
	}
	pdb, err := openScheduleProject(run.Project)
	if err != nil {
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	t, err := pdb.LoadTask(run.TaskID)
	_ = pdb.Close()
	var dec ciRunDecision
	switch {
	case errors.Is(err, statedb.ErrTaskNotFound) || (err == nil && !statedb.IsPipelineTaskOf(t, run.ID)):
		dec = ciRunDecision{Decision: ciRunFailed, Reason: "the pipeline's task is no longer in the project"}
	case err != nil:
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	case t.Status != pm.TaskPending:
		dec = ciRunDecision{Decision: ciRunJoined, Reason: fmt.Sprintf("the task was %s by the time its run was decided", t.Status)}
	default:
		dec = s.decidePipelineRun(run, false)
	}
	jsonOK(w, dec)
}

// ── the operator's view ────────────────────────────────────────────────────

// handleCIPipelineRuns serves GET /api/ci/pipeline-runs: the runs pipelines
// started, newest first, for the CI/CD pipelines panel.
func (s *Server) handleCIPipelineRuns(w http.ResponseWriter, r *http.Request) {
	cp, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	defer cp.Close() //nolint:errcheck
	runs, err := cp.ListCIRuns(100)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	if runs == nil {
		runs = []statedb.CIRunRow{}
	}
	for i := range runs {
		if name := s.projectNameForPath(runs[i].Project); name != "" {
			runs[i].Project = name
		}
	}
	jsonOK(w, map[string]any{"runs": runs})
}
