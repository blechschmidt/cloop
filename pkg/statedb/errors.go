// Package statedb — typed sentinel errors.
//
// HTTP handlers, the orchestrator, and CLI commands need to distinguish a
// handful of well-known failure modes from a generic "something went wrong".
// The Go convention is to expose package-level sentinel errors and have
// callers use errors.Is to test against them. This file is the authoritative
// list for cloop's relational data layer.
//
// HTTP mapping (used by pkg/ui and pkg/apiserver via HTTPStatus below):
//
//	ErrTaskNotFound    → 404 Not Found
//	ErrProjectNotFound → 404 Not Found
//	ErrStaleVersion    → 409 Conflict
//	ErrDBLocked        → 503 Service Unavailable
//	ErrSchemaMismatch  → 500 Internal Server Error
//	ErrCorruptTaskColumn → 500 Internal Server Error
//	ErrScheduleNotFound  → 404 Not Found
//	ErrScheduleNameTaken, ErrFiringClaimed, ErrFiringNotDue,
//	ErrScheduleCannotFire, ErrScheduleOwned,
//	ErrScheduleBusy → 409 Conflict
//	schedule.ErrInvalid  → 400 Bad Request
//
// All these errors are safe targets for errors.Is. Internal helpers wrap
// driver errors with %w so the sentinel survives across package boundaries.
package statedb

import (
	"errors"
	"net/http"
	"strings"

	"github.com/blechschmidt/cloop/pkg/schedule"
)

// Sentinel errors. Add to this list — do not rename or reuse.
var (
	// ErrTaskNotFound indicates the requested task ID does not exist in the
	// project plan. Returned by lookup helpers in pkg/state and pkg/statedb.
	ErrTaskNotFound = errors.New("statedb: task not found")

	// ErrProjectNotFound indicates the working directory has no cloop project
	// (no state.db, no migratable state.json). Returned by state.Load.
	ErrProjectNotFound = errors.New("statedb: project not found")

	// ErrStaleVersion indicates an optimistic-concurrency check failed: the
	// caller's plan version no longer matches the on-disk version. Callers
	// should re-load and re-apply.
	ErrStaleVersion = errors.New("statedb: stale plan version")

	// ErrDBLocked indicates SQLite returned a busy/locked error that the
	// busy_timeout did not absorb (extreme contention or a long-running
	// writer in another process). Callers may retry the operation.
	ErrDBLocked = errors.New("statedb: database busy")

	// ErrSchemaMismatch indicates the on-disk schema is not what this binary
	// expects (corruption, partial migration, or a future binary's database
	// opened by an older one). Manual intervention is usually required.
	ErrSchemaMismatch = errors.New("statedb: schema mismatch")

	// ErrSchemaTooNew indicates the database has been migrated past the
	// highest migration this binary embeds — an older binary opened a
	// database a newer one moved forward.
	//
	// Distinct from ErrSchemaMismatch because the remedy is different: this
	// is fixed by running a different binary, not by repairing the database.
	// Errors carrying it also satisfy errors.Is for ErrSchemaMismatch, so
	// callers that only handle the general case keep working. The detail —
	// both versions, and which build applied the newer schema — is in
	// *SchemaTooNewError, reachable with errors.As.
	ErrSchemaTooNew = errors.New("statedb: database schema is newer than this binary")

	// ErrExecutorNotFound indicates the requested execution backend is not
	// registered in the executors table. Callers must treat this as fatal
	// for the operation rather than falling back to host execution — see
	// pkg/executor's fail-closed resolution policy.
	ErrExecutorNotFound = errors.New("statedb: executor not found")

	// ErrBrokerSecretNotFound indicates no broker_secrets row has the
	// requested ID. Like ErrExecutorNotFound this is fatal for the
	// operation: a caller must never substitute a different credential for
	// one it could not find.
	ErrBrokerSecretNotFound = errors.New("statedb: broker secret not found")

	// ErrBrokerGrantNotFound indicates no broker_grants row has the
	// requested ID.
	ErrBrokerGrantNotFound = errors.New("statedb: broker grant not found")

	// ErrInjectionBindingNotFound indicates no secret_injection_bindings row
	// has the requested ID (Task 20537).
	ErrInjectionBindingNotFound = errors.New("statedb: injection binding not found")

	// ErrGrantRequestNotFound indicates no secret_grant_requests row has the
	// requested ID (Task 20271). Distinct from ErrBrokerGrantNotFound because
	// the two answer different questions: an unknown grant means the
	// authorisation does not exist, while an unknown request means nobody ever
	// asked — and a decide call that confused them would report "already
	// decided" for an id that was simply mistyped.
	ErrGrantRequestNotFound = errors.New("statedb: grant request not found")

	// ErrEgressGrantNotFound indicates no egress_grants row has the
	// requested ID. Like the broker sentinels this is fatal for the
	// operation: a caller must never fall back to a different egress policy
	// than the one it asked for.
	ErrEgressGrantNotFound = errors.New("statedb: egress grant not found")

	// ErrExecutorHealthNotFound indicates the executor has no health record:
	// the scheduler has never probed it. Callers must not read this as
	// "healthy" — an unobserved executor is unknown, not ready.
	ErrExecutorHealthNotFound = errors.New("statedb: executor health not found")

	// ErrExecutorSessionNotFound indicates no executor_sessions row has the
	// requested ID.
	ErrExecutorSessionNotFound = errors.New("statedb: executor session not found")

	// ErrExecutorSessionClaimLost indicates a conditional requeue matched no
	// row: another supervisor already claimed the session, or it is no longer
	// running. This is the exactly-once signal, and it is a distinct error
	// because "someone else is failing this over" must never be retried as if
	// it were a transient fault — doing so is how the same work ends up
	// running twice.
	ErrExecutorSessionClaimLost = errors.New("statedb: executor session claim lost")

	// ErrAPITokenNotFound indicates no api_tokens row has the requested ID.
	//
	// On the verification path this is an ordinary outcome, not a fault: it
	// is what a forged or already-purged token id looks like. Callers must
	// answer it exactly as they answer a bad secret — an unauthenticated
	// caller must not be able to use the difference to learn which token ids
	// exist.
	ErrAPITokenNotFound = errors.New("statedb: api token not found")

	// ErrSessionNotFound indicates no sessions row has the requested id.
	//
	// Like ErrAPITokenNotFound this is an ordinary outcome on the
	// authentication path, not a fault: it is what a forged cookie, a cookie
	// from before a restart that wiped the database, and a session an
	// administrator just terminated all look like. All three must produce the
	// same answer to the caller.
	ErrSessionNotFound = errors.New("statedb: session not found")

	// ErrDeviceAuthorizationNotFound indicates no device_authorizations row
	// has the requested device code or user code (Task 20412). An ordinary
	// outcome: a mistyped user code, and a device code that expired and was
	// swept, look exactly like this, and must be answered alike.
	ErrDeviceAuthorizationNotFound = errors.New("statedb: device authorization not found")

	// ErrRoleBindingNotFound indicates no role_bindings row has the requested
	// id. Unlike the two above this is a genuine operator error rather than an
	// expected outcome — binding ids are only ever obtained by listing the
	// table — so callers should surface it instead of absorbing it.
	ErrRoleBindingNotFound = errors.New("statedb: role binding not found")

	// ErrCorruptTaskColumn indicates a task row holds a JSON-encoded column
	// that could not be decoded (Task 20297).
	//
	// Only raised for columns where dropping the value would change what the
	// program does rather than what it displays: depends_on, whose empty value
	// pm.DepsReady reads as "no prerequisites, may run", and on_success and
	// on_failure, whose empty value lets both branches of a branched plan run
	// (Task 20361). Fatal to the load on purpose: the alternative is admitting
	// a task ahead of work it depends on, and the error names the task and
	// column so the row can be repaired. Columns that are safe to drop are
	// reported through the sink in taskcolumns.go instead and do not produce
	// this error.
	ErrCorruptTaskColumn = errors.New("statedb: corrupt task column")

	// ErrCIPipelineRuleNotFound indicates no ci_pipeline_rules row carries the
	// requested id (Task 20278).
	//
	// Surfaced rather than absorbed. A rule id is only ever obtained from a
	// listing, so not finding one means the operator's view is stale — most
	// likely because a second maintainer deleted the same rule concurrently —
	// and a PUT that silently recreated it would resurrect an allowlist entry
	// somebody had just decided to remove.
	ErrCIPipelineRuleNotFound = errors.New("statedb: ci pipeline rule not found")

	// ErrProjectMemberNotFound indicates no project_members row names the
	// requested identity on the requested project (Task 20366). An ordinary
	// answer — "that person is not on this project" — which the REST layer
	// reports as 404 and the CLI as a plain sentence.
	ErrProjectMemberNotFound = errors.New("statedb: project member not found")

	// ErrTeamNotFound indicates no teams row has the requested slug (Task
	// 20478). Returned when a team is changed, deleted or given a member, and
	// when a project is shared with a team that does not exist — a share
	// naming a missing team would grant nothing today and, should somebody
	// later create a team under that slug, everything to its members.
	ErrTeamNotFound = errors.New("statedb: team not found")

	// ErrTeamExists indicates a team with the requested slug already exists.
	ErrTeamExists = errors.New("statedb: team already exists")

	// ErrSecretLeaseNotFound indicates no secret_leases row names the lease
	// (Task 20382): it was released, swept, or recorded by a binary that
	// predates the table.
	ErrSecretLeaseNotFound = errors.New("statedb: secret lease not found")

	// ErrProxySessionNotFound indicates no proxy_sessions row names the
	// session (Task 20383): it was retired, recorded by a binary that predates
	// the table, or never recorded — a session nothing could restore.
	ErrProxySessionNotFound = errors.New("statedb: proxy session not found")

	// ErrCISessionNotFound indicates no ci_sessions row names the session
	// (Task 20390): it was retired, minted by a binary that predates the
	// table, or never recorded — a session nothing could restore.
	ErrCISessionNotFound = errors.New("statedb: CI session not found")

	// ErrAttachmentNotFound indicates no task_attachments row names the
	// attachment on the task asked about (Task 20428): it was deleted, it
	// belongs to another task, or it never existed.
	ErrAttachmentNotFound = errors.New("statedb: attachment not found")

	// ErrAttachmentExists indicates a task_attachments row already holds the
	// id an attach was to record (Task 20513): a seeded run's file arriving a
	// second time under the id the run gave it.
	ErrAttachmentExists = errors.New("statedb: attachment already recorded")

	// ErrRequirementNotFound indicates no requirements row has the id asked
	// about, or no requirement_runs row the run id (Task 20458).
	ErrRequirementNotFound = errors.New("statedb: requirement not found")

	// ErrRequirementCheckRunning indicates a check of the project's
	// requirements is already running, on this hub member or another.
	ErrRequirementCheckRunning = errors.New("statedb: a requirements check is already running")

	// ErrRequirementSpecChanged indicates an import of the requirements spec
	// file would now do something other than what its importer reviewed: the
	// hub's requirements or the merge base changed in between (Task 20459).
	ErrRequirementSpecChanged = errors.New("statedb: the requirements changed since the import was reviewed")

	// ErrScheduleNotFound indicates no project_schedules row of the project
	// has the id asked about, or none that is live where a change needs one
	// (Task 20544).
	ErrScheduleNotFound = errors.New("statedb: schedule not found")

	// ErrScheduleNameTaken indicates another live schedule of the project has
	// the name, ignoring ASCII case.
	ErrScheduleNameTaken = errors.New("statedb: another schedule of the project has that name")

	// ErrFiringClaimed indicates the firing a claim named is no longer the
	// schedule's next: another process claimed it, or the schedule was
	// changed, disabled or deleted since the caller read it. The exactly-once
	// signal, like ErrExecutorSessionClaimLost: never to be retried as if it
	// were a transient fault, which is how one firing would create two tasks.
	ErrFiringClaimed = errors.New("statedb: the schedule's firing was already claimed")

	// ErrFiringNotDue indicates a claim named a firing that is still to come.
	ErrFiringNotDue = errors.New("statedb: the schedule's firing is not due")

	// ErrScheduleCannotFire indicates a claim found the schedule's stored
	// definition no longer compiles — a zone the zone database stopped
	// knowing — and disabled the schedule, with a note saying why.
	ErrScheduleCannotFire = errors.New("statedb: the schedule cannot fire, and was disabled")

	// ErrScheduleOwned indicates a change that would make a schedule fire —
	// an edit, an enabling — asked for by someone other than its owner, whom
	// it acts for, without taking it over (Task 20546). ScheduleOwnedError
	// names the owner.
	ErrScheduleOwned = errors.New("statedb: the schedule acts for someone else")

	// ErrScheduleBusy indicates a firing asked for out of turn that the
	// schedule's overlap policy refuses: an earlier task of it has not
	// finished (Task 20546).
	ErrScheduleBusy = errors.New("statedb: an earlier task of the schedule has not finished")
)

// classifyDriverErr inspects a raw error returned by the modernc.org/sqlite
// driver and wraps it in one of the typed sentinels above when the message
// matches a known failure mode. The original error is preserved via %w so
// callers can still call err.Error() for full driver context.
//
// Driver string-matching is unavoidable here — modernc.org/sqlite does not
// expose stable error code constants for these conditions — but it is
// confined to this single function so call sites only ever see typed
// errors.
func classifyDriverErr(err error) error {
	if err == nil {
		return nil
	}
	// Don't re-wrap errors that already carry one of our sentinels.
	if errors.Is(err, ErrDBLocked) ||
		errors.Is(err, ErrSchemaMismatch) ||
		errors.Is(err, ErrTaskNotFound) ||
		errors.Is(err, ErrProjectNotFound) ||
		errors.Is(err, ErrStaleVersion) ||
		errors.Is(err, ErrExecutorNotFound) ||
		// A decode failure is not a driver failure: the row came back
		// intact and SQLite is fine. Without this it would match the
		// "malformed" arm below and be reported as a schema problem,
		// sending the operator to migrate a database that needs one
		// column repaired.
		errors.Is(err, ErrCorruptTaskColumn) {
		return err
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "database is locked"),
		strings.Contains(lower, "database table is locked"),
		strings.Contains(lower, "sqlite_busy"),
		strings.Contains(lower, "busy"):
		return wrap(ErrDBLocked, err)
	case strings.Contains(lower, "no such table"),
		strings.Contains(lower, "no such column"),
		strings.Contains(lower, "malformed"),
		strings.Contains(lower, "schema"):
		return wrap(ErrSchemaMismatch, err)
	}
	return err
}

// wrap returns an error whose Is target is sentinel and whose Error message
// exposes the underlying driver detail.
func wrap(sentinel, inner error) error {
	return &wrappedErr{sentinel: sentinel, inner: inner}
}

type wrappedErr struct {
	sentinel error
	inner    error
}

func (w *wrappedErr) Error() string { return w.sentinel.Error() + ": " + w.inner.Error() }
func (w *wrappedErr) Unwrap() error { return w.inner }
func (w *wrappedErr) Is(target error) bool {
	return target == w.sentinel || errors.Is(w.inner, target)
}

// HTTPStatus returns the HTTP status code that best represents err for an
// API response. Unknown errors map to 500. Use this from any HTTP handler
// to keep status-code logic out of individual call sites.
//
//	if err != nil {
//	    jsonErr(w, err.Error(), statedb.HTTPStatus(err))
//	    return
//	}
func HTTPStatus(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, ErrTaskNotFound), errors.Is(err, ErrProjectNotFound),
		errors.Is(err, ErrExecutorNotFound), errors.Is(err, ErrAPITokenNotFound),
		errors.Is(err, ErrAttachmentNotFound), errors.Is(err, ErrRequirementNotFound),
		errors.Is(err, ErrScheduleNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrStaleVersion), errors.Is(err, ErrRequirementCheckRunning),
		errors.Is(err, ErrRequirementSpecChanged), errors.Is(err, ErrAttachmentExists),
		errors.Is(err, ErrScheduleNameTaken), errors.Is(err, ErrFiringClaimed), errors.Is(err, ErrFiringNotDue),
		errors.Is(err, ErrScheduleCannotFire), errors.Is(err, ErrScheduleOwned), errors.Is(err, ErrScheduleBusy):
		return http.StatusConflict
	case errors.Is(err, schedule.ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, ErrDBLocked):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrSchemaMismatch), errors.Is(err, ErrCorruptTaskColumn):
		return http.StatusInternalServerError
	default:
		return http.StatusInternalServerError
	}
}
