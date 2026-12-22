package ui

// schedules_dispatch.go: the hub fires schedules (Task 20545).
//
// The loop is pkg/scheduler's Dispatcher, run as the leader duty "schedules":
// one member of a cluster fires every project's schedules. This file is the
// hub's side of it, scheduleHost:
//
//   - Owner: whether the hub may still act for a schedule's owner. On a hub
//     with single sign-on a schedule acts for the person who owns it, so they
//     must still be someone the hub acts for — not offboarded, suspended or
//     denied, not denied on the project, not across the customer boundary —
//     and still a maintainer of the project, judged as a request of theirs
//     would be, with the claims of their latest live sign-in when there is
//     one. An owner who is none of that any more loses the schedule: the
//     claim disables it and the notifier tells the hub's channels. Where a
//     role could come from a claim only a sign-in carries and they have no
//     live one, nothing can be confirmed either way: the firing is skipped
//     as refused, and the schedule is kept.
//   - Preflight: the gates the dashboard's Run button applies, in its order,
//     for the owner instead of a request — where the project lives, its
//     customer, a move, the executor or pool it is bound to and its access
//     list, the owner's Claude or Copilot credential (the starter rules an
//     automatic resume follows), the owner's concurrency slot and daily
//     budget, the project's and the host's budgets, the disk floor, and the
//     Claude subscription caps. A refusal skips the firing: no task, no run.
//   - Dispatch: once the task exists, a run when the project has none,
//     through the Run button's own primitives — the cluster run claim,
//     startWorkloadAs with the owner's account and clearance, the owner's
//     concurrency slot held for the run's life, the run followed and settled
//     like any other. A project on an executor pool queues for a runner; one
//     on a device another member holds the connection to is handed to that
//     member. On a hub that refuses host processes, a project bound to the
//     host is refused by the same resolution every run meets: no firing ever
//     starts a harness on the hub's host there.
//   - RunActive: whether the project still has the run a task was recorded
//     as joining, asked once the record is in (Task 20556).
//   - Created: a schedule_instance WebSocket message to every dashboard whose
//     credential may read the project, on every member.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/approvalnotify"
	"github.com/blechschmidt/cloop/pkg/artifact"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/budget"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/diskusage"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executorpool"
	"github.com/blechschmidt/cloop/pkg/globalbudget"
	"github.com/blechschmidt/cloop/pkg/hubcluster"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/ratelimit"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/scheduler"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// scheduleHandler labels the runs a firing starts, as "run" labels Start's.
const scheduleHandler = "schedule"

// invalidateSchedules: a schedule changed on a member; the leader's
// dispatcher reads them again now.
const invalidateSchedules = "schedules"

// busTopicScheduleInstance carries a task a firing created to the other
// members, whose dashboards of the project are told of it.
const busTopicScheduleInstance = "schedule_instance"

// scheduleState is this member's schedule dispatcher, made when first needed.
type scheduleState struct {
	mu         sync.Mutex
	dispatcher *scheduler.Dispatcher
	// tune, when set before the dispatcher is made, adjusts its options: a
	// test's clock, poll and start delay.
	tune func(*scheduler.Options)
	// now, set when the server is made, is the clock a test build of the CLI
	// fires schedules by (SetScheduleClock); nil is the server's own.
	now func() time.Time
}

// scheduleDispatcher returns this member's dispatcher.
func (s *Server) scheduleDispatcher() *scheduler.Dispatcher {
	st := &s.schedules
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.dispatcher != nil {
		return st.dispatcher
	}
	opts := scheduler.Options{
		Member:           s.scheduleMemberID(),
		OpenControlPlane: s.openScheduleControlPlane,
		OpenProject:      openScheduleProject,
		Host:             scheduleHost{s: s},
		Alive:            s.scheduleMemberAlive,
		// Every firing settled moves its schedule's next and last firing:
		// the project's dashboards hear of it (Task 20546).
		Settled: s.scheduleSettled,
		Logf: func(format string, args ...any) {
			s.log().Warn(logger.EventStep, 0, fmt.Sprintf(format, args...),
				map[string]interface{}{"component": "schedules"})
		},
	}
	if st.now != nil {
		opts.Clock = movableClock{now: st.now}
	}
	if st.tune != nil {
		st.tune(&opts)
	}
	st.dispatcher = scheduler.New(opts)
	return st.dispatcher
}

// watchSchedules fires schedules for as long as this member leads.
func (s *Server) watchSchedules(ctx context.Context) {
	defer recoverGoroutine("watchSchedules")
	s.scheduleDispatcher().Run(ctx)
}

// schedulesChanged tells the dispatcher a schedule changed — created, edited,
// enabled — wherever it runs: this member's at once, the leader's over the
// bus.
func (s *Server) schedulesChanged() {
	s.scheduleDispatcher().Wake()
	s.publishInvalidate(invalidateSchedules, nil)
}

// openScheduleControlPlane opens the control plane for a pass. A hub with no
// state database yet has no schedules, and none is made for it.
func (s *Server) openScheduleControlPlane() (*statedb.DB, error) {
	path := state.DBPath(s.WorkDir)
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("the control plane has no state database at %s yet", path)
	}
	return s.controlPlaneDB()
}

// openScheduleProject opens a project's own database, where its tasks are.
// One whose database is not there — a directory removed, a volume not mounted
// — is an error rather than a database made where the project used to be.
func openScheduleProject(project string) (*statedb.DB, error) {
	path := state.DBPath(project)
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("the project has no state database at %s: %w", path, err)
	}
	db, err := statedb.Open(path)
	if err != nil {
		return nil, err
	}
	return db.AsProject(), nil
}

// scheduleMemberID names this process on the firings it claims: its member
// id, or its lease's, or — a hub holding neither, as a test's — its host and
// process.
func (s *Server) scheduleMemberID() string {
	if id := s.hubInstanceID(); id != "" {
		return id
	}
	host, _ := os.Hostname()
	return fmt.Sprintf("%s/%d", host, os.Getpid())
}

// scheduleMemberAlive reports whether the process that made a claim still
// serves this control plane. A standalone hub is the only process that fires,
// so a claim by any other id was made by one that has stopped.
func (s *Server) scheduleMemberAlive(id string) bool {
	if n := s.clusterNode(); n != nil {
		return n.IsAlive(id)
	}
	return id == s.scheduleMemberID()
}

// scheduleHost is the hub as the dispatcher asks it.
type scheduleHost struct{ s *Server }

func (h scheduleHost) Owner(_ context.Context, sc statedb.Schedule) scheduler.OwnerVerdict {
	return h.s.scheduleOwnerVerdict(sc)
}

func (h scheduleHost) Preflight(_ context.Context, sc statedb.Schedule) scheduler.Preflight {
	return h.s.schedulePreflight(sc)
}

func (h scheduleHost) Dispatch(_ context.Context, f statedb.Firing) scheduler.Decision {
	return h.s.dispatchScheduledRun(f, true)
}

// RunActive is the look decideScheduledRun takes before it answers that a
// task joined the project's run.
func (h scheduleHost) RunActive(_ context.Context, project string) bool {
	return h.s.projectRunActive(project)
}

func (h scheduleHost) Notice(sc statedb.Schedule, reason string, at time.Time) *statedb.ScheduleNotice {
	return h.s.scheduleDisabledNotice(sc, reason, at)
}

func (h scheduleHost) Created(f statedb.Firing) { h.s.pushScheduleInstance(f) }

func (h scheduleHost) Disabled(sc statedb.Schedule, reason string) {
	h.s.log().Warn(logger.EventStep, 0, "schedules: disabled a schedule",
		map[string]interface{}{"component": "schedules", "project": sc.Project, "schedule": sc.ID,
			"name": sc.Name, "owner": sc.Owner, "reason": reason})
	// The notifier sends the notice the claim recorded; this member's
	// notifier, if it leads, passes now rather than at its next scan.
	h.s.nudgeLocalApprovalNotify()
}

// ── whom a schedule acts for ───────────────────────────────────────────────

// scheduleOwnerKey is the identity a schedule's run acts for and is billed
// to: its owner, normalised; "" on a hub without sign-in, where the one
// operator is everyone.
func (s *Server) scheduleOwnerKey(sc statedb.Schedule) string {
	if !s.oidcEnabled() {
		return ""
	}
	return secretbroker.NormalizeOwner(sc.Owner)
}

// scheduleOwnerVerdict judges sc's owner; see the file comment.
func (s *Server) scheduleOwnerVerdict(sc statedb.Schedule) scheduler.OwnerVerdict {
	workDir := sc.Project
	if !s.isRegisteredProject(workDir) {
		// Removing a project deletes its schedules, so this is a registry
		// this member cannot read just now, or has not caught up with: the
		// firing stays due rather than a schedule being disabled for it.
		return scheduler.OwnerVerdict{Err: fmt.Errorf("%s is not a project registered on this hub member", workDir)}
	}
	if !s.oidcEnabled() {
		return scheduler.OwnerVerdict{} // one operator, who may run everything
	}
	owner := secretbroker.NormalizeOwner(sc.Owner)
	if owner == "" || owner == schedule.LocalOwner {
		return scheduler.OwnerVerdict{Lost: "it acts for the operator of a hub without sign-in, whom a hub with " +
			"sign-in has no account for; a maintainer of the project has to take it over"}
	}
	lost := func(why string) scheduler.OwnerVerdict {
		return scheduler.OwnerVerdict{Lost: "its owner, " + owner + ", " + why}
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		return scheduler.OwnerVerdict{Err: err}
	}
	defer db.Close() //nolint:errcheck
	standing, err := readOwnerStanding(db, owner)
	if err != nil {
		return scheduler.OwnerVerdict{Err: err}
	}
	// One clause for every way the hub may refuse to act for them — offboarded,
	// suspended at the identity provider, denied hub-wide or on the project,
	// outside the project's customer — as for a resume: which of those it is
	// belongs to the hub's operators and its log, not to the project's readers.
	const refused = "may no longer be acted for on this project"
	if standing.denied() {
		return lost(refused)
	}
	bindings, err := db.ListRoleBindings()
	if err != nil {
		return scheduler.OwnerVerdict{Err: err}
	}
	if s.projectDenial(bindings, owner, workDir) != nil {
		return lost(refused)
	}
	sub, live, err := s.ownerSubject(db, owner)
	if err != nil {
		return scheduler.OwnerVerdict{Err: err}
	}
	if !authz.CustomerAllows(s.subjectTenancy(sub), s.projectCustomer(workDir)) {
		return lost(refused)
	}
	if s.ownerMaintains(sub, workDir) {
		return scheduler.OwnerVerdict{}
	}
	if !live && s.claimBoundAuthority() {
		return scheduler.OwnerVerdict{Unconfirmed: "the hub cannot confirm that its owner, " + owner + ", is still a " +
			"maintainer of the project: a role there can come from a claim of their identity provider, and they " +
			"have not signed in to the hub recently"}
	}
	return lost("is no longer a maintainer of the project")
}

// ownerSubject is the subject a schedule's owner is judged as: who the owner
// key names, with the claims of their newest live sign-in when they have one
// (live). Never the quota enforcer's remembered subjects, which any API token's
// request overwrites.
func (s *Server) ownerSubject(db *statedb.DB, owner string) (*authz.Subject, bool, error) {
	id := identityFromOwnerKey(owner)
	if id == nil {
		return &authz.Subject{}, false, nil
	}
	sub := subjectFromIdentity(id)
	claims, found, err := db.SignInClaimsFor([]string{owner}, s.clock())
	if err != nil || !found {
		return sub, false, err
	}
	if claims.Email != "" {
		sub.Email = strings.ToLower(claims.Email)
	}
	if claims.Subject != "" {
		sub.Sub = claims.Subject
	}
	sub.Groups, sub.Roles, sub.Username, sub.OID = claims.Groups, claims.Roles, claims.Username, claims.OID
	return sub, true, nil
}

// ownerMaintains reports whether sub holds maintainer or more on workDir —
// project write and run start — under the policy a request of theirs would be
// judged by.
func (s *Server) ownerMaintains(sub *authz.Subject, workDir string) bool {
	allows := func(d authz.Decision) bool {
		return d.Allows(authz.PermProjectWrite) && d.Allows(authz.PermRunStart)
	}
	scope := s.workDirScope(workDir)
	if s.authzActive() {
		return allows(s.subjectAuthority(sub, scope))
	}
	if d, ok := s.membershipBinds(sub, scope); ok {
		return allows(d)
	}
	return true
}

// claimBoundAuthority reports whether anything in force grants authority by a
// claim only a sign-in carries — a role binding on a group, a role, a username
// or an oid claim, or a team that follows an identity-provider group — so that
// a judgement made without one can be wrong. Provisioned groups are not among
// them: the SCIM directory answers for those at every decision.
func (s *Server) claimBoundAuthority() bool {
	if s.Authz != nil {
		for _, b := range append(s.Authz.ConfiguredBindings(), s.Authz.RuntimeBindings()...) {
			if b.Deny {
				continue
			}
			switch b.Claim {
			case authz.ClaimGroup, authz.ClaimRole, authz.ClaimUsername, authz.ClaimOID:
				return true
			}
		}
	}
	for _, t := range s.teamStore().All() {
		if t.IdPGroup != "" {
			return true
		}
	}
	return false
}

// scheduleQuotaSubject is the subject a schedule's run is accounted against —
// its owner, with their live sign-in's claims when there is one — and whether
// those claims were live; nil on a hub without sign-in, where quotas have
// nobody to account.
func (s *Server) scheduleQuotaSubject(sc statedb.Schedule) (*authz.Subject, bool) {
	owner := s.scheduleOwnerKey(sc)
	if owner == "" || owner == schedule.LocalOwner {
		return nil, false
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		return quota.SubjectForIdentity(owner), false
	}
	defer db.Close() //nolint:errcheck
	sub, live, err := s.ownerSubject(db, owner)
	if err != nil {
		return quota.SubjectForIdentity(owner), false
	}
	return sub, live
}

// ── the gates ──────────────────────────────────────────────────────────────

// schedulePreflight applies the Run button's gates for sc's owner; see the
// file comment. A project with a run in progress gets the task into that run,
// so no gate of a new run applies to it.
func (s *Server) schedulePreflight(sc statedb.Schedule) scheduler.Preflight {
	workDir := sc.Project
	if s.projectRunActive(workDir) {
		return scheduler.Preflight{}
	}
	refusal, err := s.scheduleRunRefusal(sc, nil)
	if err != nil {
		return scheduler.Preflight{Err: err}
	}
	return scheduler.Preflight{Refused: refusal}
}

// scheduleRunRefusal is why a run of sc's project, started now acting for its
// owner, would be refused — "" when nothing refuses it — or an error when
// that could not be told. acct, when given, is the owner's account already
// resolved.
func (s *Server) scheduleRunRefusal(sc statedb.Schedule, acct *resumeAccount) (string, error) {
	workDir := sc.Project
	// Where the project lives, its customer and a move: what every dispatch
	// checks first, from the control plane.
	if err := checkDispatchConfinement(workDir); err != nil {
		return err.Error(), nil
	}
	if err := checkCustomerAdmitsRun(workDir); err != nil {
		if _, held := asCustomerHold(err); held {
			return err.Error(), nil
		}
		var hold *customerHoldError
		if errors.As(err, &hold) {
			return err.Error(), nil
		}
		return "", err
	}
	if err := checkNoOpenMove(workDir); err != nil {
		var moving *projectMovingError
		if errors.As(err, &moving) {
			return err.Error(), nil
		}
		return "", err
	}
	if acct == nil {
		acct = s.accountForStarter(workDir, s.scheduleOwnerKey(sc))
	}
	if su := acct.unavailable; su != nil {
		if su.Transient {
			return "", su
		}
		if su.AnyExecutor {
			return su.Error(), nil
		}
	}
	// Where it would run, and whether the owner may use it.
	var ex executor.Executor
	if poolID, bound := s.poolOfProject(workDir); bound {
		if why, err := s.schedulePoolRefusal(sc, poolID); err != nil || why != "" {
			return why, err
		}
	} else {
		registerBuiltinExecutors()
		resolved, err := executor.Resolve(workDir)
		if err != nil {
			return err.Error(), nil
		}
		ex = resolved
		if err := checkFeatureExecutor(workDir, ex); err != nil {
			return err.Error(), nil
		}
		if err := checkCustomerExecutor(workDir, ex); err != nil {
			return err.Error(), nil
		}
		if err := acct.check(ex); err != nil {
			if su, ok := errStarterUnavailable(err); ok && su.Transient {
				return "", err
			}
			return err.Error(), nil
		}
		// The executor's access list, judged for the owner as their own Run
		// would be — not as a resume's of a run already admitted.
		if why, err := s.scheduleAudienceRefusal(sc, ex.ID()); err != nil || why != "" {
			return why, err
		}
		// The owner's Claude or Copilot credential, as the run would get it.
		if _, err := newResumeClearance(acct).settle(ex, workDir); err != nil {
			if su, ok := errStarterUnavailable(err); ok && su.Transient {
				return "", err
			}
			return err.Error(), nil
		}
	}
	// The owner's concurrency slot and daily budget.
	if why := s.scheduleQuotaRefusal(sc); why != "" {
		return why, nil
	}
	// The project's and the host's daily budgets.
	cfg, err := s.governingConfig(workDir)
	if err != nil || cfg == nil {
		cfg = config.Default()
	}
	// Enforce's verdict without its alerts: nothing is announced for a run
	// that does not start.
	global, _ := globalbudget.Load()
	if err := budget.Exceeded(workDir, cfg.Budget, global); err != nil {
		return err.Error(), nil
	}
	// The disk floor: the hub's own volume, and the project's where the run
	// would write to this host's.
	if why := s.scheduleDiskRefusal(workDir, cfg, ex); why != "" {
		return why, nil
	}
	// The Claude subscription caps, of the account the run would use.
	if why := s.scheduleCapRefusal(workDir, cfg, ex, acct); why != "" {
		return why, nil
	}
	return "", nil
}

// scheduleQuotaRefusal is why the owner's quotas refuse a run: their daily
// budget spent (and none shared with them with room), or no concurrency slot
// free. The slot is taken and given straight back: the dispatch takes its own.
func (s *Server) scheduleQuotaRefusal(sc statedb.Schedule) string {
	e := s.quotas()
	subject, live := s.scheduleQuotaSubject(sc)
	if e == nil || subject == nil {
		return ""
	}
	if err := s.checkSubjectSpend(subject, !live); err != nil {
		return s.scheduleQuotaReason(sc, err)
	}
	if _, err := e.Admit(subject, quota.ResConcurrentTasks, 1); err != nil {
		return s.scheduleQuotaReason(sc, err)
	}
	e.Release(subject.Label(), quota.ResConcurrentTasks, 1)
	return ""
}

// scheduleQuotaReason says, in words the project's readers may see, that a
// quota of the schedule's owner refused the run — which one, never how much
// they spent — and logs the denial itself for the hub's operators.
func (s *Server) scheduleQuotaReason(sc statedb.Schedule, err error) string {
	s.log().Info(logger.EventAuthz, 0, "schedules: a quota of the schedule's owner refused its run",
		map[string]interface{}{"component": "schedules", "project": sc.Project, "schedule": sc.ID,
			"owner": sc.Owner, "denial": err.Error()})
	var d *quota.Denial
	if errors.As(err, &d) && d.Resource == quota.ResConcurrentTasks {
		return "the schedule's owner already has as many runs going as their quota allows"
	}
	return "the schedule's owner has used up their daily budget"
}

// scheduleDiskRefusal is why the disk floor refuses a run: the hub's state
// volume below it — every dispatch writes there — or, for a run on this host,
// the project's volume below the floor the run holds it to, where it would
// pause disk_low before doing anything.
func (s *Server) scheduleDiskRefusal(workDir string, cfg *config.Config, ex executor.Executor) string {
	if v := s.hubDisk(); v.Low {
		return fmt.Sprintf("the hub's state volume is below its free-space floor of %d MB", v.FloorMB)
	}
	if ex == nil || executor.IsolatesFromHost(ex) || cfg == nil {
		return ""
	}
	floor := int64(cfg.Orchestrator.EffectiveMinFreeDiskMB()) << 20
	if floor <= 0 {
		return ""
	}
	vols, err := s.probeVolumes(filepath.Join(workDir, ".cloop"), workDir)
	if err != nil {
		return ""
	}
	for _, v := range vols {
		if v.AgainstFloor(floor) == diskusage.FloorBelow {
			return fmt.Sprintf("the project's volume is below its free-space floor of %d MB, where a run would "+
				"pause at once", floor>>20)
		}
	}
	return ""
}

// scheduleCapRefusal is why the Claude subscription caps refuse a run of a
// claudecode project: a window of the account the run would use past the
// project's cap, or exhausted under budget.block_extra_usage. Judged only
// where that account is the owner's own login on this host (or the hub's,
// without sign-in); a sandboxed run's credential is checked by the run
// itself, which pauses with the cap's reset if it meets one.
func (s *Server) scheduleCapRefusal(workDir string, cfg *config.Config, ex executor.Executor, acct *resumeAccount) string {
	if ex == nil || executor.IsolatesFromHost(ex) || cfg == nil {
		return ""
	}
	cc := cfg.ClaudeCode
	capsSet := cc.MaxWeeklyPct > 0 || cc.MaxFiveHourPct > 0 || cc.MaxWeeklyOpusPct > 0 || cc.MaxWeeklySonnetPct > 0
	blockExtra := cfg.Budget.ShouldBlockExtraUsage()
	if !capsSet && !blockExtra {
		return ""
	}
	provider := cfg.Provider
	if st, err := state.LoadLite(workDir); err == nil && st != nil && st.Provider != "" {
		provider = st.Provider
	}
	if provider != "claudecode" {
		return ""
	}
	dir, ok := acct.usageDir()
	if !ok {
		return ""
	}
	usage, err := s.subscriptionUsage(dir)
	if err != nil || usage == nil {
		return "" // unreadable is not exhausted: the run checks again itself
	}
	if err := ratelimit.EnforceSubscriptionLimits(cc, blockExtra, usage.At(s.clock())); err != nil {
		return err.Error()
	}
	return ""
}

// schedulePoolRefusal is why the executor pool sc's project is bound to would
// not take its run, acting for its owner: the pool is gone or revoked, its
// access list does not admit the owner, it belongs to someone who may not read
// the project, or its runners cannot meet what the run needs.
func (s *Server) schedulePoolRefusal(sc statedb.Schedule, poolID string) (string, error) {
	_, why, err := s.schedulePool(sc, poolID)
	return why, err
}

// projectRunActive reports whether workDir has a run in progress anywhere in
// the cluster, or one about to start or waiting for a pool's runner — a run a
// new task joins without another being started.
func (s *Server) projectRunActive(workDir string) bool {
	if s.projectExecuting(workDir) || s.runStarting(workDir) || s.settlingRun(workDir) {
		return true
	}
	if n := s.clusterNode(); n != nil {
		if o, found, err := n.Lookup(ownerRun, workDir); err == nil && found && !o.Self && o.Alive {
			return true
		}
	}
	return s.poolRunQueued(workDir)
}

// ── the dispatch ───────────────────────────────────────────────────────────

// dispatchScheduledRun decides the run of the task firing f created: none
// while a review gate stops the plan first or a run is in progress, else one
// started acting for f's owner — here, in an executor pool's queue, or by the
// member holding the project's device when handOff allows asking it.
//
// For a firing a person asked for out of turn (Task 20546) f's owner is that
// person, and a reason the run was refused names them as such rather than as
// the schedule's owner, whom the run does not act for.
func (s *Server) dispatchScheduledRun(f statedb.Firing, handOff bool) scheduler.Decision {
	dec := s.decideScheduledRun(f, handOff)
	if f.RequestedBy != "" && dec.Reason != "" {
		dec.Reason = strings.NewReplacer("the schedule's owner", "the person who fired it now",
			"its owner, ", "the person who fired it now, ").Replace(dec.Reason)
	}
	return dec
}

// decideScheduledRun is dispatchScheduledRun's decision.
func (s *Server) decideScheduledRun(f statedb.Firing, handOff bool) scheduler.Decision {
	workDir := f.Project
	if !s.isRegisteredProject(workDir) {
		return scheduler.Decision{Run: schedule.RunRefused, Reason: "the project is no longer registered on this hub"}
	}
	if ps, err := state.LoadLite(workDir); err == nil && ps != nil {
		if ps.Plan != nil {
			if g := ps.Plan.WaitingGate(); g != nil {
				return scheduler.Decision{Run: schedule.RunHeld,
					Reason: fmt.Sprintf("review gate #%d (%s) waits for approval ahead of the task", g.ID, g.Title)}
			}
		}
		// A person stopped the project: the hub does not start it again by
		// itself, a schedule's firing included. The task waits for Run.
		if ps.Status == "paused" && ps.PausedFor(pausereason.CodeOperator) {
			return scheduler.Decision{Run: schedule.RunHeld,
				Reason: "a person stopped the project, and its run waits for someone to start it again"}
		}
	}
	if s.projectRunActive(workDir) {
		return scheduler.Decision{Run: schedule.RunJoined}
	}
	sc := statedb.Schedule{ID: f.ScheduleID, Project: workDir, Owner: f.Owner, Spec: schedule.Spec{Name: f.ScheduleName}}
	// Whom the run acts for is judged again: a run decided long after its
	// firing — by a member that took over — acts on the owner's standing now.
	switch v := s.scheduleOwnerVerdict(sc); {
	case v.Err != nil:
		return scheduler.Decision{} // undecided: a later pass asks again
	case v.Lost != "":
		return scheduler.Decision{Run: schedule.RunRefused, Reason: v.Lost}
	case v.Unconfirmed != "":
		return scheduler.Decision{Run: schedule.RunRefused, Reason: v.Unconfirmed}
	}
	acct := s.accountForStarter(workDir, s.scheduleOwnerKey(sc))
	refusal, err := s.scheduleRunRefusal(sc, acct)
	switch {
	case err != nil:
		return scheduler.Decision{} // undecided: a later pass asks again
	case refusal != "":
		return scheduler.Decision{Run: schedule.RunRefused, Reason: refusal}
	}
	// A project on a device whose connection another member holds: that
	// member checks everything again and starts it.
	if m, ok := s.dispatchMember(workDir); ok {
		if !handOff {
			return scheduler.Decision{Run: schedule.RunFailed,
				Reason: "the project's device is connected to another hub member, which was asked already"}
		}
		return s.handOffScheduledRun(m, f)
	}
	return s.startScheduledRun(f, sc, acct)
}

// startScheduledRun starts — or queues for its pool — the run of f's project
// on this member, acting for the schedule's owner: what handleRun does after
// its gates, with the owner in place of the request.
func (s *Server) startScheduledRun(f statedb.Firing, sc statedb.Schedule, acct *resumeAccount) scheduler.Decision {
	workDir := f.Project
	// The owner's concurrency slot, held for the run's life and given back
	// exactly once, as Start's is.
	var slot *heldSlot
	if e := s.quotas(); e != nil {
		if subject, live := s.scheduleQuotaSubject(sc); subject != nil {
			if err := s.checkSubjectSpend(subject, !live); err != nil {
				return scheduler.Decision{Run: schedule.RunRefused, Reason: s.scheduleQuotaReason(sc, err)}
			}
			if _, err := e.Admit(subject, quota.ResConcurrentTasks, 1); err != nil {
				return scheduler.Decision{Run: schedule.RunRefused, Reason: s.scheduleQuotaReason(sc, err)}
			}
			slot = s.holdRunSlot(subject.Label(), quota.ResConcurrentTasks, 1)
		}
	}
	payer := s.scheduleOwnerKey(sc)
	if payer == "" {
		payer = s.runIdentity(nil, workDir)
	}
	if poolID, bound := s.poolOfProject(workDir); bound {
		return s.queueScheduledPoolRun(f, sc, poolID, acct, payer, slot)
	}
	if owner, err := s.claimRun(workDir, scheduleHandler); err != nil {
		slot.giveBack()
		if errors.Is(err, errRunOwnedElsewhere) || errors.Is(err, errRunStarting) {
			// Someone started a run between the check and the claim: it
			// takes the task up.
			_ = owner
			return scheduler.Decision{Run: schedule.RunJoined}
		}
		return scheduler.Decision{Run: schedule.RunFailed, Reason: err.Error()}
	}
	s.openSpendCursor(workDir, payer)
	ex, handle, err := startWorkloadAs(acct.envFor, newResumeClearance(acct), payer, workDir,
		[]string{s.selfExe(), "run"}, map[string]string{"handler": scheduleHandler},
		s.recordingRunHolding(workDir, scheduleHandler, slot))
	if err != nil {
		slot.giveBack()
		s.releaseRunClaim(workDir)
		return workloadDecision(err)
	}
	s.liveLogStartRun(workDir)
	streamCtx, cancelStream := context.WithCancel(context.Background())
	s.trackRunWithCancel(workDir, ex, handle.ID, cancelStream)
	s.broadcastRunState(workDir, true, true)
	s.publishRunState(workDir, true)
	s.log().Info(logger.EventSessionStart, 0, "schedules: started a run for a schedule's task",
		map[string]interface{}{"component": "schedules", "project": workDir, "schedule": f.ScheduleID,
			"task": f.TaskID, "acted_for": acct.actedFor()})
	lines, streamErr := ex.Stream(streamCtx, handle.ID)
	if streamErr != nil {
		// As handleRun: a run nobody can watch is not left marked running.
		cancelStream()
		s.liveLogSetRunning(workDir, false)
		s.untrackRun(workDir)
		s.broadcastRunState(workDir, false, true)
		s.publishRunState(workDir, false)
		slot.giveBack()
		return scheduler.Decision{Run: schedule.RunStarted,
			Reason: "the run started, and its output cannot be followed: " + streamErr.Error()}
	}
	go s.consumeRunOutput(workDir, ex, handle.ID, lines, slot.giveBack)
	return scheduler.Decision{Run: schedule.RunStarted}
}

// redecideJoinedFirings decides again, once the run of workDir this member
// followed since `since` has ended and been settled, the run of each schedule
// firing whose task joined that run and is still waiting (Task 20547).
//
// A run on this filesystem reads the plan again at every task boundary, so a
// task a firing creates while it runs is taken in its turn — unless the run
// had already found nothing left to do and was ending: the firing saw a run in
// progress and recorded joined, and the task would wait for a person to press
// Run, with every later firing of a schedule that skips overlaps skipped
// behind it. The decision is the dispatcher's own (scheduler.RedecideJoined),
// so the run starts, or is refused, through the same gates, acting for the
// same person, as a firing at its time.
func (s *Server) redecideJoinedFirings(workDir string, since time.Time) {
	if since.IsZero() || strings.TrimSpace(workDir) == "" {
		return
	}
	path, err := filepath.Abs(workDir)
	if err != nil {
		return
	}
	cp, err := s.openScheduleControlPlane()
	if err != nil {
		return
	}
	defer cp.Close() //nolint:errcheck
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, r := range s.scheduleDispatcher().RedecideJoined(ctx, cp, filepath.Clean(path), since) {
		s.log().Info(logger.EventStep, 0, "schedules: decided again the run of a firing whose task the run it "+
			"joined never took", map[string]interface{}{"component": "schedules", "project": r.Project,
			"schedule": r.ScheduleID, "task": r.TaskID, "run": string(r.Run), "reason": r.Reason})
	}
}

// workloadDecision classifies a dispatch error the way Start answers it: one
// it answers with a client error is a refusal, any other a failure.
func workloadDecision(err error) scheduler.Decision {
	rec := &statusRecorder{header: http.Header{}}
	jsonWorkloadErr(rec, err)
	if rec.status >= 400 && rec.status < 500 {
		return scheduler.Decision{Run: schedule.RunRefused, Reason: err.Error()}
	}
	return scheduler.Decision{Run: schedule.RunFailed, Reason: err.Error()}
}

// statusRecorder is a ResponseWriter that keeps only the status.
type statusRecorder struct {
	header http.Header
	status int
}

func (r *statusRecorder) Header() http.Header { return r.header }

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return len(b), nil
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
}

// ── the cluster hand-off ───────────────────────────────────────────────────

// clusterAPIScheduleRun asks the member holding a project's device to decide
// the run of a schedule's task.
const clusterAPIScheduleRun = clusterAPIPrefix + "schedule-run"

// scheduleRunCall is what the leader sends.
type scheduleRunCall struct {
	Project    string    `json:"project"`
	ScheduleID string    `json:"schedule_id"`
	FireAt     time.Time `json:"fire_at"`
}

// handOffScheduledRun asks member m to decide the run of f's task, and reports
// what it decided: a run it started is recorded as handed to it.
func (s *Server) handOffScheduledRun(m hubcluster.Member, f statedb.Firing) scheduler.Decision {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var reply struct {
		Run    string `json:"run"`
		Reason string `json:"reason"`
	}
	err := s.clusterNode().Call(ctx, m, http.MethodPost, clusterAPIScheduleRun,
		scheduleRunCall{Project: f.Project, ScheduleID: f.ScheduleID, FireAt: f.FireAt}, &reply)
	if err != nil {
		return scheduler.Decision{Run: schedule.RunFailed,
			Reason: "the hub member holding the project's device (" + m.ID + ") could not be asked to start it: " +
				err.Error()}
	}
	run := schedule.Run(reply.Run)
	if run == schedule.RunStarted {
		run = schedule.RunHanded
	}
	return scheduler.Decision{Run: run, Reason: reply.Reason}
}

// handleClusterScheduleRun serves clusterAPIScheduleRun: the leader asks this
// member, which holds the project's device, to decide a schedule task's run.
// Everything is read again from the shared database — the firing must have
// created its task, which must still wait — and every gate applied here.
func (s *Server) handleClusterScheduleRun(w http.ResponseWriter, r *http.Request) {
	var call scheduleRunCall
	if !jsonbody.Decode(w, r, &call, jsonbody.Options{Limit: 64 << 10}) {
		return
	}
	if strings.TrimSpace(call.Project) == "" || !statedb.ValidScheduleID(call.ScheduleID) || call.FireAt.IsZero() {
		jsonErr(w, "project, schedule_id and fire_at are required", http.StatusBadRequest)
		return
	}
	if !s.isRegisteredProject(call.Project) {
		jsonErr(w, "not a registered project", http.StatusNotFound)
		return
	}
	cp, err := s.controlPlaneDB()
	if err != nil {
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer cp.Close() //nolint:errcheck
	sc, err := cp.Schedule(call.Project, call.ScheduleID)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	firings, err := cp.ScheduleFirings(call.Project, call.ScheduleID, 0)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	var f *statedb.Firing
	for i := range firings {
		if firings[i].FireAt.Equal(call.FireAt.UTC()) && firings[i].Outcome == string(schedule.OutcomeCreated) {
			f = &firings[i]
			break
		}
	}
	if f == nil {
		jsonErr(w, "no firing of that schedule at that time created a task", http.StatusConflict)
		return
	}
	// Whom the run acts for is the firing's: the schedule's owner, or for a
	// firing a person asked for out of turn, that person (Task 20546).
	// ScheduleFirings set it so; the schedule's owner is never put in its place.
	if f.Owner == "" {
		f.Owner = sc.Owner
	}
	pdb, err := openScheduleProject(call.Project)
	if err != nil {
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	t, err := pdb.LoadTask(f.TaskID)
	_ = pdb.Close()
	var dec scheduler.Decision
	switch {
	case errors.Is(err, statedb.ErrTaskNotFound):
		dec = scheduler.Decision{Run: schedule.RunSettled, Reason: "the task the firing created is no longer in the project"}
	case err != nil:
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	case !(t.ScheduleID == f.ScheduleID && t.FireAt != nil && t.FireAt.UTC().Equal(f.FireAt.UTC())):
		dec = scheduler.Decision{Run: schedule.RunSettled, Reason: "the task the firing created is no longer in the project"}
	case !t.IsWork():
		dec = scheduler.Decision{Run: schedule.RunGate}
	case t.Status != pm.TaskPending:
		dec = scheduler.Decision{Run: schedule.RunSettled,
			Reason: fmt.Sprintf("the task was %s by the time its run was decided", t.Status)}
	default:
		f.Task = t
		dec = s.dispatchScheduledRun(*f, false)
	}
	jsonOK(w, map[string]any{"ok": true, "run": string(dec.Run), "reason": dec.Reason})
}

// ── telling dashboards ─────────────────────────────────────────────────────

// scheduleInstanceEvent is the schedule_instance WebSocket message: a firing
// created a task in a project the recipient may read.
type scheduleInstanceEvent struct {
	// Project is the project's path, as the recipient's projects list names
	// it.
	Project    string `json:"project"`
	ScheduleID string `json:"schedule_id"`
	Schedule   string `json:"schedule"`
	FireAt     string `json:"fire_at"`
	TaskID     int    `json:"task_id"`
	Title      string `json:"title,omitempty"`
	// Gate marks a task that is a human review gate.
	Gate bool `json:"gate,omitempty"`
}

// pushScheduleInstance tells every dashboard that may read f's project, on
// every member, that its firing created a task.
func (s *Server) pushScheduleInstance(f statedb.Firing) {
	ev := scheduleInstanceEvent{Project: f.Project, ScheduleID: f.ScheduleID, Schedule: f.ScheduleName,
		FireAt: f.FireAt.UTC().Format(time.RFC3339), TaskID: f.TaskID}
	if f.Task != nil {
		ev.Title, ev.Gate = f.Task.Title, !f.Task.IsWork()
	}
	s.deliverScheduleInstance(ev)
	if n := s.clusterNode(); n != nil {
		n.Publish(busTopicScheduleInstance, f.Project, ev)
	}
}

// onBusScheduleInstance delivers another member's new instance to this
// member's dashboards.
func (s *Server) onBusScheduleInstance(ev hubcluster.Event) {
	var p scheduleInstanceEvent
	if err := ev.Decode(&p); err != nil || p.Project == "" {
		return
	}
	s.deliverScheduleInstance(p)
}

// deliverScheduleInstance sends ev to this member's dashboards whose
// credential may read its project, as that credential stands now: a socket on
// the project's own page, on the projects page, or on another project's. The
// recipients are listed under the lock, judged without it — the judgement can
// read the membership tables — and sent to under it if still there.
func (s *Server) deliverScheduleInstance(ev scheduleInstanceEvent) {
	entries := s.allProjectEntries()
	byPath := make(map[string]multiui.ProjectEntry, len(entries))
	for _, e := range entries {
		byPath[e.Path] = e
	}
	entry, ok := byPath[ev.Project]
	if !ok {
		return
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	msg := wsMessage{Type: "schedule_instance", Data: raw}
	s.hubMu.Lock()
	var clients []*hubClient
	for _, room := range s.hubClients {
		for hc := range room {
			clients = append(clients, hc)
		}
	}
	s.hubMu.Unlock()
	var to []*hubClient
	for _, hc := range clients {
		// The credential as it stands now: a session that ended, or a token
		// revoked, since the socket opened hears nothing.
		user, tok := hc.user, hc.token
		if hc.cred != (streamCredential{}) {
			u, t, _, ok := s.credentialAuthority(hc.cred)
			if !ok {
				continue
			}
			if u != nil {
				user = u
			}
			if t != nil {
				tok = t
			}
		}
		if s.streamCanRead(user, tok, entry, byPath) {
			to = append(to, hc)
		}
	}
	if len(to) == 0 {
		return
	}
	s.hubMu.Lock()
	defer s.hubMu.Unlock()
	present := map[*hubClient]bool{}
	for _, room := range s.hubClients {
		for hc := range room {
			present[hc] = true
		}
	}
	for _, hc := range to {
		if present[hc] {
			s.sendOrLag(hc, msg)
		}
	}
}

// ── the notice ─────────────────────────────────────────────────────────────

// scheduleDisabledNotice is the notifier's message about sc being disabled
// because its owner may no longer be acted for.
func (s *Server) scheduleDisabledNotice(sc statedb.Schedule, reason string, at time.Time) *statedb.ScheduleNotice {
	n := approvalnotify.Notice{
		Event: config.NotifyEventScheduleDisabled, At: at, Project: s.projectLabel(sc.Project),
		ScheduleID: sc.ID, ScheduleName: sc.Name, ScheduleOwner: sc.Owner, Reason: reason, FireAt: sc.NextRunAt,
		CustomerID: s.projectCustomer(sc.Project),
	}
	// Both spellings, as a budget alert carries them: a webhook may name its
	// customers by slug or by id.
	if n.CustomerID != "" {
		if store := s.customerStore(); store != nil {
			if c, ok := store.Get(n.CustomerID); ok {
				n.Customer = c.Slug
			}
		}
	}
	payload, err := json.Marshal(n)
	if err != nil {
		return nil
	}
	return &statedb.ScheduleNotice{Key: n.Key(), Event: n.Event, Payload: string(payload)}
}

// projectLabel names a project as its card does: its registry name, or its
// directory's.
func (s *Server) projectLabel(path string) string {
	for _, e := range s.allProjectEntries() {
		if e.Path == path && e.Name != "" {
			return e.Name
		}
	}
	return filepath.Base(path)
}

// ── executor pools ─────────────────────────────────────────────────────────

// poolRunQueued reports whether a run of workDir waits in its executor pool's
// queue for a runner.
func (s *Server) poolRunQueued(workDir string) bool {
	if _, bound := s.poolOfProject(workDir); !bound {
		return false
	}
	store, err := s.poolStore()
	if err != nil {
		return false
	}
	_, ok, err := store.DB().OpenPoolQueueEntry(workDir)
	return err == nil && ok
}

// schedulePool reads the executor pool sc's project is bound to and says why
// it would not take a run acting for sc's owner, as Start's queueing checks a
// person: the pool is gone or revoked, its access list does not admit the
// owner, it belongs to someone who may not read the project, or its runners
// cannot meet what the run needs.
func (s *Server) schedulePool(sc statedb.Schedule, poolID string) (executorpool.Pool, string, error) {
	workDir := sc.Project
	store, err := s.poolStore()
	if err != nil {
		return executorpool.Pool{}, "", fmt.Errorf("executor pools are unavailable: %w", err)
	}
	pool, err := store.Get(poolID)
	if errors.Is(err, executorpool.ErrNotFound) {
		return pool, fmt.Sprintf("the project is bound to executor pool %q, which does not exist", poolID), nil
	}
	if err != nil {
		return pool, "", fmt.Errorf("read executor pool %s: %w", poolID, err)
	}
	if pool.Revoked() {
		return pool, fmt.Sprintf("the project is bound to executor pool %s, which was revoked", pool.Name), nil
	}
	entries, err := store.Audience(pool.ID)
	if err != nil {
		return pool, "", fmt.Errorf("read executor pool %s's access list: %w", pool.Name, err)
	}
	if members := audienceMembers(entries); len(members) > 0 {
		subject, live := s.scheduleQuotaSubject(sc)
		if subject == nil || !authz.Admits(members, subject) {
			why := fmt.Sprintf("executor pool %s is restricted and the schedule's owner is not on its access list", pool.Name)
			if !live {
				why += " (an entry may admit them by a claim of their sign-in, which the hub cannot check without a " +
					"recent one)"
			}
			return pool, why, nil
		}
	}
	if pool.Owner != "" {
		ok, err := s.identityMayReadProject(pool.Owner, workDir)
		if err != nil || !ok {
			return pool, fmt.Sprintf("executor pool %s belongs to someone who may not read this project", pool.Name), nil
		}
	}
	req, err := poolRunRequirements(workDir)
	if err != nil {
		return pool, err.Error(), nil
	}
	if rej, rejected := pool.Admits(req); rejected {
		return pool, (&executor.PlacementError{Constraint: rej.Constraint, Rejections: []executor.Rejection{rej},
			Considered: 1}).Error(), nil
	}
	return pool, "", nil
}

// queueScheduledPoolRun queues f's project's run for its executor pool, acting
// for the schedule's owner and holding their slot, as Start queues one.
func (s *Server) queueScheduledPoolRun(f statedb.Firing, sc statedb.Schedule, poolID string, acct *resumeAccount,
	payer string, slot *heldSlot) scheduler.Decision {
	workDir := f.Project
	pool, why, err := s.schedulePool(sc, poolID)
	switch {
	case err != nil:
		slot.giveBack()
		return scheduler.Decision{Run: schedule.RunFailed, Reason: err.Error()}
	case why != "":
		slot.giveBack()
		return scheduler.Decision{Run: schedule.RunRefused, Reason: why}
	}
	store, err := s.poolStore()
	if err != nil {
		slot.giveBack()
		return scheduler.Decision{Run: schedule.RunFailed, Reason: err.Error()}
	}
	entries, err := store.Audience(pool.ID)
	if err != nil {
		slot.giveBack()
		return scheduler.Decision{Run: schedule.RunFailed, Reason: err.Error()}
	}
	req, err := poolRunRequirements(workDir)
	if err != nil {
		slot.giveBack()
		return scheduler.Decision{Run: schedule.RunRefused, Reason: err.Error()}
	}
	encoded, err := executorpool.EncodeRequirements(req)
	if err != nil {
		slot.giveBack()
		return scheduler.Decision{Run: schedule.RunFailed, Reason: err.Error()}
	}
	snap, _, _ := store.Snapshot(pool, s.poolAccessFor(store))
	reason := s.queuedReasonFor(store, pool, snap)
	row := statedb.PoolQueueRow{
		ID:           "q-" + artifact.NewRunID(),
		PoolID:       pool.ID,
		ProjectPath:  workDir,
		Handler:      scheduleHandler,
		Starter:      acct.actedFor(),
		Payer:        payer,
		AudienceFP:   executorpool.AudienceFingerprint(entries),
		Requirements: encoded,
		Slot:         marshalSlot(slot),
		Reason:       reason,
		Member:       s.hubInstanceID(),
	}
	if err := store.DB().EnqueuePoolRun(row); err != nil {
		slot.giveBack()
		switch {
		case errors.Is(err, statedb.ErrPoolRunAlreadyQueued):
			return scheduler.Decision{Run: schedule.RunJoined}
		case errors.Is(err, statedb.ErrExecutorPoolRevoked):
			return scheduler.Decision{Run: schedule.RunRefused, Reason: "executor pool " + pool.Name + " was revoked"}
		}
		return scheduler.Decision{Run: schedule.RunFailed, Reason: "queue the run: " + err.Error()}
	}
	// The slot belongs to the queue row now.
	store.AuditQueue(row, "queued", scheduler.Actor, reason)
	s.setPoolCapacityPause(workDir, reason)
	s.poolChanged(pool.ID)
	return scheduler.Decision{Run: schedule.RunQueued, Reason: reason}
}

// ── a project leaving the hub ──────────────────────────────────────────────

// dropProjectSchedules deletes the schedules of a project being removed from
// the hub. Keyed by path, a schedule left standing would fire, acting for its
// owner, in whatever is registered at the path next.
func (s *Server) dropProjectSchedules(r *http.Request, entry multiui.ProjectEntry) error {
	if _, err := os.Stat(state.DBPath(s.WorkDir)); err != nil {
		return nil // no control plane, so no schedule
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		return err
	}
	defer db.Close() //nolint:errcheck
	project, err := filepath.Abs(entry.Path)
	if err != nil {
		return err
	}
	gone, err := db.DeleteProjectSchedules(project, statedb.ScheduleChange{Actor: s.auditActor(r)})
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		s.broadcastAuditAppend(string(auditaction.ActionScheduleDelete))
	}
	return nil
}

// scheduleAudienceRefusal is why executor executorID's access list refuses a
// run acting for sc's owner, "" when it admits them: the list as their own Run
// would meet it, against who they are and the claims of their newest live
// sign-in. An entry only a sign-in's claims could match, for an owner with no
// live sign-in, is not taken to admit them.
func (s *Server) scheduleAudienceRefusal(sc statedb.Schedule, executorID string) (string, error) {
	if !s.oidcEnabled() {
		return "", nil // one operator, admitted everywhere their Run is
	}
	entries, err := executorAudience(executorID)
	if err != nil {
		return "", fmt.Errorf("read executor %s's access list: %w", executorID, err)
	}
	members := audienceMembers(entries)
	if len(members) == 0 {
		return "", nil
	}
	subject, live := s.scheduleQuotaSubject(sc)
	if subject != nil && authz.Admits(members, subject) {
		return "", nil
	}
	why := fmt.Sprintf("executor %s is restricted, and the schedule's owner is not on its access list", executorID)
	if !live {
		why += " (an entry may admit them by a claim of their sign-in, which the hub cannot check without a recent one)"
	}
	return why, nil
}
