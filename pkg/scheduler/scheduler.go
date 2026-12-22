// Package scheduler is the hub's schedule dispatcher (Task 20545): it fires
// every project's schedules.
//
// A schedule (pkg/schedule, stored by pkg/statedb in the hub's control plane)
// says when a project gets a new task, and whom the hub acts for when it
// creates one: the schedule's owner. The Dispatcher is the loop that acts on
// it. It runs on the hub-cluster member that leads — a leader duty, like the
// janitor and the knowledge sync schedule — and at every pass it
//
//  1. finishes what a stopped process left: claims that were to create a task
//     and did not (statedb.RecoverInstances), and tasks whose run nothing
//     decided (statedb.UndecidedRuns);
//  2. fires every schedule that is due, earliest first: it asks the hub
//     whether the owner may still be acted for (Host.Owner) and, for a firing
//     that is to create a task, whether a run of the project could start
//     (Host.Preflight); claims the firing with those verdicts, so that a
//     refused gate skips it and an owner the hub may not act for disables the
//     schedule; creates the task (statedb.FinishFiring); and decides its run
//     (Host.Dispatch).
//
// Between passes it sleeps until the earliest next firing, at most Poll, and
// wakes at once when told a schedule changed (Wake).
//
// Two dispatchers over one control plane — a leader that stalled while another
// was elected, or a hand-over in the middle of a pass — never create two tasks
// for one firing: the claim is a compare-and-swap in the control plane, the
// task's creation looks for the firing's task in the same transaction that
// creates it, and recording it is idempotent. A process that dies at any point
// leaves its firing pending or its run undecided, and the next pass of
// whichever member leads finishes it: at once when the member that claimed it
// is gone, after RecoverAfter otherwise.
//
// The catch-up after downtime is the store's: a firing claimed later than the
// grace is decided by the schedule's missed-run policy, and one claim covers
// every firing that came due meanwhile, so a hub that was down for a day fires
// each schedule at most once when it comes back, never a burst.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Defaults.
const (
	// DefaultPoll is the longest a dispatcher sleeps between two reads of the
	// schedules: what bounds how late it notices a schedule another process
	// changed without telling it (Wake).
	DefaultPoll = 15 * time.Second
	// DefaultStartDelay is how long a newly elected leader waits before its
	// first pass, so a hub that just started settles first.
	DefaultStartDelay = 5 * time.Second
	// DefaultConcurrency bounds how many projects one pass fires at once. A
	// project's own schedules are fired one after another.
	DefaultConcurrency = 4
	// DefaultMaxPerPass bounds the firings one pass claims; a pass that
	// reached it is followed by the next at once.
	DefaultMaxPerPass = 200
	// Actor is whom the audit rows of a firing name.
	Actor = "scheduler"
)

// Clock is the dispatcher's time source. Tests drive a fake one.
type Clock interface {
	Now() time.Time
	// Timer returns a channel that receives once d has passed, and a
	// function that stops it.
	Timer(d time.Duration) (<-chan time.Time, func() bool)
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) Timer(d time.Duration) (<-chan time.Time, func() bool) {
	t := time.NewTimer(d)
	return t.C, t.Stop
}

// Host is what the dispatcher asks of the hub it runs in.
type Host interface {
	// Owner judges whether the hub may act for sc's owner on sc's project
	// now. It is asked before every firing.
	Owner(ctx context.Context, sc statedb.Schedule) OwnerVerdict
	// Preflight says, before a firing that is to create a task is claimed,
	// whether a run of sc's project could start for it acting for sc's
	// owner: the gates every run passes, as the Run button applies them.
	Preflight(ctx context.Context, sc statedb.Schedule) Preflight
	// Dispatch decides the run of the task firing f created: it starts one
	// acting for f.Owner when the project has none — applying every gate
	// again, since what they check may have changed since Preflight — or
	// says why it did not. A Decision with no Run leaves the run undecided,
	// for a later pass.
	Dispatch(ctx context.Context, f statedb.Firing) Decision
	// RunActive reports whether project has a run that a task created now
	// would join — one in progress, starting, being settled or queued for a
	// runner: the look Dispatch takes before it answers RunJoined, with
	// nothing done about it. The dispatcher asks it once a firing's task is
	// recorded as joined (decideRun).
	RunActive(ctx context.Context, project string) bool
	// Notice is the notifier's message about sc being disabled because its
	// owner may no longer be acted for (reason), recorded in the same
	// transaction as the disabling; nil for none.
	Notice(sc statedb.Schedule, reason string, at time.Time) *statedb.ScheduleNotice
	// Created is told of every task a firing created, by this process.
	Created(f statedb.Firing)
	// Disabled is told of every schedule this process disabled.
	Disabled(sc statedb.Schedule, reason string)
}

// OwnerVerdict is Host.Owner's answer.
type OwnerVerdict struct {
	// Lost says why the owner may no longer be acted for — offboarded,
	// denied, no longer a maintainer of the project. The firing is skipped
	// and the schedule disabled.
	Lost string
	// Unconfirmed says why the hub cannot confirm, now, that the owner may be
	// acted for, where a sign-in of theirs could: the firing is skipped as
	// refused, and the schedule stays enabled.
	Unconfirmed string
	// Err is a verdict that could not be reached — the control plane could
	// not be read. The firing stays due for the next pass.
	Err error
}

// Preflight is Host.Preflight's answer.
type Preflight struct {
	// Refused says why a gate would refuse the run: the firing is skipped
	// and creates nothing.
	Refused string
	// Err is an answer that could not be reached. The firing stays due.
	Err error
}

// Decision is what a firing's task got by way of a run.
type Decision struct {
	Run schedule.Run
	// Reason says why a run was not started, for the firing's ledger row.
	Reason string
}

// Options configure a Dispatcher.
type Options struct {
	// Member names this process on the claims it makes: the hub member's
	// instance id.
	Member string
	// OpenControlPlane opens the hub's control plane, once per pass.
	OpenControlPlane func() (*statedb.DB, error)
	// OpenProject opens a project's own database, which holds its tasks.
	OpenProject func(project string) (*statedb.DB, error)
	// Host answers for the hub.
	Host Host
	// Alive reports whether a member that made a claim still serves; nil
	// treats every other member as alive, so only age frees its claims.
	Alive func(member string) bool
	// Clock is the time source; nil is the system clock.
	Clock Clock
	// Poll (DefaultPoll), StartDelay (DefaultStartDelay; negative for none),
	// Grace (schedule.DefaultMissedGrace), RecoverAfter
	// (statedb.DefaultRecoverAfter), Concurrency (DefaultConcurrency) and
	// MaxPerPass (DefaultMaxPerPass); zero takes the default.
	Poll         time.Duration
	StartDelay   time.Duration
	Grace        time.Duration
	RecoverAfter time.Duration
	Concurrency  int
	MaxPerPass   int
	// Logf logs what failed and what was disabled; nil discards it.
	Logf func(format string, args ...any)
	// Settled, when set, is told of every firing a pass dealt with, as it
	// is added to the pass's report: the hub tells the dashboards of the
	// firing's project (Task 20546). It must not block for long.
	Settled func(Result)
}

// Dispatcher fires schedules. Its zero value is not usable; use New.
type Dispatcher struct {
	o    Options
	wake chan struct{}
	// passing admits one pass at a time. A pass treats what this process
	// claimed earlier and left unfinished as orphaned, which is only true
	// while no other pass of its own is in the middle of it — and two can
	// overlap when a leader is demoted and elected again before its last
	// pass returned.
	passing chan struct{}

	mu sync.Mutex
	// lastErr is the last error a pass could not read the schedules with,
	// so a lasting one is logged once rather than every pass.
	lastErr string
	// logged is the last problem logged about each schedule or project, so
	// one that lasts — a project whose database is gone, an owner the hub
	// cannot judge — is logged when it changes and hourly, not every pass.
	logged map[string]loggedProblem
}

// loggedProblem is a problem logged about one subject, and when.
type loggedProblem struct {
	text string
	at   time.Time
}

// problemRelog is how often a problem that lasts is logged again.
const problemRelog = time.Hour

// problem logs what went wrong about subject (a schedule or a project) when
// it differs from what was last logged about it, or that was an hour ago.
func (d *Dispatcher) problem(subject, format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	now := d.o.Clock.Now()
	d.mu.Lock()
	if d.logged == nil || len(d.logged) > 10000 {
		d.logged = map[string]loggedProblem{}
	}
	last, seen := d.logged[subject]
	if seen && last.text == text && now.Sub(last.at) < problemRelog {
		d.mu.Unlock()
		return
	}
	d.logged[subject] = loggedProblem{text: text, at: now}
	d.mu.Unlock()
	d.o.Logf("%s", text)
}

// solved forgets subject's problem, so the next one is logged at once.
func (d *Dispatcher) solved(subject string) {
	d.mu.Lock()
	delete(d.logged, subject)
	d.mu.Unlock()
}

// New returns a Dispatcher; zero options take their defaults.
func New(o Options) *Dispatcher {
	if o.Clock == nil {
		o.Clock = realClock{}
	}
	if o.Poll <= 0 {
		o.Poll = DefaultPoll
	}
	if o.StartDelay == 0 {
		o.StartDelay = DefaultStartDelay
	}
	if o.Grace <= 0 {
		o.Grace = schedule.DefaultMissedGrace
	}
	if o.RecoverAfter <= 0 {
		o.RecoverAfter = statedb.DefaultRecoverAfter
	}
	if o.Concurrency <= 0 {
		o.Concurrency = DefaultConcurrency
	}
	if o.MaxPerPass <= 0 {
		o.MaxPerPass = DefaultMaxPerPass
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	return &Dispatcher{o: o, wake: make(chan struct{}, 1), passing: make(chan struct{}, 1)}
}

// Wake makes a running dispatcher read the schedules now rather than at its
// next timer: a schedule was created, changed or enabled. It never blocks.
func (d *Dispatcher) Wake() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Run fires schedules until ctx ends: after StartDelay, a pass, and then
// another whenever the earliest next firing comes due, Poll passes, or Wake is
// called. It returns once ctx has ended and the pass in progress, if any, has
// returned; a pass started nothing that outlives it. It is a leader duty: run
// it only while this process leads its hub cluster.
func (d *Dispatcher) Run(ctx context.Context) {
	defer func() {
		if v := recover(); v != nil {
			d.o.Logf("scheduler: the dispatcher panicked and stopped until the next election: %v\n%s", v, debug.Stack())
		}
	}()
	if d.o.StartDelay > 0 {
		c, stop := d.o.Clock.Timer(d.o.StartDelay)
		select {
		case <-ctx.Done():
			stop()
			return
		case <-c:
		}
	}
	for {
		rep := d.Pass(ctx)
		if ctx.Err() != nil {
			return
		}
		c, stop := d.o.Clock.Timer(d.sleepAfter(rep))
		select {
		case <-ctx.Done():
			stop()
			return
		case <-d.wake:
			stop()
		case <-c:
		}
	}
}

// sleepAfter is how long to wait after rep before the next pass.
func (d *Dispatcher) sleepAfter(rep Report) time.Duration {
	if rep.More {
		// The pass stopped at its bound with more due: go on at once, but
		// yield for a moment so a stream of due schedules cannot spin.
		return 10 * time.Millisecond
	}
	wait := d.o.Poll
	if rep.Err == nil && !rep.Next.IsZero() {
		until := rep.Next.Sub(d.o.Clock.Now())
		if until <= 0 {
			// Something is still due that this pass could not settle — a
			// verdict it could not reach, a project's database it could not
			// open. Try again at the poll, not in a loop.
			return wait
		}
		// A moment past the firing, so it is due when the pass reads it.
		if until += 50 * time.Millisecond; until < wait {
			wait = until
		}
	}
	return wait
}

// Report is what one pass did.
type Report struct {
	At time.Time
	// Firings are the firings the pass settled: claimed and decided, or
	// finished for a process that stopped.
	Firings []Result
	// Next is the earliest next firing of any enabled schedule after the
	// pass, zero when none is enabled.
	Next time.Time
	// More reports that the pass stopped at MaxPerPass with more due.
	More bool
	// Err is why the pass could not read the schedules at all.
	Err error
}

// Result is one firing a pass dealt with.
type Result struct {
	ScheduleID string
	Project    string
	FireAt     time.Time
	// Outcome is the firing's ledger outcome: created, a skipped_* one, or
	// pending when its task could not be created yet (Err says why).
	Outcome string
	Reason  string
	TaskID  int
	// Run is what was decided about a run of the project, for a firing that
	// created its task.
	Run schedule.Run
	// Recovered marks a firing this process finished for another, or for an
	// earlier pass of its own.
	Recovered bool
	// Err is what went wrong; a firing with one is left for a later pass.
	Err error
}

// Pass runs one pass at the clock's now: recovery, then every due firing. It
// returns once all it started has finished. Passes of one Dispatcher run one
// at a time; a pass waiting for another gives up when ctx ends.
func (d *Dispatcher) Pass(ctx context.Context) (rep Report) {
	select {
	case d.passing <- struct{}{}:
		defer func() { <-d.passing }()
	case <-ctx.Done():
		rep.At = d.o.Clock.Now().UTC()
		return rep
	}
	rep.At = d.o.Clock.Now().UTC()
	defer func() {
		if v := recover(); v != nil {
			rep.Err = fmt.Errorf("scheduler: a pass panicked: %v", v)
			d.o.Logf("%v\n%s", rep.Err, debug.Stack())
		}
	}()
	if ctx.Err() != nil {
		return rep
	}
	cp, err := d.o.OpenControlPlane()
	if err != nil {
		rep.Err = fmt.Errorf("scheduler: open the control plane: %w", err)
		d.passFailed(rep.Err)
		return rep
	}
	defer cp.Close() //nolint:errcheck // a read-mostly handle; nothing to flush

	var mu sync.Mutex
	add := func(r Result) {
		mu.Lock()
		rep.Firings = append(rep.Firings, r)
		mu.Unlock()
		if d.o.Settled != nil {
			d.safely("report a settled firing", func() { d.o.Settled(r) })
		}
	}
	d.recoverPending(ctx, cp, rep.At, add)
	d.decideUndecided(ctx, cp, rep.At, add)

	due, err := cp.DueSchedules(rep.At, d.o.MaxPerPass)
	if err != nil {
		rep.Err = fmt.Errorf("scheduler: read the due schedules: %w", err)
		d.passFailed(rep.Err)
		return rep
	}
	d.passFailed(nil)

	// By project, keeping the earliest-first order within each and across
	// them: a project's schedules fire one after another, so the second sees
	// the run the first started; projects fire side by side.
	var order []string
	byProject := map[string][]statedb.Schedule{}
	for _, sc := range due {
		if _, ok := byProject[sc.Project]; !ok {
			order = append(order, sc.Project)
		}
		byProject[sc.Project] = append(byProject[sc.Project], sc)
	}
	slots := make(chan struct{}, d.o.Concurrency)
	var wg sync.WaitGroup
	for _, project := range order {
		select {
		case <-ctx.Done():
		case slots <- struct{}{}:
			wg.Add(1)
			go func(project string, scs []statedb.Schedule) {
				defer wg.Done()
				defer func() { <-slots }()
				d.fireProject(ctx, cp, project, scs, add)
			}(project, byProject[project])
			continue
		}
		break
	}
	wg.Wait()

	// A pass that reached its bound goes on at once — unless a firing in it
	// could not be settled, which a pass at once would only fail again.
	if len(due) >= d.o.MaxPerPass {
		rep.More = true
		for _, r := range rep.Firings {
			if r.Err != nil {
				rep.More = false
				break
			}
		}
	}
	if next, ok, err := cp.NextScheduleRunAt(); err == nil && ok {
		rep.Next = next
	}
	return rep
}

// passFailed logs why a pass could not read the schedules, once for each new
// reason; nil records that one could.
func (d *Dispatcher) passFailed(err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	d.mu.Lock()
	same := text == d.lastErr
	d.lastErr = text
	d.mu.Unlock()
	if err != nil && !same {
		d.o.Logf("%v", err)
	}
}

// orphaned reports a claimant whose claims this pass may finish at once: a
// member that no longer serves, or this process itself — what an earlier pass
// of its own left.
func (d *Dispatcher) orphaned(by string) bool {
	if by == "" {
		return false
	}
	if by == d.o.Member {
		return true
	}
	return d.o.Alive != nil && !d.o.Alive(by)
}

// recoverPending finishes the claims that were to create a task and did not:
// their claimant stopped between the claim and the task, or could not write
// the project's database.
func (d *Dispatcher) recoverPending(ctx context.Context, cp *statedb.DB, now time.Time, add func(Result)) {
	projects, err := cp.ProjectsWithPendingFirings()
	if err != nil {
		d.o.Logf("scheduler: read the pending firings: %v", err)
		return
	}
	for _, project := range projects {
		if ctx.Err() != nil {
			return
		}
		d.safely("finish the pending firings of "+project, func() {
			pdb, err := d.o.OpenProject(project)
			if err != nil {
				d.problem("recover:"+project, "scheduler: finish the pending firings of %s: open its database: %v",
					project, err)
				return
			}
			defer pdb.Close() //nolint:errcheck
			done, err := statedb.RecoverInstances(cp, pdb, project, statedb.RecoverOptions{
				Now: now, After: d.o.RecoverAfter, Actor: Actor, Orphaned: d.orphaned,
			})
			for _, f := range done {
				if !f.Recorded {
					continue // another process finished it first, and announced it
				}
				hubmetrics.ScheduleFirings.Inc(string(schedule.OutcomeCreated))
				d.o.Host.Created(f)
				add(Result{ScheduleID: f.ScheduleID, Project: project, FireAt: f.FireAt, Outcome: f.Outcome,
					TaskID: f.TaskID, Run: schedule.Run(f.Run), Recovered: true})
			}
			if err != nil {
				d.problem("recover:"+project, "scheduler: finish the pending firings of %s: %v", project, err)
			} else {
				d.solved("recover:" + project)
			}
		})
	}
}

// decideUndecided decides the runs of firings that created their task and
// asked for a run that nothing decided — a claimant that stopped before it
// did, or a recovery just now.
func (d *Dispatcher) decideUndecided(ctx context.Context, cp *statedb.DB, now time.Time, add func(Result)) {
	undecided, err := cp.UndecidedRuns(now, d.o.MaxPerPass)
	if err != nil {
		d.o.Logf("scheduler: read the firings whose run is undecided: %v", err)
		return
	}
	cut := now.Add(-d.o.RecoverAfter)
	// A decision younger than a poll is never taken over, whoever holds it:
	// its holder may be in the middle of starting the run — a member taken
	// for gone that is only slow, or this very process deciding a firing a
	// person asked for (DecideRun) beside this pass — and a second dispatch
	// would start another. One that really stopped loses it a poll later.
	young := now.Add(-d.o.Poll)
	for _, f := range undecided {
		if ctx.Err() != nil {
			return
		}
		switch f.Run {
		case string(schedule.RunDue):
			if f.ClaimedAt.After(cut) && !d.orphaned(f.ClaimedBy) {
				continue // its claimant is alive and may be about to decide it
			}
			if f.RequestedBy != "" && f.ClaimedAt.After(young) {
				continue // a person's request, whose own process decides it at once
			}
		case statedb.RunDeciding:
			if f.DecidedAt.After(cut) && !d.orphaned(f.DecidedBy) {
				continue // a live process is deciding it
			}
			if f.DecidedAt.After(young) {
				continue // taken a moment ago: perhaps being dispatched right now
			}
		default:
			continue
		}
		f := f
		d.safely("decide the run of schedule "+f.ScheduleID, func() {
			pdb, err := d.o.OpenProject(f.Project)
			if err != nil {
				d.problem("decide:"+f.ScheduleID, "scheduler: decide the run of schedule %s's firing at %s: open the "+
					"project's database: %v", f.ScheduleID, f.FireAt.UTC().Format(time.RFC3339), err)
				return
			}
			defer pdb.Close() //nolint:errcheck
			t, err := pdb.LoadTask(f.TaskID)
			switch {
			case errors.Is(err, statedb.ErrTaskNotFound):
				t = nil
			case err == nil && !instanceOf(t, f):
				// The id was given to another task since — the firing's was
				// deleted — and that one is not the firing's to run.
				t = nil
			case err != nil:
				d.problem("decide:"+f.ScheduleID, "scheduler: decide the run of schedule %s's task %d: %v",
					f.ScheduleID, f.TaskID, err)
				return
			}
			d.solved("decide:" + f.ScheduleID)
			f.Task = t
			dec := d.decideRun(ctx, cp, f)
			add(Result{ScheduleID: f.ScheduleID, Project: f.Project, FireAt: f.FireAt, Outcome: f.Outcome,
				TaskID: f.TaskID, Run: dec.Run, Reason: dec.Reason, Recovered: true})
		})
	}
}

// fireProject fires one project's due schedules, one after another.
func (d *Dispatcher) fireProject(ctx context.Context, cp *statedb.DB, project string, scs []statedb.Schedule, add func(Result)) {
	pdb, err := d.o.OpenProject(project)
	if err != nil {
		d.problem("project:"+project, "scheduler: fire the schedules of %s: open its database: %v", project, err)
		for _, sc := range scs {
			add(Result{ScheduleID: sc.ID, Project: project, FireAt: sc.NextRunAt, Err: err})
		}
		return
	}
	defer pdb.Close() //nolint:errcheck
	d.solved("project:" + project)
	for _, sc := range scs {
		if ctx.Err() != nil {
			return
		}
		sc := sc
		d.safely("fire schedule "+sc.ID, func() { add(d.fire(ctx, cp, pdb, sc)) })
	}
}

// fire claims sc's due firing and settles it.
func (d *Dispatcher) fire(ctx context.Context, cp, pdb *statedb.DB, sc statedb.Schedule) Result {
	slot := sc.NextRunAt
	res := Result{ScheduleID: sc.ID, Project: sc.Project, FireAt: slot}
	verdict := d.o.Host.Owner(ctx, sc)
	if verdict.Err != nil {
		res.Err = fmt.Errorf("judge the owner of schedule %s: %w", sc.ID, verdict.Err)
		d.problem(sc.ID, "scheduler: %v; the firing stays due", res.Err)
		return res
	}
	inst, err := pdb.ScheduleInstances(sc.ID)
	if err != nil {
		res.Err = err
		d.problem(sc.ID, "scheduler: count schedule %s's unfinished tasks: %v", sc.ID, err)
		return res
	}
	opts := statedb.ClaimOptions{ClaimedBy: d.o.Member, Grace: d.o.Grace, Actor: Actor, DecideRun: true,
		UpdatedAt: sc.UpdatedAt}
	switch {
	case verdict.Lost != "":
		opts.OwnerLost = verdict.Lost
		opts.Notice = d.o.Host.Notice(sc, verdict.Lost, d.o.Clock.Now().UTC())
	case verdict.Unconfirmed != "":
		// Nothing is created for an owner the hub cannot vouch for; the
		// claim applies it only to a firing that would create a task.
		opts.Refusal = verdict.Unconfirmed
	default:
		// Whether a run could start matters only to a firing that is to
		// create work: one its policies skip, or a review gate, starts none.
		// A definition that no longer compiles is the claim's to disable.
		if c, err := sc.CompileForFiring(); err == nil && !c.Spec.Template.HumanGate &&
			c.Decide(slot, d.o.Clock.Now().UTC(), d.o.Grace, inst).Outcome == schedule.OutcomeCreated {
			pre := d.o.Host.Preflight(ctx, sc)
			if pre.Err != nil {
				res.Err = fmt.Errorf("check whether schedule %s's run could start: %w", sc.ID, pre.Err)
				d.problem(sc.ID, "scheduler: %v; the firing stays due", res.Err)
				return res
			}
			opts.Refusal = pre.Refused
		}
	}
	if ctx.Err() != nil {
		// No longer leading: nothing new is claimed. The next leader fires it.
		return res
	}
	opts.Now = d.o.Clock.Now().UTC()
	f, err := cp.ClaimFiring(sc.Project, sc.ID, slot, inst, opts)
	switch {
	case errors.Is(err, statedb.ErrFiringClaimed), errors.Is(err, statedb.ErrFiringNotDue):
		// Another process claimed it, or the schedule changed since it was
		// read: nothing of this firing is this process's.
		res.Outcome = ""
		return res
	case err != nil:
		res.Err = err
		d.problem(sc.ID, "scheduler: claim schedule %s's firing at %s: %v", sc.ID, slot.UTC().Format(time.RFC3339), err)
		if errors.Is(err, statedb.ErrScheduleCannotFire) {
			// The claim disabled a definition that no longer compiles.
			d.o.Host.Disabled(sc, err.Error())
		}
		return res
	}
	d.solved(sc.ID)
	hubmetrics.ScheduleLag.Observe(nonNegativeSeconds(opts.Now.Sub(slot)))
	res.Outcome, res.Reason = f.Outcome, f.Reason
	if f.Outcome != statedb.FiringPending {
		hubmetrics.ScheduleFirings.Inc(f.Outcome)
		if f.Outcome == string(schedule.OutcomeSkippedOwner) {
			d.o.Logf("scheduler: disabled schedule %s (%q) of %s: %s", sc.ID, sc.Name, sc.Project, f.Reason)
			d.o.Host.Disabled(sc, f.Reason)
		}
		return res
	}
	f, err = statedb.FinishFiring(cp, pdb, f, Actor)
	if err != nil {
		hubmetrics.ScheduleFirings.Inc(hubmetrics.ScheduleFiringFailed)
		res.Err = err
		d.o.Logf("scheduler: %v", err)
		return res
	}
	res.Outcome, res.TaskID = f.Outcome, f.TaskID
	if !f.Recorded {
		// A process finishing the claim for this one — it was taken for gone
		// — recorded it first, and announces it and decides its run.
		return res
	}
	hubmetrics.ScheduleFirings.Inc(string(schedule.OutcomeCreated))
	d.o.Host.Created(f)
	dec := d.decideRun(ctx, cp, f)
	res.Run, res.Reason = dec.Run, dec.Reason
	return res
}

// DecideRun decides the run of the task a firing created, as a pass does for
// the firings it claims: for a firing a person asked for out of turn
// (statedb.FireNow, Task 20546), whose claimant decides it at once rather
// than leave it to the next pass. f carries the task it created (f.Task) and
// whom the run acts for (f.Owner). The decision is taken by a compare-and-swap,
// recorded on the ledger, and given back when it cannot be reached — for a
// later pass to decide, acting for the same person.
func (d *Dispatcher) DecideRun(ctx context.Context, cp *statedb.DB, f statedb.Firing) Decision {
	return d.decideRun(ctx, cp, f)
}

// RedecideJoined decides again the run of each firing of project whose task
// joined a run in progress at since or later and is still waiting: the hub
// calls it when that run has ended, here, on its own filesystem.
//
// Such a run takes a task created while it runs at its next task boundary. One
// created after the run reached the end of its plan, while it was ending, it
// never sees, and the firing that judged it joined would leave it waiting for
// a person to press Run, with every later firing of a schedule that skips
// overlaps skipped behind it. Each firing is decided as a firing at its time
// is, through the decision's compare-and-swap, so of the processes that reach
// it exactly one decides it, and once: a firing whose run was decided again
// is no longer joined. A task the run took, or that is no longer work or no
// longer waiting, is left as it is. It returns what it decided.
func (d *Dispatcher) RedecideJoined(ctx context.Context, cp *statedb.DB, project string, since time.Time) []Result {
	firings, err := cp.JoinedFirings(project, since)
	if err != nil {
		d.o.Logf("scheduler: read the firings of %s that joined its run: %v", project, err)
		return nil
	}
	if len(firings) == 0 {
		return nil
	}
	pdb, err := d.o.OpenProject(project)
	if err != nil {
		d.o.Logf("scheduler: decide again the runs of %s's firings: open its database: %v", project, err)
		return nil
	}
	defer pdb.Close() //nolint:errcheck
	var out []Result
	for _, f := range firings {
		if ctx.Err() != nil {
			break
		}
		t, err := pdb.LoadTask(f.TaskID)
		if err != nil || !stillWaiting(t, f) {
			continue // taken, gone or not work: the run it joined did what it should
		}
		f := f
		f.Task = t
		d.safely("decide again the run of schedule "+f.ScheduleID, func() {
			dec := d.decideRun(ctx, cp, f)
			if dec.Run == "" {
				return // another process decides it, or a later pass will
			}
			r := Result{ScheduleID: f.ScheduleID, Project: f.Project, FireAt: f.FireAt, Outcome: f.Outcome,
				TaskID: f.TaskID, Run: dec.Run, Reason: dec.Reason, Recovered: true}
			out = append(out, r)
			if d.o.Settled != nil {
				d.safely("report a settled firing", func() { d.o.Settled(r) })
			}
		})
	}
	return out
}

// maxJoinedRedecisions bounds how many times decideRun decides one firing's
// run again because the run its task joined had ended by the time that was
// recorded. A run found in progress the second time began after the task was
// created, and reads the plan as it starts: the bound only keeps a project
// whose runs keep starting and ending from holding a pass.
const maxJoinedRedecisions = 3

// decideRun takes the decision of f's run (statedb.ClaimFiringRun) — or
// leaves it to the process that holds it — and decides and records what f's
// task gets by way of a run. A task that is not work, or no longer waiting,
// gets none; otherwise the host dispatches. A decision that could not be
// reached — or a dispatcher no longer leading — is given back, due for a
// later pass.
//
// A task recorded as having joined the project's run is looked at again once
// the record is in (Task 20556). Dispatch answers RunJoined from a look at the
// project, and the run it saw can end, and be settled, before the answer is
// recorded. Settling looks for the firings that joined the run
// (RedecideJoined), and a firing whose decision was still being made is not
// one yet: nothing would have decided it again, and its task would have waited
// for someone to press Run, with every later firing of a schedule that skips
// overlaps skipped behind it. So once the record is in, the host is asked
// whether the project still has a run (Host.RunActive). If it has, the record
// was in before that run's end looks for it. If not, the firing is decided
// again here, from joined, through the same compare-and-swap the run's
// settling takes: of the two, exactly one decides it.
func (d *Dispatcher) decideRun(ctx context.Context, cp *statedb.DB, f statedb.Firing) Decision {
	dec, at, recorded := d.decideRunOnce(ctx, cp, f)
	for again := 0; dec.Run == schedule.RunJoined && recorded && again < maxJoinedRedecisions; again++ {
		if d.o.Host.RunActive(ctx, f.Project) {
			break
		}
		t, ok := d.waitingTask(f)
		if !ok {
			break // taken, gone or not work: the run it joined did what it should
		}
		joined := f
		joined.Task = t
		joined.Run, joined.DecidedBy, joined.DecidedAt = string(schedule.RunJoined), d.o.Member, at
		if ctx.Err() != nil {
			// No longer leading, or stopping: the decision is given back,
			// due for the next pass of whichever member leads, rather than
			// left joined to a run that is gone.
			d.giveBack(cp, joined)
			break
		}
		next, nextAt, nextRecorded := d.decideRunOnce(ctx, cp, joined)
		if next.Run == "" {
			break // decided by another process — the run's settling, which found the record — or by a later pass
		}
		d.o.Logf("scheduler: schedule %s's task %d of %s joined a run that had ended by the time that was recorded; "+
			"its run was decided again: %s", f.ScheduleID, f.TaskID, f.Project, next.Run)
		f, dec, at, recorded = joined, next, nextAt, nextRecorded
	}
	return dec
}

// giveBack returns the decision of f's run to due, for a later pass to take:
// f is the firing as its ledger row stands (statedb.ClaimFiringRun's prev).
func (d *Dispatcher) giveBack(cp *statedb.DB, f statedb.Firing) {
	took, err := cp.ClaimFiringRun(f.Project, f.ScheduleID, f, d.o.Member, d.o.Clock.Now().UTC())
	if err != nil || !took {
		return // another process took it, or the ledger cannot be written: a later pass sees which
	}
	if err := cp.ReleaseFiringRun(f.Project, f.ScheduleID, f.FireAt, d.o.Member); err != nil {
		d.o.Logf("scheduler: give back the decision of schedule %s's run: %v", f.ScheduleID, err)
	}
}

// decideRunOnce is one decision of f's run, as decideRun describes it: the
// decision, the time it was taken at — which the ledger records as decided_at
// — and whether this process recorded it.
func (d *Dispatcher) decideRunOnce(ctx context.Context, cp *statedb.DB, f statedb.Firing) (Decision, time.Time, bool) {
	if ctx.Err() != nil {
		return Decision{}, time.Time{}, false
	}
	at := d.o.Clock.Now().UTC()
	took, err := cp.ClaimFiringRun(f.Project, f.ScheduleID, f, d.o.Member, at)
	if err != nil {
		d.problem("decide:"+f.ScheduleID, "scheduler: take the decision of schedule %s's run: %v", f.ScheduleID, err)
		return Decision{}, at, false
	}
	if !took {
		return Decision{}, at, false // another process holds it
	}
	var dec Decision
	switch {
	case f.Task == nil:
		dec = Decision{Run: schedule.RunSettled, Reason: "the task the firing created is no longer in the project"}
	case !f.Task.IsWork():
		dec = Decision{Run: schedule.RunGate}
	case f.Task.Status != pm.TaskPending:
		dec = Decision{Run: schedule.RunSettled,
			Reason: fmt.Sprintf("the task was %s by the time its run was decided", f.Task.Status)}
	case ctx.Err() != nil:
	default:
		dec = d.o.Host.Dispatch(ctx, f)
	}
	if dec.Run == "" || dec.Run == schedule.RunDue {
		if err := cp.ReleaseFiringRun(f.Project, f.ScheduleID, f.FireAt, d.o.Member); err != nil {
			d.o.Logf("scheduler: give back the decision of schedule %s's run: %v", f.ScheduleID, err)
		}
		return Decision{}, at, false
	}
	recorded, err := cp.RecordFiringRun(f.Project, f.ScheduleID, f.FireAt, d.o.Member, dec.Run, dec.Reason)
	if err != nil {
		d.o.Logf("scheduler: record the run of schedule %s's firing at %s: %v", f.ScheduleID,
			f.FireAt.UTC().Format(time.RFC3339), err)
	}
	hubmetrics.ScheduleRuns.Inc(string(dec.Run))
	return dec, at, recorded
}

// waitingTask reads f's task from its project again, and reports whether it
// is still work waiting for a run. One that cannot be read is taken to be
// waiting as it was when the firing's run was first decided: a run started
// for a task that is no longer waiting finds nothing to do, while a task left
// waiting behind a run that ended waits until someone presses Run.
func (d *Dispatcher) waitingTask(f statedb.Firing) (*pm.Task, bool) {
	pdb, err := d.o.OpenProject(f.Project)
	if err != nil {
		return f.Task, stillWaiting(f.Task, f)
	}
	defer pdb.Close() //nolint:errcheck
	t, err := pdb.LoadTask(f.TaskID)
	switch {
	case errors.Is(err, statedb.ErrTaskNotFound):
		return nil, false
	case err != nil:
		return f.Task, stillWaiting(f.Task, f)
	}
	return t, stillWaiting(t, f)
}

// stillWaiting reports whether t is the task firing f created, is work, and
// still waits for a run.
func stillWaiting(t *pm.Task, f statedb.Firing) bool {
	return instanceOf(t, f) && t.IsWork() && t.Status == pm.TaskPending
}

// instanceOf reports whether t is the task firing f created: it names f's
// schedule and firing. A task id the project gave another task, after f's was
// deleted, is not.
func instanceOf(t *pm.Task, f statedb.Firing) bool {
	return t != nil && t.ScheduleID == f.ScheduleID && t.FireAt != nil && t.FireAt.UTC().Equal(f.FireAt.UTC())
}

// safely runs fn, logging rather than propagating a panic: one schedule's
// failure stops neither the others nor the dispatcher.
func (d *Dispatcher) safely(what string, fn func()) {
	defer func() {
		if v := recover(); v != nil {
			d.o.Logf("scheduler: %s panicked: %v\n%s", what, v, debug.Stack())
		}
	}()
	fn()
}

func nonNegativeSeconds(d time.Duration) float64 {
	if d < 0 {
		return 0
	}
	return d.Seconds()
}
