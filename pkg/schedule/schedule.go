package schedule

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits on a schedule's definition. The template's mirror what a task
// accepts elsewhere: a title and description as large as a run may report
// back (pkg/executor/projectseed), tags as many and as long, and a time limit
// within the task API's bounds (config.OrchestratorTaskTimeoutMinutesUpper,
// which a test keeps equal to MaxTaskMinutes).
const (
	MaxNameBytes        = 100
	MaxTitleBytes       = 1 << 10
	MaxDescriptionBytes = 64 << 10
	MaxTags             = 20
	MaxTagBytes         = 64
	MaxRequirements     = 100
	MaxPriority         = 1_000_000
	MaxTaskMinutes      = 7 * 24 * 60
)

// DefaultMinInterval is the floor a schedule is held to unless the caller
// names another: no expression may fire more often than every five minutes.
// Every firing is a task, and a task is a run of an agent.
const DefaultMinInterval = 5 * time.Minute

// MaxMinInterval is the highest floor a caller may set. MinInterval is exact
// below a day, which is what makes a day the limit.
const MaxMinInterval = 24 * time.Hour

// DefaultMissedGrace is how late a firing may be claimed and still count as
// on time. A firing claimed later than that was missed — the hub was down, or
// no member held the lead — and the schedule's missed-run policy decides
// whether it runs.
const DefaultMissedGrace = 10 * time.Minute

// LocalOwner owns a schedule on a hub without sign-in, where every request
// acts for the one local user, and a schedule migrated from a project nobody
// owns. It is the key pkg/ui gives that user (localViewer).
const LocalOwner = "local"

// Overlap says what a firing does while the schedule's previous task has not
// finished.
type Overlap string

const (
	// OverlapSkip fires only when no task of the schedule is still pending or
	// running: a firing that finds one is skipped.
	OverlapSkip Overlap = "skip"
	// OverlapQueueOne lets one firing wait behind a running task: a firing
	// that finds a task of the schedule still pending is skipped, one that
	// finds tasks only running queues a new one.
	OverlapQueueOne Overlap = "queue_one"
)

// Missed says what a firing claimed too late to be on time does.
type Missed string

const (
	// MissedSkip drops a missed firing, as cron does: the schedule goes on
	// from its next firing after now.
	MissedSkip Missed = "skip"
	// MissedRunOnce runs a missed firing once, however many firings were
	// missed, and then goes on from the next firing after now.
	MissedRunOnce Missed = "run_once"
)

// Template is the task every firing of a schedule creates.
type Template struct {
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	// Priority is the task's priority, 1 the highest; 0 puts each task at
	// the end of the queue as it is created, as `cloop task add` does.
	Priority int      `json:"priority,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	// Requirements are the ids of the project's requirements the task
	// implements, R-3 as 3. The store checks them against the project.
	Requirements []int `json:"requirements,omitempty"`
	// HumanGate makes each firing create a human review gate (pm.KindHumanGate):
	// a checkpoint at which the project's run stops until a person approves
	// it. Alone it replaces the work — the firing is the checkpoint, and the
	// title and description are the gate's — so the template takes no time
	// limit and implements no requirement.
	HumanGate bool `json:"human_gate,omitempty"`
	// GateBefore, with HumanGate, keeps the work and puts the gate ahead of it
	// (Task 20546): each firing creates the task and, before it in the queue,
	// a gate holding it, so nothing of the firing runs until a person
	// approves. The title, description, time limit and requirements are the
	// task's; the gate's words say what it holds.
	GateBefore bool `json:"gate_before,omitempty"`
	// MaxMinutes is each task's time limit, 0 for the project's default.
	MaxMinutes int `json:"max_minutes,omitempty"`
}

// GateOnly reports whether each firing creates a review gate and nothing
// else: a checkpoint.
func (t Template) GateOnly() bool { return t.HumanGate && !t.GateBefore }

// CreatesWork reports whether each firing creates work for an agent, held
// behind a gate or not.
func (t Template) CreatesWork() bool { return !t.GateOnly() }

// Spec is what a person says about a schedule.
type Spec struct {
	Name     string   `json:"name"`
	Cron     string   `json:"cron"`
	TZ       string   `json:"tz"`
	Enabled  bool     `json:"enabled"`
	Template Template `json:"template"`
	Overlap  Overlap  `json:"overlap"`
	Missed   Missed   `json:"missed"`
}

// Limits are the caller's policy for schedules.
type Limits struct {
	// MinInterval is the floor: the shortest time an expression may leave
	// between two firings. Zero means DefaultMinInterval; otherwise from a
	// minute to MaxMinInterval.
	MinInterval time.Duration
}

// Floor returns the floor l sets, or an error if it is out of range.
func (l Limits) Floor() (time.Duration, error) {
	switch {
	case l.MinInterval == 0:
		return DefaultMinInterval, nil
	case l.MinInterval < time.Minute || l.MinInterval > MaxMinInterval:
		return 0, fmt.Errorf("schedule: the minimum interval must be from a minute to %s, not %s",
			MaxMinInterval, l.MinInterval)
	case l.MinInterval%time.Minute != 0:
		return 0, fmt.Errorf("schedule: the minimum interval must be whole minutes, not %s", l.MinInterval)
	}
	return l.MinInterval, nil
}

// Compiled is a Spec that passed Compile: normalised, with its expression
// parsed and its zone loaded.
type Compiled struct {
	Spec Spec
	Expr *Expr
	Loc  *time.Location
}

// Compile validates s under l and returns it normalised: names and text
// trimmed, the zone defaulted to UTC, the policies to skip, tags and
// requirement ids deduplicated and ordered. Every refusal wraps ErrInvalid.
func (s Spec) Compile(l Limits) (*Compiled, error) {
	floor, err := l.Floor()
	if err != nil {
		return nil, err
	}
	out := s
	if out.Name, err = cleanLine("name", s.Name, MaxNameBytes, true); err != nil {
		return nil, err
	}
	e, err := Parse(s.Cron)
	if err != nil {
		return nil, err
	}
	if err := e.Check(floor); err != nil {
		return nil, err
	}
	out.Cron = e.String()
	out.TZ = strings.TrimSpace(s.TZ)
	if out.TZ == "" {
		out.TZ = DefaultZone
	}
	loc, err := LoadZone(out.TZ)
	if err != nil {
		return nil, err
	}
	if out.Overlap, err = ParseOverlap(string(s.Overlap)); err != nil {
		return nil, err
	}
	if out.Missed, err = ParseMissed(string(s.Missed)); err != nil {
		return nil, err
	}
	if out.Template, err = s.Template.Normalize(); err != nil {
		return nil, err
	}
	return &Compiled{Spec: out, Expr: e, Loc: loc}, nil
}

// ParseOverlap reads an overlap policy; empty is OverlapSkip.
func ParseOverlap(v string) (Overlap, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", string(OverlapSkip):
		return OverlapSkip, nil
	case string(OverlapQueueOne):
		return OverlapQueueOne, nil
	}
	return "", fmt.Errorf("%w: the overlap policy must be %s or %s, not %q", ErrInvalid, OverlapSkip, OverlapQueueOne, clip(v))
}

// ParseMissed reads a missed-run policy; empty is MissedSkip.
func ParseMissed(v string) (Missed, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", string(MissedSkip):
		return MissedSkip, nil
	case string(MissedRunOnce):
		return MissedRunOnce, nil
	}
	return "", fmt.Errorf("%w: the missed-run policy must be %s or %s, not %q", ErrInvalid, MissedSkip, MissedRunOnce, clip(v))
}

// Normalize validates t and returns it normalised.
func (t Template) Normalize() (Template, error) {
	out := t
	var err error
	if out.Title, err = cleanLine("task title", t.Title, MaxTitleBytes, true); err != nil {
		return Template{}, err
	}
	if out.Description, err = cleanText("task description", t.Description, MaxDescriptionBytes); err != nil {
		return Template{}, err
	}
	if t.Priority < 0 || t.Priority > MaxPriority {
		return Template{}, fmt.Errorf("%w: the task priority must be from 0 (the end of the queue) to %d, not %d",
			ErrInvalid, MaxPriority, t.Priority)
	}
	out.Tags = nil
	for _, tag := range t.Tags {
		tag, err := cleanLine("tag", tag, MaxTagBytes, false)
		if err != nil {
			return Template{}, err
		}
		if tag != "" && !slices.Contains(out.Tags, tag) {
			out.Tags = append(out.Tags, tag)
		}
	}
	if len(out.Tags) > MaxTags {
		return Template{}, fmt.Errorf("%w: a task takes at most %d tags, not %d", ErrInvalid, MaxTags, len(out.Tags))
	}
	out.Requirements = nil
	for _, id := range t.Requirements {
		if id < 1 {
			return Template{}, fmt.Errorf("%w: R-%d is not a requirement: ids start at 1", ErrInvalid, id)
		}
		if !slices.Contains(out.Requirements, id) {
			out.Requirements = append(out.Requirements, id)
		}
	}
	if len(out.Requirements) > MaxRequirements {
		return Template{}, fmt.Errorf("%w: a task implements at most %d requirements, not %d",
			ErrInvalid, MaxRequirements, len(out.Requirements))
	}
	slices.Sort(out.Requirements)
	if t.MaxMinutes < 0 || t.MaxMinutes > MaxTaskMinutes {
		return Template{}, fmt.Errorf("%w: the task time limit must be 0 (the project's default) or 1 to %d minutes, not %d",
			ErrInvalid, MaxTaskMinutes, t.MaxMinutes)
	}
	if t.GateBefore && !t.HumanGate {
		return Template{}, fmt.Errorf("%w: gate_before puts a human review gate ahead of the task, so it needs "+
			"human_gate as well", ErrInvalid)
	}
	if t.GateOnly() {
		if t.MaxMinutes != 0 {
			return Template{}, fmt.Errorf("%w: a human review gate never runs, so it takes no time limit", ErrInvalid)
		}
		if len(out.Requirements) != 0 {
			return Template{}, fmt.Errorf("%w: a human review gate is not work, so it implements no requirement", ErrInvalid)
		}
	}
	return out, nil
}

// cleanLine trims v and refuses one that is too long, not UTF-8, or holds a
// control character; required refuses it empty.
func cleanLine(what, v string, max int, required bool) (string, error) {
	v = strings.TrimSpace(v)
	if required && v == "" {
		return "", fmt.Errorf("%w: the %s is empty", ErrInvalid, what)
	}
	if len(v) > max {
		return "", fmt.Errorf("%w: the %s is %d bytes long, more than the %d allowed", ErrInvalid, what, len(v), max)
	}
	if !utf8.ValidString(v) {
		return "", fmt.Errorf("%w: the %s is not valid UTF-8", ErrInvalid, what)
	}
	if i := strings.IndexFunc(v, unicode.IsControl); i >= 0 {
		return "", fmt.Errorf("%w: the %s holds a control character at byte %d", ErrInvalid, what, i)
	}
	if i := strings.IndexFunc(v, isBidiControl); i >= 0 {
		return "", fmt.Errorf("%w: the %s holds a bidirectional override at byte %d, which can make it read "+
			"as something else", ErrInvalid, what, i)
	}
	return v, nil
}

// isBidiControl reports the embedding, override and isolate characters that
// reorder how the text around them is displayed (U+202A-U+202E,
// U+2066-U+2069). A one-line name a person reads in a list has no use for
// them, and they can make it read as another.
func isBidiControl(r rune) bool {
	return r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069
}

// cleanText is cleanLine for multi-line text: line breaks and tabs are text.
func cleanText(what, v string, max int) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) > max {
		return "", fmt.Errorf("%w: the %s is %d bytes long, more than the %d allowed", ErrInvalid, what, len(v), max)
	}
	if !utf8.ValidString(v) {
		return "", fmt.Errorf("%w: the %s is not valid UTF-8", ErrInvalid, what)
	}
	if i := strings.IndexFunc(v, func(r rune) bool {
		return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t'
	}); i >= 0 {
		return "", fmt.Errorf("%w: the %s holds a control character at byte %d", ErrInvalid, what, i)
	}
	return v, nil
}

// Check refuses e if it can fire more often than floor.
func (e *Expr) Check(floor time.Duration) error {
	if got := e.MinInterval(); got < floor {
		return fmt.Errorf("%w: %q can fire %s apart, more often than the floor of one firing every %s",
			ErrInvalid, clip(e.src), fmtMinutes(got), fmtMinutes(floor))
	}
	return nil
}

// fmtMinutes renders a whole number of minutes as a person reads it.
func fmtMinutes(d time.Duration) string {
	m := int(d / time.Minute)
	switch {
	case m == 1:
		return "1 minute"
	case m%60 == 0 && m >= 60:
		if m == 60 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", m/60)
	}
	return fmt.Sprintf("%d minutes", m)
}

// MinInterval returns the shortest time e can leave between two consecutive
// firings, by the wall clock: exact when under a day, and otherwise a lower
// bound of at least a day.
//
// Every matching day fires at the same minutes, so the shortest gap is either
// between two of those minutes, or from a day's last to the next day's first —
// which counts only if two consecutive days can both match. A daylight-saving
// jump can bring one firing closer to the one before it (a skipped 02:55 fires
// at 03:00, five minutes after 01:55), and is not counted: the floor is about
// what the expression asks for.
func (e *Expr) MinInterval() time.Duration {
	mins := e.minutesOfDay()
	inDay := math.MaxInt
	for i := 1; i < len(mins); i++ {
		inDay = min(inDay, mins[i]-mins[i-1])
	}
	wrap := 24*60 - mins[len(mins)-1] + mins[0]
	if wrap < inDay && !e.consecutiveDays() {
		// No matching day is followed by another, so the next firing after a
		// day's last is at least a day later than the wrap would say.
		wrap += 24 * 60
	}
	return time.Duration(min(inDay, wrap)) * time.Minute
}

// consecutiveDays reports whether two consecutive days can both match.
//
// The answer depends only on each day's month, date and weekday, and 2001 to
// 2029 holds every kind of year there is — each weekday a year can start on,
// leap and not — and every turn from one kind into the next: within a century
// whose last year is a leap year, the calendar repeats every 28 years.
func (e *Expr) consecutiveDays() bool {
	wd := time.Monday // 1 January 2001
	prev := false
	for y := 2001; y <= 2029; y++ {
		for m := 1; m <= 12; m++ {
			n := daysIn(m)
			if m == 2 && !(y%4 == 0 && (y%100 != 0 || y%400 == 0)) {
				n = 28
			}
			for d := 1; d <= n; d++ {
				ok := e.dayMatches(m, d, wd)
				if ok && prev {
					return true
				}
				prev = ok
				wd = (wd + 1) % 7
			}
		}
	}
	return false
}

// Next returns c's first firing strictly after `after`, in UTC.
func (c *Compiled) Next(after time.Time) (time.Time, bool) {
	return c.Expr.Next(after, c.Loc)
}

// Outcome is what claiming a firing did.
type Outcome string

const (
	// OutcomeCreated: the firing created a task.
	OutcomeCreated Outcome = "created"
	// OutcomeSkippedOverlap: the firing found an earlier task of the schedule
	// unfinished, and its overlap policy skipped it.
	OutcomeSkippedOverlap Outcome = "skipped_overlap"
	// OutcomeSkippedMissed: the firing was claimed too late, and its
	// missed-run policy skipped it.
	OutcomeSkippedMissed Outcome = "skipped_missed"
	// OutcomeSkippedRefused: the firing would have created a task and started
	// a run for it, and a gate every run must pass refused the run — the
	// owner's budget is spent, they have no Claude credential the hub may
	// use, the project's customer is held (Task 20545). No task is created and
	// no run is forced; the next firing asks again.
	OutcomeSkippedRefused Outcome = "skipped_refused"
	// OutcomeSkippedOwner: the schedule's owner may no longer be acted for —
	// offboarded, denied, or no longer a maintainer of the project — so the
	// firing created nothing and cloop disabled the schedule (Task 20545).
	OutcomeSkippedOwner Outcome = "skipped_owner"
)

// Skipped reports whether o is one of the outcomes that created no task.
func (o Outcome) Skipped() bool {
	switch o {
	case OutcomeSkippedOverlap, OutcomeSkippedMissed, OutcomeSkippedRefused, OutcomeSkippedOwner:
		return true
	}
	return false
}

// Run says what a firing that created its task did about a run of its
// project (Task 20545): the hub starts one, acting for the schedule's owner,
// when the project has none.
type Run string

const (
	// RunDue: a run is to be decided once the task exists, and nothing has
	// decided it yet — the process that claimed the firing stopped first. A
	// later pass of the hub's dispatcher decides it.
	RunDue Run = "due"
	// RunStarted: the hub started a run of the project for the task.
	RunStarted Run = "started"
	// RunQueued: the project runs on an executor pool, and its run waits in
	// the pool's queue for a runner.
	RunQueued Run = "queued"
	// RunHanded: the project runs on a device another hub member holds the
	// connection to, which was asked to start the run.
	RunHanded Run = "handed"
	// RunJoined: a run of the project was already in progress; it takes the
	// task up.
	RunJoined Run = "joined"
	// RunGate: the task is a human review gate, and no run is started for
	// one.
	RunGate Run = "gate"
	// RunHeld: a review gate earlier in the plan would stop any run before it
	// did anything, so none was started; the task waits behind the gate.
	RunHeld Run = "held"
	// RunRefused: a gate refused the run after the task was created — what
	// it checks changed between the firing's check and the dispatch.
	RunRefused Run = "refused"
	// RunFailed: the dispatch failed.
	RunFailed Run = "failed"
	// RunSettled: the task was no longer waiting when a later pass came to
	// decide its run: someone ran it meanwhile.
	RunSettled Run = "settled"
)

// Instances counts a schedule's unfinished tasks.
type Instances struct {
	// Active are tasks of the schedule neither finished nor skipped: pending
	// or running.
	Active int
	// Queued are those of them still pending: not started, or a review gate
	// not yet approved.
	Queued int
}

// Decision is what claiming one firing does.
type Decision struct {
	Outcome Outcome
	// Late reports that the firing was claimed later than the grace allows.
	Late bool
	// Coalesced counts the later firings, up to now, that this claim covers:
	// they were due as well and do not fire on their own.
	Coalesced int
	// Next is the schedule's next firing after now: what next_run_at
	// becomes. Zero only for an expression that can no longer fire.
	Next time.Time
}

// maxCoalesced bounds how many due firings Decide counts: the claim that
// asks holds the project's write lock while it counts. Past it the count is a
// lower bound; nothing depends on it but a report.
const maxCoalesced = 10_000

// Decide says what claiming the firing at slot does at now, given the
// schedule's policies, grace (zero means DefaultMissedGrace) and its
// unfinished tasks. slot must not be after now.
func (c *Compiled) Decide(slot, now time.Time, grace time.Duration, inst Instances) Decision {
	if grace <= 0 {
		grace = DefaultMissedGrace
	}
	var d Decision
	d.Late = now.Sub(slot) > grace
	for t, ok := c.Next(slot); ok && !t.After(now); t, ok = c.Next(t) {
		if d.Coalesced++; d.Coalesced >= maxCoalesced {
			break
		}
	}
	after := now
	if slot.After(after) {
		after = slot
	}
	d.Next, _ = c.Next(after)
	switch {
	case d.Late && c.Spec.Missed != MissedRunOnce:
		d.Outcome = OutcomeSkippedMissed
	case c.Spec.Overlap == OverlapQueueOne && inst.Queued > 0:
		d.Outcome = OutcomeSkippedOverlap
	case c.Spec.Overlap != OverlapQueueOne && inst.Active > 0:
		d.Outcome = OutcomeSkippedOverlap
	default:
		d.Outcome = OutcomeCreated
	}
	return d
}
