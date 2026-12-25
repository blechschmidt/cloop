package executor

// A run whose project's working copy is on its executor alone waits for that
// executor (Task 57; hold.go).

import (
	"context"
	"errors"
	"testing"
	"time"
)

// holdFixture is a supervisor over a device that is down and one that could
// take its work, with the given sessions in flight on the first.
type holdFixture struct {
	sv      *Supervisor
	clk     *fakeClock
	device  *capExec
	spare   *capExec
	health  *memHealthStore
	policy  HealthPolicy
	store   *claimStore
	handled []FailoverEvent
	held    []HoldEvent
}

func newHoldFixture(t *testing.T, sessions ...Session) *holdFixture {
	t.Helper()
	f := &holdFixture{clk: newFakeClock(), health: newMemHealthStore(), store: newClaimStore(0),
		policy: HealthPolicy{DegradeAfter: 1, UnreachableAfter: 1}}
	f.store.listGate = nil
	f.device = newCapExec("edge-1", fullCaps(func(c *Capabilities) { c.Isolation = IsolationRemote }))
	f.spare = newCapExec("edge-spare", fullCaps(func(c *Capabilities) { c.Isolation = IsolationContainer }))
	f.start(t)
	for _, s := range sessions {
		s.ExecutorID, s.Attempt, s.StartedAt = "edge-1", 1, baseTime
		s.ClaimToken = "token-" + s.ID
		f.store.add(s)
	}
	return f
}

// start builds the supervisor over what is stored, as a hub that starts does.
func (f *holdFixture) start(t *testing.T) {
	t.Helper()
	cfg := probeTestConfig()
	cfg.Policy = f.policy
	var reg *Registry
	f.sv, reg = newSupervisorFixture(t, cfg, WithClock(f.clk), WithHealthStore(f.health),
		WithSessionStore(f.store),
		WithFailoverHandler(func(_ context.Context, ev *FailoverEvent) error {
			f.handled = append(f.handled, *ev)
			return ev.Err
		}),
		WithHoldHandler(func(_ context.Context, ev HoldEvent) { f.held = append(f.held, ev) }))
	for _, ex := range []*capExec{f.device, f.spare} {
		if err := reg.Register(ex); err != nil {
			t.Fatal(err)
		}
	}
}

// probe advances the clock past every backoff and probes once.
func (f *holdFixture) probe(d time.Duration) {
	f.clk.Advance(d)
	f.sv.ProbeOnce(context.Background())
}

func onDevice(id string) Session {
	return Session{ID: id, Spec: Spec{Workspace: Workspace{Kind: WorkspaceExecutor}}}
}

func fromGit(id string) Session {
	return Session{ID: id, Spec: Spec{Workspace: Workspace{Kind: WorkspaceGit, Repo: "https://example.com/r.git"}}}
}

func TestARunWaitsForTheDeviceThatHasItsWorkingCopy(t *testing.T) {
	f := newHoldFixture(t, onDevice("kept"), fromGit("fetched"))
	f.device.failWith(errors.New("no route to host"))
	f.probe(time.Minute)

	// The run anybody can fetch the tree of moves, as it always did.
	if len(f.handled) != 1 || f.handled[0].Session.ID != "fetched" || f.handled[0].To != "edge-spare" {
		t.Fatalf("failed over %+v, want the run with a repository alone", f.handled)
	}
	if len(f.held) != 1 || f.held[0].Session.ID != "kept" || f.held[0].Over {
		t.Fatalf("waiting: %+v, want the run whose tree is on the device", f.held)
	}
	if got := f.held[0]; !got.Until.Equal(got.Since.Add(DefaultHoldLimit)) {
		t.Errorf("it waits from %s until %s, want %s", got.Since, got.Until, DefaultHoldLimit)
	}

	// For hours, whatever probing finds; it is said once.
	for i := 0; i < 6; i++ {
		f.probe(time.Hour)
	}
	if len(f.handled) != 1 || len(f.held) != 1 {
		t.Fatalf("after six hours: %d failed over, %d hold events; want no more of either", len(f.handled), len(f.held))
	}

	// The device is back. The session was never touched, so whatever it says
	// about the workload is said about a run the hub still follows.
	f.device.setHealth(nil)
	f.probe(time.Hour)
	if len(f.held) != 2 || !f.held[1].Over || f.held[1].Session.ID != "kept" {
		t.Fatalf("hold events %+v, want the end of the wait", f.held)
	}
	if sess := f.store.sessions["kept"]; sess.ClaimToken != "token-kept" || sess.ExecutorID != "edge-1" {
		t.Errorf("the session was claimed while it waited: %+v", sess)
	}
}

func TestADeviceThatDoesNotComeBackIsGivenUpInTheEnd(t *testing.T) {
	f := newHoldFixture(t, onDevice("kept"))
	f.device.failWith(errors.New("no route to host"))
	f.probe(time.Minute)
	f.probe(DefaultHoldLimit - time.Hour)
	if len(f.handled) != 0 {
		t.Fatalf("given up after %s", DefaultHoldLimit-time.Hour)
	}
	f.probe(2 * time.Hour)
	if len(f.handled) != 1 {
		t.Fatalf("%d sessions given up after %s, want the one", len(f.handled), DefaultHoldLimit+time.Hour)
	}
	// Given up, not moved: the spare has none of the project.
	ev := f.handled[0]
	if ev.To != "" || !errors.Is(ev.Err, ErrWorkingCopyOnExecutor) {
		t.Errorf("event = to %q, err %v; want nowhere, because the working copy is on the device", ev.To, ev.Err)
	}
	if !ev.Unreachable.Equal(baseTime.Add(time.Minute)) {
		t.Errorf("unreachable since %s, want when it became so, %s", ev.Unreachable, baseTime.Add(time.Minute))
	}
	f.probe(time.Hour)
	if len(f.handled) != 1 {
		t.Errorf("given up %d times", len(f.handled))
	}
}

// A wait outlives the hub process that began it. The next one says when it is
// over, and does not say again that it began.
func TestTheNextHubSaysThatAWaitIsOver(t *testing.T) {
	f := newHoldFixture(t, onDevice("kept"))
	f.probe(time.Minute)
	f.device.failWith(errors.New("no route to host"))
	f.probe(time.Minute)
	f.start(t)
	for i := 0; i < 4; i++ {
		f.probe(time.Hour)
	}
	if len(f.held) != 1 || f.held[0].Over {
		t.Fatalf("hold events %+v, want the beginning of the wait and no more", f.held)
	}
	f.device.setHealth(nil)
	f.probe(time.Hour)
	f.probe(time.Hour)
	if len(f.held) != 2 || !f.held[1].Over {
		t.Fatalf("hold events %+v, want the wait and its end, once each", f.held)
	}
}

// The stored health of an executor can be the opinion of a hub outside the
// cluster that shares the database: holding no agent's connection, it finds
// every device out of reach. A device it marked is neither back when this
// supervisor finds it well, nor overlooked when it really goes.
func TestAnotherHubsMarkIsNotThisOnes(t *testing.T) {
	marked := func(f *holdFixture) {
		f.health.recs["edge-1"] = Health{ExecutorID: "edge-1", State: NodeUnreachable, ConsecutiveFailures: 3,
			StateChangedAt: f.clk.Now()}
	}
	f := newHoldFixture(t, onDevice("kept"), fromGit("fetched"))
	f.probe(time.Minute)
	for i := 0; i < 3; i++ {
		marked(f)
		f.probe(time.Minute)
	}
	if len(f.held) != 0 || len(f.handled) != 0 {
		t.Fatalf("held %+v, failed over %+v: a device that was well all along", f.held, f.handled)
	}

	// Marked once more, and then it does go: nothing in the record changes.
	marked(f)
	f.device.failWith(errors.New("no route to host"))
	f.probe(time.Minute)
	if len(f.handled) != 1 || f.handled[0].Session.ID != "fetched" || len(f.held) != 1 || f.held[0].Over {
		t.Fatalf("failed over %+v, held %+v; want the one moved and the other waiting", f.handled, f.held)
	}
	f.device.setHealth(nil)
	f.probe(time.Hour)
	if len(f.held) != 2 || !f.held[1].Over {
		t.Fatalf("hold events %+v, want the end of the wait", f.held)
	}
}

// Whether a mark that is already there is this supervisor's to act on takes as
// many probes as making one: a hub that has just started, with its agents still
// reconnecting, fails nothing over because of what it found in the database.
func TestAMarkFoundAtStartIsNotActedOnAtOnce(t *testing.T) {
	f := newHoldFixture(t, fromGit("fetched"))
	f.probe(time.Minute)
	f.health.recs["edge-1"] = Health{ExecutorID: "edge-1", State: NodeUnreachable, ConsecutiveFailures: 3, StateChangedAt: f.clk.Now()}
	f.policy = HealthPolicy{DegradeAfter: 1, UnreachableAfter: 3}
	f.start(t)
	f.device.failWith(errors.New("has no live session"))
	f.probe(time.Hour)
	f.probe(time.Hour)
	if len(f.handled) != 0 {
		t.Fatalf("failed over after two probes: %+v", f.handled)
	}
	f.device.setHealth(nil)
	f.probe(time.Hour)
	f.device.failWith(errors.New("no route to host"))
	for i := 0; i < 3; i++ {
		f.probe(time.Hour)
	}
	if len(f.handled) != 1 {
		t.Fatalf("%d sessions failed over when the device went, want the one", len(f.handled))
	}
}

// A pool's runner is started for one run, and nothing reconnects as it.
func TestNobodyWaitsForAPoolsRunner(t *testing.T) {
	f := newHoldFixture(t, onDevice("kept"))
	runner := ephemeralExec{f.device}
	f.sv.registry.Unregister("edge-1")
	if err := f.sv.registry.Register(runner); err != nil {
		t.Fatal(err)
	}
	f.device.failWith(errors.New("gone"))
	f.probe(time.Minute)
	if len(f.held) != 0 || len(f.handled) != 1 || f.handled[0].To != "" {
		t.Errorf("held %+v, handled %+v; want the run given up at once, and not moved", f.held, f.handled)
	}
}

type ephemeralExec struct{ *capExec }

func (ephemeralExec) Ephemeral() bool { return true }
