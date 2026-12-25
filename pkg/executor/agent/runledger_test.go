package agent

// The agent that starts after another finishes what the other was running
// (Task 57). The restart is simulated the way the hub's is in
// pkg/executor/remote: the first agent is dropped and a second one built on the
// same work root. One process cannot be its own dead predecessor, so the first
// agent's lock on the ledger, which would have ended with its process, is let
// go of by hand.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/container"
	"github.com/blechschmidt/cloop/pkg/executor/projectseed"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/pm"
)

// deadAgent is the signature of an agent that has ended, and whose lock an agent
// since has cleared away.
func deadAgent() ledgerAgent {
	return ledgerAgent{ID: strings.Repeat("0123456789abcdef", 2), PID: os.Getpid()}
}

func ledgerFiles(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, runLedgerDirName))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue // an agent's lock, not an entry
		}
		out = append(out, e.Name())
	}
	return out
}

func TestAnAgentFinishesWhatTheOneBeforeItWasRunning(t *testing.T) {
	wait := leftoverStopWait
	leftoverStopWait = time.Second
	t.Cleanup(func() { leftoverStopWait = wait })
	dir := t.TempDir()
	root, cred := filepath.Join(dir, "work"), filepath.Join(dir, "agent.json")
	const handle = "handle-of-the-hub"
	leaseBase := t.TempDir()

	// The first agent starts a run that has planned three tasks, finished one
	// and is at work on the second. Its harness ignores a polite request.
	first, conns := newScriptedAgent(t, cred, root)
	first.secretDir = leaseBase
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = first.Run(ctx) }()
	cp := <-conns
	cp.handshakeAt(t, "FL6HRGvUlqxf96aO", remote.ProtocolVersion)

	seed, planned := plannedProject(t)
	start, err := remote.NewFrame(remote.TypeStart, "start-1", handle, remote.StartPayload{
		HandleID: handle,
		Spec: executor.Spec{
			WorkDir: "pgo-57663be7",
			Argv: []string{"/bin/sh", "-c", "cp '" + planned + "'/state.db* .cloop/; echo ready > ready; " +
				"trap '' TERM; while :; do sleep 0.05; done"},
			Labels: map[string]string{executor.LabelRunID: "run_from_hub", executor.LabelWorkload: executor.WorkloadRun},
		},
		SecretFiles: remote.NewSecretFiles([]executor.SecretFile{{Dir: "/run/cloop/cloop-lease-x", Name: "github-token",
			Content: []byte("not-a-real-token"), Mode: 0o600}}),
		ProjectSeed: seed,
	})
	if err != nil {
		t.Fatal(err)
	}
	cp.write(start)
	if sp, err := remote.DecodeStarted(cp.readUntil(remote.TypeStarted, 20*time.Second)); err != nil || sp.Error != "" {
		t.Fatalf("the agent did not start the workload: %v %s", err, sp.Error)
	}
	tree := filepath.Join(first.treesRoot(), "pgo-57663be7")
	waitFor(t, 20*time.Second, func() bool { _, err := os.Stat(filepath.Join(tree, "ready")); return err == nil },
		"the run to be working")
	if got := ledgerFiles(t, first.root); len(got) != 2 {
		t.Fatalf("the ledger holds %v, want the run and its payload", got)
	}
	leases, _ := filepath.Glob(filepath.Join(leaseBase, "cloop-lease-*", "github-token"))
	if len(leases) != 1 {
		t.Fatalf("the run's credential file was placed as %v", leases)
	}
	b, _ := os.ReadFile(filepath.Join(first.runs.dir, filepath.Base(first.runs.path(handle, ledgerRunSuffix))))
	if strings.Contains(string(b), "not-a-real-token") {
		t.Error("the ledger holds the credential the run was leased")
	}
	pid := mustWorkload(t, first, handle).snapshot().PID

	// Its process is gone. Another one is started on the same root.
	cancel()
	if err := first.runs.lock.Close(); err != nil {
		t.Fatal(err)
	}
	second, conns2 := newScriptedAgent(t, cred, root)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go func() { _ = second.Run(ctx2) }()
	cp2 := <-conns2

	// The hello offers the run, or the hub would write it off.
	hello := cp2.handshake(t, "FL6HRGvUlqxf96aO",
		[]remote.ResumeAck{{HandleID: handle, FromOffset: 4096, Action: remote.ResumeContinue}}, "")
	if len(hello.Resume) != 1 || hello.Resume[0].HandleID != handle {
		t.Fatalf("the hello offers %+v, want the run of the agent before", hello.Resume)
	}

	// Outcome first, then the status that settles the run.
	var doc *projectseed.Result
	var final *executor.Status
	for deadline := time.Now().Add(60 * time.Second); final == nil; {
		f, err := cp2.read(time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for the run's end: %v", err)
		}
		switch f.Type {
		case remote.TypeProjectResult:
			p, err := remote.DecodeProjectResult(f)
			if err != nil || p.Err != "" {
				t.Fatalf("project result: %v %s", err, p.Err)
			}
			if p.Interim {
				t.Error("the outcome was sent as a progress report: the run is over")
			}
			if doc, err = projectseed.DecodeResult(p.Data); err != nil {
				t.Fatal(err)
			}
		case remote.TypeStatus:
			if st, err := remote.DecodeStatus(f); err == nil && st.Status.State.Terminal() {
				final = &st.Status
			}
		}
	}
	if doc == nil {
		t.Fatal("the run was reported over without its outcome")
	}
	done := 0
	for _, tc := range doc.Tasks {
		if tc.After != nil && tc.After.Status == pm.TaskDone {
			done++
		}
	}
	if len(doc.Tasks) != 3 || done != 1 || doc.Status != "running" {
		t.Errorf("the outcome has %d tasks, %d done, status %q; want the plan as the run left it", len(doc.Tasks), done, doc.Status)
	}
	if final.State != executor.StateFailed || final.Outcome != executor.OutcomeAgentRestarted {
		t.Errorf("the run ended as %s (%q), want failed because its agent restarted", final.State, final.Outcome)
	}

	// Nothing of it is left: not its process, not its credentials, not its
	// place in the ledger.
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) && !isZombie(pid) {
		t.Errorf("the run's process %d is still there (%v)", pid, err)
	}
	if _, err := os.Stat(filepath.Dir(leases[0])); !os.IsNotExist(err) {
		t.Errorf("the credential files leased to the run are still in %s", filepath.Dir(leases[0]))
	}
	waitFor(t, 10*time.Second, func() bool { return len(ledgerFiles(t, second.root)) == 0 }, "the ledger to be empty")
	if _, ok := second.workload(handle); ok {
		t.Error("the agent still tracks the run it delivered")
	}
}

// A container belongs to its engine and works on without the agent that started
// it. It is stopped by the name its driver recorded, and the run is not over —
// the hub starts no other in its directory — until it has been.
func TestALeftoverContainerIsStoppedBeforeItsRunIsOver(t *testing.T) {
	retry := leftoverRetryMin
	leftoverRetryMin = 20 * time.Millisecond
	t.Cleanup(func() { leftoverRetryMin = retry })
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	log := filepath.Join(dir, "docker.log")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// An engine that is not up yet, as after a reboot, and then is.
	fake := "#!/bin/sh\necho \"$@\" >> '" + log + "'\n[ -e '" + dir + "/up' ] || { echo 'cannot connect to the daemon' >&2; exit 1; }\n" +
		"case \"$1\" in ps) echo cloop-pgo-abc;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	a, _ := newScriptedAgent(t, filepath.Join(dir, "agent.json"), filepath.Join(dir, "work"))
	tree := filepath.Join(a.root, "pgo-57663be7")
	if err := os.MkdirAll(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	self := a.runs.self
	a.runs.self = deadAgent()
	a.runs.putRun(ledgerRun{HandleID: "h", Dir: tree, Role: executor.WorkloadRun, Payload: "c-1", StartedAt: time.Now().Add(-time.Hour)})
	if err := (payloadRecorder{payloadStore{a.runs}}).PutHandle(executor.HandleRecord{HandleID: "c-1", ExecutorID: "agent-container-docker",
		Driver: executor.KindContainer, ExternalID: "cloop-pgo-abc", Meta: map[string]string{container.MetaRuntime: "docker"}}); err != nil {
		t.Fatal(err)
	}
	a.runs.self = self
	if rows, _ := a.drivers.store.ListHandles(""); len(rows) != 0 {
		t.Errorf("a container driver would adopt %+v by itself", rows)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.recoverRuns(ctx)
	wl := mustWorkload(t, a, "h")
	time.Sleep(200 * time.Millisecond)
	if wl.isFinished() {
		t.Fatal("the run is reported over while its container could not be stopped")
	}
	other := &workload{handleID: "next"}
	if claim := a.claimTree(ctx, other, tree, executor.WorkloadRun); claim.refusal == "" {
		t.Error("another run could start beside the container that is still working in its directory")
	}
	if err := os.WriteFile(filepath.Join(dir, "up"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, wl.isFinished, "the run to be over once its container was removed")
	calls, _ := os.ReadFile(log)
	if !strings.Contains(string(calls), "rm --force cloop-pgo-abc") {
		t.Errorf("the container was not removed; the engine was asked:\n%s", calls)
	}
	if st := wl.snapshot(); st.Outcome != executor.OutcomeAgentRestarted {
		t.Errorf("the run ended as %+v", st)
	}
}

// Two agents pointed at one work root do not wind up each other's runs, until
// one of them is gone.
func TestARunningAgentsLedgerIsLeftAlone(t *testing.T) {
	root := mustRoot(t, filepath.Join(t.TempDir(), "work"))
	handles := func(l *runLedger) []string {
		var out []string
		for _, r := range l.orphanedRuns() {
			out = append(out, r.HandleID)
		}
		slices.Sort(out)
		return out
	}
	other := newRunLedger(root, t.Logf)
	other.putRun(ledgerRun{HandleID: "theirs", StartedAt: time.Now()})
	mine := newRunLedger(root, t.Logf)
	mine.putRun(ledgerRun{HandleID: "mine", StartedAt: time.Now()})
	// Signed by what is no agent's id, and must not be taken for part of a path.
	stranger := *mine
	stranger.self = ledgerAgent{ID: "../../" + mine.self.ID, PID: 1 << 30}
	stranger.putRun(ledgerRun{HandleID: "a stranger's", StartedAt: time.Now()})
	// Signed the way the first build that kept a ledger did, by an agent that is
	// gone and by one that is not.
	stranger.self = ledgerAgent{PID: 1 << 30}
	stranger.putRun(ledgerRun{HandleID: "unsigned, gone", StartedAt: time.Now()})
	stranger.self = ledgerAgent{PID: os.Getpid()}
	stranger.putRun(ledgerRun{HandleID: "unsigned, there", StartedAt: time.Now()})
	if got := handles(mine); !slices.Equal(got, []string{"unsigned, gone"}) {
		t.Errorf("runs taken over: %v; want the one whose agent is known to be gone", got)
	}
	mine.forgetGoneAgents()
	if !slices.Contains(lockFiles(t, mine), other.self.ID) {
		t.Error("the lock of an agent that is running was cleared away")
	}

	if err := other.lock.Close(); err != nil {
		t.Fatal(err)
	}
	if got := handles(mine); !slices.Equal(got, []string{"theirs", "unsigned, gone"}) {
		t.Errorf("runs taken over once the other agent was gone: %v", got)
	}
	mine.forgetGoneAgents()
	if got := lockFiles(t, mine); !slices.Equal(got, []string{mine.self.ID}) {
		t.Errorf("locks left: %v, want this agent's alone", got)
	}
	if got := handles(mine); !slices.Equal(got, []string{"theirs", "unsigned, gone"}) {
		t.Errorf("without the lock the entries read as %v", got)
	}
}

func lockFiles(t *testing.T, l *runLedger) []string {
	t.Helper()
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if id, ok := strings.CutSuffix(e.Name(), ledgerLockSuffix); ok {
			out = append(out, id)
		} else if !strings.HasSuffix(e.Name(), ".json") {
			t.Errorf("%s is neither an entry nor an agent's lock", e.Name())
		}
	}
	return out
}

// The unit the installer writes hides everything under /proc but processes, and
// with it what identifies one across a reboot (ProcSubset=pid). A payload is then
// recorded without its identity, and one that is gone with its unit, as systemd
// sees to there, must not keep its run from being wound up.
func TestARunIsWoundUpWhereProcIsHidden(t *testing.T) {
	dir := t.TempDir()
	a, _ := newScriptedAgent(t, filepath.Join(dir, "agent.json"), filepath.Join(dir, "work"))
	tree := filepath.Join(a.root, "pgo-57663be7")
	if err := os.MkdirAll(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	self := a.runs.self
	a.runs.self = deadAgent()
	a.runs.putRun(ledgerRun{HandleID: "h", Dir: tree, Role: executor.WorkloadRun, Payload: "h-1", StartedAt: time.Now().Add(-time.Hour)})
	if err := (payloadStore{a.runs}).PutHandle(executor.HandleRecord{HandleID: "h-1", ExecutorID: a.local.ID(),
		Driver: executor.KindLocalProcess, ExternalID: "1073741824", PID: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	a.runs.self = self
	a.recoverRuns(context.Background())
	wl := mustWorkload(t, a, "h")
	waitFor(t, 10*time.Second, wl.isFinished, "the run to be over")
	if st := wl.snapshot(); st.State != executor.StateFailed || st.Outcome != executor.OutcomeAgentRestarted {
		t.Errorf("the run ended as %+v", st)
	}
	if got := ledgerFiles(t, a.root); len(got) != 1 || !strings.HasSuffix(got[0], ledgerRunSuffix) {
		t.Errorf("the ledger holds %v, want the run alone, until the hub has heard of its end", got)
	}
}

// isZombie reports whether pid has exited and waits for its parent, this test's
// process, to say goodbye.
func isZombie(pid int) bool {
	var ws syscall.WaitStatus
	got, _ := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
	return got == pid
}

// The ledger names directories this agent reads back and sends to the hub, and
// it is a file.
func TestALedgerEntryDoesNotLeadOutOfTheWorkRoot(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "work")
	a, _ := newScriptedAgent(t, filepath.Join(dir, "agent.json"), root)
	outside := filepath.Join(dir, "somebody-elses")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(a.root, "link")); err != nil {
		t.Fatal(err)
	}
	self := a.runs.self
	a.runs.self = deadAgent()
	for i, d := range []string{outside, a.root, filepath.Join(a.root, "a", "b"), filepath.Join(a.root, "link"), ""} {
		a.runs.putRun(ledgerRun{HandleID: string(rune('a' + i)), Dir: d, Seed: []byte{1}, StartedAt: time.Now()})
	}
	a.runs.self = self
	a.recoverRuns(context.Background())
	if offers := a.resumeOffers(); len(offers) != 0 {
		t.Errorf("the agent would read back and offer %+v", offers)
	}
}

func TestLastActivityIsNotTheTimeSomebodyAsked(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop", "artifacts"), 0o700); err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(-10 * time.Hour).Truncate(time.Second)
	if got := lastActivity(dir, started, time.Now()); !got.Equal(started) {
		t.Errorf("a run that wrote nothing was last active at %s, want its start %s", got, started)
	}
	wrote := started.Add(2 * time.Hour)
	out := filepath.Join(dir, ".cloop", "artifacts", "7_output.txt")
	if err := os.WriteFile(out, []byte("working"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(out, wrote, wrote); err != nil {
		t.Fatal(err)
	}
	if got := lastActivity(dir, started, time.Now()); !got.Equal(wrote) {
		t.Errorf("last active at %s, want when its output was last written, %s", got, wrote)
	}
}

func mustRoot(t *testing.T, root string) string {
	t.Helper()
	r, err := resolveRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
