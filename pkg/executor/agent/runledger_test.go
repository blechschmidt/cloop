package agent

// The agent that starts after another finishes what the other was running
// (Task 57). The restart is simulated the way the hub's is in
// pkg/executor/remote: the first agent is dropped and a second one built on the
// same work root. One process cannot be its own dead predecessor, so the first
// agent signs its ledger as a process that has already exited.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/container"
	"github.com/blechschmidt/cloop/pkg/executor/localprocess"
	"github.com/blechschmidt/cloop/pkg/executor/projectseed"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/pm"
)

// deadAgent is the identity of a process that has ended.
func deadAgent(t *testing.T) ledgerAgent {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("no sleep(1) to stand in for an agent: %v", err)
	}
	token, err := localprocess.ProcessToken(cmd.Process.Pid)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if err != nil {
		t.Skipf("processes cannot be identified here, and without that no ledger is taken over: %v", err)
	}
	return ledgerAgent{PID: cmd.Process.Pid, Token: token}
}

func ledgerFiles(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, runLedgerDirName))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestAnAgentFinishesWhatTheOneBeforeItWasRunning(t *testing.T) {
	gone := deadAgent(t)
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
	first.runs.self = gone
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
	if token, err := localprocess.ProcessToken(pid); err == nil {
		t.Errorf("the run's process %d is still there (%s)", pid, token)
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
	gone := deadAgent(t)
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
	a.runs.self = gone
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

// Two agents pointed at one work root do not wind up each other's runs.
func TestARunningAgentsLedgerIsLeftAlone(t *testing.T) {
	root := filepath.Join(t.TempDir(), "work")
	other := newRunLedger(mustRoot(t, root), t.Logf)
	sleeper := exec.Command("sleep", "30")
	if err := sleeper.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() }()
	token, err := localprocess.ProcessToken(sleeper.Process.Pid)
	if err != nil {
		t.Skip(err)
	}
	other.self = ledgerAgent{PID: sleeper.Process.Pid, Token: token}
	other.putRun(ledgerRun{HandleID: "theirs", Dir: filepath.Join(other.dir, "..", "p"), StartedAt: time.Now()})
	unsigned := newRunLedger(mustRoot(t, root), t.Logf)
	unsigned.self = ledgerAgent{PID: 1 << 30}
	unsigned.putRun(ledgerRun{HandleID: "nobody can say whose", StartedAt: time.Now()})

	mine := newRunLedger(mustRoot(t, root), t.Logf)
	mine.putRun(ledgerRun{HandleID: "mine", StartedAt: time.Now()})
	if got := mine.orphanedRuns(); len(got) != 0 {
		t.Errorf("runs taken over: %+v; want none, no agent that wrote one is known to be gone", got)
	}
}

// The ledger names directories this agent reads back and sends to the hub, and
// it is a file.
func TestALedgerEntryDoesNotLeadOutOfTheWorkRoot(t *testing.T) {
	gone := deadAgent(t)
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
	a.runs.self = gone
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
