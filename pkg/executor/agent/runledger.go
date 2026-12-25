package agent

// runledger.go keeps on the device's disk what this agent is running for the
// hub, so that the agent process started after it can finish its job (Task 57).
//
// # The failure it removes
//
// Everything an agent knew about a workload was in its memory: which run it is,
// the project it was sent, where its credentials were put. An agent that ended
// took all of it along, and agents end for reasons that have nothing to do with
// what they run: their service is restarted because a library was updated, they
// are upgraded, the machine is rebooted, the kernel picks them when memory runs
// out. On 2026-12-25 an unattended security update restarted one with two runs
// in flight. The process that came up 16 seconds later had the runs' working
// copies in front of it — seven finished tasks in one of them, with their
// journal, their cost and their files — and no idea that they were anybody's.
// It said nothing about them. The hub concluded that both runs were gone, and
// the next run of either project would have deleted the only record of what they
// had done (projectseed.Write).
//
// Three more things were left lying about:
//
//   - The payload, wherever it does not die with the agent. A service manager
//     takes a host payload down with the unit, but a container belongs to its
//     engine and goes on working, unwatched, in a directory the hub may start
//     the project's next run in.
//   - The credential files leased to the run, readable until the next reboot.
//   - The account of the run's end. "The agent does not know this workload" is
//     all the hub could tell, a heartbeat later.
//
// # What is kept
//
// Two kinds of file under the work root, in a directory no project can have
// (projects' directories never begin with a dot), readable by this agent's user
// alone:
//
//	.cloop-runs/<digest>.run.json      one per workload: the hub's handle for
//	                                   it, its directory, the project seed its
//	                                   changes are measured against, and the
//	                                   lease directories made for it
//	.cloop-runs/<digest>.payload.json  one per process or container: what its
//	                                   driver needs to find it again
//
// and beside them <id>.agent, one per agent, which the agent that signs its
// entries with that id holds locked for as long as it lives.
//
// Each is written before what it describes exists and removed once that is over:
// a run when its final status has reached the hub, a payload when it has ended.
// No credential is written: a seed holds none, and a lease is recorded by where
// its files are.
//
// # What the next agent does with it
//
// Before it connects, it takes over every run whose agent is gone: the run is
// offered to the hub in the hello, like one that was going when a link dropped,
// so the hub does not write it off. What is left of its payload is stopped; its
// credentials are wiped; and then it is a workload that has finished, with the
// status "its agent was restarted" (executor.OutcomeAgentRestarted), whose
// outcome is read back from its directory and delivered like any other. The hub
// merges it, sees that nothing the run did ended it, and carries on with the
// plan.
//
// Nothing is resumed. A host payload's output went to a pipe that died with the
// agent, and a harness stopped half way through a task has no half to continue
// from; the run that follows starts that task again in the tree as it stands.
//
// An entry whose agent is still running is left alone: two agents can be pointed
// at one work root, by mistake or in a test. Whether it is, its lock says, which
// the kernel lets go of with the process. Not its process id and start time, by
// which this driver's payloads are told apart: the unit the installer writes
// hides everything under /proc that is not a process (ProcSubset=pid), the boot
// id that belongs to those included, and on every device installed that way no
// agent could ever have been found gone. An ephemeral runner keeps no ledger: it
// takes one run and is replaced, never restarted.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/blechschmidt/cloop/pkg/atomicfile"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/container"
)

const (
	// runLedgerDirName is the ledger's directory under the agent's work root.
	runLedgerDirName = ".cloop-runs"
	ledgerRunSuffix  = ".run.json"
	ledgerLoadSuffix = ".payload.json"
	ledgerLockSuffix = ".agent"
	// ledgerLockTemp names a lock on its way to being one, until its agent
	// holds it.
	ledgerLockTemp = ".signing-"
	// ledgerFormat is the version of both files. An entry of another version
	// is left where it is, for the build that wrote it.
	ledgerFormat = 1
	// maxLedgerEntryBytes bounds one entry as it is read back. The seed is the
	// bulk of it, a third larger in base64 than it travelled.
	maxLedgerEntryBytes = executor.MaxProjectSeedBytes*2 + 1<<20
	// leftoverRetryMax bounds the wait between two attempts to stop a payload.
	leftoverRetryMax = time.Minute
)

// leftoverStopWait is how long a leftover payload is given to end after each
// signal, and leftoverRetryMin the first wait before one that could not be
// stopped is tried again: a container engine that is still coming up after a
// reboot answers a little later. Variables so a test need not sit through them.
var (
	leftoverStopWait = 15 * time.Second
	leftoverRetryMin = 5 * time.Second
)

// ledgerAgent is the agent process that wrote an entry.
type ledgerAgent struct {
	// ID names the file the agent holds locked.
	ID string `json:"id,omitempty"`
	// PID is its process, for a person who reads the entry.
	PID int `json:"pid"`
}

// ledgerAgentID is what an ID looks like: it becomes part of a path.
var ledgerAgentID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ledgerRun is one workload, as the agent running it recorded it.
type ledgerRun struct {
	Format   int         `json:"format"`
	Agent    ledgerAgent `json:"agent"`
	HandleID string      `json:"handle_id"`
	// Dir is the workload's directory, resolved and confined at its start, and
	// Scratch marks one made for a workload that names no project, which goes
	// with it.
	Dir     string `json:"dir"`
	Scratch bool   `json:"scratch,omitempty"`
	Role    string `json:"role,omitempty"`
	// Payload is the inner driver's handle on what runs, once it runs.
	Payload   string    `json:"payload,omitempty"`
	StartedAt time.Time `json:"started_at"`
	// Seed is the project the workload was started with, for a run whose
	// outcome the hub is waiting for; empty otherwise.
	Seed []byte `json:"seed,omitempty"`
	// LeaseDirs are the directories its credential files were put in.
	LeaseDirs []string `json:"lease_dirs,omitempty"`
}

// ledgerPayload is one process or container, as its driver identified it.
type ledgerPayload struct {
	Format int                   `json:"format"`
	Agent  ledgerAgent           `json:"agent"`
	Record executor.HandleRecord `json:"record"`
}

// runLedger is the ledger beneath one work root.
type runLedger struct {
	dir  string
	self ledgerAgent
	// lock is this agent's file, open and locked. Held here so that it is not
	// closed before the process ends.
	lock *os.File
	logf func(format string, args ...any)
}

// newRunLedger opens the ledger beneath root. It never fails: an agent that
// cannot keep one runs as agents always did.
func newRunLedger(root string, logf func(string, ...any)) *runLedger {
	l := &runLedger{dir: filepath.Join(root, runLedgerDirName), logf: logf}
	err := ensureProjectDir(l.dir)
	if err == nil {
		err = l.sign()
	}
	if err != nil {
		logf("warning: this agent cannot keep a ledger of its runs (%v): what a run has done is lost to the "+
			"hub if this agent is restarted under it", err)
		return nil
	}
	return l
}

// sign gives this agent an id and the lock that says it lives. The file gets
// its name once it is locked, so that nobody ever sees it without its lock.
func (l *runLedger) sign() error {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	f, err := os.CreateTemp(l.dir, ledgerLockTemp)
	if err != nil {
		return err
	}
	id := hex.EncodeToString(b[:])
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		err = os.Rename(f.Name(), l.lockPath(id))
	}
	if err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return fmt.Errorf("lock the ledger's entry of this agent: %w", err)
	}
	l.self, l.lock = ledgerAgent{ID: id, PID: os.Getpid()}, f
	return nil
}

func (l *runLedger) lockPath(id string) string { return filepath.Join(l.dir, id+ledgerLockSuffix) }

// unlocked reports whether no process holds the lock on the file at path, which
// is so too when there is none any more. An answer that cannot be had is no.
func unlocked(path string) bool {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	defer f.Close()
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
}

// forgetGoneAgents removes the locks of agents that are gone, whose entries this
// one has taken over or has no use for. An entry that still names one is
// orphaned with or without it.
func (l *runLedger) forgetGoneAgents() {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		path := filepath.Join(l.dir, e.Name())
		switch id, isLock := strings.CutSuffix(e.Name(), ledgerLockSuffix); {
		case isLock && id != l.self.ID:
		case strings.HasPrefix(e.Name(), ledgerLockTemp):
			// One being signed with right now is not in anybody's way.
			if info, err := e.Info(); err != nil || time.Since(info.ModTime()) < time.Minute {
				continue
			}
		default:
			continue
		}
		if unlocked(path) {
			l.remove(path)
		}
	}
}

// path names the file an entry is kept in. Hashed, because the hub chooses its
// handles, and a name from a frame does not become a path here.
func (l *runLedger) path(id, suffix string) string {
	sum := sha256.Sum256([]byte(id))
	return filepath.Join(l.dir, hex.EncodeToString(sum[:16])+suffix)
}

func (l *runLedger) write(path string, entry any) error {
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, b, 0o600)
}

func (l *runLedger) remove(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		l.logf("warning: could not remove %s from the run ledger: %v", filepath.Base(path), err)
	}
}

// putRun records a workload, or what is newly known of it.
func (l *runLedger) putRun(r ledgerRun) {
	if l == nil {
		return
	}
	r.Format, r.Agent = ledgerFormat, l.self
	if err := l.write(l.path(r.HandleID, ledgerRunSuffix), r); err != nil {
		l.logf("warning: workload %s is not in the run ledger (%v): should this agent be restarted, the "+
			"hub will not learn what it did", r.HandleID, err)
	}
}

// dropRun forgets a workload: its final status has reached the hub, or the hub
// wants nothing more of it.
func (l *runLedger) dropRun(handleID string) {
	if l != nil {
		l.remove(l.path(handleID, ledgerRunSuffix))
	}
}

// each reads every entry with suffix, oldest name first, into fresh values made
// by the callback. A file that is no entry is reported and left.
func (l *runLedger) each(suffix string, read func(name string, b []byte) error) {
	if l == nil {
		return
	}
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		l.logf("warning: could not read the run ledger %s: %v", l.dir, err)
		return
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), suffix) || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil || info.Size() > maxLedgerEntryBytes {
			continue
		}
		b, err := os.ReadFile(filepath.Join(l.dir, e.Name()))
		if err == nil {
			err = read(e.Name(), b)
		}
		if err != nil {
			l.logf("warning: ignoring %s in the run ledger: %v", e.Name(), err)
		}
	}
}

// orphaned reports whether an entry's agent is gone, so that this one may act
// on it.
func (l *runLedger) orphaned(by ledgerAgent) bool {
	switch {
	case by.ID == l.self.ID:
		return false
	case by.ID == "":
		// From the first build that kept a ledger, which signed with its
		// process id. One that has been given to another process since leaves
		// the entry where it is.
		return by.PID > 0 && errors.Is(syscall.Kill(by.PID, 0), syscall.ESRCH)
	}
	return ledgerAgentID.MatchString(by.ID) && unlocked(l.lockPath(by.ID))
}

// orphanedRuns returns the workloads agents that are gone left, oldest first.
func (l *runLedger) orphanedRuns() []ledgerRun {
	var out []ledgerRun
	l.each(ledgerRunSuffix, func(_ string, b []byte) error {
		var r ledgerRun
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		if r.Format == ledgerFormat && r.HandleID != "" && l.orphaned(r.Agent) {
			out = append(out, r)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out
}

// orphanedPayloads returns the payloads agents that are gone left, by the
// handle their driver knew them by.
func (l *runLedger) orphanedPayloads() map[string]executor.HandleRecord {
	out := map[string]executor.HandleRecord{}
	l.each(ledgerLoadSuffix, func(_ string, b []byte) error {
		var p ledgerPayload
		if err := json.Unmarshal(b, &p); err != nil {
			return err
		}
		if p.Format == ledgerFormat && p.Record.HandleID != "" && l.orphaned(p.Agent) {
			out[p.Record.HandleID] = p.Record
		}
		return nil
	})
	return out
}

// ── what the drivers write ───────────────────────────────────────────────────

// payloadStore is the ledger as the executor.HandleStore of the drivers that
// run payloads here. It lists what a previous agent process left, and nothing
// this one started: every driver of one configuration would otherwise adopt the
// workloads the first of them is running (see the note on driver caching in
// driver.go).
type payloadStore struct{ l *runLedger }

var _ executor.HandleStore = payloadStore{}

func (s payloadStore) PutHandle(rec executor.HandleRecord) error {
	if err := rec.Validate(); err != nil {
		return err
	}
	return s.l.write(s.l.path(rec.HandleID, ledgerLoadSuffix),
		ledgerPayload{Format: ledgerFormat, Agent: s.l.self, Record: rec})
}

func (s payloadStore) ListHandles(executorID string) ([]executor.HandleRecord, error) {
	var out []executor.HandleRecord
	for _, rec := range s.l.orphanedPayloads() {
		if executorID == "" || rec.ExecutorID == executorID {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s payloadStore) DeleteHandle(handleID string) error {
	s.l.remove(s.l.path(handleID, ledgerLoadSuffix))
	return nil
}

// payloadRecorder is payloadStore for a container driver, which lists nothing:
// a container a previous agent left is stopped by name (container
// .RemoveLeftover), whichever driver started it, rather than adopted by
// whichever driver is built first with the same name.
type payloadRecorder struct{ payloadStore }

func (payloadRecorder) ListHandles(string) ([]executor.HandleRecord, error) { return nil, nil }

// ── keeping it ───────────────────────────────────────────────────────────────

// recordRun writes wl to the ledger, with payload — the inner driver's handle —
// once there is one.
func (a *Agent) recordRun(wl *workload, payload string) {
	if a.runs == nil {
		return
	}
	a.mu.Lock()
	role := wl.role
	a.mu.Unlock()
	wl.mu.Lock()
	r := ledgerRun{HandleID: wl.handleID, Dir: wl.workDir, Scratch: wl.scratch != "", Role: role,
		Payload: payload, StartedAt: wl.startedAt}
	if role != executor.WorkloadHelper {
		// What a helper changed is nobody's to collect: the hub asked it a
		// question, and the answer was its output.
		r.Seed = wl.seed
	}
	if wl.secrets != nil {
		r.LeaseDirs = append([]string(nil), wl.secrets.dirs...)
	}
	wl.mu.Unlock()
	if r.StartedAt.IsZero() {
		r.StartedAt = a.cfg.now()
	}
	a.runs.putRun(r)
}

// ── taking over ──────────────────────────────────────────────────────────────

// recoverRuns takes over what an agent process that is gone was running. Called
// once, before the first connection, so that the hello offers what it found; the
// slow part — stopping a container, reading a project back — goes on behind it.
func (a *Agent) recoverRuns(ctx context.Context) {
	if a.runs == nil {
		return
	}
	payloads := a.runs.orphanedPayloads()
	runs := a.runs.orphanedRuns()
	// Host processes are found again by the driver that started them, which
	// knows a recycled pid from the process it recorded.
	a.local.AttachHandleStore(payloadStore{a.runs})

	for _, r := range runs {
		load, had := payloads[r.Payload]
		delete(payloads, r.Payload)
		wl := a.takeOverRun(r)
		if wl == nil {
			continue
		}
		what := "nothing of it is left running"
		if had {
			what = "what is left of it is being stopped"
		}
		a.cfg.logf("workload %s was running when this device's agent last stopped; %s", r.HandleID, what)
		go a.finishRecovered(ctx, wl, r, load)
	}
	// Payloads of no workload the ledger still knows: a probe, or a start that
	// was cut off between the two writes.
	for _, load := range payloads {
		go func() {
			defer a.recoverPanic("stop leftover payload " + load.HandleID)
			a.stopLeftover(ctx, load)
		}()
	}
	a.runs.forgetGoneAgents()
}

// takeOverRun registers a workload another agent process was running, as this
// one's, and returns nil for one it can do nothing with.
func (a *Agent) takeOverRun(r ledgerRun) *workload {
	if !r.Scratch {
		if err := a.checkLedgerDir(r.Dir); err != nil {
			a.cfg.logf("warning: workload %s in the run ledger is not taken over: %v", r.HandleID, err)
			a.runs.dropRun(r.HandleID)
			return nil
		}
	}
	role := r.Role
	if role == "" {
		// From a hub that does not say what a workload is to its project.
		role = executor.WorkloadRun
	}
	wl := &workload{
		handleID:  r.HandleID,
		startedAt: r.StartedAt,
		buf:       newRetainBuffer(a.cfg.RetainBytes),
		driver:    a.local,
		workDir:   r.Dir,
		seed:      r.Seed,
		recovered: true,
		// The directory is the run's until its outcome has been read back: no
		// other starts there meanwhile (sharedtree.go).
		tree: r.Dir,
		role: role,
		status: executor.Status{
			HandleID:  r.HandleID,
			State:     executor.StateRunning,
			StartedAt: r.StartedAt,
		},
	}
	if r.Scratch {
		wl.scratch = r.Dir
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.workloads[r.HandleID]; ok {
		return nil
	}
	a.workloads[r.HandleID] = wl
	// This agent's from here on, should it be restarted in its turn.
	a.runs.putRun(r)
	return wl
}

// checkLedgerDir confirms that dir is one a workload of this agent works in: a
// real directory one level beneath the trees root. The ledger is this agent's
// own, and what is read back through it goes to the hub.
func (a *Agent) checkLedgerDir(dir string) error {
	root := a.treesRoot()
	if filepath.Dir(filepath.Clean(dir)) != root {
		return fmt.Errorf("%s is not one level beneath %s", dir, root)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}

// finishRecovered ends a workload taken over from an agent that is gone: its
// payload stopped, its credentials wiped, its outcome delivered.
func (a *Agent) finishRecovered(ctx context.Context, wl *workload, r ledgerRun, load executor.HandleRecord) {
	defer a.recoverPanic("finish recovered workload " + wl.handleID)
	if load.HandleID != "" && !a.stopLeftover(ctx, load) {
		// This agent is stopping too. The ledger still has it.
		return
	}
	a.wipeLeftoverLeases(r.LeaseDirs)
	end := lastActivity(r.Dir, r.StartedAt, a.cfg.now())
	wl.mu.Lock()
	wl.status = executor.Status{
		HandleID:   wl.handleID,
		State:      executor.StateFailed,
		Outcome:    executor.OutcomeAgentRestarted,
		ExitCode:   -1,
		StartedAt:  r.StartedAt,
		FinishedAt: end,
		Error: fmt.Sprintf("the agent on %s was restarted while this workload was running, which ended it",
			deviceName()),
	}
	wl.finished = true
	wl.mu.Unlock()
	if cur, ok := a.workload(wl.handleID); !ok || cur != wl {
		// The hub wanted nothing more of it (stopDisowned) while its payload
		// was being stopped.
		return
	}
	// Delivered now if there is a connection, and by flushAll once there is.
	if sess := a.currentSession(); sess != nil {
		a.returnProjectState(ctx, wl, sess)
	}
	if sess := a.currentSession(); sess != nil {
		a.deliverFinal(ctx, sess, wl)
	}
}

// stopLeftover ends a payload whose agent is gone, however long that takes, and
// reports false only when ctx ended first. Nothing else may work in its
// directory until it has: a harness nobody follows is still a harness.
func (a *Agent) stopLeftover(ctx context.Context, load executor.HandleRecord) bool {
	delay := leftoverRetryMin
	for failures := 0; ; failures++ {
		err := a.tryStopLeftover(ctx, load)
		if err == nil {
			_ = payloadStore{a.runs}.DeleteHandle(load.HandleID)
			return true
		}
		if failures == 0 {
			a.cfg.logf("warning: could not stop %s, which the agent before this one left running: %v; "+
				"trying again until it has ended", load.HandleID, err)
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
		delay = min(2*delay, leftoverRetryMax)
	}
}

func (a *Agent) tryStopLeftover(ctx context.Context, load executor.HandleRecord) error {
	if load.Driver == executor.KindContainer {
		return container.RemoveLeftover(ctx, load.Meta[container.MetaRuntime], load.ExternalID)
	}
	// Told to stop before it is killed, as everywhere: `cloop run` answers a
	// SIGTERM by ending its harness and writing down where it was, and a
	// SIGKILL by leaving the harness to work on by itself.
	for _, sig := range []executor.Signal{executor.SignalTerminate, executor.SignalKill} {
		ended := func() bool {
			st, err := a.local.Status(ctx, load.HandleID)
			return err != nil || st.State.Terminal()
		}
		if ended() {
			return nil
		}
		if err := a.local.Signal(ctx, load.HandleID, sig); err != nil {
			return err
		}
		for deadline := time.Now().Add(leftoverStopWait); time.Now().Before(deadline); {
			if ended() {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return errors.New("it did not end when it was killed")
}

// wipeLeftoverLeases destroys the credential files leased to a workload whose
// agent is gone. That agent would have, when the workload ended.
func (a *Agent) wipeLeftoverLeases(dirs []string) {
	for _, dir := range dirs {
		if !isLeaseDirName(dir) {
			a.cfg.logf("warning: %s in the run ledger is no lease directory and was left alone", dir)
			continue
		}
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := removeLeaseDir(dir); err != nil {
			a.cfg.logf("warning: credential files of a workload that is over are still in %s: %v", dir, err)
			continue
		}
		a.cfg.logf("destroyed the credential files a workload that is over had in %s", dir)
	}
}

// lastActivity is when the run in dir was last seen doing something, by what it
// writes as it goes: its database and its tasks' live output. A device can be
// off for hours before anybody asks, and none of them were spent on the run.
func lastActivity(dir string, started, now time.Time) time.Time {
	last := started
	patterns := []string{filepath.Join(dir, ".cloop", "state.db*"), filepath.Join(dir, ".cloop", "artifacts", "*_output.txt")}
	for _, p := range patterns {
		names, _ := filepath.Glob(p)
		for _, name := range names {
			if info, err := os.Lstat(name); err == nil && info.Mode().IsRegular() && info.ModTime().After(last) {
				last = info.ModTime()
			}
		}
	}
	if last.After(now) {
		return now
	}
	return last
}

// recoverPanic keeps a fault in one leftover's handling from ending the agent.
func (a *Agent) recoverPanic(doing string) {
	if r := recover(); r != nil {
		a.cfg.logf("panic: %s: %v", doing, r)
	}
}
