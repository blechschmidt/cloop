package localprocess

// A run that was going when its hub restarted is heard again (Task 20559).
//
// The process a test adopts here is started by the test itself, which holds the
// reading end of its output as the hub that dispatched it would, and lets go of
// it as that hub does when it stops.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/outlive"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// parrot is modeParrot. "+child" makes it start a process that outlives it and
// holds on to its output.
func parrot() int {
	outlive.ControlPlane()
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		if in.Text() == "+child" {
			child := exec.Command(os.Args[0], "-test.run", "TestNothingMatches")
			child.Env = append(os.Environ(), fixtureEnv+"="+modeSleep)
			child.Stdout = os.Stdout
			if err := child.Start(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			fmt.Fprintln(os.Stderr, child.Process.Pid)
			continue
		}
		if _, err := fmt.Println(in.Text()); err != nil {
			fmt.Fprintln(os.Stderr, "unheard")
			continue
		}
		fmt.Fprintln(os.Stderr, "said")
	}
	return 0
}

// parrotProcess is a running parrot.
type parrotProcess struct {
	t     *testing.T
	pid   int
	in    io.WriteCloser
	heard *bufio.Reader
}

// startParrot starts one that writes to out.
func startParrot(t *testing.T, out *os.File, env ...string) *parrotProcess {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Skipf("os.Executable: %v", err)
	}
	cmd := exec.Command(self, "-test.run", "TestNothingMatches")
	cmd.Env = append(append(os.Environ(), fixtureEnv+"="+modeParrot), env...)
	cmd.Stdout = out
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	report, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the parrot: %v", err)
	}
	// Reaped as init would: an ended one must leave the process table.
	reaped := make(chan struct{})
	go func() {
		_, _ = cmd.Process.Wait()
		close(reaped)
	}()
	t.Cleanup(func() {
		_ = in.Close()
		_ = cmd.Process.Kill()
		<-reaped
	})
	return &parrotProcess{t: t, pid: cmd.Process.Pid, in: in, heard: bufio.NewReader(report)}
}

// tell has the parrot say line, and returns what became of it.
func (p *parrotProcess) tell(line string) string {
	p.t.Helper()
	if _, err := io.WriteString(p.in, line+"\n"); err != nil {
		p.t.Fatalf("tell the parrot %q: %v", line, err)
	}
	report, err := p.heard.ReadString('\n')
	if err != nil {
		p.t.Fatalf("the parrot did not report on %q: %v", line, err)
	}
	return strings.TrimSpace(report)
}

// adopting returns an executor that has just adopted pid, as a hub started after
// the one that dispatched it would.
func adopting(t *testing.T, pid int) (*Executor, *executor.MemoryHandleStore) {
	t.Helper()
	id, alive, err := probeProcess(pid)
	if err != nil || !alive {
		t.Skipf("no procfs identity on this host: %v (alive %v)", err, alive)
	}
	store := executor.NewMemoryHandleStore()
	if err := store.PutHandle(savedRow("h", "restarted", pid, id)); err != nil {
		t.Fatal(err)
	}
	ex := New("restarted")
	ex.FollowAdopted()
	ex.AttachHandleStore(store)
	return ex, store
}

// reads collects a stream while it goes on.
type reads struct {
	lines <-chan executor.LogLine
	text  string
}

// until waits for want to have been read.
func (r *reads) until(t *testing.T, want string) {
	t.Helper()
	timeout := time.After(20 * time.Second)
	for !strings.Contains(r.text, want) {
		select {
		case l, ok := <-r.lines:
			if !ok {
				t.Fatalf("the stream closed before %q; it had %q", want, r.text)
			}
			r.text += l.Text
		case <-timeout:
			t.Fatalf("%q never arrived; the stream had %q", want, r.text)
		}
	}
}

func follow(t *testing.T, ex *Executor) *reads {
	t.Helper()
	lines, err := ex.Stream(context.Background(), "h")
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	return &reads{lines: lines}
}

// TestAnAdoptedProcessIsHeardAgain is the point of output.go: the live output of
// a run goes on after the hub was restarted, scrubbed of what the run was lent,
// to the last line before it ended.
func TestAnAdoptedProcessIsHeardAgain(t *testing.T) {
	const token = "s3cret-value-of-the-run"
	lease := t.TempDir()
	if err := os.WriteFile(filepath.Join(lease, "key"), []byte("file-borne-credential\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hub, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	p := startParrot(t, out, redact.EnvKey+"=RUN_TOKEN", "RUN_TOKEN="+token, redact.LeaseDirKey+"="+lease)
	_ = out.Close()
	if got := p.tell("while the first hub ran"); got != "said" {
		t.Fatalf("the parrot says it was %s", got)
	}

	_ = hub.Close() // the hub stops
	if got := p.tell("while there was none"); got != "unheard" {
		t.Fatalf("with the hub gone the parrot was %s; this test would prove nothing", got)
	}

	ex, store := adopting(t, p.pid)
	// The hub that takes a run over wipes what it was lent as files, and asks for
	// its stream after that.
	if err := os.RemoveAll(lease); err != nil {
		t.Fatal(err)
	}
	// What only its hash is known of (Task 20454) is handed over before the
	// stream is asked for, as adoptRunTokens does.
	minted := redact.GitProxyTokenPrefix + strings.Repeat("ab", 16)
	sum := sha256.Sum256([]byte(minted))
	hash, ok := redact.TokenHashOf(redact.GitProxyTokenPrefix, len(minted), hex.EncodeToString(sum[:]))
	if !ok {
		t.Fatal("no token hash")
	}
	if !ex.AddHandleTokens("h", hash) || ex.AddHandleTokens("another", hash) {
		t.Error("AddHandleTokens does not tell a handle it knows from one it does not")
	}

	r := follow(t, ex)
	r.until(t, "\n")
	for _, want := range []string{"control plane restarted", "cannot be recovered", strconv.Itoa(p.pid), "continues here"} {
		if !strings.Contains(r.text, want) {
			t.Errorf("the first line says %q, without %q", r.text, want)
		}
	}
	if got := p.tell("in the second hub " + token + " file-borne-credential " + minted); got != "said" {
		t.Fatalf("the parrot was %s once its output had been picked up", got)
	}
	r.until(t, "in the second hub [redacted] [redacted] [redacted]\n")

	// A value learned later, as a presented credential is.
	if !ex.AddHandleRedactions("h", "learned-afterwards") || ex.AddHandleRedactions("another", "learned-afterwards") {
		t.Error("AddHandleRedactions does not tell a handle it knows from one it does not")
	}
	p.tell("then learned-afterwards")
	r.until(t, "then [redacted]\n")

	if _, err := io.WriteString(p.in, "last words\n"); err != nil {
		t.Fatal(err)
	}
	_ = p.in.Close() // and it ends
	r.text += collect(t, r.lines, 30*time.Second)
	last, over := strings.Index(r.text, "last words\n"), strings.Index(r.text, "has exited")
	if last < 0 || over < last {
		t.Errorf("the run's last line is not before the end of its stream: %q", r.text)
	}
	if strings.Contains(r.text, "while there was none") {
		t.Errorf("what nobody read was heard: %q", r.text)
	}
	if st, err := ex.Status(context.Background(), "h"); err != nil || st.State != executor.StateFailed {
		t.Errorf("Status = %+v, %v; the exit status is unknown, and must read as that", st, err)
	}
	waitFor(t, 10*time.Second, "the spent row to be dropped", func() bool { return store.Len() == 0 })

	rec, err := ex.lookup("h")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rec.output.pipe.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the pipe is still open after the run ended: %v", err)
	}
	// Whoever asks once it is over gets the replay, and no second notice.
	again := collect(t, follow(t, ex).lines, 10*time.Second)
	if !strings.Contains(again, "last words\n") || strings.Count(again, "control plane restarted") != 1 {
		t.Errorf("a stream opened afterwards has %q", again)
	}
}

// TestAdoptingTakesNoOutputAway: every cloop command run in the hub's directory
// adopts the hub's handles as it starts. The hub goes on streaming those runs,
// and a pipe gives each byte to one reader. Nor does a command look at what the
// runs were lent.
func TestAdoptingTakesNoOutputAway(t *testing.T) {
	hub, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	p := startParrot(t, out)
	_ = out.Close()
	id, alive, err := probeProcess(p.pid)
	if err != nil || !alive {
		t.Skipf("no procfs identity on this host: %v", err)
	}
	store := executor.NewMemoryHandleStore()
	if err := store.PutHandle(savedRow("h", "command", p.pid, id)); err != nil {
		t.Fatal(err)
	}
	read := readEnviron
	readEnviron = func(int) ([]string, error) {
		t.Error("a command read the environment of a run of the hub's")
		return nil, os.ErrPermission
	}
	command := New("command")
	command.AttachHandleStore(store)
	readEnviron = read
	if st, err := command.Status(context.Background(), "h"); err != nil || st.State != executor.StateRunning {
		t.Fatalf("the command sees %+v, %v", st, err)
	}
	// Even one that asks for the stream does not get it.
	follow(t, command).until(t, "cannot be recovered")

	// A hub that has adopted a run and not asked for its stream yet.
	adopting(t, p.pid)
	fromHub := bufio.NewReader(hub)
	for i := range 50 {
		want := fmt.Sprintf("line %d\n", i)
		p.tell(strings.TrimSpace(want))
		_ = hub.SetReadDeadline(time.Now().Add(10 * time.Second))
		if got, err := fromHub.ReadString('\n'); err != nil || got != want {
			t.Fatalf("the hub read %q (%v), want %q", got, err, want)
		}
	}
}

// TestWatchersShareWhatIsHeard: the first of several to ask for the stream has it
// picked up, and each of them is given all of it.
func TestWatchersShareWhatIsHeard(t *testing.T) {
	hub, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	p := startParrot(t, out)
	_ = out.Close()
	_ = hub.Close()
	ex, _ := adopting(t, p.pid)

	streams := make(chan *reads, 8)
	for range cap(streams) {
		go func() {
			lines, err := ex.Stream(context.Background(), "h")
			if err != nil {
				t.Errorf("Stream: %v", err)
			}
			streams <- &reads{lines: lines}
		}()
	}
	var all []*reads
	for range cap(streams) {
		all = append(all, <-streams)
	}
	p.tell("to everybody")
	for i, r := range all {
		r.until(t, "to everybody\n")
		if strings.Count(r.text, "control plane restarted") != 1 {
			t.Errorf("watcher %d read %q", i, r.text)
		}
	}
}

// TestOutputThatCannotBePickedUpIsSaidToBeLost: a run whose credentials cannot be
// read is not shown, since it could not be scrubbed of them, and one that writes
// somewhere else by now is not read from there. Either is followed to its end as
// before, and its stream says why there is nothing in it.
func TestOutputThatCannotBePickedUpIsSaidToBeLost(t *testing.T) {
	lost := func(t *testing.T, p *parrotProcess, says string) {
		t.Helper()
		ex, _ := adopting(t, p.pid)
		r := follow(t, ex)
		r.until(t, "\n")
		for _, want := range []string{"control plane restarted", "cannot be recovered", strconv.Itoa(p.pid), "will close when it exits"} {
			if !strings.Contains(r.text, want) {
				t.Errorf("the stream begins %q, without %q", r.text, want)
			}
		}
		if got := p.tell("a secret"); got != says {
			t.Errorf("the parrot was %s, want %s", got, says)
		}
		_ = p.in.Close()
		if rest := collect(t, r.lines, 30*time.Second); strings.Contains(r.text+rest, "a secret") {
			t.Errorf("the stream has %q", r.text+rest)
		}
	}

	t.Run("credentials unreadable", func(t *testing.T) {
		read := readEnviron
		readEnviron = func(int) ([]string, error) { return nil, os.ErrPermission }
		defer func() { readEnviron = read }()
		hub, out, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		p := startParrot(t, out)
		_ = out.Close()
		_ = hub.Close()
		lost(t, p, "unheard")
	})
	t.Run("not a pipe", func(t *testing.T) {
		out, err := os.Create(filepath.Join(t.TempDir(), "write-only"))
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close()
		lost(t, startParrot(t, out), "said")
	})
	t.Run("a named pipe", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "fifo")
		if err := exec.Command("mkfifo", path).Run(); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		// Read and write, so that opening it waits for nobody.
		out, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close()
		lost(t, startParrot(t, out), "said")
	})
}

// TestAStreamDoesNotWaitForWhatARunLeftBehind: a process that holds on to the
// run's output after the run has ended keeps neither the stream open nor the
// handle running.
func TestAStreamDoesNotWaitForWhatARunLeftBehind(t *testing.T) {
	hub, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	p := startParrot(t, out)
	_ = out.Close()
	_ = hub.Close()
	ex, _ := adopting(t, p.pid)
	r := follow(t, ex)
	r.until(t, "\n")
	child, err := strconv.Atoi(p.tell("+child"))
	if err != nil {
		t.Fatalf("no child: %v", err)
	}
	defer func() {
		if left, err := os.FindProcess(child); err == nil {
			_ = left.Kill()
		}
	}()
	p.tell("before the end")
	_ = p.in.Close()

	begun := time.Now()
	r.text += collect(t, r.lines, 30*time.Second)
	if !strings.Contains(r.text, "before the end\n") || !strings.Contains(r.text, "has exited") {
		t.Errorf("the stream has %q", r.text)
	}
	if took := time.Since(begun); took > adoptPollInterval+drainWait+5*time.Second {
		t.Errorf("the stream closed after %s", took)
	}
}

// TestAnEndedProcessIsReadToItsEnd: the end is noticed on a timer and the output
// read on another goroutine, so either can be first. What was printed comes
// before the line that says the process is gone, and the pipe is let go of
// however the handle ends.
func TestAnEndedProcessIsReadToItsEnd(t *testing.T) {
	for name, end := range map[string]func(*Executor, *record){
		"noticed by the watcher": func(e *Executor, rec *record) { e.watchAdopted(rec) },
		"noticed by a stop": func(e *Executor, rec *record) {
			if err := e.Signal(context.Background(), rec.id, executor.SignalTerminate); err != nil {
				t.Errorf("Signal: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(w, "last words\n"); err != nil {
				t.Fatal(err)
			}
			_ = w.Close()
			ex := New("late")
			rec := &record{id: "h", pid: 1 << 30, state: executor.StateRunning, adopted: &procIdentity{},
				subscribers: map[*subscriber]struct{}{}, output: &adoptedOutput{pipe: r, done: make(chan struct{})}}
			rec.follow.Do(func() {})
			ex.handles[rec.id] = rec
			go func() {
				time.Sleep(adoptPollInterval + 300*time.Millisecond) // the reader is late
				pumpAdopted(rec, rec.output)
			}()
			end(ex, rec)
			text := collect(t, follow(t, ex).lines, 10*time.Second)
			if !strings.HasPrefix(text, "last words\n[cloop] this workload's process") {
				t.Errorf("the stream has %q", text)
			}
		})
	}

	// A process that closes its output leaves nothing open here either.
	quiet, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	pumpAdopted(&record{}, &adoptedOutput{pipe: quiet, done: make(chan struct{})})
	if _, err := quiet.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the pipe is still open though there is nothing more to read: %v", err)
	}

	// And when the watcher could not wait.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	rec := &record{id: "h", state: executor.StateRunning, adopted: &procIdentity{},
		subscribers: map[*subscriber]struct{}{}, output: &adoptedOutput{pipe: r, done: make(chan struct{})}}
	go pumpAdopted(rec, rec.output)
	New("failed").finish(rec, executor.StateFailed, -1, "the watcher failed")
	select {
	case <-rec.output.done:
	case <-time.After(10 * time.Second):
		t.Error("a handle that is over still reads the pipe")
	}
}

// TestAProcessThatIsJustStartingHasItsEnvironmentRead: a process has no
// environment in procfs between its exec and the kernel laying one out. Read
// right after each of a few hundred starts, it is there every time.
func TestAProcessThatIsJustStartingHasItsEnvironmentRead(t *testing.T) {
	if _, err := procEnviron(os.Getpid()); err != nil {
		t.Skipf("no procfs on this host: %v", err)
	}
	for range 300 {
		cmd := exec.Command("/bin/sh", "-c", "read -r line")
		cmd.Env = []string{"MARK=here"}
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Skipf("start: %v", err)
		}
		environ, err := procEnviron(cmd.Process.Pid)
		_ = in.Close()
		_ = cmd.Wait()
		if err != nil || !slices.Contains(environ, "MARK=here") {
			t.Fatalf("the environment of a process that had just started: %q, %v", environ, err)
		}
	}

	// One that has ended has none, and is not waited for long.
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Skipf("start: %v", err)
	}
	waitFor(t, 10*time.Second, "the process to end", func() bool {
		_, alive, err := probeProcess(cmd.Process.Pid)
		return err != nil || !alive
	})
	begun := time.Now()
	if environ, err := procEnviron(cmd.Process.Pid); err == nil {
		t.Errorf("an ended process has the environment %q", environ)
	}
	if took := time.Since(begun); took > 5*time.Second {
		t.Errorf("it took %s to give up", took)
	}
	_ = cmd.Wait()
}
