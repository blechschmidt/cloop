package localprocess

// output.go picks up the output of an adopted process again (Task 20559).
//
// # What is still there
//
// A workload writes to a pipe whose reading end the hub that forked it held.
// The pipe outlives that hub: the workload still has the writing end, so the
// kernel keeps it, and Linux lets whoever may look into the process open it once
// more, through /proc/<pid>/fd/1. From then on what the workload prints arrives
// as it did before. Before this, a run that was going while the hub restarted
// worked on for hours, or days, behind a live log that had stopped.
//
// What it printed while nobody held the reading end is gone: those writes failed.
// That `cloop run` lives through them is pkg/outlive's doing.
//
// # Who opens it, and when
//
// The process that serves the hub, which says so (FollowAdopted). Every cloop
// command run in the hub's own directory rehydrates the hub's handles on its way
// up (pkg/executor/reconcile): `cloop status` does, and so does a run of the
// project the hub itself lives in. That is harmless while it only looks. But a
// pipe hands each byte to one reader, so a command that read it would take the
// output away from the hub that is streaming it.
//
// And the hub opens it with the first Stream call on the handle, not as it adopts
// it: by then it has said what else to scrub, and until then nobody follows the
// run.
//
// # What it is scrubbed of
//
// The Spec that named the workload's credentials went with the process that had
// it. The workload still has them: in the environment it was started with, which
// says which of its variables they are, and in its lease directory. They are read
// from there (redact.EnvironValues), as the workload does for its own output.
// When they cannot be read, the output is not picked up at all.
//
// They are read as the handle is adopted: a hub wipes the lease directories an
// earlier one left as it comes up, and that of a run it takes over (Task 20419),
// and only then asks for the stream. The tokens only their hashes are known of
// (Task 20454) are its to hand over, which it does before it asks.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/redact"
)

const (
	// drainWait is how long the rest of an ended process's output is waited for
	// before its stream closes. As a rule that takes no time, since the pipe ends
	// with the last process that holds it. It is bounded because that may be one
	// the workload left behind.
	drainWait = 2 * time.Second

	// maxEnvironBytes bounds the environment read of an adopted process. The
	// kernel lets one be larger than any the hub starts a workload with.
	maxEnvironBytes = 8 << 20
)

// errNotFollowing is why a command that adopted the hub's workloads leaves their
// output alone.
var errNotFollowing = errors.New("this process does not serve the hub that follows it")

// FollowAdopted makes the executor pick up the output of the workloads it adopts
// from an earlier control plane. Only the process that serves the hub may ask for
// it, before it attaches the handle store: see "Who opens it, and when" above.
func (e *Executor) FollowAdopted() {
	e.mu.Lock()
	e.followsAdopted = true
	e.mu.Unlock()
}

// prepareToFollow returns what the output of the adopted process pid is to be
// scrubbed of, or why it must not be picked up.
func (e *Executor) prepareToFollow(pid int, want procIdentity) (*redact.Set, error) {
	e.mu.Lock()
	follows := e.followsAdopted
	e.mu.Unlock()
	if !follows {
		return nil, errNotFollowing
	}
	lent, err := lentTo(pid, want)
	if err != nil {
		return nil, err
	}
	return redact.New(lent...), nil
}

// adoptedOutput is an adopted process's output, being read again.
type adoptedOutput struct {
	pipe *os.File
	// done is closed when there is nothing more to read, or pipe was closed.
	done chan struct{}
}

// followOutput starts to read rec's output again, the first time it is asked,
// and says in the stream what became of it: that line is the first an adopted
// handle's stream has.
func (e *Executor) followOutput(rec *record) {
	rec.follow.Do(func() {
		if rec.finished() {
			return
		}
		var pipe *os.File
		err := rec.unfollowed
		if err == nil {
			pipe, err = reopenOutput(rec.pid, *rec.adopted)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "localprocess: the output of handle %s, which was running when the control plane "+
				"restarted, cannot be picked up again: %v\n", rec.id, err)
			rec.emit(fmt.Sprintf("[cloop] the control plane restarted while this workload was running. Its live "+
				"output was lost with the pipe that carried it and cannot be recovered; the process (pid %d) is "+
				"still running and is being watched, and this stream will close when it exits.\n", rec.pid))
			return
		}
		rec.emit(fmt.Sprintf("[cloop] the control plane restarted while this workload (pid %d) was running. What it "+
			"printed in between cannot be recovered; its live output continues here.\n", rec.pid))
		out := &adoptedOutput{pipe: pipe, done: make(chan struct{})}
		rec.mu.Lock()
		over := rec.closed
		if !over {
			rec.output = out
		}
		rec.mu.Unlock()
		if over {
			_ = pipe.Close()
			return
		}
		go pumpAdopted(rec, out)
	})
}

// pumpAdopted is pump for a process this one did not fork: it only reads. That
// the process ended is watchAdopted's to notice.
func pumpAdopted(rec *record, out *adoptedOutput) {
	defer close(out.done)
	// Closed whatever ends the reading, a panic included: a reading end nobody
	// reads from would fill up and stop the workload in the middle of a write.
	defer func() { _ = out.pipe.Close() }()
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "localprocess: adopted-output pump panic recovered (handle %s): %v\n", rec.id, r)
		}
	}()
	buf := make([]byte, readChunkSize)
	for {
		n, err := out.pipe.Read(buf)
		if n > 0 {
			rec.emit(string(buf[:n]))
		}
		if err != nil {
			return
		}
	}
}

// awaitOutput waits until what an ended process left in its pipe has been read,
// drainWait at the most, and lets go of the pipe. A handle whose output was never
// picked up has nothing to wait for.
func (r *record) awaitOutput() {
	r.mu.Lock()
	out := r.output
	r.mu.Unlock()
	if out == nil {
		return
	}
	wait := time.NewTimer(drainWait)
	defer wait.Stop()
	select {
	case <-out.done:
	case <-wait.C:
		_ = out.pipe.Close()
		<-out.done
	}
}

// lentTo returns what the output of pid has to be scrubbed of: the credentials it
// was started with. want has just been verified, and is again once they have been
// read: a pid is only a number, but it is not given to another process while the
// one that has it lives, so what was read between two checks that found the same
// process was that process's.
func lentTo(pid int, want procIdentity) ([]string, error) {
	environ, err := readEnviron(pid)
	if err == nil {
		err = want.verify(pid)
	}
	if err != nil {
		return nil, fmt.Errorf("the credentials it was started with cannot be read, so its output could not "+
			"be scrubbed of them: %w", err)
	}
	return redact.EnvironValues(environ), nil
}

// reopenOutput opens the reading end of the pipe pid writes its output to,
// between two checks that pid is the process it is taken for (see lentTo).
//
// What the process has as its standard output is its own choice by now, and it may
// be the work of somebody who shares this hub: opened with the hub's rights, a
// file it can write to and not read would be shown to it. Only an unnamed pipe is
// read from, which no process can have unless it was given it.
func reopenOutput(pid int, want procIdentity) (*os.File, error) {
	if err := want.verify(pid); err != nil {
		return nil, err
	}
	path := "/proc/" + strconv.Itoa(pid) + "/fd/1"
	if err := checkPipe(path); err != nil {
		return nil, err
	}
	// Non-blocking, or a process that ended just now would have the open wait for
	// another to write to it.
	pipe, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	// And what was opened, which is certain where the path could have changed.
	if err = checkOpenPipe(pipe); err == nil {
		err = want.verify(pid)
	}
	if err != nil {
		_ = pipe.Close()
		return nil, err
	}
	return pipe, nil
}

// checkOpenPipe is checkPipe for a file this process has open.
func checkOpenPipe(f *os.File) error {
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var checked error
	if err := conn.Control(func(fd uintptr) {
		checked = checkPipe("/proc/self/fd/" + strconv.FormatUint(uint64(fd), 10))
	}); err != nil {
		return err
	}
	return checked
}

// checkPipe reports why link, an entry of a process's fd directory, does not lead
// to an unnamed pipe. The kernel shows one as "pipe:[<inode>]" and everything
// with a name by its path.
func checkPipe(link string) error {
	target, err := os.Readlink(link)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(target, "pipe:[") {
		return fmt.Errorf("its standard output is %s and not the pipe it was started with", target)
	}
	return nil
}

// readEnviron returns the environment pid was started with. A variable so that a
// test can take away the right to read it.
var readEnviron = procEnviron

// procEnviron reads it from procfs. A process that is executing another program
// at that moment, as a run that moves to a new build does, has none for an
// instant: the file is empty until the kernel has laid the new one out. So an
// empty one is looked at again, for half a second at most.
func procEnviron(pid int) ([]string, error) {
	path := "/proc/" + strconv.Itoa(pid) + "/environ"
	var raw []byte
	for try := 0; len(raw) == 0; try++ {
		if try == 50 {
			// Nothing here is started without one: this process is ending.
			return nil, errors.New("it is empty")
		}
		if try > 0 {
			time.Sleep(10 * time.Millisecond)
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		raw, err = io.ReadAll(io.LimitReader(f, maxEnvironBytes+1))
		_ = f.Close()
		if err != nil {
			return nil, err
		}
	}
	if len(raw) > maxEnvironBytes {
		return nil, fmt.Errorf("it is larger than %d bytes", maxEnvironBytes)
	}
	var environ []string
	for _, kv := range bytes.Split(raw, []byte{0}) {
		if len(kv) > 0 {
			environ = append(environ, string(kv))
		}
	}
	return environ, nil
}

// Compile-time proof that what a workload prints can be scrubbed of values and
// tokens learned after it started, or after this process adopted it.
var (
	_ executor.HandleRedactor      = (*Executor)(nil)
	_ executor.HandleTokenRedactor = (*Executor)(nil)
)

// AddHandleRedactions implements executor.HandleRedactor.
func (e *Executor) AddHandleRedactions(handleID string, values ...string) bool {
	rec, err := e.lookup(handleID)
	if err != nil {
		return false
	}
	rec.addRedactions(values...)
	return true
}

// AddHandleTokens implements executor.HandleTokenRedactor: the tokens an adopted
// run's dispatcher minted, which the process that adopted it knows by their
// hashes alone.
func (e *Executor) AddHandleTokens(handleID string, tokens ...redact.TokenHash) bool {
	rec, err := e.lookup(handleID)
	if err != nil {
		return false
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.redactor = rec.redactor.WithTokens(tokens...)
	return true
}
