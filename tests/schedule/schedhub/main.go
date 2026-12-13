// Command schedhub is cloop as tests/schedule builds it: the whole CLI, run by
// cmd.Main exactly as main.go runs it, except for the clock its hubs fire
// schedules by.
//
// A process started with CLOOP_SCHEDHUB_CLOCK_FILE reads the file it names
// whenever a hub of its asks what time it is for its schedules
// (ui.SetScheduleClock): the file holds how far ahead of the wall clock that
// time runs, in nanoseconds, and the suite rewrites it to make a firing come
// due, or a hub miss two of them while it is down. A schedule fires again five
// minutes later at the soonest, and a firing counts as missed only once it is
// more than ten minutes late, neither of which a test can wait for.
//
// The variable is removed before cloop's main runs, so the runs and commands a
// hub starts, which are this same binary, keep the wall clock, and so does
// everything in the hub but its schedules.
package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/cmd"
	// As main.go: before bubbletea's init can query the terminal.
	_ "github.com/blechschmidt/cloop/internal/termquery"
	"github.com/blechschmidt/cloop/pkg/ui"
)

// clockFileEnv names the file holding the clock's offset.
const clockFileEnv = "CLOOP_SCHEDHUB_CLOCK_FILE"

func main() {
	if path := os.Getenv(clockFileEnv); path != "" {
		_ = os.Unsetenv(clockFileEnv)
		c := &fileClock{path: path}
		if _, err := c.read(); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "schedhub: %s=%s: %v\n", clockFileEnv, path, err)
			os.Exit(2)
		}
		ui.SetScheduleClock(c.now)
	}
	cmd.Main()
}

// fileClock is the wall clock plus the offset its file holds.
type fileClock struct {
	path string

	mu   sync.Mutex
	last time.Duration
}

// now is the wall clock plus the file's offset. A file that cannot be read
// just now — the suite replaces it with a rename, so that should not happen —
// leaves the last offset read in force.
func (c *fileClock) now() time.Time {
	d, err := c.read()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		c.last = d
	}
	return time.Now().Add(c.last)
}

// read reads the offset; a missing file is no offset.
func (c *fileClock) read() (time.Duration, error) {
	b, err := os.ReadFile(c.path)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("the clock file holds %q, not an offset in nanoseconds", strings.TrimSpace(string(b)))
	}
	return time.Duration(n), nil
}
