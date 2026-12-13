package ui

// schedules_clock.go: the clock a test build of the CLI fires schedules by.
//
// tests/schedule proves the schedule dispatcher end to end with real hub
// processes, and what it proves is about time: a firing comes due, another
// comes due while the first one's task still runs, a hub is down across two
// firings. A schedule fires again five minutes later at the soonest, and a
// firing counts as missed only once it is more than ten minutes late, so on
// the wall clock that suite would wait most of an hour. Its build of the CLI,
// tests/schedule/schedhub, gives every hub it starts a clock the suite moves
// instead.
//
// The clock reaches only what schedules are timed by: the dispatcher's
// passes, claims and timers, and the time the schedules API reads as now when
// it works out a schedule's next firing, fires one out of turn or says which
// one is due. Sessions, leases, runs, quotas, budgets and everything else keep
// the wall clock. cloop itself never sets one, and tests/arch fails if
// anything but schedhub calls SetScheduleClock.

import (
	"sync"
	"sync/atomic"
	"time"
)

// defaultScheduleClock is the clock SetScheduleClock gave the servers made
// after it; nil is the server's own clock.
var defaultScheduleClock struct {
	sync.Mutex
	now func() time.Time
}

// SetScheduleClock makes every server made after it fire and compute its
// schedules by now instead of the wall clock; nil restores the wall clock.
// See the file comment for what it reaches, and why only a test build may
// call it.
func SetScheduleClock(now func() time.Time) {
	defaultScheduleClock.Lock()
	defer defaultScheduleClock.Unlock()
	defaultScheduleClock.now = now
}

// scheduleClockDefault is SetScheduleClock's clock, nil when none was set.
func scheduleClockDefault() func() time.Time {
	defaultScheduleClock.Lock()
	defer defaultScheduleClock.Unlock()
	return defaultScheduleClock.now
}

// scheduleNow is the time this member fires and computes schedules by: the
// clock a test build set, else the server's own.
func (s *Server) scheduleNow() time.Time {
	if now := s.schedules.now; now != nil {
		return now()
	}
	return s.clock()
}

// scheduleClockTick is how often a timer on a set clock reads it.
const scheduleClockTick = 50 * time.Millisecond

// movableClock is the dispatcher's clock over a clock that can jump ahead. A
// timer on it fires once the clock reads its deadline or later, which it
// checks every tick: a clock moved past the deadline fires it at once, not
// when the wall clock gets there.
type movableClock struct{ now func() time.Time }

func (c movableClock) Now() time.Time { return c.now() }

func (c movableClock) Timer(d time.Duration) (<-chan time.Time, func() bool) {
	const (
		pending = iota
		fired
		stopped
	)
	var state atomic.Int32
	out := make(chan time.Time, 1)
	stop := make(chan struct{})
	deadline := c.now().Add(d)
	go func() {
		defer recoverGoroutine("movableClock.Timer")
		tick := time.NewTicker(scheduleClockTick)
		defer tick.Stop()
		for {
			if now := c.now(); !now.Before(deadline) {
				if state.CompareAndSwap(pending, fired) {
					out <- now
				}
				return
			}
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	}()
	return out, func() bool {
		if state.CompareAndSwap(pending, stopped) {
			close(stop)
			return true
		}
		return false
	}
}
