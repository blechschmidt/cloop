package ui

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/schedule"
)

// A clock moved past a timer's deadline fires the timer at once, rather than
// when the wall clock gets there: that is what lets tests/schedule make a
// firing come due.
func TestAMovedScheduleClockFiresItsTimersAtOnce(t *testing.T) {
	var offset atomic.Int64
	c := movableClock{now: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }}
	start := c.Now()
	fired, stop := c.Timer(time.Hour)
	defer stop()
	select {
	case <-fired:
		t.Fatal("an hour's timer fired with the clock where it was")
	case <-time.After(300 * time.Millisecond):
	}
	offset.Store(int64(2 * time.Hour))
	select {
	case at := <-fired:
		if at.Sub(start) < time.Hour {
			t.Fatalf("the timer fired at %s, %s after it was set: before its deadline", at, at.Sub(start))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the timer did not fire once the clock was past its deadline")
	}
	if stop() {
		t.Error("stopping a timer that had fired said it stopped it")
	}
}

// A stopped timer never fires, wherever the clock goes, and says so once.
func TestAStoppedScheduleClockTimerNeverFires(t *testing.T) {
	var offset atomic.Int64
	c := movableClock{now: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }}
	fired, stop := c.Timer(time.Minute)
	if !stop() {
		t.Fatal("stopping a pending timer did not say it stopped it")
	}
	if stop() {
		t.Error("stopping it again said it stopped it again")
	}
	offset.Store(int64(time.Hour))
	select {
	case <-fired:
		t.Fatal("a stopped timer fired")
	case <-time.After(300 * time.Millisecond):
	}
}

// Left alone, the clock is the wall clock, and a timer fires when its time
// comes.
func TestAScheduleClockTimerFiresAsTheWallClockGoes(t *testing.T) {
	c := movableClock{now: time.Now}
	fired, stop := c.Timer(100 * time.Millisecond)
	defer stop()
	select {
	case <-fired:
	case <-time.After(5 * time.Second):
		t.Fatal("a 100ms timer on the wall clock did not fire within 5s")
	}
}

// Without a schedule clock, schedules are computed by the server's own clock;
// with one, by it.
func TestScheduleNowIsTheScheduleClockElseTheServers(t *testing.T) {
	server := time.Date(2030, time.June, 1, 8, 0, 0, 0, time.UTC)
	s := &Server{nowFn: func() time.Time { return server }}
	if got := s.scheduleNow(); !got.Equal(server) {
		t.Fatalf("with no schedule clock, scheduleNow = %s, want the server's %s", got, server)
	}
	moved := server.Add(3 * time.Hour)
	s.schedules.now = func() time.Time { return moved }
	if got := s.scheduleNow(); !got.Equal(moved) {
		t.Fatalf("with a schedule clock, scheduleNow = %s, want %s", got, moved)
	}
	if got := s.clock(); !got.Equal(server) {
		t.Fatalf("the schedule clock moved the server's own clock to %s", got)
	}
}

// The schedules API works out a new schedule's first firing, and a preview's,
// by the schedule clock.
func TestTheSchedulesAPIComputesByTheScheduleClock(t *testing.T) {
	t.Setenv(multiui.EnvRoot, t.TempDir())
	hub := setupProjectDir(t, "the hub's goal", nil)
	srv := New(hub, 0, "")
	srv.RPS, srv.Burst = 10000, 10000
	ahead := time.Date(2031, time.March, 3, 10, 7, 0, 0, time.UTC)
	srv.schedules.now = func() time.Time { return ahead }
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	spec := schedule.Spec{Name: "Noon", Cron: "0 12 * * *", TZ: "UTC", Enabled: true,
		Template: schedule.Template{Title: "At noon"}}
	code, made := schedCall(t, nil, ts.URL, "POST", "/api/projects/0/schedules", spec, nil)
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, made)
	}
	want := time.Date(2031, time.March, 3, 12, 0, 0, 0, time.UTC).Format(time.RFC3339)
	if got := made["schedule"].(map[string]any)["next_run_at"]; got != want {
		t.Fatalf("the first firing is %v, want %s: the day the schedule clock reads", got, want)
	}
	code, prev := schedCall(t, nil, ts.URL, "GET", "/api/projects/0/schedules/preview?cron=0+12+*+*+*&tz=UTC", nil, nil)
	next, _ := prev["next"].([]any)
	if code != http.StatusOK || len(next) == 0 || next[0].(map[string]any)["at"] != want {
		t.Fatalf("preview = %d %v, want its first firing at %s", code, prev, want)
	}
}
