package schedule

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestMinInterval pins the shortest gap between firings: across the turn of
// the hour, across midnight only when two consecutive days can both fire, and
// across a month's and a year's end.
func TestMinInterval(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want time.Duration
	}{
		{"* * * * *", time.Minute},
		{"*/5 * * * *", 5 * time.Minute},
		// :56 to the next hour's :00 is four minutes.
		{"*/7 * * * *", 4 * time.Minute},
		{"0,59 * * * *", time.Minute},
		{"0 * * * *", time.Hour},
		{"0 9-17 * * 1-5", time.Hour},
		{"0 9 * * *", 24 * time.Hour},
		{"58 0,23 * * *", time.Hour},
		// Mondays only: 23:58 is not followed by 00:00 the next day.
		{"0,58 0,23 * * 1", 58 * time.Minute},
		// Mondays and Tuesdays: it is.
		{"0,58 0,23 * * 1,2", 2 * time.Minute},
		// Saturday into Sunday, however the days are written.
		{"0,59 0,23 * * sat,sun", time.Minute},
		{"0,59 0,23 * * 0,6", time.Minute},
		// The 1st only: never two days running.
		{"0,30 0,23 1 * *", 30 * time.Minute},
		{"0,59 0,23 31 * *", 59 * time.Minute},
		// The 28th of February into the 1st of March, in a common year.
		{"0,59 0,23 1,28 2,3 *", time.Minute},
		// New Year's Eve into New Year's Day.
		{"0,59 0,23 1,31 1,12 *", time.Minute},
		// Either day field (OR): a Sunday the 1st, then Monday the 2nd.
		{"0,59 0,23 1 * 1", time.Minute},
	} {
		if got := mustParse(t, tc.expr).MinInterval(); got != tc.want {
			t.Errorf("MinInterval(%q) = %s, want %s", tc.expr, got, tc.want)
		}
	}
	// Above a day the answer is a lower bound.
	for _, expr := range []string{"0 9 * * 1", "0 0 1 * *", "@yearly", "0 0 29 2 */7"} {
		if got := mustParse(t, expr).MinInterval(); got < 24*time.Hour {
			t.Errorf("MinInterval(%q) = %s, want at least a day", expr, got)
		}
	}
}

func TestLimitsFloor(t *testing.T) {
	if f, err := (Limits{}).Floor(); err != nil || f != DefaultMinInterval {
		t.Fatalf("the zero Limits' floor = %s, %v; want %s", f, err, DefaultMinInterval)
	}
	if f, err := (Limits{MinInterval: time.Hour}).Floor(); err != nil || f != time.Hour {
		t.Fatalf("an hour's floor = %s, %v", f, err)
	}
	for _, bad := range []time.Duration{-time.Minute, 30 * time.Second, 90 * time.Second, 25 * time.Hour} {
		if _, err := (Limits{MinInterval: bad}).Floor(); err == nil {
			t.Errorf("a floor of %s was accepted", bad)
		}
	}
}

func validSpec() Spec {
	return Spec{
		Name: "Nightly scan", Cron: "0 2 * * *", TZ: "Europe/Berlin", Enabled: true,
		Template: Template{Title: "Scan the dependencies", Description: "Run the scanner.\nReport findings."},
	}
}

func TestCompileNormalises(t *testing.T) {
	s := validSpec()
	s.Name = "  Nightly scan  "
	s.Cron = " 0 2 * * * "
	s.TZ = ""
	s.Template.Title = " Scan "
	s.Template.Tags = []string{" security ", "", "security", "deps"}
	s.Template.Requirements = []int{7, 3, 7}
	s.Overlap, s.Missed = " Queue_One ", "RUN_ONCE"
	c, err := s.Compile(Limits{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	got := c.Spec
	if got.Name != "Nightly scan" || got.Cron != "0 2 * * *" || got.TZ != "UTC" || got.Template.Title != "Scan" {
		t.Errorf("Compile did not trim and default: %+v", got)
	}
	if !reflect.DeepEqual(got.Template.Tags, []string{"security", "deps"}) {
		t.Errorf("tags = %q, want the empty one dropped and the repeat folded", got.Template.Tags)
	}
	if !reflect.DeepEqual(got.Template.Requirements, []int{3, 7}) {
		t.Errorf("requirements = %v, want [3 7]", got.Template.Requirements)
	}
	if got.Overlap != OverlapQueueOne || got.Missed != MissedRunOnce {
		t.Errorf("policies = %q, %q", got.Overlap, got.Missed)
	}
	if c.Loc.String() != "UTC" || c.Expr.String() != "0 2 * * *" {
		t.Errorf("compiled zone %s, expression %q", c.Loc, c.Expr)
	}

	d, err := validSpec().Compile(Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Spec.Overlap != OverlapSkip || d.Spec.Missed != MissedSkip {
		t.Errorf("the default policies are %q, %q; want skip, skip", d.Spec.Overlap, d.Spec.Missed)
	}
}

func TestCompileRefuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Spec)
		want string
	}{
		{"no name", func(s *Spec) { s.Name = " " }, "name is empty"},
		{"a long name", func(s *Spec) { s.Name = strings.Repeat("n", MaxNameBytes+1) }, "name is 101 bytes"},
		{"a name with a line break", func(s *Spec) { s.Name = "a\nb" }, "control character"},
		{"a name with a bidi override", func(s *Spec) { s.Name = "scan‮gnp.exe" }, "bidirectional override"},
		{"a name that is not UTF-8", func(s *Spec) { s.Name = "scan\xff" }, "not valid UTF-8"},
		{"a bad expression", func(s *Spec) { s.Cron = "61 * * * *" }, "not a valid minute"},
		{"an expression that cannot fire", func(s *Spec) { s.Cron = "0 0 31 2 *" }, "can never fire"},
		{"an expression under the floor", func(s *Spec) { s.Cron = "*/2 * * * *" }, "more often than the floor"},
		{"a zone that is not one", func(s *Spec) { s.TZ = "Mars/Olympus" }, "not a time zone"},
		{"the host's zone", func(s *Spec) { s.TZ = "Local" }, "whichever zone"},
		{"an overlap policy", func(s *Spec) { s.Overlap = "always" }, "overlap policy"},
		{"a missed-run policy", func(s *Spec) { s.Missed = "catch_up" }, "missed-run policy"},
		{"no title", func(s *Spec) { s.Template.Title = "" }, "task title is empty"},
		{"a long title", func(s *Spec) { s.Template.Title = strings.Repeat("t", MaxTitleBytes+1) }, "task title"},
		{"a long description", func(s *Spec) { s.Template.Description = strings.Repeat("d", MaxDescriptionBytes+1) }, "task description"},
		{"a NUL in the description", func(s *Spec) { s.Template.Description = "a\x00b" }, "control character"},
		{"a negative priority", func(s *Spec) { s.Template.Priority = -1 }, "priority"},
		{"a huge priority", func(s *Spec) { s.Template.Priority = MaxPriority + 1 }, "priority"},
		{"too many tags", func(s *Spec) {
			for i := 0; i <= MaxTags; i++ {
				s.Template.Tags = append(s.Template.Tags, strings.Repeat("x", i+1))
			}
		}, "at most 20 tags"},
		{"a long tag", func(s *Spec) { s.Template.Tags = []string{strings.Repeat("x", MaxTagBytes+1)} }, "tag is 65 bytes"},
		{"requirement 0", func(s *Spec) { s.Template.Requirements = []int{0} }, "ids start at 1"},
		{"too many requirements", func(s *Spec) {
			for i := 1; i <= MaxRequirements+1; i++ {
				s.Template.Requirements = append(s.Template.Requirements, i)
			}
		}, "at most 100 requirements"},
		{"a negative time limit", func(s *Spec) { s.Template.MaxMinutes = -1 }, "time limit"},
		{"a week and a minute", func(s *Spec) { s.Template.MaxMinutes = MaxTaskMinutes + 1 }, "time limit"},
		{"a gate with a time limit", func(s *Spec) { s.Template.HumanGate, s.Template.MaxMinutes = true, 5 }, "never runs"},
		{"a gate implementing a requirement", func(s *Spec) {
			s.Template.HumanGate, s.Template.Requirements = true, []int{1}
		}, "implements no requirement"},
	} {
		s := validSpec()
		tc.edit(&s)
		_, err := s.Compile(Limits{})
		if err == nil {
			t.Errorf("%s: Compile accepted it", tc.name)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v does not wrap ErrInvalid", tc.name, err)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

func TestCompileHonoursTheCallersFloor(t *testing.T) {
	s := validSpec()
	s.Cron = "*/30 * * * *"
	if _, err := s.Compile(Limits{MinInterval: time.Hour}); err == nil || !strings.Contains(err.Error(), "every 1 hour") {
		t.Fatalf("a half-hourly schedule under an hourly floor: %v", err)
	}
	s.Cron = "*/2 * * * *"
	if _, err := s.Compile(Limits{MinInterval: time.Minute}); err != nil {
		t.Fatalf("a two-minute schedule under a one-minute floor: %v", err)
	}
	if _, err := s.Compile(Limits{MinInterval: time.Second}); err == nil || errors.Is(err, ErrInvalid) {
		t.Fatalf("a floor out of range is the caller's error, not the schedule's: %v", err)
	}
}

func compiled(t *testing.T, cron string, overlap Overlap, missed Missed) *Compiled {
	t.Helper()
	s := validSpec()
	s.Cron, s.TZ, s.Overlap, s.Missed = cron, "UTC", overlap, missed
	c, err := s.Compile(Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDecide(t *testing.T) {
	slot := utc("2026-12-12T10:00:00Z")
	for _, tc := range []struct {
		name      string
		overlap   Overlap
		missed    Missed
		now       time.Time
		inst      Instances
		want      Outcome
		late      bool
		coalesced int
		next      string
	}{
		{name: "on time", now: slot.Add(30 * time.Second), want: OutcomeCreated, next: "2026-12-12T10:05:00Z"},
		{name: "on the dot", now: slot, want: OutcomeCreated, next: "2026-12-12T10:05:00Z"},
		{name: "a little late covers the firing it passed", now: slot.Add(7 * time.Minute),
			want: OutcomeCreated, coalesced: 1, next: "2026-12-12T10:10:00Z"},
		{name: "missed and skipped", missed: MissedSkip, now: slot.Add(2 * time.Hour),
			want: OutcomeSkippedMissed, late: true, coalesced: 24, next: "2026-12-12T12:05:00Z"},
		{name: "missed and run once", missed: MissedRunOnce, now: slot.Add(2 * time.Hour),
			want: OutcomeCreated, late: true, coalesced: 24, next: "2026-12-12T12:05:00Z"},
		{name: "a task still running, skip", now: slot, inst: Instances{Active: 1}, want: OutcomeSkippedOverlap,
			next: "2026-12-12T10:05:00Z"},
		{name: "a task still running, queue one", overlap: OverlapQueueOne, now: slot, inst: Instances{Active: 1},
			want: OutcomeCreated, next: "2026-12-12T10:05:00Z"},
		{name: "one already queued", overlap: OverlapQueueOne, now: slot, inst: Instances{Active: 2, Queued: 1},
			want: OutcomeSkippedOverlap, next: "2026-12-12T10:05:00Z"},
		{name: "missed and skipped wins over overlap", missed: MissedSkip, now: slot.Add(time.Hour),
			inst: Instances{Active: 1}, want: OutcomeSkippedMissed, late: true, coalesced: 12, next: "2026-12-12T11:05:00Z"},
	} {
		c := compiled(t, "*/5 * * * *", tc.overlap, tc.missed)
		d := c.Decide(slot, tc.now, 0, tc.inst)
		if d.Outcome != tc.want || d.Late != tc.late || d.Coalesced != tc.coalesced || !d.Next.Equal(utc(tc.next)) {
			t.Errorf("%s: Decide = %+v, want outcome %s late %v coalesced %d next %s",
				tc.name, d, tc.want, tc.late, tc.coalesced, tc.next)
		}
	}
}

func TestDecideGrace(t *testing.T) {
	c := compiled(t, "0 * * * *", OverlapSkip, MissedSkip)
	slot := utc("2026-12-12T10:00:00Z")
	if d := c.Decide(slot, slot.Add(DefaultMissedGrace), 0, Instances{}); d.Late || d.Outcome != OutcomeCreated {
		t.Errorf("claimed exactly the default grace late: %+v", d)
	}
	if d := c.Decide(slot, slot.Add(DefaultMissedGrace+time.Second), 0, Instances{}); !d.Late || d.Outcome != OutcomeSkippedMissed {
		t.Errorf("claimed past the default grace: %+v", d)
	}
	if d := c.Decide(slot, slot.Add(20*time.Minute), 30*time.Minute, Instances{}); d.Late {
		t.Errorf("claimed within a 30-minute grace: %+v", d)
	}
}
