package schedule

import (
	"testing"
	"time"
)

// fuzzZones are the zones FuzzNext walks: no transitions, an hour's, a half
// hour's, transitions at midnight, and a zone that skipped a whole day (Apia
// left out the 30th of December 2011).
var fuzzZones = []string{
	"UTC", "Europe/Berlin", "America/New_York", "Australia/Lord_Howe", "Atlantic/Azores",
	"Pacific/Apia", "Asia/Kolkata", "America/Sao_Paulo",
}

var fuzzSeeds = []string{
	"* * * * *", "*/5 * * * *", "*/7 * * * *", "0 9 * * 1-5", "0 9 * * mon-fri", "0,30 8-18/2 * * *",
	"0 0 1,15 * 1", "0 0 */2 * 1", "0 0 31 2 1", "0 0 29 2 *", "0 0 29 2 */7", "30 2 * * *",
	"*/15 2 * * *", "0,30 2,3 * * *", "59 23 31 12 *", "@hourly", "@daily", "@weekly", "@monthly",
	"@yearly", "0 12 * * 7", "5/10 * * * *", "0 0 31 2 *", "1,,2 * * * *", "*/0 * * * *",
	"10-5 * * * *", "@reboot", "", "* * * * * *", "0 0 30-31 2 */2", "*/59 */23 */31 */12 */7",
}

// matchesWall reports whether e fires at wall-clock time w.
func matchesWall(e *Expr, w time.Time) bool {
	return e.minute&(1<<uint(w.Minute())) != 0 && e.hour&(1<<uint(w.Hour())) != 0 &&
		e.dayMatches(int(w.Month()), w.Day(), w.Weekday()) && w.Second() == 0 && w.Nanosecond() == 0
}

// isJump reports whether instant t is one at which loc's clocks change.
func isJump(t time.Time, loc *time.Location) bool {
	start, _ := t.In(loc).ZoneBounds()
	return !start.IsZero() && start.Equal(t)
}

// FuzzParse: Parse never panics, and what it accepts is self-consistent — it
// reads back the same from its own String, fires within the horizon, and
// fires only at times that match it.
func FuzzParse(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	from := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, expr string) {
		e, err := Parse(expr)
		if err != nil {
			return
		}
		again, err := Parse(e.String())
		if err != nil {
			t.Fatalf("Parse(%q) accepted it, but not its own String %q: %v", expr, e.String(), err)
		}
		if *again != *e {
			t.Fatalf("Parse(%q) and Parse(String()) differ: %+v vs %+v", expr, e, again)
		}
		if got := e.MinInterval(); got < time.Minute || got%time.Minute != 0 {
			t.Fatalf("MinInterval(%q) = %s", expr, got)
		}
		next, ok := e.Next(from, time.UTC)
		if !ok {
			t.Fatalf("Parse accepted %q, which never fires after %s", expr, from)
		}
		if !next.After(from) || !matchesWall(e, next) {
			t.Fatalf("%q: Next(%s) = %s, which does not match it", expr, from, next)
		}
		// Nothing fires in between: the minute before the firing, if after
		// `from`, has the same next firing.
		if before := next.Add(-time.Minute); before.After(from) || before.Equal(from) {
			if again, _ := e.Next(before, time.UTC); !again.Equal(next) {
				t.Fatalf("%q: Next(%s) = %s but Next(%s) = %s", expr, from, next, before, again)
			}
		}
	})
}

// FuzzNext walks an expression through a zone from an arbitrary instant: every
// firing is later than the one before, is either a wall-clock time that
// matches or the instant the clocks jumped past one, and is what Next returns
// from any instant between it and the firing before.
func FuzzNext(f *testing.F) {
	for i, s := range fuzzSeeds {
		f.Add(s, int64(1774742400+i*86400*37), uint8(i))
	}
	f.Add("30 2 * * *", int64(1774742400), uint8(1))   // Berlin's 2026 spring gap
	f.Add("*/30 * * * *", int64(1792886400), uint8(1)) // and its autumn repeat
	f.Add("0 0 * * *", int64(1325203200), uint8(5))    // Apia's missing day
	f.Fuzz(func(t *testing.T, expr string, unix int64, zone uint8) {
		e, err := Parse(expr)
		if err != nil {
			return
		}
		loc, err := LoadZone(fuzzZones[int(zone)%len(fuzzZones)])
		if err != nil {
			t.Fatal(err)
		}
		// From 1970 to 2100: the zone data's range, and far enough.
		const lo, hi = 0, 4102444800
		unix = lo + (unix%(hi-lo)+(hi-lo))%(hi-lo)
		after := time.Unix(unix, 0).UTC()
		prev := after
		for i := 0; i < 8; i++ {
			next, ok := e.Next(prev, loc)
			if !ok {
				t.Fatalf("%q in %s stopped firing after %s", expr, loc, prev)
			}
			if !next.After(prev) {
				t.Fatalf("%q in %s: Next(%s) = %s, not after it", expr, loc, prev, next)
			}
			if !matchesWall(e, next.In(loc)) && !isJump(next, loc) {
				t.Fatalf("%q in %s: %s (%s) neither matches nor is a jump of the clocks",
					expr, loc, next, next.In(loc).Format(time.RFC3339))
			}
			mid := prev.Add(next.Sub(prev) / 2)
			if again, _ := e.Next(mid, loc); !again.Equal(next) {
				t.Fatalf("%q in %s: Next(%s) = %s, but Next(%s) = %s", expr, loc, prev, next, mid, again)
			}
			prev = next
		}
	})
}
