package schedule

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func mustZone(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := LoadZone(name)
	if err != nil {
		t.Fatalf("LoadZone(%q): %v", name, err)
	}
	return loc
}

// firings returns e's first n firings after `after` in loc.
func firings(t *testing.T, e *Expr, after time.Time, loc *time.Location, n int) []time.Time {
	t.Helper()
	var out []time.Time
	for len(out) < n {
		next, ok := e.Next(after, loc)
		if !ok {
			t.Fatalf("%q stopped firing after %s", e, after)
		}
		if !next.After(after) {
			t.Fatalf("%q: Next(%s) = %s, which is not after it", e, after, next)
		}
		out = append(out, next)
		after = next
	}
	return out
}

// TestNextAcrossDaylightSaving pins how a skipped and a repeated wall-clock
// time fire, in zones that move by an hour, by half an hour, and at midnight.
// The transitions are 2026's, as Go's zone data records them:
//
//	Europe/Berlin        29 Mar 01:00Z 02:00 CET  -> 03:00 CEST (02:xx skipped)
//	                     25 Oct 01:00Z 03:00 CEST -> 02:00 CET  (02:xx twice)
//	America/New_York      8 Mar 07:00Z 02:00 EST  -> 03:00 EDT
//	                      1 Nov 06:00Z 02:00 EDT  -> 01:00 EST  (01:xx twice)
//	Australia/Lord_Howe   4 Apr 15:00Z 02:00 +11  -> 01:30 +1030 (01:30-01:59 twice)
//	                      3 Oct 15:30Z 02:00 +1030 -> 02:30 +11 (02:00-02:29 skipped)
//	Atlantic/Azores      29 Mar 01:00Z 00:00 -01  -> 01:00 +00  (00:xx skipped)
//	                     25 Oct 01:00Z 01:00 +00  -> 00:00 -01  (00:xx twice)
//
// Every zone here follows a rule that has held for years. Cuba's, the usual
// example of a jump at midnight, changes often enough that Go's zone data
// already disagrees with the calendar a person would expect for 2027.
func TestNextAcrossDaylightSaving(t *testing.T) {
	for _, tc := range []struct {
		name, zone, expr, after string
		want                    []string
	}{
		{
			name: "a skipped time fires when the clocks jump",
			zone: "Europe/Berlin", expr: "30 2 * * *", after: "2026-03-28T12:00:00Z",
			want: []string{"2026-03-29T01:00:00Z", "2026-03-30T00:30:00Z"},
		},
		{
			name: "several skipped times fire once",
			zone: "Europe/Berlin", expr: "*/15 2 * * *", after: "2026-03-28T12:00:00Z",
			want: []string{"2026-03-29T01:00:00Z", "2026-03-30T00:00:00Z", "2026-03-30T00:15:00Z"},
		},
		{
			name: "a skipped time and the time the clocks jump to fire once",
			zone: "Europe/Berlin", expr: "0,30 2,3 * * *", after: "2026-03-28T23:00:00Z",
			want: []string{"2026-03-29T01:00:00Z", "2026-03-29T01:30:00Z", "2026-03-30T00:00:00Z"},
		},
		{
			name: "the last minute before a gap is untouched",
			zone: "Europe/Berlin", expr: "59 1 * * *", after: "2026-03-28T12:00:00Z",
			want: []string{"2026-03-29T00:59:00Z", "2026-03-29T23:59:00Z"},
		},
		{
			name: "a repeated time fires at its first occurrence only",
			zone: "Europe/Berlin", expr: "30 2 * * *", after: "2026-10-24T12:00:00Z",
			want: []string{"2026-10-25T00:30:00Z", "2026-10-26T01:30:00Z"},
		},
		{
			name: "a repeated hour's second pass does not fire",
			zone: "Europe/Berlin", expr: "*/30 * * * *", after: "2026-10-24T23:45:00Z",
			// 02:00 and 02:30 CEST, then 03:00 CET: the second 02:00 and
			// 02:30, at 01:00Z and 01:30Z, are times that already fired.
			want: []string{"2026-10-25T00:00:00Z", "2026-10-25T00:30:00Z", "2026-10-25T02:00:00Z"},
		},
		{
			name: "after a claim in the repeated hour's second pass",
			zone: "Europe/Berlin", expr: "30 2 * * *", after: "2026-10-25T01:10:00Z",
			want: []string{"2026-10-26T01:30:00Z"},
		},
		{
			name: "New York's spring gap",
			zone: "America/New_York", expr: "30 2 * * *", after: "2026-03-07T12:00:00Z",
			want: []string{"2026-03-08T07:00:00Z", "2026-03-09T06:30:00Z"},
		},
		{
			name: "New York's repeated hour",
			zone: "America/New_York", expr: "30 1 * * *", after: "2026-10-31T12:00:00Z",
			want: []string{"2026-11-01T05:30:00Z", "2026-11-02T06:30:00Z"},
		},
		{
			name: "a half-hour gap",
			zone: "Australia/Lord_Howe", expr: "15,45 2 * * *", after: "2026-10-03T12:00:00Z",
			// 02:15 is skipped and fires at the jump (02:30 +11); 02:45 +11
			// exists.
			want: []string{"2026-10-03T15:30:00Z", "2026-10-03T15:45:00Z", "2026-10-04T15:15:00Z"},
		},
		{
			name: "a half-hour repeat",
			zone: "Australia/Lord_Howe", expr: "45 1 * * *", after: "2026-04-04T12:00:00Z",
			want: []string{"2026-04-04T14:45:00Z", "2026-04-05T15:15:00Z"},
		},
		{
			name: "a gap at midnight keeps the date",
			zone: "Atlantic/Azores", expr: "0 0 29 3 *", after: "2026-03-01T00:00:00Z",
			want: []string{"2026-03-29T01:00:00Z"},
		},
		{
			name: "a daily firing inside a midnight gap",
			zone: "Atlantic/Azores", expr: "30 0 * * *", after: "2026-03-28T12:00:00Z",
			want: []string{"2026-03-29T01:00:00Z", "2026-03-30T00:30:00Z"},
		},
		{
			name: "a repeated midnight hour",
			zone: "Atlantic/Azores", expr: "30 0 * * *", after: "2026-10-24T12:00:00Z",
			// 00:30 +00 first, at 00:30Z; its second occurrence, 00:30 -01
			// at 01:30Z, does not fire.
			want: []string{"2026-10-25T00:30:00Z", "2026-10-26T01:30:00Z"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loc := mustZone(t, tc.zone)
			got := firings(t, mustParse(t, tc.expr), utc(tc.after), loc, len(tc.want))
			for i, w := range tc.want {
				if !got[i].Equal(utc(w)) {
					t.Errorf("%s %q firing %d after %s = %s (%s), want %s (%s)", tc.zone, tc.expr, i+1, tc.after,
						got[i].Format(time.RFC3339), got[i].In(loc).Format("15:04 MST"),
						w, utc(w).In(loc).Format("15:04 MST"))
				}
			}
		})
	}
}

// TestNextIsDeterministicThroughATransition: walking a whole transition day
// from any starting instant visits the same firings — what makes two hub
// members agree on which firing is due.
func TestNextIsDeterministicThroughATransition(t *testing.T) {
	loc := mustZone(t, "Europe/Berlin")
	e := mustParse(t, "*/5 * * * *")
	for _, day := range []string{"2026-03-29", "2026-10-25"} {
		start := utc(day + "T00:00:00Z").Add(-3 * time.Hour)
		end := start.Add(30 * time.Hour)
		var walk []time.Time
		for at := start; at.Before(end); {
			next, _ := e.Next(at, loc)
			walk = append(walk, next)
			at = next
		}
		index := map[time.Time]int{}
		for i, w := range walk {
			if _, dup := index[w]; dup {
				t.Fatalf("%s: %s fires twice", day, w)
			}
			index[w] = i
		}
		// From any instant in the day, Next lands on the walk's next firing.
		for at := start; at.Before(walk[len(walk)-2]); at = at.Add(97 * time.Second) {
			next, _ := e.Next(at, loc)
			i, ok := index[next]
			if !ok {
				t.Fatalf("%s: Next(%s) = %s, which the walk never visited", day, at, next)
			}
			if i > 0 && walk[i-1].After(at) {
				t.Fatalf("%s: Next(%s) = %s skipped %s", day, at, next, walk[i-1])
			}
		}
	}
}

func TestLoadZone(t *testing.T) {
	for _, name := range []string{"UTC", "Europe/Berlin", "America/Argentina/Buenos_Aires", "Etc/GMT+5", " Asia/Tokyo "} {
		if _, err := LoadZone(name); err != nil {
			t.Errorf("LoadZone(%q) = %v, want it loaded", name, err)
		}
	}
	for _, name := range []string{
		"", "Local", "local", "../etc/passwd", "/etc/localtime", "Europe/../Berlin", "Europe//Berlin",
		"Not/AZone", "Europe/Berlin ; rm", "Europe/Berlin\x00", strings.Repeat("A", 65), "Europe\\Berlin",
	} {
		_, err := LoadZone(name)
		if err == nil {
			t.Errorf("LoadZone(%q) accepted it", name)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("LoadZone(%q) = %v, which does not wrap ErrInvalid", name, err)
		}
	}
}

func TestHostZoneReadsTZ(t *testing.T) {
	t.Setenv("TZ", "Asia/Tokyo")
	if got := HostZone(); got != "Asia/Tokyo" {
		t.Errorf("HostZone() with TZ=Asia/Tokyo = %q", got)
	}
	t.Setenv("TZ", ":Europe/Berlin")
	if got := HostZone(); got != "Europe/Berlin" {
		t.Errorf("HostZone() with TZ=:Europe/Berlin = %q", got)
	}
	// A TZ that names no zone falls through to the host's files, and what
	// comes back is always a zone LoadZone accepts.
	t.Setenv("TZ", "Nowhere/Special")
	if _, err := LoadZone(HostZone()); err != nil {
		t.Errorf("HostZone() = %q, which LoadZone refuses: %v", HostZone(), err)
	}
}

func TestResolveWallInAFixedZone(t *testing.T) {
	w := utc("2026-06-01T12:00:00Z")
	got, ok := resolveWall(w, time.FixedZone("x", 5*3600+1800))
	if !ok || !got.Equal(utc("2026-06-01T06:30:00Z")) {
		t.Fatalf("resolveWall in UTC+05:30 = %s, %v", got, ok)
	}
}
