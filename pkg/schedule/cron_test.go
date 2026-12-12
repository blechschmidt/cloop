package schedule

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func mustParse(t *testing.T, expr string) *Expr {
	t.Helper()
	e, err := Parse(expr)
	if err != nil {
		t.Fatalf("Parse(%q): %v", expr, err)
	}
	return e
}

func utc(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

func TestParseAccepts(t *testing.T) {
	for _, expr := range []string{
		"* * * * *",
		"*/5 * * * *",
		"0 9 * * 1-5",
		"0 9 * * mon-fri",
		"0 9 * * MON-FRI",
		"0 0 1 jan *",
		"0,30 8-18/2 * * *",
		"05 07 01 01 0",
		"  0 9 * * 1  ",
		"0\t9\t*\t*\t1",
		"0 0 31 2 1",   // the 31st never exists in February, Mondays do (OR)
		"0 0 29 2 *",   // every leap year
		"0 0 29 2 */7", // the 29th of February when it is a Sunday (AND)
		"0 12 * * 7",   // 7 is Sunday
		"0 12 * * 5-7",
		"0 0 * * */7",
		"*/59 */23 */31 */12 */7",
		"@hourly", "@daily", "@midnight", "@weekly", "@monthly", "@yearly", "@annually", "@HOURLY",
	} {
		if _, err := Parse(expr); err != nil {
			t.Errorf("Parse(%q) = %v, want it accepted", expr, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for _, tc := range []struct{ expr, want string }{
		{"", "empty"},
		{"   ", "empty"},
		{"* * * *", "five fields"},
		{"* * * * * *", "five fields"},
		{"60 * * * *", "not a valid minute"},
		{"* 24 * * *", "not a valid hour"},
		{"* * 0 * *", "not a valid day-of-month"},
		{"* * 32 * *", "not a valid day-of-month"},
		{"* * * 0 *", "not a valid month"},
		{"* * * 13 *", "not a valid month"},
		{"* * * * 8", "not a valid day-of-week"},
		{"-1 * * * *", "not a valid minute"},
		{"+1 * * * *", "not a valid minute"},
		{"001 * * * *", "not a valid minute"},
		{"a * * * *", "not a valid minute"},
		{"* * * foo *", "not a valid month"},
		{"5/10 * * * *", "a step follows a range or *"},
		{"*/0 * * * *", "step"},
		{"*/60 * * * *", "step"},
		{"*/x * * * *", "step"},
		{"10-5 * * * *", "runs backwards"},
		{"* * * * fri-mon", "runs backwards"},
		{"1,,2 * * * *", "empty item"},
		{",1 * * * *", "empty item"},
		{"1- * * * *", "not a valid minute"},
		{"0 0 31 2 *", "can never fire"},
		{"0 0 30,31 2 *", "can never fire"},
		{"0 0 31 4,6,9,11 *", "can never fire"},
		{"0 0 30-31 2 */2", "can never fire"}, // the 30th or 31st of February, AND
		{"@reboot", "not a macro"},
		{"@every 5m", "not a macro"},
		{"@", "not a macro"},
		{"*\x00 * * * *", "character"},
		{"* * * * мон", "character"},
		{strings.Repeat("1,", 200) + "1 * * * *", "bytes long"},
		{strings.Repeat("1,", 61) + "1 * * * *", "items"},
	} {
		_, err := Parse(tc.expr)
		if err == nil {
			t.Errorf("Parse(%q) accepted it, want a refusal mentioning %q", tc.expr, tc.want)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) = %v, which does not wrap ErrInvalid", tc.expr, err)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Parse(%q) = %q, want it to mention %q", tc.expr, err, tc.want)
		}
	}
}

func TestParseMacrosAreTheirExpressions(t *testing.T) {
	for macro, expr := range macros {
		a, b := mustParse(t, macro), mustParse(t, expr)
		if a.minute != b.minute || a.hour != b.hour || a.dom != b.dom || a.month != b.month || a.dow != b.dow ||
			a.domStar != b.domStar || a.dowStar != b.dowStar {
			t.Errorf("%s parses differently from %q", macro, expr)
		}
		if a.String() != macro {
			t.Errorf("%s.String() = %q, want the macro as given", macro, a.String())
		}
	}
}

func TestParseNamesAreNumbers(t *testing.T) {
	for _, pair := range [][2]string{
		{"0 9 * * mon-fri", "0 9 * * 1-5"},
		{"0 9 * jan,jul *", "0 9 * 1,7 *"},
		{"0 9 * * sun", "0 9 * * 0"},
		{"0 9 * * 7", "0 9 * * 0"},
		{"0 9 * * fri-7", "0 9 * * 5,6,0"},
		{"0 9 * * 0-7", "0 9 * * 0-6"},
	} {
		a, b := mustParse(t, pair[0]), mustParse(t, pair[1])
		if a.dow != b.dow || a.month != b.month {
			t.Errorf("%q and %q parse to different days: %b/%b, %b/%b", pair[0], pair[1], a.dow, b.dow, a.month, b.month)
		}
	}
}

// TestNextUTC pins the plain calendar: steps, ranges, month ends, leap days
// and the two readings of the day fields.
func TestNextUTC(t *testing.T) {
	for _, tc := range []struct {
		expr, after string
		want        []string // successive firings
	}{
		{"*/15 * * * *", "2026-12-12T10:07:00Z", []string{"2026-12-12T10:15:00Z", "2026-12-12T10:30:00Z"}},
		// Strictly after: a firing at `after` itself is not the next one.
		{"*/15 * * * *", "2026-12-12T10:15:00Z", []string{"2026-12-12T10:30:00Z"}},
		{"*/15 * * * *", "2026-12-12T10:14:59.999Z", []string{"2026-12-12T10:15:00Z"}},
		{"0 9 * * 1-5", "2026-12-11T10:00:00Z", []string{"2026-12-14T09:00:00Z", "2026-12-15T09:00:00Z"}},
		{"30 23 * * *", "2026-12-12T23:31:00Z", []string{"2026-12-13T23:30:00Z"}},
		{"0 0 1 * *", "2026-01-31T12:00:00Z", []string{"2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z"}},
		{"0 0 31 * *", "2026-04-01T00:00:00Z", []string{"2026-05-31T00:00:00Z", "2026-07-31T00:00:00Z"}},
		{"0 0 1 1 *", "2026-06-01T00:00:00Z", []string{"2027-01-01T00:00:00Z"}},
		{"0 0 29 2 *", "2026-03-01T00:00:00Z", []string{"2028-02-29T00:00:00Z", "2032-02-29T00:00:00Z"}},
		// The 29th of February on a Sunday: 2032, 2060, 2088, then 2128,
		// because 2100 is no leap year.
		{"0 0 29 2 */7", "2026-01-01T00:00:00Z", []string{"2032-02-29T00:00:00Z", "2060-02-29T00:00:00Z",
			"2088-02-29T00:00:00Z", "2128-02-29T00:00:00Z"}},
		// Both day fields restricted: either matches (Vixie OR). December
		// 2026's Mondays are the 7th, 14th, 21st and 28th.
		{"0 0 1,15 * 1", "2026-12-01T00:00:00Z", []string{"2026-12-07T00:00:00Z", "2026-12-14T00:00:00Z",
			"2026-12-15T00:00:00Z", "2026-12-21T00:00:00Z"}},
		// A day field beginning with * makes them combine with AND, even
		// when it is a step: odd days that are Mondays.
		{"0 0 */2 * 1", "2026-12-01T00:00:00Z", []string{"2026-12-07T00:00:00Z", "2026-12-21T00:00:00Z"}},
		// The same days without the leading *: odd days, or Mondays.
		{"0 0 1-31/2 * 1", "2026-12-04T00:00:00Z", []string{"2026-12-05T00:00:00Z", "2026-12-07T00:00:00Z",
			"2026-12-09T00:00:00Z"}},
		// Mondays in February, since there is no 31st to match.
		{"0 0 31 2 1", "2027-01-31T00:00:00Z", []string{"2027-02-01T00:00:00Z", "2027-02-08T00:00:00Z"}},
		// 7 is Sunday: the 13th of December 2026 is one.
		{"0 12 * * 7", "2026-12-12T00:00:00Z", []string{"2026-12-13T12:00:00Z", "2026-12-20T12:00:00Z"}},
		{"@weekly", "2026-12-12T00:00:00Z", []string{"2026-12-13T00:00:00Z"}},
		{"@monthly", "2026-12-12T00:00:00Z", []string{"2027-01-01T00:00:00Z"}},
		{"0,59 22-23 * * *", "2026-12-12T22:59:00Z", []string{"2026-12-12T23:00:00Z", "2026-12-12T23:59:00Z",
			"2026-12-13T22:00:00Z"}},
	} {
		e := mustParse(t, tc.expr)
		after := utc(tc.after)
		if strings.Contains(tc.after, ".") {
			after, _ = time.Parse(time.RFC3339Nano, tc.after)
		}
		for i, w := range tc.want {
			got, ok := e.Next(after, time.UTC)
			if !ok || !got.Equal(utc(w)) {
				t.Errorf("%q firing %d after %s = %s (%v), want %s", tc.expr, i+1, after.Format(time.RFC3339), got.Format(time.RFC3339), ok, w)
				break
			}
			after = got
		}
	}
}

// TestNextIsAWholeMinuteStrictlyAfter: a firing is at a whole minute, and
// Next is strictly after an instant that falls inside one.
func TestNextIsAWholeMinuteStrictlyAfter(t *testing.T) {
	e := mustParse(t, "* * * * *")
	after := time.Date(2026, 12, 12, 10, 0, 30, 5, time.UTC)
	got, _ := e.Next(after, time.UTC)
	if want := time.Date(2026, 12, 12, 10, 1, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("Next(%s) = %s, want %s", after, got, want)
	}
}

func TestNextConvertsAfterIntoTheZone(t *testing.T) {
	berlin, err := LoadZone("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	e := mustParse(t, "0 9 * * *")
	// 08:30 UTC is 09:30 in Berlin in December: today's 09:00 has passed.
	got, _ := e.Next(utc("2026-12-12T08:30:00Z"), berlin)
	if want := utc("2026-12-13T08:00:00Z"); !got.Equal(want) {
		t.Fatalf("Next = %s, want %s (09:00 CET tomorrow)", got, want)
	}
	if got.Location() != time.UTC {
		t.Errorf("Next returned a time in %s, want UTC", got.Location())
	}
}
