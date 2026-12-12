// Package schedule is the cron engine behind per-project schedules (Task
// 20544): it parses an expression, says when it next fires in a time zone,
// and refuses one that could never fire or would fire too often.
//
// It replaces pkg/pm's recurrence helpers, which matched a task's expression
// minute by minute in whatever zone the orchestrator's host happened to run
// in, and was asked only while a run was going. A schedule now names its zone,
// and the store (pkg/statedb, schedules.go) asks this package for the next
// firing whenever it writes one.
//
// # Expressions
//
// Five fields, as crontab(5) has them: minute (0-59), hour (0-23), day of
// month (1-31), month (1-12 or jan-dec) and day of week (0-7 or sun-sat, 0
// and 7 both Sunday). Each field is a comma-separated list of items, and an
// item is `*`, a value, a range `a-b`, or either of the first and last
// followed by a step: `*/15`, `8-18/2`. A step after a single value (`5/10`)
// is refused rather than guessed at: some crons read it as 5-59/10 and
// others as 5, and pkg/pm's old matcher read it as the second. Ranges do not
// wrap (`fri-mon` is refused); write `fri-sat,sun-mon`.
//
// The macros @hourly, @daily (also @midnight), @weekly, @monthly and @yearly
// (also @annually) stand for the expressions crontab(5) gives them. @reboot
// has no meaning here and is refused, as is anything else after an @.
//
// # Day of month and day of week
//
// When both day fields are restricted, a day matches if either does — "the
// 1st and the 15th, and every Monday" — which is Vixie cron's rule, and with
// it the quirk that decides "restricted": a field is unrestricted when it
// begins with `*`, so `*/2` in the day-of-month field makes the two fields
// combine with AND, as they do in Vixie cron. Tests pin both readings.
//
// # Time zones and daylight saving
//
// An expression is matched against the wall clock of its schedule's zone, and
// the two kinds of daylight-saving transition are resolved so that the same
// expression always fires at the same instants:
//
//   - A wall-clock time the clocks skip (02:30 on a night they jump from 02:00
//     to 03:00) fires once, at the first instant after the gap: the moment the
//     clocks jump. Several skipped times collapse into that one firing, and a
//     time the expression names at the jump itself is the same firing.
//   - A wall-clock time that happens twice (01:30 on a night the clocks go
//     back from 02:00 to 01:00) fires once, at its first occurrence. Every
//     wall-clock time fires at most once, so an expression that fires every
//     15 minutes does not fire during the repeated hour's second pass.
package schedule

import (
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
	"time"
)

// ErrInvalid marks every refusal of an expression, a zone, a policy or a
// template, so a caller can tell a bad request from a failure to store it.
var ErrInvalid = errors.New("invalid schedule")

// MaxExprBytes bounds an expression. The longest sensible one — every minute
// listed — is under 200 bytes.
const MaxExprBytes = 256

// maxListItems bounds the items of one field. 60 lists every minute.
const maxListItems = 60

// searchYears bounds how far Next looks for a firing. A schedule that can
// fire may still do so rarely: the 29th of February only on a Sunday
// ("0 0 29 2 */7") fires in 2004, 2032, 2060, 2088 and then not until 2128,
// since 2100 is no leap year. Every combination of date and weekday that
// occurs at all occurs within one 400-year Gregorian cycle.
const searchYears = 401

// Expr is a parsed cron expression.
type Expr struct {
	src string

	minute uint64 // bits 0-59
	hour   uint64 // bits 0-23
	dom    uint64 // bits 1-31
	month  uint64 // bits 1-12
	dow    uint64 // bits 0-6, Sunday 0

	// domStar and dowStar record that the day fields begin with `*`, which
	// is what Vixie cron reads as "unrestricted" when it decides whether the
	// two combine with AND or OR.
	domStar, dowStar bool
}

// String returns the expression as it was given, trimmed.
func (e *Expr) String() string { return e.src }

// field describes one of the five fields.
type field struct {
	name     string
	min, max int
	names    []string // names[i] is value min+i's three-letter name, or nil
}

var (
	minuteField = field{name: "minute", min: 0, max: 59}
	hourField   = field{name: "hour", min: 0, max: 23}
	domField    = field{name: "day-of-month", min: 1, max: 31}
	monthField  = field{name: "month", min: 1, max: 12,
		names: []string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"}}
	// 7 is Sunday again, as in crontab(5): "fri-7" is Friday to Sunday.
	dowField = field{name: "day-of-week", min: 0, max: 7,
		names: []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}}
)

// macros are the @ forms and the expressions crontab(5) gives them.
var macros = map[string]string{
	"@yearly":   "0 0 1 1 *",
	"@annually": "0 0 1 1 *",
	"@monthly":  "0 0 1 * *",
	"@weekly":   "0 0 * * 0",
	"@daily":    "0 0 * * *",
	"@midnight": "0 0 * * *",
	"@hourly":   "0 * * * *",
}

// Parse parses expr. It refuses an expression that can never fire, such as
// the 31st of February; whether one fires too often is Check's to say, since
// that depends on the floor the caller enforces.
func Parse(expr string) (*Expr, error) {
	src := strings.TrimSpace(expr)
	if src == "" {
		return nil, fmt.Errorf("%w: the cron expression is empty", ErrInvalid)
	}
	if len(src) > MaxExprBytes {
		return nil, fmt.Errorf("%w: the cron expression is %d bytes long, more than the %d allowed",
			ErrInvalid, len(src), MaxExprBytes)
	}
	for i := 0; i < len(src); i++ {
		if c := src[i]; c < 0x20 && c != '\t' || c >= 0x7f {
			return nil, fmt.Errorf("%w: the cron expression %q holds a character a cron expression cannot (byte 0x%02x)",
				ErrInvalid, clip(src), c)
		}
	}
	body := src
	if strings.HasPrefix(src, "@") {
		m, ok := macros[strings.ToLower(src)]
		if !ok {
			return nil, fmt.Errorf("%w: %q is not a macro this cron knows: @hourly, @daily, @weekly, @monthly or @yearly",
				ErrInvalid, clip(src))
		}
		body = m
	}
	fields := strings.Fields(body)
	if len(fields) != 5 {
		return nil, fmt.Errorf("%w: a cron expression has five fields (minute hour day-of-month month day-of-week), %q has %d",
			ErrInvalid, clip(src), len(fields))
	}
	e := &Expr{src: src}
	var err error
	if e.minute, _, err = parseField(fields[0], minuteField); err != nil {
		return nil, err
	}
	if e.hour, _, err = parseField(fields[1], hourField); err != nil {
		return nil, err
	}
	if e.dom, e.domStar, err = parseField(fields[2], domField); err != nil {
		return nil, err
	}
	if e.month, _, err = parseField(fields[3], monthField); err != nil {
		return nil, err
	}
	if e.dow, e.dowStar, err = parseField(fields[4], dowField); err != nil {
		return nil, err
	}
	// Sunday is 0 and 7; fold 7 into 0 so matching has one bit to test.
	if e.dow&(1<<7) != 0 {
		e.dow = e.dow&^(1<<7) | 1
	}
	if !e.canFire() {
		return nil, fmt.Errorf("%w: %q can never fire: none of its days of the month falls in any of its months",
			ErrInvalid, clip(src))
	}
	return e, nil
}

// parseField parses one field into a bit set, and reports whether it begins
// with `*`.
func parseField(s string, f field) (uint64, bool, error) {
	items := strings.Split(s, ",")
	if len(items) > maxListItems {
		return 0, false, fmt.Errorf("%w: the %s field lists %d items, more than the %d allowed",
			ErrInvalid, f.name, len(items), maxListItems)
	}
	var set uint64
	for _, item := range items {
		if item == "" {
			return 0, false, fmt.Errorf("%w: the %s field %q has an empty item", ErrInvalid, f.name, s)
		}
		rng, stepText, hasStep := strings.Cut(item, "/")
		step := 1
		if hasStep {
			n, err := parseNumber(stepText)
			if err != nil || n < 1 || n > f.max {
				return 0, false, fmt.Errorf("%w: the step in %s item %q must be a number from 1 to %d",
					ErrInvalid, f.name, item, f.max)
			}
			step = n
		}
		var lo, hi int
		switch {
		case rng == "*":
			lo, hi = f.min, f.max
		case strings.Contains(rng, "-"):
			a, b, _ := strings.Cut(rng, "-")
			var err error
			if lo, err = f.value(a); err != nil {
				return 0, false, err
			}
			if hi, err = f.value(b); err != nil {
				return 0, false, err
			}
			if lo > hi {
				return 0, false, fmt.Errorf("%w: the %s range %q runs backwards; ranges do not wrap, so list both ends (as in fri-sat,sun-mon)",
					ErrInvalid, f.name, rng)
			}
		default:
			if hasStep {
				return 0, false, fmt.Errorf("%w: a step follows a range or *, as in */%d or %s-%d/%d, not the single value in %s item %q",
					ErrInvalid, step, rng, f.max, step, f.name, item)
			}
			v, err := f.value(rng)
			if err != nil {
				return 0, false, err
			}
			lo, hi = v, v
		}
		for v := lo; v <= hi; v += step {
			set |= 1 << uint(v)
		}
	}
	return set, strings.HasPrefix(s, "*"), nil
}

// value parses one value of f: a number in its range, or one of its names.
func (f field) value(s string) (int, error) {
	if f.names != nil && len(s) == 3 {
		for i, n := range f.names {
			if strings.EqualFold(s, n) {
				return f.min + i, nil
			}
		}
	}
	n, err := parseNumber(s)
	if err != nil || n < f.min || n > f.max {
		hint := ""
		if f.names != nil {
			hint = fmt.Sprintf(" or a name such as %s", f.names[0])
		}
		return 0, fmt.Errorf("%w: %q is not a valid %s: give a number from %d to %d%s",
			ErrInvalid, s, f.name, f.min, f.max, hint)
	}
	return n, nil
}

// parseNumber parses one or two decimal digits, and nothing else: no sign, no
// spaces, no third digit that could overflow into a valid-looking value.
func parseNumber(s string) (int, error) {
	if len(s) == 0 || len(s) > 2 {
		return 0, strconv.ErrSyntax
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, strconv.ErrSyntax
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}

// clip bounds an expression echoed in an error.
func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "…"
	}
	return s
}

// daysIn is the most days month m can have; February counts its leap day.
func daysIn(m int) int {
	switch m {
	case 2:
		return 29
	case 4, 6, 9, 11:
		return 30
	}
	return 31
}

// dayMatches reports whether a day of the given month, day of month and
// weekday matches, under Vixie cron's AND/OR rule for the two day fields.
func (e *Expr) dayMatches(month, dom int, wd time.Weekday) bool {
	if e.month&(1<<uint(month)) == 0 {
		return false
	}
	domOK := e.dom&(1<<uint(dom)) != 0
	dowOK := e.dow&(1<<uint(wd)) != 0
	if e.domStar || e.dowStar {
		return domOK && dowOK
	}
	return domOK || dowOK
}

// canFire reports whether some day matches at all.
//
// When the day fields combine with OR, the day-of-week field alone makes days
// match in every month, since every month has every weekday. When they
// combine with AND, a date the day-of-month field allows has to exist in one
// of the months: every date that exists, the 29th of February included,
// falls on every weekday within a 400-year cycle, so the weekday never rules
// a date out for good.
func (e *Expr) canFire() bool {
	if e.minute == 0 || e.hour == 0 || e.dom == 0 || e.month == 0 || e.dow == 0 {
		return false
	}
	if !e.domStar && !e.dowStar {
		return true
	}
	for m := 1; m <= 12; m++ {
		if e.month&(1<<uint(m)) == 0 {
			continue
		}
		for d := 1; d <= daysIn(m); d++ {
			if e.dom&(1<<uint(d)) != 0 {
				return true
			}
		}
	}
	return false
}

// nextBit returns the lowest set bit of set at or above from, up to max, or -1.
func nextBit(set uint64, from, max int) int {
	if from > max {
		return -1
	}
	rest := set >> uint(from)
	if rest == 0 {
		return -1
	}
	b := from + bits.TrailingZeros64(rest)
	if b > max {
		return -1
	}
	return b
}

// minutesOfDay returns the minutes after midnight at which a matching day
// fires, ascending.
func (e *Expr) minutesOfDay() []int {
	out := make([]int, 0, bits.OnesCount64(e.hour)*bits.OnesCount64(e.minute))
	for h := 0; h < 24; h++ {
		if e.hour&(1<<uint(h)) == 0 {
			continue
		}
		for m := 0; m < 60; m++ {
			if e.minute&(1<<uint(m)) != 0 {
				out = append(out, h*60+m)
			}
		}
	}
	return out
}
