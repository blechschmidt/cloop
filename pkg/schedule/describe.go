package schedule

// Words for a schedule (Task 20546): what the dashboard's dialog, its list and
// `cloop schedule` say about when a schedule fires, and the firings it makes
// next.
//
// The description is built from the set of times the expression matches, not
// from its text, so two spellings of one schedule read alike ("0 9 * * 1" and
// "0 9 * * mon") and the words can never claim a firing the engine would not
// make. A set the phrases below have no short way to say is listed instead —
// longer, never wrong.

import (
	"fmt"
	"math/bits"
	"strings"
	"time"
)

// MaxNextTimes bounds NextTimes.
const MaxNextTimes = 50

// NextTimes returns c's next n firings strictly after `after`, in UTC: fewer
// when the expression stops firing before then, and at most MaxNextTimes.
func (c *Compiled) NextTimes(after time.Time, n int) []time.Time {
	n = min(n, MaxNextTimes)
	var out []time.Time
	for t := after; len(out) < n; {
		next, ok := c.Next(t)
		if !ok {
			break
		}
		out = append(out, next)
		t = next
	}
	return out
}

// Describe says when c fires, in its zone: "every Monday at 09:00
// Europe/Berlin".
func (c *Compiled) Describe() string { return c.Expr.Describe(c.Spec.TZ) }

// Describe says when e fires, read in the zone tz, which ends the phrase when
// it is given: "every Monday at 09:00 Europe/Berlin", "every 15 minutes from
// 09:00 to 17:45 on weekdays UTC", "on the 1st of every month at 00:00 UTC".
func (e *Expr) Describe(tz string) string {
	times, frequency := e.timesPhrase()
	lead, trail := e.daysPhrase()
	months := e.monthsPhrase()
	// "on the 1st of January" rather than "on the 1st of every month in
	// January", for a few months named one by one.
	if picked := values(e.month, 1, 12); months != "" && strings.HasSuffix(lead, " of every month") &&
		(len(picked) <= 3 || !contiguous(picked)) {
		names := make([]string, len(picked))
		for i, m := range picked {
			names[i] = monthNames[m]
		}
		lead = strings.TrimSuffix(lead, " of every month") + " of " + series(names)
		trail = strings.TrimSuffix(trail, " of the month") + " of " + series(names)
		months = ""
	}
	var out string
	switch {
	case !frequency:
		out = lead + " " + times
	case trail == "":
		out = times
	default:
		out = times + " " + trail
	}
	if months != "" {
		out += " " + months
	}
	if tz = strings.TrimSpace(tz); tz != "" {
		out += " " + tz
	}
	return out
}

// weekdayNames are the days of the week by time.Weekday.
var weekdayNames = [...]string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

// monthNames are the months, January as 1.
var monthNames = [...]string{"", "January", "February", "March", "April", "May", "June", "July", "August",
	"September", "October", "November", "December"}

// values returns the members of set from lo to hi, ascending.
func values(set uint64, lo, hi int) []int {
	var out []int
	for v := lo; v <= hi; v++ {
		if set&(1<<uint(v)) != 0 {
			out = append(out, v)
		}
	}
	return out
}

// full reports whether set holds every value from lo to hi.
func full(set uint64, lo, hi int) bool {
	return bits.OnesCount64(set>>uint(lo)&(1<<uint(hi-lo+1)-1)) == hi-lo+1
}

// contiguous reports whether vs, ascending, is a run of consecutive values.
func contiguous(vs []int) bool {
	return len(vs) > 0 && vs[len(vs)-1]-vs[0] == len(vs)-1
}

// everyStep reports the step k when vs is every k-th value of the cycle of
// size period from its first, which is below k — {5, 20, 35, 50} of the
// minutes is every 15 from 5 — and 0 when it is not.
func everyStep(vs []int, period int) int {
	if len(vs) < 2 {
		return 0
	}
	k := vs[1] - vs[0]
	if k < 1 || period%k != 0 || vs[0] >= k || len(vs) != period/k {
		return 0
	}
	for i := 1; i < len(vs); i++ {
		if vs[i]-vs[i-1] != k {
			return 0
		}
	}
	return k
}

// series joins words as a person lists them: "a", "a and b", "a, b and c".
func series(words []string) string {
	switch len(words) {
	case 0:
		return ""
	case 1:
		return words[0]
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}

// spans renders ascending values as runs: "1-7, 15 and 21-23". fmtv renders
// one value.
func spans(vs []int, fmtv func(int) string) string {
	var parts []string
	for i := 0; i < len(vs); {
		j := i
		for j+1 < len(vs) && vs[j+1] == vs[j]+1 {
			j++
		}
		switch {
		case j-i >= 2:
			parts = append(parts, fmtv(vs[i])+"-"+fmtv(vs[j]))
		case j == i+1:
			parts = append(parts, fmtv(vs[i]), fmtv(vs[j]))
		default:
			parts = append(parts, fmtv(vs[i]))
		}
		i = j + 1
	}
	return series(parts)
}

// clock renders minutes after midnight as 24-hour HH:MM.
func clock(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }

// ordinal renders a day of the month: 1st, 2nd, 3rd, 11th, 22nd.
func ordinal(n int) string {
	suffix := "th"
	if n%100 < 11 || n%100 > 13 {
		switch n % 10 {
		case 1:
			suffix = "st"
		case 2:
			suffix = "nd"
		case 3:
			suffix = "rd"
		}
	}
	return fmt.Sprintf("%d%s", n, suffix)
}

// timesPhrase says at which times of a matching day e fires: a list of clock
// times ("at 09:00 and 17:30", frequency false), or how often it fires
// ("every 15 minutes from 09:00 to 17:45", frequency true), which a day
// phrase follows rather than leads.
func (e *Expr) timesPhrase() (phrase string, frequency bool) {
	mins, hours := values(e.minute, 0, 59), values(e.hour, 0, 23)
	day := e.minutesOfDay()
	if len(day) <= 4 {
		words := make([]string, len(day))
		for i, m := range day {
			words[i] = clock(m)
		}
		return "at " + series(words), false
	}
	// From the first firing of the day to the last, when the hours are a run.
	between := ""
	if !full(e.hour, 0, 23) && contiguous(hours) {
		between = " from " + clock(day[0]) + " to " + clock(day[len(day)-1])
	}
	if len(mins) == 1 {
		at := "on the hour"
		if mins[0] != 0 {
			at = fmt.Sprintf("at minute %d", mins[0])
		}
		switch k := everyStep(hours, 24); {
		case full(e.hour, 0, 23):
			return "every hour " + at, true
		case k > 0:
			from := ""
			if hours[0] != 0 {
				from = " from " + clock(day[0])
			}
			return fmt.Sprintf("every %d hours %s%s", k, at, from), true
		case between != "":
			return "every hour " + at + between, true
		}
		if len(day) <= 8 {
			words := make([]string, len(day))
			for i, m := range day {
				words[i] = clock(m)
			}
			return "at " + series(words), false
		}
		return fmt.Sprintf("at minute %d of hours %s", mins[0],
			spans(hours, func(h int) string { return fmt.Sprintf("%02d", h) })), true
	}
	if k := everyStep(mins, 60); k > 0 {
		phrase = fmt.Sprintf("every %d minutes", k)
		if k == 1 {
			phrase = "every minute"
		}
		if mins[0] != 0 {
			phrase += fmt.Sprintf(" from minute %d", mins[0])
		}
		switch {
		case full(e.hour, 0, 23):
		case between != "":
			phrase += between
		default:
			phrase += " in hours " + spans(hours, func(h int) string { return fmt.Sprintf("%02d", h) })
		}
		return phrase, true
	}
	if len(day) <= 6 {
		words := make([]string, len(day))
		for i, m := range day {
			words[i] = clock(m)
		}
		return "at " + series(words), false
	}
	phrase = "at minutes " + spans(mins, func(m int) string { return fmt.Sprintf("%d", m) }) + " of "
	if full(e.hour, 0, 23) {
		return phrase + "every hour", true
	}
	return phrase + "hours " + spans(hours, func(h int) string { return fmt.Sprintf("%02d", h) }), true
}

// daysPhrase says on which days e fires, twice: to lead a list of times
// ("every Monday" at 09:00) and to follow a frequency ("on Mondays"; "" for
// every day).
func (e *Expr) daysPhrase() (lead, trail string) {
	domAll, dowAll := full(e.dom, 1, 31), full(e.dow, 0, 6)
	and := e.domStar || e.dowStar
	switch {
	case domAll && dowAll, !and && (domAll || dowAll):
		return "every day", ""
	case and && domAll:
		return e.weekdaysPhrase()
	case and && dowAll:
		return e.monthDaysPhrase()
	}
	dl, dt := e.monthDaysPhrase()
	wl, wt := e.weekdaysPhrase()
	if and {
		// Vixie cron's quirk: a day field starting with * makes the two
		// combine with AND.
		return dl + " when it is " + strings.TrimPrefix(wl, "every "), dt + " when it is " + strings.TrimPrefix(wl, "every ")
	}
	return dl + " and " + wl, dt + " and " + wt
}

// weekdaysPhrase is daysPhrase for the day-of-week field alone.
func (e *Expr) weekdaysPhrase() (lead, trail string) {
	// Monday first, Sunday last: "every Saturday and Sunday".
	var days []int
	for _, d := range []int{1, 2, 3, 4, 5, 6, 0} {
		if e.dow&(1<<uint(d)) != 0 {
			days = append(days, d)
		}
	}
	iso := make([]int, len(days))
	for i, d := range days {
		iso[i] = (d+6)%7 + 1
	}
	names := make([]string, len(days))
	plural := make([]string, len(days))
	for i, d := range days {
		names[i] = weekdayNames[d]
		plural[i] = weekdayNames[d] + "s"
	}
	switch {
	case len(days) == 7:
		return "every day", ""
	case len(days) == 5 && iso[0] == 1 && iso[4] == 5:
		return "every weekday", "on weekdays"
	case len(days) == 2 && iso[0] == 6 && iso[1] == 7:
		return "every Saturday and Sunday", "on weekends"
	case len(days) >= 3 && contiguous(iso):
		return "every " + names[0] + " to " + names[len(names)-1], "from " + names[0] + " to " + names[len(names)-1]
	}
	return "every " + series(names), "on " + series(plural)
}

// monthDaysPhrase is daysPhrase for the day-of-month field alone.
func (e *Expr) monthDaysPhrase() (lead, trail string) {
	days := values(e.dom, 1, 31)
	if len(days) == 31 {
		return "every day", ""
	}
	var what string
	switch {
	case len(days) <= 4:
		words := make([]string, len(days))
		for i, d := range days {
			words[i] = ordinal(d)
		}
		what = "the " + series(words)
	case contiguous(days):
		what = "the " + ordinal(days[0]) + " to the " + ordinal(days[len(days)-1])
	default:
		what = "days " + spans(days, func(d int) string { return fmt.Sprintf("%d", d) })
	}
	return "on " + what + " of every month", "on " + what + " of the month"
}

// monthsPhrase says in which months e fires: "" for every month.
func (e *Expr) monthsPhrase() string {
	months := values(e.month, 1, 12)
	if len(months) == 12 {
		return ""
	}
	if len(months) >= 3 && contiguous(months) {
		return "from " + monthNames[months[0]] + " to " + monthNames[months[len(months)-1]]
	}
	names := make([]string, len(months))
	for i, m := range months {
		names[i] = monthNames[m]
	}
	return "in " + series(names)
}
