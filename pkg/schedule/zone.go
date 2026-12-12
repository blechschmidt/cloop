package schedule

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	// The zone database, compiled in: a hub in a container image without
	// /usr/share/zoneinfo (the alpine-based ones among them) must still load
	// the zone a schedule names. time.LoadLocation prefers the system's copy
	// and falls back to this one.
	_ "time/tzdata"
)

// MaxZoneBytes bounds a zone name. The longest IANA name is 32 bytes.
const MaxZoneBytes = 64

// DefaultZone is the zone of a schedule that names none.
const DefaultZone = "UTC"

// LoadZone loads the IANA time zone name names, refusing what is not one.
//
// "Local" is refused: it means whatever zone the reading process runs in, and
// the members of a hub cluster, the CLI on a laptop and a run on a device need
// not agree on that. A schedule says which zone it means.
func LoadZone(name string) (*time.Location, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%w: no time zone given: name an IANA zone such as Europe/Berlin, or UTC", ErrInvalid)
	}
	if len(name) > MaxZoneBytes {
		return nil, fmt.Errorf("%w: the time zone name is %d bytes long, more than the %d allowed",
			ErrInvalid, len(name), MaxZoneBytes)
	}
	if strings.EqualFold(name, "local") {
		return nil, fmt.Errorf("%w: %q is whichever zone the reading process runs in; name the IANA zone, such as Europe/Berlin",
			ErrInvalid, name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '/' || c == '_' || c == '-' || c == '+'
		if !ok {
			return nil, fmt.Errorf("%w: %q is not an IANA time zone name", ErrInvalid, clip(name))
		}
	}
	if strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.Contains(name, "//") {
		return nil, fmt.Errorf("%w: %q is not an IANA time zone name", ErrInvalid, clip(name))
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %q is not a time zone this hub knows: %v", ErrInvalid, clip(name), err)
	}
	return loc, nil
}

// HostZone returns the IANA name of the zone this process's clock reads in —
// $TZ, else the target of /etc/localtime, else /etc/timezone — or UTC when
// none of them names a zone LoadZone accepts.
//
// It exists for one caller: the migration of recurring tasks (Task 20544),
// whose expressions pkg/pm matched against the host's local clock. A new
// schedule names its zone; nothing else guesses one.
func HostZone() string {
	if tz := strings.TrimPrefix(os.Getenv("TZ"), ":"); tz != "" {
		if _, err := LoadZone(tz); err == nil {
			return tz
		}
	}
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		target = filepath.ToSlash(target)
		if i := strings.LastIndex(target, "zoneinfo/"); i >= 0 {
			if name := target[i+len("zoneinfo/"):]; name != "" {
				if _, err := LoadZone(name); err == nil {
					return name
				}
			}
		}
	}
	if b, err := os.ReadFile("/etc/timezone"); err == nil && len(b) <= MaxZoneBytes+1 {
		if name := strings.TrimSpace(string(b)); name != "" {
			if _, err := LoadZone(name); err == nil {
				return name
			}
		}
	}
	return DefaultZone
}

// Next returns the first instant strictly after `after` at which e fires on
// loc's wall clock, in UTC, and false if there is none within the search
// horizon — which for an expression Parse accepted does not happen.
//
// Daylight saving is resolved as the package comment describes: a skipped
// wall-clock time fires at the instant the clocks jump past it, and a
// repeated one at its first occurrence only.
func (e *Expr) Next(after time.Time, loc *time.Location) (time.Time, bool) {
	if loc == nil {
		loc = time.UTC
	}
	wall := after.In(loc)
	// Wall-clock times are walked as UTC times: UTC has no transitions, so
	// adding a day or an hour to one is calendar arithmetic, and the zone is
	// consulted only for a candidate that matches.
	c := time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), 0, 0, time.UTC).Add(time.Minute)
	limit := c.AddDate(searchYears, 0, 0)
	for c.Before(limit) {
		y, mo, d := c.Date()
		if e.month&(1<<uint(mo)) == 0 {
			c = time.Date(y, mo+1, 1, 0, 0, 0, 0, time.UTC)
			continue
		}
		if !e.dayMatches(int(mo), d, c.Weekday()) {
			c = time.Date(y, mo, d+1, 0, 0, 0, 0, time.UTC)
			continue
		}
		h := c.Hour()
		if e.hour&(1<<uint(h)) == 0 {
			if nh := nextBit(e.hour, h+1, 23); nh >= 0 {
				c = time.Date(y, mo, d, nh, 0, 0, 0, time.UTC)
			} else {
				c = time.Date(y, mo, d+1, 0, 0, 0, 0, time.UTC)
			}
			continue
		}
		m := c.Minute()
		if e.minute&(1<<uint(m)) == 0 {
			if nm := nextBit(e.minute, m+1, 59); nm >= 0 {
				c = time.Date(y, mo, d, h, nm, 0, 0, time.UTC)
			} else {
				c = time.Date(y, mo, d, h+1, 0, 0, 0, time.UTC)
			}
			continue
		}
		if t, ok := resolveWall(c, loc); ok && t.After(after) {
			return t, true
		}
		// The wall-clock time's first occurrence is not after `after`: it
		// already fired, or was due, during the first pass of a repeated
		// hour. Its second occurrence does not fire again.
		c = c.Add(time.Minute)
	}
	return time.Time{}, false
}

// zoneWindow is more than any UTC offset (the largest is +14h), so the
// instants a wall-clock time can denote all lie within it on either side.
const zoneWindow = 15 * time.Hour

// maxZonePeriods bounds the transitions examined around one wall-clock time.
// Real zones change their offset at most twice in a day.
const maxZonePeriods = 8

// zonePeriod is a stretch of time during which loc keeps one UTC offset.
type zonePeriod struct {
	start, end time.Time // zero: unbounded
	offset     time.Duration
}

func (p zonePeriod) contains(t time.Time) bool {
	return (p.start.IsZero() || !t.Before(p.start)) && (p.end.IsZero() || t.Before(p.end))
}

// zonePeriods returns loc's offset periods from `from` until they cover `to`.
func zonePeriods(from, to time.Time, loc *time.Location) []zonePeriod {
	var out []zonePeriod
	t := from.In(loc)
	for i := 0; i < maxZonePeriods; i++ {
		_, off := t.Zone()
		start, end := t.ZoneBounds()
		out = append(out, zonePeriod{start: start, end: end, offset: time.Duration(off) * time.Second})
		if end.IsZero() || !end.Before(to) {
			break
		}
		t = end
	}
	return out
}

// resolveWall returns the instant, in UTC, at which the wall-clock time w
// (given as a UTC time that reads the same) fires in loc: its first
// occurrence, or for a time the clocks skip, the instant they jump past it.
// False if loc's data leaves w unaccounted for.
func resolveWall(w time.Time, loc *time.Location) (time.Time, bool) {
	periods := zonePeriods(w.Add(-zoneWindow), w.Add(zoneWindow), loc)
	var first time.Time
	found := false
	for _, p := range periods {
		// w is read at instant t in this period if t + offset == w.
		t := w.Add(-p.offset)
		if p.contains(t) && (!found || t.Before(first)) {
			first, found = t, true
		}
	}
	if found {
		return first.UTC(), true
	}
	// No instant reads w: the clocks jumped over it. Find the jump whose
	// skipped wall-clock span holds w.
	for i := 0; i+1 < len(periods); i++ {
		jump := periods[i].end
		if jump.IsZero() {
			continue
		}
		from := jump.Add(periods[i].offset)
		to := jump.Add(periods[i+1].offset)
		if !w.Before(from) && w.Before(to) {
			return jump.UTC(), true
		}
	}
	return time.Time{}, false
}
