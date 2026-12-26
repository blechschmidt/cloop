package activity

import (
	"strings"

	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// mask.go keeps credentials out of what is shown.
//
// The providers take out every credential a run was lent. This is for the ones
// nobody lent it: an agent that reads a project's .env may think aloud about
// what is in it. They are recognised by their shape (pkg/redact). What is shown
// is for people only, so masking one too many costs nothing.
//
// A shape is often recognised by what stands in front of it: "Bearer", or
// "password:", or the first line of a private key, dozens of lines up. A text
// is shown while it is being written, up to its last word, so a value comes a
// line later than that. Each line is therefore judged together with the end of
// what was shown of its text before it.

const (
	// contextBytes is how much of what was shown is kept for that, and keyBytes
	// how much while a private key is open in it: the longest in use, of 16384
	// bits, takes 12.5 KB.
	contextBytes = 1 << 10
	keyBytes     = 16 << 10
	// oneLineRunes bounds what a tool was called with, or failed with.
	oneLineRunes = 200
)

// pending is a line that waits to be written.
type pending struct {
	Line
	// of is the text it is a line of, and nil for one that stands alone, which
	// has no credential in it any more.
	of *text
}

// oneLine is what is shown of a text that has a line to itself. Scrubbed before
// it is cut: the half of a credential a cut leaves is not recognised as one.
func oneLine(s string, max int) string {
	return provider.OneLine(redact.Scrub(clean(s)), max)
}

// span is a stretch of a string.
type span struct{ start, end int }

// credentials returns where in s there are credentials, in order and apart.
func credentials(s string) []span {
	var out []span
	for _, m := range redact.Find(s) {
		if n := len(out); n > 0 && m.Start < out[n-1].end {
			out[n-1].end = max(out[n-1].end, m.End)
			continue
		}
		out = append(out, span{m.Start, m.End})
	}
	return out
}

// masked returns the lines that wait without the credentials in them.
func (p *Printer) masked() []Line {
	// Each text as far as it goes now, and where in it each line is.
	type view struct {
		b     strings.Builder
		found []span
	}
	views := map[*text]*view{}
	at := make([]span, len(p.ready))
	for i, l := range p.ready {
		if l.of == nil {
			continue
		}
		v := views[l.of]
		if v == nil {
			v = &view{}
			v.b.WriteString(l.of.shown)
			views[l.of] = v
		}
		at[i].start = v.b.Len()
		v.b.WriteString(l.Said())
		at[i].end = v.b.Len()
		if !l.More {
			v.b.WriteByte('\n')
		}
	}
	for t, v := range views {
		v.found = credentials(v.b.String())
		t.shown = context(v.b.String())
	}
	out := make([]Line, 0, len(p.ready))
	for i, l := range p.ready {
		if l.of != nil {
			v := views[l.of]
			if !l.of.mask(&l.Line, v.b.String(), at[i], v.found) {
				continue
			}
		}
		out = append(out, l.Line)
	}
	return out
}

// mask takes the credentials found in all out of the line of t that is at at,
// and reports whether there is anything left to show.
func (t *text) mask(l *Line, all string, at span, found []span) bool {
	var b strings.Builder
	from, hit := at.start, false
	for _, c := range found {
		if c.end <= at.start || c.start >= at.end {
			continue
		}
		b.WriteString(all[from:max(c.start, at.start)])
		// One mark for one credential, however many lines it goes over.
		if c.start >= at.start || !t.hidden {
			b.WriteString(redact.Marker)
		}
		from, hit = min(c.end, at.end), true
		t.hidden = c.end >= at.end
	}
	b.WriteString(all[from:at.end])
	if !hit {
		t.hidden = false
	}
	// Once more by itself, for a credential glued to one that has just gone.
	s := redact.Scrub(b.String())
	if hit && strings.TrimSpace(s) == "" && (l.More || !t.open) {
		return false // unless it has to end the line the one before it began
	}
	t.open = l.More
	switch {
	case !l.More:
		s = strings.TrimRight(s, " ")
	case !strings.HasSuffix(s, " "):
		s += brokenWord
	}
	l.Text = s
	return true
}

// context returns the end of s, a text as far as it was shown, that the next of
// it is judged with.
func context(s string) string {
	from := len(s) - contextBytes
	if i := openKey(s); i >= 0 && len(s)-i <= keyBytes {
		from = min(from, i)
	}
	if from <= 0 {
		return s
	}
	return strings.Clone(s[runeStart(s, from):])
}

// openKey returns where in s a private key begins of which s does not have the
// last line, or not all of it, and -1 when there is none.
func openKey(s string) int {
	i := strings.LastIndex(s, "-----BEGIN")
	if i < 0 {
		return -1
	}
	if _, end, ok := strings.Cut(s[i:], "-----END"); ok && strings.Contains(end, "-----") {
		return -1
	}
	return i
}
