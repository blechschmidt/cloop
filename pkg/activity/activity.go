// Package activity writes what an agent is doing while it does it as lines of
// text: what the model thinks and says, the tools it calls, and the same of its
// sub-agents (Task 20559). A run whose project exposes thinking prints them,
// and the dashboard's Live Output reads them back.
//
// # Why lines of text
//
// A run's output is the one thing that comes back live from everywhere a run
// can be: a process on the hub's host, a container, a Pod, an edge device
// behind NAT. It is also what a terminal shows, what `cloop remote logs`
// follows and what the hub replays to a dashboard opened later. So the activity
// is part of the output, and works wherever the output does, with a hub, an
// agent or a browser that has never heard of it.
//
// # The format
//
//	line  = "  " glyph [ "#" task ] [ "‹" agent "›" ] [ " " text ] "\n"
//	glyph = 💭 thinks | 💬 says | 🔧 calls a tool | ✗ a tool failed | ⏳ waits
//
//	  💭#12 The loader rejects unknown keys, so the field has to be added
//	  🔧#12 Read pkg/config/config.go
//	  💭#12‹find callers of Load› They are in cmd/ and pkg/ui.
//
// Every line says whose it is. Tasks run in parallel, an agent has several
// sub-agents at once, and the live log keeps only its last lines, so a reader
// can never rely on having seen an earlier one. The header ends at the first
// space, before anything the model wrote, so no text can claim to be another
// task's or another agent's.
//
// Thinking arrives as paragraphs, and a line that waited for the end of one
// would not be live. A text is therefore written in pieces, broken between
// words, and a piece the next one of the same text continues ends with a space
// — the convention of RFC 3676's format=flowed, invisible in a terminal. Where
// there was no space to break at, it ends with a zero-width space instead.
package activity

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/provider"
)

// Line is one line of activity.
type Line struct {
	Kind provider.ActivityKind
	// Task is the task it was done for; 0 for work that is no task's, such as
	// planning.
	Task int
	// Agent names who did it when it was not the task's own agent: a sub-agent,
	// or a reviewer.
	Agent string
	// Tool is the tool called or failed.
	Tool string
	// Text is what was thought or said, or what the tool was called with. With
	// More set it ends in the break that marks it as unfinished.
	Text string
	// More reports a piece of a text that the next line of the same task, agent
	// and kind continues.
	More bool
}

const (
	indent = "  "
	// brokenWord marks a piece that ends where the text has no space.
	brokenWord = "\u200b"
)

var glyphs = map[provider.ActivityKind]string{
	provider.ActivityThinking:  "💭",
	provider.ActivityText:      "💬",
	provider.ActivityTool:      "🔧",
	provider.ActivityToolError: "✗",
	provider.ActivityNotice:    "⏳",
}

// String is the line as it is written, newline included.
func (l Line) String() string {
	var b strings.Builder
	b.WriteString(indent)
	b.WriteString(glyphs[l.Kind])
	if l.Task > 0 {
		b.WriteString("#")
		b.WriteString(strconv.Itoa(l.Task))
	}
	if l.Agent != "" {
		b.WriteString("‹")
		b.WriteString(l.Agent)
		b.WriteString("›")
	}
	for _, s := range []string{l.Tool, l.Text} {
		if s != "" {
			b.WriteString(" ")
			b.WriteString(s)
		}
	}
	b.WriteString("\n")
	return b.String()
}

// Said is the text without the invisible mark a piece broken inside a word
// ends with, for a reader that is told of More: put together, what the pieces
// of a text say is the text.
func (l Line) Said() string { return strings.TrimSuffix(l.Text, brokenWord) }

// Parse reads one line, with or without its newline, and reports whether it is
// a line of activity.
func Parse(s string) (Line, bool) {
	s = strings.TrimSuffix(s, "\n")
	rest, ok := strings.CutPrefix(s, indent)
	if !ok {
		return Line{}, false
	}
	var l Line
	for kind, glyph := range glyphs {
		if after, ok := strings.CutPrefix(rest, glyph); ok {
			l.Kind, rest = kind, after
			break
		}
	}
	if l.Kind == "" {
		return Line{}, false
	}
	if after, ok := strings.CutPrefix(rest, "#"); ok {
		n := 0
		for n < len(after) && after[n] >= '0' && after[n] <= '9' {
			n++
		}
		if l.Task, _ = strconv.Atoi(after[:n]); l.Task <= 0 {
			return Line{}, false
		}
		rest = after[n:]
	}
	if after, ok := strings.CutPrefix(rest, "‹"); ok {
		if l.Agent, rest, ok = strings.Cut(after, "›"); !ok {
			return Line{}, false
		}
	}
	if rest == "" {
		return l, true
	}
	if rest, ok = strings.CutPrefix(rest, " "); !ok {
		return Line{}, false
	}
	if l.Kind == provider.ActivityTool || l.Kind == provider.ActivityToolError {
		l.Tool, l.Text, _ = strings.Cut(rest, " ")
		return l, true
	}
	l.Text = rest
	l.More = strings.HasSuffix(rest, " ") || strings.HasSuffix(rest, brokenWord)
	return l, true
}

// clean removes from s what must not reach a terminal or a log as the model
// wrote it: control characters, escape sequences' beginnings among them, the
// marks that reorder the text around them, and this format's own break. A tab
// becomes a space; newlines are the caller's to deal with, and are kept.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case r == '\t':
			return ' '
		case unicode.IsControl(r), r == '\u200b', r == '\ufeff', r == utf8.RuneError,
			r >= '\u202a' && r <= '\u202e', r >= '\u2066' && r <= '\u2069', r == '\u2028', r == '\u2029':
			return -1
		}
		return r
	}, s)
}

// maxNameRunes bounds the name of an agent or a tool in a line.
const maxNameRunes = 60

// name makes s fit between a header's brackets.
func name(s string) string {
	return provider.OneLine(strings.NewReplacer("‹", "", "›", "").Replace(clean(s)), maxNameRunes)
}

// Filter passes what is written to it on to a writer without the lines of
// activity in it. The hub keeps its own log this way: what an agent thinks is
// for the people watching its project, and there is a great deal of it.
//
// Not safe for concurrent use.
type Filter struct {
	w io.Writer
	// held is the start of a line too short to tell; dropping says the line
	// being read is activity, and inside that the current line was decided.
	held             []byte
	inside, dropping bool
}

// NewFilter returns a Filter writing to w.
func NewFilter(w io.Writer) *Filter { return &Filter{w: w} }

// Write never fails: it is a tee beside the output's real reader.
func (f *Filter) Write(p []byte) (int, error) {
	n := len(p)
	var out []byte
	for len(p) > 0 {
		line, ended := p, false
		if i := bytes.IndexByte(p, '\n'); i >= 0 {
			line, ended = p[:i+1], true
		}
		p = p[len(line):]
		if !f.inside {
			f.held = append(f.held, line...)
			verdict := startsActivity(f.held)
			if verdict == undecided && !ended {
				break // the chunk ends here: the rest of the line decides
			}
			line, f.held = f.held, nil
			f.inside, f.dropping = true, verdict == yes
		}
		if !f.dropping {
			out = append(out, line...)
		}
		if ended {
			f.inside = false
		}
	}
	if len(out) > 0 {
		_, _ = f.w.Write(out)
	}
	return n, nil
}

// Flush writes what is held of a last line that never ended.
func (f *Filter) Flush() {
	if len(f.held) > 0 {
		_, _ = f.w.Write(f.held)
		f.held = nil
	}
}

type verdict int

const (
	no verdict = iota
	yes
	undecided
)

// startsActivity reports whether b, the beginning of a line, begins a line of
// activity.
func startsActivity(b []byte) verdict {
	for _, glyph := range glyphs {
		prefix := indent + glyph
		if n := min(len(b), len(prefix)); string(b[:n]) == prefix[:n] {
			if n == len(prefix) {
				return yes
			}
			return undecided
		}
	}
	return no
}
