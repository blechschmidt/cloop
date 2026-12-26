package activity

import (
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/provider"
)

const (
	// defaultEvery is how often what is ready is written. It bounds how many
	// messages a run costs every dashboard watching it, however many agents it
	// has at work, and is short enough to read as live.
	defaultEvery = 200 * time.Millisecond
	// pieceBytes is what a text that has not reached the end of its line is cut
	// into; wordBytes bounds a piece in which there is no space to cut at. Few
	// words are longer than a line, and one that is may be a token, of which
	// half would not be recognised (mask.go): an identity provider's take 3 KB.
	pieceBytes = 160
	wordBytes  = 4 << 10
	// waitBytes is the shortest piece worth a line of its own while the text is
	// still coming, and stale how long less than that waits for more.
	waitBytes = 60
	stale     = time.Second
)

// Options configure a Printer.
type Options struct {
	// Write is given the lines that are ready, in order, from one goroutine at
	// a time. It must not call back into the Printer.
	Write func([]Line)
	// On is asked whether to show anything at all, each time there is something
	// to show. Turned off, what had not been written yet is dropped: a project
	// that stops exposing thinking stops at once, not at the end of the call.
	// Nil means always.
	On func() bool
	// Every overrides how often lines are written; 0 means the default.
	Every time.Duration
}

// Printer turns the activity of the provider calls of a run, however many are
// going on at once, into lines. Safe for concurrent use.
type Printer struct {
	opts Options

	mu    sync.Mutex
	calls int
	texts map[textKey]*text
	order []textKey // the keys of texts, oldest first
	ready []pending
	timer *time.Timer // armed while something waits to be written
	now   func() time.Time
}

// textKey names one text being written: an agent's thinking, or what it says,
// in one provider call.
type textKey struct {
	call  int
	kind  provider.ActivityKind
	agent string
}

// text is a text being written.
type text struct {
	task int
	// rest is what has been read of the line being written and not yet shown,
	// since when it has been waiting.
	rest  string
	since time.Time
	// half is the start of a character the last piece ended in the middle of: a
	// provider that passes on a CLI's output as it reads it cuts it anywhere.
	half string
	// begun says something of the stretch was shown, and blank that an empty
	// line is owed before the next one: blank lines at a stretch's beginning
	// and end say nothing, nor do several in a row.
	begun, blank bool

	// shown is the end of what was written of the text, as it was before
	// anything in it was masked. hidden says the last line written ended in a
	// credential, and open that it is one the next continues (mask.go).
	shown        string
	hidden, open bool
}

// NewPrinter returns a Printer.
func NewPrinter(opts Options) *Printer {
	if opts.Every <= 0 {
		opts.Every = defaultEvery
	}
	return &Printer{opts: opts, texts: map[textKey]*text{}, now: time.Now}
}

func (p *Printer) on() bool { return p.opts.On == nil || p.opts.On() }

// Call returns what to show the activity of one provider call with, and what
// ends the showing: end writes what is left before it returns, so that whatever
// the caller prints next comes after it. who names the agent the call is made
// to when it is not the task's own, and is empty otherwise.
func (p *Printer) Call(task int, who string) (show func(provider.Activity), end func()) {
	who = name(who)
	p.mu.Lock()
	p.calls++
	call := p.calls
	p.mu.Unlock()
	show = func(a provider.Activity) {
		agent := name(a.Agent)
		if who != "" && agent != "" {
			agent = who + ": " + agent
		} else if agent == "" {
			agent = who
		}
		p.add(call, task, agent, a)
	}
	end = func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, key := range append([]textKey(nil), p.order...) {
			if key.call == call {
				p.finish(key)
			}
		}
		p.write()
	}
	return show, end
}

func (p *Printer) add(call, task int, agent string, a provider.Activity) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.on() {
		p.drop()
		return
	}
	if !a.Kind.Streams() {
		if glyphs[a.Kind] == "" {
			return
		}
		// What the agent was saying when it called a tool is over.
		for _, kind := range []provider.ActivityKind{provider.ActivityThinking, provider.ActivityText} {
			p.finish(textKey{call, kind, agent})
		}
		p.ready = append(p.ready, pending{Line: Line{Kind: a.Kind, Task: task, Agent: agent,
			Tool: strings.ReplaceAll(name(a.Tool), " ", "_"), Text: oneLine(a.Text, oneLineRunes)}})
		p.arm()
		return
	}
	key := textKey{call, a.Kind, agent}
	t := p.texts[key]
	if t == nil {
		if a.Text == "" {
			return
		}
		t = &text{task: task}
		p.texts[key] = t
		p.order = append(p.order, key)
	}
	if t.rest == "" {
		t.since = p.now()
	}
	piece := t.half + a.Text
	n := wholeRunes(piece)
	t.half = piece[n:]
	t.rest += clean(piece[:n])
	p.cut(key, t)
	if a.End {
		p.finish(key)
	}
	p.arm()
}

// cut moves what is ready of t to p.ready: its complete lines, and pieces of a
// line that has grown too long to wait for.
func (p *Printer) cut(key textKey, t *text) {
	for {
		i := strings.IndexByte(t.rest, '\n')
		if i < 0 {
			break
		}
		p.line(key, t, t.rest[:i], false)
		t.rest, t.since = t.rest[i+1:], p.now()
	}
	// A piece is only ever cut off in front of a word that is already there: it
	// says it will be continued, and a text can end at any time.
	for {
		s := strings.TrimRight(t.rest, " ")
		if len(s) <= pieceBytes {
			return
		}
		n := breakAt(s, pieceBytes)
		if n == 0 {
			if len(s) <= wordBytes {
				return // one long word so far: wait for its end
			}
			n = runeStart(s, wordBytes)
		}
		p.line(key, t, t.rest[:n], true)
		t.rest, t.since = t.rest[n:], p.now()
	}
}

// breakAt returns where to cut s so that the piece is at most max bytes and
// ends with a space: preferably the last one that follows the end of a
// sentence or a clause in the second half, so that the pieces read as phrases.
// 0 means s has no space to cut at within max.
func breakAt(s string, max int) int {
	s = s[:runeStart(s, max)]
	last := strings.LastIndexByte(s, ' ') + 1
	for i := last; i > len(s)/2; i = strings.LastIndexByte(s[:i-1], ' ') + 1 {
		if i >= 2 && strings.IndexByte(".,;:!?)", s[i-2]) >= 0 {
			return i
		}
	}
	return last
}

// wholeRunes returns how much of s is there without the character it ends in the
// middle of, if it does.
func wholeRunes(s string) int {
	for i := len(s) - 1; i >= 0 && i >= len(s)-utf8.UTFMax; i-- {
		if utf8.RuneStart(s[i]) {
			if !utf8.FullRuneInString(s[i:]) {
				return i
			}
			break
		}
	}
	return len(s)
}

// runeStart returns the last index at or before n where a rune of s starts, or
// len(s).
func runeStart(s string, n int) int {
	if n >= len(s) {
		return len(s)
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return n
}

// line appends one line of a text to p.ready. more marks a piece the next one
// continues.
func (p *Printer) line(key textKey, t *text, s string, more bool) {
	l := Line{Kind: key.kind, Task: t.task, Agent: key.agent, More: more}
	if !more {
		// Trailing space is the mark of a piece to be continued.
		if s = strings.TrimRight(s, " "); s == "" {
			t.blank = t.begun
			return
		}
	}
	if t.blank {
		p.ready = append(p.ready, pending{Line{Kind: key.kind, Task: t.task, Agent: key.agent}, t})
		t.blank = false
	}
	if more && !strings.HasSuffix(s, " ") {
		s += brokenWord
	}
	l.Text = s
	p.ready = append(p.ready, pending{l, t})
	t.begun = true
}

// finish ends a text: what waits of it is written as its last line.
func (p *Printer) finish(key textKey) {
	t := p.texts[key]
	if t == nil {
		return
	}
	if strings.TrimSpace(t.rest) != "" {
		p.line(key, t, t.rest, false)
	}
	delete(p.texts, key)
	for i, k := range p.order {
		if k == key {
			p.order = append(p.order[:i], p.order[i+1:]...)
			break
		}
	}
}

// drop forgets everything not yet written.
func (p *Printer) drop() {
	p.texts, p.order, p.ready = map[textKey]*text{}, nil, nil
}

// arm makes sure what waits is looked at again.
func (p *Printer) arm() {
	if p.timer == nil && (len(p.ready) > 0 || len(p.order) > 0) {
		p.timer = time.AfterFunc(p.opts.Every, p.tick)
	}
}

func (p *Printer) tick() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.timer = nil
	// A text whose line has no end yet is shown up to its last word, once that
	// is enough to be worth a line or has waited for a while.
	waiting := false
	for _, key := range p.order {
		t := p.texts[key]
		n := strings.LastIndexByte(strings.TrimRight(t.rest, " "), ' ') + 1
		if strings.TrimSpace(t.rest[:n]) == "" {
			continue // the next piece of it, or its end, comes back here
		}
		if len(t.rest) < waitBytes && p.now().Sub(t.since) < stale {
			waiting = true
			continue
		}
		p.line(key, t, t.rest[:n], true)
		t.rest, t.since = t.rest[n:], p.now()
	}
	p.write()
	if waiting {
		p.arm()
	}
}

// write hands over what is ready.
func (p *Printer) write() {
	if len(p.ready) == 0 {
		return
	}
	if !p.on() {
		p.drop()
		return
	}
	lines := p.masked()
	p.ready = nil
	if len(lines) > 0 {
		p.opts.Write(lines)
	}
}
