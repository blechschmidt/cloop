package activity

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/provider"
)

const (
	thinks = provider.ActivityThinking
	says   = provider.ActivityText
)

// recorder collects what a Printer writes. The printer's timer never fires by
// itself: tests call tick, or set every.
type recorder struct {
	mu    sync.Mutex
	lines []Line
	calls int
}

func (r *recorder) write(ls []Line) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, ls...)
	r.calls++
}

func (r *recorder) got() []Line {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Line(nil), r.lines...)
}

func newTestPrinter(edit func(*Options)) (*Printer, *recorder) {
	r := &recorder{}
	o := Options{Write: r.write, Every: time.Hour}
	if edit != nil {
		edit(&o)
	}
	return NewPrinter(o), r
}

// joined puts a text back together from its lines, the way a reader of the
// format does: a piece that says it is continued takes the next one behind it.
func joined(t *testing.T, lines []Line) string {
	t.Helper()
	var b strings.Builder
	more := false
	for i, l := range lines {
		if i > 0 && !more {
			b.WriteString("\n")
		}
		b.WriteString(strings.TrimSuffix(l.Text, brokenWord))
		more = l.More
	}
	if more {
		t.Errorf("the last line says it will be continued: %+v", lines[len(lines)-1])
	}
	return b.String()
}

// normal is what a text reads as once shown: trailing space and repeated or
// surrounding blank lines carry nothing.
func normal(s string) string {
	var out []string
	blank := false
	for _, l := range strings.Split(clean(s), "\n") {
		if l = strings.TrimRight(l, " "); l == "" {
			blank = len(out) > 0
			continue
		}
		if blank {
			out = append(out, "")
			blank = false
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

func TestALineReadsBackAsWritten(t *testing.T) {
	for _, l := range []Line{
		{Kind: thinks, Task: 12, Text: "The loader rejects unknown keys."},
		{Kind: thinks, Text: "no task's thought"},
		{Kind: thinks, Task: 20559, Agent: "find callers of Load", Text: "to be continued ", More: true},
		{Kind: thinks, Task: 1, Text: "averylongw" + brokenWord, More: true},
		{Kind: thinks, Task: 3},
		{Kind: says, Task: 12, Text: "  - an indented item"},
		{Kind: provider.ActivityTool, Task: 12, Tool: "Bash", Text: "go test ./... | tail -3"},
		{Kind: provider.ActivityTool, Task: 12, Tool: "TaskList"},
		{Kind: provider.ActivityToolError, Agent: "reviewer", Tool: "Read", Text: "File does not exist."},
		{Kind: provider.ActivityNotice, Task: 12, Text: "the API call failed; repeating it"},
		// A text cannot pass for another header.
		{Kind: thinks, Text: "#99 is done, so the next one"},
		{Kind: thinks, Task: 4, Text: "#99‹someone› says"},
		{Kind: thinks, Task: 4, Text: "‹someone› says"},
	} {
		s := l.String()
		if !strings.HasPrefix(s, "  ") || strings.Count(s, "\n") != 1 || !strings.HasSuffix(s, "\n") {
			t.Errorf("%+v is written as %q", l, s)
		}
		if got, ok := Parse(s); !ok || got != l {
			t.Errorf("%q reads back as %+v (%v)\nwant %+v", s, got, ok, l)
		}
	}
	for _, s := range []string{"", "  ", "  TASK_DONE", "💭#12 at the margin", "   💭#12 further in", "  💭12 no mark", "  💭#x12 no number", "  💭#0 no task", "  💭‹unclosed", "✓ Task 3 complete", "  💭x"} {
		if l, ok := Parse(s); ok {
			t.Errorf("%q was read as activity: %+v", s, l)
		}
	}
}

// TestAThoughtIsShownWhileItIsWritten: in pieces between words, none long, and
// what they add up to is what was thought.
func TestAThoughtIsShownWhileItIsWritten(t *testing.T) {
	const thought = "Let me look at how the config loader reads the file, and at who calls it, before I change anything, because the last time a key was " +
		"added there the strict decoder rejected every config that predated it, and nothing said so until a hub restarted. " +
		"So: read the loader, add the field, and then run the whole package's tests.\n\nThen the docs."
	p, r := newTestPrinter(nil)
	show, end := p.Call(12, "")
	for _, word := range strings.SplitAfter(thought, " ") {
		show(provider.Activity{Kind: thinks, Text: word})
	}
	p.tick()
	early := r.got()
	if len(early) < 2 {
		t.Fatalf("%d lines were shown before the thought was over: %+v", len(early), early)
	}
	show(provider.Activity{Kind: thinks, End: true})
	end()
	lines := r.got()
	for _, l := range lines {
		if l.Task != 12 || l.Agent != "" || l.Kind != thinks {
			t.Errorf("a line says it is someone else's: %+v", l)
		}
		if len(l.Text) > pieceBytes+1 {
			t.Errorf("a piece of %d bytes: %q", len(l.Text), l.Text)
		}
		if got, ok := Parse(l.String()); !ok || got != l {
			t.Errorf("%q does not read back", l.String())
		}
	}
	if got := joined(t, lines); got != thought {
		t.Errorf("shown as\n%q\nwant\n%q", got, thought)
	}
	// Cut where a clause ends, when one ends near the end of the piece.
	if first := lines[0].Text; !strings.HasSuffix(first, "before I change anything, ") {
		t.Errorf("the first piece is %q; a clause ends in reach", first)
	}
}

// TestASlowThoughtIsNotHeldBack: a few words are shown once they have waited a
// second for more, the last of them excepted, which may be half a word.
func TestASlowThoughtIsNotHeldBack(t *testing.T) {
	p, r := newTestPrinter(nil)
	clock := time.Unix(1000, 0)
	p.now = func() time.Time { return clock }
	show, end := p.Call(1, "")
	show(provider.Activity{Kind: thinks, Text: "Running the tes"})
	p.tick()
	if got := r.got(); len(got) != 0 {
		t.Fatalf("half a line was shown at once: %+v", got)
	}
	if p.timer == nil {
		t.Fatal("nothing will look at the waiting text again")
	}
	clock = clock.Add(stale)
	p.tick()
	if got := r.got(); len(got) != 1 || got[0].Text != "Running the " || !got[0].More {
		t.Fatalf("after a second: %+v", got)
	}
	show(provider.Activity{Kind: thinks, Text: "ts now", End: true})
	end()
	if got := joined(t, r.got()); got != "Running the tests now" {
		t.Errorf("shown as %q", got)
	}
}

// TestPiecesAddUp: whatever a text holds, however it arrives and whenever the
// timer fires, its lines put it back together, and nothing else is in them.
func TestPiecesAddUp(t *testing.T) {
	rng := rand.New(rand.NewSource(20559))
	words := []string{"a", "the", "loader,", "→", "日本語のテキスト", "end.", "  ", "\n", "\n\n", "\n \n", " ", "\t", "\x1b[31m", "x\u0007y",
		strings.Repeat("w", 300), strings.Repeat("ü", 1500), "https://example.com/" + strings.Repeat("p/", 90), "🔧#7 fake", "\u200b", "\u202e"}
	for round := range 400 {
		var b strings.Builder
		for range rng.Intn(60) {
			b.WriteString(words[rng.Intn(len(words))])
			if rng.Intn(3) > 0 {
				b.WriteString(" ")
			}
		}
		text := b.String()
		p, r := newTestPrinter(nil)
		clock := time.Unix(1000, 0)
		p.now = func() time.Time { return clock }
		show, end := p.Call(7, "")
		for rest := text; rest != ""; {
			n := runeStart(rest, 1+rng.Intn(40))
			if n == 0 {
				_, n = utf8.DecodeRuneInString(rest)
			}
			show(provider.Activity{Kind: thinks, Text: rest[:n]})
			rest = rest[n:]
			if rng.Intn(4) == 0 {
				clock = clock.Add(time.Duration(rng.Intn(1500)) * time.Millisecond)
				p.tick()
			}
		}
		if rng.Intn(2) == 0 {
			show(provider.Activity{Kind: thinks, End: true})
		}
		end()
		lines := r.got()
		if got, want := joined(t, lines), normal(text); got != want {
			t.Fatalf("round %d: %q\nshown as %q\nwant     %q", round, text, got, want)
		}
		for _, l := range lines {
			if len(l.Text) > wordBytes+len(brokenWord) || strings.ContainsAny(l.Text, "\n\x1b\u0007\u202e") {
				t.Fatalf("round %d: a line holds %q", round, l.Text)
			}
			if got, ok := Parse(l.String()); !ok || got != l {
				t.Fatalf("round %d: %+v reads back as %+v", round, l, got)
			}
		}
	}
}

// TestAgentsAtOnceAreKeptApart: two sub-agents and the agent itself write in
// turns, as they do.
// TestACharacterCutInHalfIsShownWhole: a provider that passes on a CLI's output
// as it reads it cuts it wherever a read ends. No character is lost to that,
// and one that never gets its other half is dropped rather than shown broken.
func TestACharacterCutInHalfIsShownWhole(t *testing.T) {
	const said = "Größe 💭 naïve"
	for size := 1; size <= 5; size++ {
		p, r := newTestPrinter(nil)
		show, end := p.Call(1, "")
		for i := 0; i < len(said); i += size {
			show(provider.Activity{Kind: says, Text: said[i:min(i+size, len(said))]})
		}
		end()
		if got := joined(t, r.got()); got != said {
			t.Errorf("%d bytes at a time: %q", size, got)
		}
	}

	p, r := newTestPrinter(nil)
	show, end := p.Call(1, "")
	show(provider.Activity{Kind: says, Text: "cut off \xf0\x9f"})
	end()
	if got := joined(t, r.got()); got != "cut off" {
		t.Errorf("a character that never ended: %q", got)
	}
}

func TestAgentsAtOnceAreKeptApart(t *testing.T) {
	p, r := newTestPrinter(nil)
	show, end := p.Call(5, "")
	want := map[string]string{"": "", "find callers": "", "read the docs": ""}
	for i := range 60 {
		for who := range want {
			w := fmt.Sprintf("%s%d ", strings.ToUpper(who[:min(1, len(who))]), i)
			want[who] += w
			show(provider.Activity{Kind: thinks, Agent: who, Text: w})
		}
		if i%7 == 0 {
			p.tick()
		}
	}
	end()
	got := map[string][]Line{}
	for _, l := range r.got() {
		got[l.Agent] = append(got[l.Agent], l)
	}
	for who, text := range want {
		if s := joined(t, got[who]); s != strings.TrimSpace(text) {
			t.Errorf("%q is shown as thinking %q, want %q", who, s, text)
		}
	}
}

// TestWhatWasSaidComesBeforeTheToolCall, and a call's last words before what
// its caller prints next.
func TestOrder(t *testing.T) {
	p, r := newTestPrinter(nil)
	show, end := p.Call(5, "")
	show(provider.Activity{Kind: says, Text: "I will run the tests"})
	show(provider.Activity{Kind: provider.ActivityTool, Tool: "Bash", Text: "go test\n./..."})
	show(provider.Activity{Kind: thinks, Text: "They pass"})
	end()
	var got []string
	for _, l := range r.got() {
		got = append(got, l.String())
	}
	if s := strings.Join(got, ""); s != "  💬#5 I will run the tests\n  🔧#5 Bash go test ./...\n  💭#5 They pass\n" {
		t.Errorf("written as\n%s", s)
	}
}

// TestTurnedOffStopsAtOnce: what was not written yet is not written, and what
// comes after it is turned on again starts afresh.
func TestTurnedOffStopsAtOnce(t *testing.T) {
	on := true
	p, r := newTestPrinter(func(o *Options) { o.On = func() bool { return on } })
	show, end := p.Call(5, "")
	show(provider.Activity{Kind: thinks, Text: "a first line\nand a second that"})
	on = false
	p.tick()
	show(provider.Activity{Kind: thinks, Text: " goes on\n"})
	show(provider.Activity{Kind: provider.ActivityTool, Tool: "Bash", Text: "env"})
	if got := r.got(); len(got) != 0 {
		t.Fatalf("written after it was turned off: %+v", got)
	}
	on = true
	show(provider.Activity{Kind: thinks, Text: "back again"})
	end()
	if got := r.got(); len(got) != 1 || got[0].Text != "back again" {
		t.Errorf("after it was turned on again: %+v", got)
	}
}

func TestNamesFitTheHeader(t *testing.T) {
	p, r := newTestPrinter(nil)
	show, end := p.Call(5, "reviewer")
	show(provider.Activity{Kind: thinks, Text: "mine", End: true})
	show(provider.Activity{Kind: thinks, Agent: "a› #9\n‹b", Text: "theirs", End: true})
	show(provider.Activity{Kind: provider.ActivityTool, Agent: strings.Repeat("long ", 40), Tool: "odd tool", Text: "x"})
	show(provider.Activity{Kind: "a later kind", Text: "unknown"})
	end()
	got := r.got()
	if len(got) != 3 || got[0].Agent != "reviewer" || got[1].Agent != "reviewer: a #9 b" || got[2].Tool != "odd_tool" {
		t.Fatalf("written as %+v", got)
	}
	if n := utf8.RuneCountInString(got[2].Agent); n > maxNameRunes+len("reviewer: ")+1 {
		t.Errorf("a name of %d characters: %q", n, got[2].Agent)
	}
	for _, l := range got {
		if back, ok := Parse(l.String()); !ok || back != l {
			t.Errorf("%q does not read back", l.String())
		}
	}
}

func TestEveryLineIsScrubbedWhole(t *testing.T) {
	p, r := newTestPrinter(func(o *Options) {
		o.Scrub = func(s string) string { return strings.ReplaceAll(s, "hunter2-hunter2", "[redacted]") }
	})
	show, end := p.Call(5, "")
	show(provider.Activity{Kind: thinks, Text: "The password in .env is hunter2-"})
	p.tick()
	show(provider.Activity{Kind: thinks, Text: "hunter2 then", End: true})
	show(provider.Activity{Kind: provider.ActivityTool, Agent: "use hunter2-hunter2", Tool: "Bash", Text: "login -p hunter2-hunter2"})
	end()
	for _, l := range r.got() {
		if strings.Contains(l.String(), "hunter2") {
			t.Errorf("written with the password: %q", l.String())
		}
	}
	if got := joined(t, r.got()[:len(r.got())-1]); got != "The password in .env is [redacted] then" {
		t.Errorf("shown as %q", got)
	}
}

// TestTheTimerWritesAndRests: with nobody calling tick, a text reaches the
// reader before it is over, in far fewer writes than pieces, from many calls
// at once — and once all have ended nothing is left running.
func TestTheTimerWritesAndRests(t *testing.T) {
	p, r := newTestPrinter(func(o *Options) { o.Every = 5 * time.Millisecond })
	var wg sync.WaitGroup
	for task := 1; task <= 4; task++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			show, end := p.Call(task, "")
			defer end()
			for i := range 200 {
				show(provider.Activity{Kind: thinks, Text: fmt.Sprintf("word%d ", i)})
				if i == 100 {
					deadline := time.Now().Add(10 * time.Second)
					for {
						for _, l := range r.got() {
							if l.Task == task {
								deadline = time.Time{}
							}
						}
						if deadline.IsZero() {
							break
						}
						if time.Now().After(deadline) {
							t.Errorf("task %d: nothing was shown while it was thinking", task)
							break
						}
						time.Sleep(time.Millisecond)
					}
				}
			}
		}()
	}
	wg.Wait()
	byTask := map[int][]Line{}
	for _, l := range r.got() {
		byTask[l.Task] = append(byTask[l.Task], l)
	}
	for task := 1; task <= 4; task++ {
		if got := joined(t, byTask[task]); !strings.HasPrefix(got, "word0 word1 ") || !strings.HasSuffix(got, " word199") {
			t.Errorf("task %d is shown as %.40q…", task, got)
		}
	}
	if r.calls > 200 {
		t.Errorf("800 pieces took %d writes", r.calls)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		idle := p.timer == nil && len(p.order) == 0 && len(p.texts) == 0
		p.mu.Unlock()
		if idle {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the printer is still at work after every call ended")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestFilterKeepsEverythingElse, byte for byte, wherever the chunks are cut.
func TestFilterKeepsEverythingElse(t *testing.T) {
	const kept = "━━━ Task 1/4: Parse ━━━\n  indented output\n  \n\n  ⏸ not one of them\n   💭#1 nor this\n✗ Task 3 failed\nlast words"
	mixed := "  💭#1 thinking\n━━━ Task 1/4: Parse ━━━\n  🔧#1 Bash ls\n  indented output\n  \n\n  💬 said\n  💭\n  ⏸ not one of them\n   💭#1 nor this\n" +
		"  ✗#1 Bash Exit code 1\n✗ Task 3 failed\n  ⏳#1 waiting\nlast words"
	rng := rand.New(rand.NewSource(3))
	for range 300 {
		var out bytes.Buffer
		f := NewFilter(&out)
		for rest := mixed; rest != ""; {
			n := min(len(rest), 1+rng.Intn(12))
			if m, err := f.Write([]byte(rest[:n])); m != n || err != nil {
				t.Fatalf("Write = %d, %v", m, err)
			}
			rest = rest[n:]
		}
		f.Flush()
		if out.String() != kept {
			t.Fatalf("passed on\n%q\nwant\n%q", out.String(), kept)
		}
	}
	var out bytes.Buffer
	f := NewFilter(&out)
	_, _ = f.Write([]byte("  "))
	f.Flush()
	if out.String() != "  " {
		t.Errorf("a last line cut short was passed on as %q", out.String())
	}
}
