package ui

// What agents write, drawn as the Markdown it is (Task 20560):
// assets/js/deferred/markdown.js, run in node on the least DOM it needs by
// testdata/markdown_scenarios.js. The dashboard around it is
// markdown_browser_test.go's.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// runMarkdown runs markdown_scenarios.js in mode and decodes its answer.
func runMarkdown(t *testing.T, stdin, out any, mode ...string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot run markdown.js")
	}
	args := append([]string{mustAbs(t, "testdata/markdown_scenarios.js"), mustAbs(t, "assets/js/deferred/markdown.js")}, mode...)
	cmd := exec.Command(node, args...)
	if stdin != nil {
		in, err := json.Marshal(stdin)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdin = bytes.NewReader(in)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("markdown_scenarios.js %s: %v\n%s", mode[0], err, stderr.Bytes())
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("markdown_scenarios.js %s printed no JSON: %v\n%.2000s", mode[0], err, raw)
	}
}

type markdownCase struct {
	Name string         `json:"-"`
	HTML string         `json:"-"`
	Text string         `json:"md"`
	Opts map[string]any `json:"opts"`
}

type markdownDrawn struct {
	HTML   string `json:"html"`
	Broken string `json:"broken"`
	Line   string `json:"line"`
}

// markdownCases reads testdata/markdown_cases.txt, which says how it is written.
func markdownCases(t *testing.T) []markdownCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/markdown_cases.txt")
	if err != nil {
		t.Fatal(err)
	}
	var cases []markdownCase
	for _, part := range strings.Split("\n"+string(raw), "\n@@ ")[1:] {
		head, body, _ := strings.Cut(part, "\n")
		if html, ok := strings.CutPrefix(part, "=\n"); ok {
			if len(cases) == 0 || cases[len(cases)-1].HTML != "" {
				t.Fatalf("markdown_cases.txt: elements without a text: %.80q", part)
			}
			cases[len(cases)-1].HTML = strings.TrimSpace(html)
			continue
		}
		name, opt, _ := strings.Cut(head, " | ")
		c := markdownCase{Name: name, Text: body}
		switch opt {
		case "":
		case "cut":
			c.Opts = map[string]any{"cut": true}
		case "nolinks":
			c.Opts = map[string]any{"links": false}
		default:
			t.Fatalf("markdown_cases.txt: %q asks for %q", name, opt)
		}
		cases = append(cases, c)
	}
	if len(cases) < 50 {
		t.Fatalf("markdown_cases.txt has %d cases; it is not being read", len(cases))
	}
	return cases
}

// TestMarkdown_DrawsWhatAgentsWrite is the table of testdata/markdown_cases.txt.
func TestMarkdown_DrawsWhatAgentsWrite(t *testing.T) {
	cases := markdownCases(t)
	var got []markdownDrawn
	runMarkdown(t, cases, &got, "cases")
	if len(got) != len(cases) {
		t.Fatalf("%d cases, %d answers", len(cases), len(got))
	}
	between := regexp.MustCompile(`>\s*\n\s*<`)
	for i, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			if want := between.ReplaceAllString(c.HTML, "><"); got[i].HTML != want {
				t.Errorf("text:\n%s\ndrawn:\n%s\nwant:\n%s", c.Text, got[i].HTML, want)
			}
			if got[i].Broken != "" {
				t.Errorf("text:\n%s\nis drawn with %s", c.Text, got[i].Broken)
			}
		})
	}
}

// TestMarkdown_InALine is what a running task's row says of its agent: a
// sentence, without the marks.
func TestMarkdown_InALine(t *testing.T) {
	want := map[string]string{
		"**Turning it on:** press the *badge* or run `cloop run`": "Turning it on: press the badge or run cloop run",
		"- one of [several](https://e.x/) <b>":                    "one of several <b>",
		"## Reading `config.go` and th":                           "Reading config.go and th",
		"an **unfinished thought":                                 "an unfinished thought",
		"2 * 3 * 4 = 24, my_var_name":                             "2 * 3 * 4 = 24, my_var_name",
	}
	var cases []markdownCase
	for text := range want {
		cases = append(cases, markdownCase{Text: text})
	}
	var got []markdownDrawn
	runMarkdown(t, cases, &got, "cases")
	for i, c := range cases {
		if got[i].Line != want[c.Text] {
			t.Errorf("%q in a line is %q, want %q", c.Text, got[i].Line, want[c.Text])
		}
	}
}

// TestMarkdown_HostileText holds the drawing to what it promises of a text
// nobody vouched for: elements and attributes of a fixed set, links to http,
// https and mail only, bounded depth, and time in proportion to the text.
// markdown_scenarios.js has the texts and the rules.
func TestMarkdown_HostileText(t *testing.T) {
	var got struct {
		Tried   int      `json:"tried"`
		Attacks []string `json:"attacks"`
		Timed   int      `json:"timed"`
		Slow    []struct {
			Name   string `json:"name"`
			Broken string `json:"broken"`
		} `json:"slow"`
		Random struct {
			Drawn  int      `json:"drawn"`
			Broken []string `json:"broken"`
			Lost   []string `json:"lost"`
		} `json:"random"`
	}
	runMarkdown(t, nil, &got, "hostile")
	if got.Tried < 40 || got.Timed < 40 || len(got.Slow) != got.Timed || got.Random.Drawn < 10000 {
		t.Fatalf("tried %d attacks, timed %d texts, drew %d random ones: this gate has gone vacuous",
			got.Tried, got.Timed, got.Random.Drawn)
	}
	for _, a := range got.Attacks {
		t.Errorf("drawn: %s", a)
	}
	// Each is 256 KB, the most of an output the hub sends.
	for _, s := range got.Slow {
		if s.Broken != "" {
			t.Errorf("%s: %s", s.Name, s.Broken)
		}
	}
	for _, b := range got.Random.Broken {
		t.Errorf("drawn: %s", b)
	}
	for _, l := range got.Random.Lost {
		t.Errorf("the page lost %s", l)
	}
}

// TestMarkdown_MakesNoMarkup reads the source for the ways text becomes markup,
// or something is loaded. The scenarios' DOM throws on the first of them; this
// covers the code no scenario runs.
func TestMarkdown_MakesNoMarkup(t *testing.T) {
	d, ok := loadAssets().deferred["markdown.js"]
	if !ok {
		t.Fatal("markdown.js is no deferred script")
	}
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacent", "createContextualFragment", "DOMParser", "document.write",
		"srcdoc", ".src", "setAttributeNS", "eval(", "Function(", "fetch(", "Image(", "mk('img", "mk('script", "mk('iframe"} {
		if strings.Contains(d.served, bad) {
			t.Errorf("markdown.js uses %q: what an agent wrote must stay text, and load nothing", bad)
		}
	}
	// The one attribute it takes from the text is a link's address, and only
	// through address(), which refuses every scheme but three.
	if n := strings.Count(d.served, ".href = "); n != 1 {
		t.Errorf("markdown.js sets an address in %d places, want one", n)
	}
}

// specDiffers is where the drawing departs from the specification on purpose,
// by the number of the example in CommonMark 0.31.2.
var specDiffers = []struct{ why, examples string }{
	{"HTML is text",
		"21 31 148-191 308-309 344 475-477 491 494 524 536 613-617 623 625-631 642-643"},
	{"an address that is just there is a link, as it is on GitHub",
		"14 41 197 201 209 211-213 342 488 490 493 497 508 513 518-519 525 546-548 551-552 568 590 602 608 611"},
	{"a definition is one line, of an address that can be linked to, and stays on the page when nothing refers to it",
		"193 195-196 198 200 202 204 207-208 210 215-217 317 537 541 544-545 563 565 567 571 592"},
	{"a link goes to http, https or mail, and any other target is shown as text",
		"484-487 495 501 504 596 598-599 601 604-605"},
	{"an image is a link to it",
		"517 520 531 573-577 581 585 589"},
	{"the browser writes some characters of an address differently, and names of characters nobody writes are text",
		"20 25 32-33 502-503 526 538 540 603"},
}

// TestMarkdown_AgreesWithTheSpecification draws the 652 examples of the
// CommonMark specification. They are not in this repository, which is under
// another license: CLOOP_COMMONMARK_SPEC names a file of them, which goldmark's
// module carries as _test/spec.json, and the test is skipped without it. Run it
// after a change to how markdown.js reads a text; testdata/markdown_cases.txt
// runs everywhere.
func TestMarkdown_AgreesWithTheSpecification(t *testing.T) {
	spec := os.Getenv("CLOOP_COMMONMARK_SPEC")
	if spec == "" {
		t.Skip("set CLOOP_COMMONMARK_SPEC to a spec.json of CommonMark 0.31.2 to run this check")
	}
	var got struct {
		Examples int   `json:"examples"`
		Differ   []int `json:"differ"`
	}
	runMarkdown(t, nil, &got, "spec", spec)
	if got.Examples != 652 {
		t.Skipf("%s has %d examples: not those of CommonMark 0.31.2", spec, got.Examples)
	}
	known := map[int]string{}
	for _, d := range specDiffers {
		for _, r := range strings.Fields(d.examples) {
			from, to, isRange := strings.Cut(r, "-")
			a, err := strconv.Atoi(from)
			b := a
			if err == nil && isRange {
				b, err = strconv.Atoi(to)
			}
			if err != nil {
				t.Fatalf("specDiffers: %q: %v", r, err)
			}
			for ; a <= b; a++ {
				if known[a] != "" {
					t.Errorf("specDiffers names example %d twice", a)
				}
				known[a] = d.why
			}
		}
	}
	for _, n := range got.Differ {
		if known[n] == "" {
			t.Errorf("example %d is drawn differently from the specification: https://spec.commonmark.org/0.31.2/#example-%d", n, n)
		}
	}
	var stale []string
	for n := range known {
		if !slices.Contains(got.Differ, n) {
			stale = append(stale, fmt.Sprint(n))
		}
	}
	if slices.Sort(stale); len(stale) > 0 {
		t.Errorf("specDiffers names examples that are drawn as the specification has them: %s", strings.Join(stale, " "))
	}
}
