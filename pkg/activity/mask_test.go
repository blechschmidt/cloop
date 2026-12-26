package activity

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
)

// arrivals are the ways a text comes in: how much at a time, and how long after
// each piece the timer fires. The slowest shows every word by itself.
var arrivals = []struct {
	name  string
	bytes int
	wait  time.Duration
}{
	{"at once", 1 << 20, 0},
	{"in pieces", 5, 0},
	{"slowly", 5, 2 * stale},
	{"a line at a time", 80, 2 * stale},
}

// shownAs is the text a reader puts together of what is shown of one that
// arrives like that.
func shownAs(t *testing.T, text string, bytes int, wait time.Duration) string {
	t.Helper()
	p, r := newTestPrinter(nil)
	clock := time.Unix(1000, 0)
	p.now = func() time.Time { return clock }
	show, end := p.Call(1, "")
	for i := 0; i < len(text); i += bytes {
		show(provider.Activity{Kind: thinks, Text: text[i:min(i+bytes, len(text))]})
		clock = clock.Add(wait)
		p.tick()
	}
	end()
	return joined(t, r.got())
}

// TestNoCredentialIsShown: none of the shapes pkg/redact knows, wherever a text
// is cut while it arrives. Most are recognised by what stands in front of the
// value, which is a piece earlier. What is shown is what scrubbing the whole
// text would have left, except that the first line of a private key is gone
// before anything says a key follows.
func TestNoCredentialIsShown(t *testing.T) {
	for _, c := range redacttest.Positives() {
		for _, how := range arrivals {
			for _, before := range []string{"", strings.Repeat("I read the file before I change it. ", 4)} {
				got := shownAs(t, before+c.Text, how.bytes, how.wait)
				unbroken := strings.ReplaceAll(got, "\n", "")
				for _, secret := range c.Secrets {
					if strings.Contains(got, secret) || strings.Contains(unbroken, strings.ReplaceAll(secret, "\n", "")) {
						t.Errorf("%s, %s: the secret is shown", c.Name, how.name)
					}
				}
				for _, keep := range c.Keep {
					if !strings.Contains(got, normal(keep)) {
						t.Errorf("%s, %s: %q is gone as well:\n%s", c.Name, how.name, keep, got)
					}
				}
				if want := normal(redact.Scrub(before + c.Text)); got != want && c.Detector != "pem-private-key" {
					t.Errorf("%s, %s: shown as\n%q\nwant\n%q", c.Name, how.name, got, want)
				}
			}
		}
	}
}

// pemKey is a private key of n lines, made up here so that the repository holds
// none.
func pemKey(n int) (header, body string) {
	const base64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	rng := rand.New(rand.NewSource(20559))
	var b strings.Builder
	for range n {
		for range 64 {
			b.WriteByte(base64[rng.Intn(len(base64))])
		}
		b.WriteString("\n")
	}
	return "-----BEGIN RSA PRIVATE " + "KEY-----\n", b.String()
}

// TestAPrivateKeyIsOneMark: whichever of its lines have been shown already, and
// what follows it is shown again. The longest key there is ends far beyond what
// is otherwise kept of a text.
func TestAPrivateKeyIsOneMark(t *testing.T) {
	const footer = "-----END RSA PRIVATE " + "KEY-----"
	token := "sk-" + "proj-" + strings.Repeat("Ab3dEf6h", 4)
	before := "The token is " + token + "\nThe deploy key:\n"
	for _, lines := range []int{3, 70, 200} {
		header, body := pemKey(lines)
		for _, how := range arrivals {
			if lines == 200 && how.bytes < 80 {
				continue // thousands of looks at 13 KB, which the race detector makes long
			}
			for _, tc := range []struct{ name, text, end string }{
				{"whole", before + header + body + footer + "\nIt has to go.", "\nIt has to go."},
				{"cut off", before + header + body + "\nand the rest is missing.", "\n\nand the rest is missing."},
				{"in one line", before + strings.ReplaceAll(header+strings.TrimSpace(body), "\n", `\n`) + "\nIt has to go.", "\nIt has to go."},
				{"glued to a token", before + header + body + footer + token + " (both)", "[redacted] (both)"},
			} {
				got := shownAs(t, tc.text, how.bytes, how.wait)
				for _, l := range append(strings.Fields(body), token) {
					if strings.Contains(got, l) {
						t.Fatalf("%d lines %s, %s: %q is shown", lines, tc.name, how.name, l)
					}
				}
				if !strings.HasPrefix(got, "The token is [redacted]\nThe deploy key:\n") || !strings.HasSuffix(got, tc.end) {
					t.Errorf("%d lines %s, %s: shown as %q", lines, tc.name, how.name, got)
				}
				// One for the token above it, one for the key, one more for its last
				// line when that comes in two pieces, and one for the token below.
				if n := strings.Count(got, redact.Marker); n < 2 || n > 4 || strings.Count(got, "\n") > 6 {
					t.Errorf("%d lines %s, %s: %d marks in %q", lines, tc.name, how.name, n, got)
				}
			}
		}
	}
}

// TestALongTokenIsNotShownByHalves: an identity provider's is longer than
// anything else without a space in it, and arrives over seconds. A part of it is
// not recognised, so none is shown before the whole of it is there.
func TestALongTokenIsNotShownByHalves(t *testing.T) {
	_, body := pemKey(60)
	part := strings.NewReplacer("\n", "", "+", "-", "/", "_").Replace(body)
	token := "eyJhbGciOiJSUzI1NiJ9." + "eyJ" + part[:2800] + "." + part[2800:3140]
	for _, how := range arrivals {
		if got := shownAs(t, "I sent "+token+" and it was refused.", how.bytes, how.wait); got != "I sent [redacted] and it was refused." {
			t.Errorf("%s: shown as %.200q", how.name, got)
		}
	}
}

// TestALineIsJudgedWithItsOwnText: agents write in turns, and what says that a
// value is a credential is in what the same agent wrote before.
func TestALineIsJudgedWithItsOwnText(t *testing.T) {
	const value = "supersecretpassword"
	p, r := newTestPrinter(nil)
	clock := time.Unix(1000, 0)
	p.now = func() time.Time { return clock }
	show, end := p.Call(3, "")
	for _, piece := range []provider.Activity{
		{Kind: thinks, Text: "It sends Authorization: Bearer "},
		{Kind: thinks, Agent: "docs", Text: "The word is "},
		{Kind: thinks, Text: value + " with "},
		{Kind: thinks, Agent: "docs", Text: value + " in the example "},
		{Kind: says, Text: value + " is what I "},
	} {
		show(piece)
		clock = clock.Add(2 * stale)
		p.tick()
	}
	end()
	texts := map[string][]Line{}
	for _, l := range r.got() {
		key := string(l.Kind) + l.Agent
		texts[key] = append(texts[key], l)
	}
	for key, want := range map[string]string{
		string(thinks):          "It sends Authorization: Bearer [redacted] with",
		string(thinks) + "docs": "The word is supersecretpassword in the example",
		string(says):            "supersecretpassword is what I",
	} {
		if got := strings.TrimSpace(joinedOpen(texts[key])); got != want {
			t.Errorf("%s: %q, want %q", key, got, want)
		}
	}
}

// joinedOpen is joined for a text that ended after a space.
func joinedOpen(lines []Line) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.Said())
	}
	return b.String()
}

// TestACutLeavesNoHalfOfACredential: what has a line to itself is cut to fit
// it, and so are names. Of a credential that begins before the cut and ends
// behind it nothing is shown.
func TestACutLeavesNoHalfOfACredential(t *testing.T) {
	token := "gh" + "p_" + strings.Repeat("aB3", 12)
	for pad := range 60 {
		p, r := newTestPrinter(nil)
		show, end := p.Call(3, "")
		long := strings.Repeat("x", oneLineRunes-pad-4) + " -t " + token + " https://example.com"
		show(provider.Activity{Kind: provider.ActivityTool, Tool: "Bash", Text: long})
		show(provider.Activity{Kind: provider.ActivityToolError, Tool: "Bash", Text: long})
		show(provider.Activity{Kind: thinks, Agent: strings.Repeat("y", max(1, maxNameRunes-pad-1)) + " " + token, Text: "hm", End: true})
		end()
		for _, l := range r.got() {
			if strings.Contains(l.String(), token[:8]) {
				t.Fatalf("%d before the cut: %q", pad, l.String())
			}
		}
	}
}

// TestContext: a line or so of a text is kept to judge the next by, and more
// only while a private key is open.
func TestContext(t *testing.T) {
	header, body := pemKey(100)
	prose := strings.Repeat("words and words. ", 1000)
	for _, tc := range []struct {
		name, shown string
		want        int
	}{
		{"a short text", "just this\n", 10},
		{"a long one", prose, contextBytes},
		{"an open key", prose + header + body, len(header + body)},
		{"one that is about to end", prose + header + body + "-----END RSA PRIVATE ", len(header + body + "-----END RSA PRIVATE ")},
		{"one that ended", prose + header + body + "-----END RSA PRIVATE " + "KEY-----\n", contextBytes},
		{"what is no key any more", header + strings.Repeat(body, 5), contextBytes},
	} {
		got := context(tc.shown)
		if len(got) != tc.want || !strings.HasSuffix(tc.shown, got) {
			t.Errorf("%s: %d bytes are kept, want the last %d", tc.name, len(got), tc.want)
		}
	}
	if got := context(strings.Repeat("ü", contextBytes) + "x"); !utf8.ValidString(got) || len(got) < contextBytes {
		t.Errorf("a character was cut in half: %d bytes", len(got))
	}
	if got := credentials("no credential"); got != nil {
		t.Errorf("found %v", got)
	}
	if got := credentials("Authorization: Bearer gh" + "p_" + strings.Repeat("aB3", 12)); !slices.Equal(got, []span{{22, 62}}) {
		t.Errorf("a token in a header is at %v, once", got)
	}
}
