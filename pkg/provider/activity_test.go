package provider

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/redact"
)

// showingProvider reports activity while it runs, the way a harness does whose
// model reads a credential aloud.
type showingProvider struct{ shows []Activity }

func (p showingProvider) Name() string         { return "showing" }
func (p showingProvider) DefaultModel() string { return "m" }
func (p showingProvider) Complete(_ context.Context, _ string, opts Options) (*Result, error) {
	for _, a := range p.shows {
		opts.OnActivity(a)
	}
	return &Result{Output: "ok"}, nil
}

// TestLiveActivityIsScrubbedOfLentCredentials: what is shown while a call runs
// goes through the same set as what it returns (Task 20559). The pieces a
// thinking stream arrives in split a credential anywhere, and a sub-agent's
// arrive in between.
func TestLiveActivityIsScrubbedOfLentCredentials(t *testing.T) {
	const token = "lent-credential-0123456789abcdef"
	piece := func(kind ActivityKind, agent, text string) Activity {
		return Activity{Kind: kind, Agent: agent, Text: text}
	}
	inner := showingProvider{shows: []Activity{
		piece(ActivityThinking, "", "The token is lent-cred"),
		piece(ActivityThinking, "helper", "I see lent-credential-01"),
		piece(ActivityText, "", "unrelated "),
		piece(ActivityThinking, "", "ential-0123456789abcdef, so I can push"),
		piece(ActivityThinking, "helper", "23456789abcdef too"),
		{Kind: ActivityThinking, End: true},
		{Kind: ActivityThinking, Agent: "helper", End: true},
		{Kind: ActivityTool, Tool: "Bash", Agent: "use " + token, Text: "curl -H 'Authorization: Bearer " + token + "' https://example.com"},
		{Kind: ActivityToolError, Tool: "Bash", Text: "fatal: bad credential " + token},
		// The call ends before this stretch does: its tail could have begun
		// the credential, did not, and must still arrive.
		piece(ActivityText, "", "ends in lent-cred"),
	}}
	var got []Activity
	p := WithRedaction(inner, redact.New(token))
	if _, err := p.Complete(context.Background(), "go", Options{OnActivity: func(a Activity) { got = append(got, a) }}); err != nil {
		t.Fatal(err)
	}

	type stream struct {
		kind  ActivityKind
		agent string
	}
	joined := map[stream]string{}
	ended := map[stream]int{}
	for _, a := range got {
		if s := a.Agent + a.Tool + a.Text; strings.Contains(s, token) {
			t.Errorf("shown with the credential: %+v", a)
		}
		joined[stream{a.Kind, a.Agent}] += a.Text
		if a.End {
			ended[stream{a.Kind, a.Agent}]++
		}
	}
	for s, want := range map[stream]string{
		{ActivityThinking, ""}:           "The token is [redacted], so I can push",
		{ActivityThinking, "helper"}:     "I see [redacted] too",
		{ActivityText, ""}:               "unrelated ends in lent-cred",
		{ActivityTool, "use [redacted]"}: "curl -H 'Authorization: Bearer [redacted]' https://example.com",
		{ActivityToolError, ""}:          "fatal: bad credential [redacted]",
	} {
		if joined[s] != want {
			t.Errorf("%v = %q, want %q", s, joined[s], want)
		}
	}
	for _, s := range []stream{{ActivityThinking, ""}, {ActivityThinking, "helper"}, {ActivityText, ""}} {
		if ended[s] != 1 {
			t.Errorf("%v ended %d times, want once", s, ended[s])
		}
	}
}

// TestActivityIsHeldBackOnlyForACredential: a piece that cannot begin one is
// passed on as it comes, since "live" is the point.
func TestActivityIsHeldBackOnlyForACredential(t *testing.T) {
	var got []string
	p := WithRedaction(showingProvider{shows: []Activity{
		{Kind: ActivityThinking, Text: "one "}, {Kind: ActivityThinking, Text: "two "}, {Kind: ActivityThinking, Text: "three", End: true},
	}}, redact.New("lent-credential-0123456789abcdef"))
	_, _ = p.Complete(context.Background(), "go", Options{OnActivity: func(a Activity) { got = append(got, a.Text) }})
	if !slices.Equal(got, []string{"one ", "two ", "three"}) {
		t.Errorf("pieces arrived as %q", got)
	}
}

func TestOneLine(t *testing.T) {
	for _, tc := range []struct {
		in   string
		max  int
		want string
	}{
		{"  a\n\tb  c ", 10, "a b c"},
		{"abcdef", 6, "abcdef"},
		{"abcdefg", 6, "abcdef…"},
		{"abc def", 4, "abc…"},
		{"💭💭💭", 2, "💭💭…"},
		{strings.Repeat(" ", 100) + "late", 4, "…"},
		{strings.Repeat("é", 50_000), 3, "ééé…"},
		{"", 5, ""},
	} {
		if got := OneLine(tc.in, tc.max); got != tc.want {
			t.Errorf("OneLine(%.12q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}
}
