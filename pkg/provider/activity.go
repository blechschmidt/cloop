package provider

import "strings"

// activity.go: what a provider reports of a call while it runs, for people
// watching it (Options.OnActivity, Task 20559).

// ActivityKind says what an Activity reports.
type ActivityKind string

const (
	// ActivityThinking is a piece of the model's thinking. What a Claude model
	// returns is a summary it writes of its reasoning; the raw reasoning is
	// never returned by the API.
	ActivityThinking ActivityKind = "thinking"
	// ActivityText is a piece of what the model says: a word between two tool
	// calls, or its answer.
	ActivityText ActivityKind = "text"
	// ActivityTool is a tool being called: Tool names it, Text says on one
	// line what it was called with.
	ActivityTool ActivityKind = "tool"
	// ActivityToolError is a tool that failed: Tool names it, Text is the
	// first line of what it answered.
	ActivityToolError ActivityKind = "tool_error"
	// ActivityNotice is the harness speaking for itself: an API call it is
	// repeating, a conversation it compacted.
	ActivityNotice ActivityKind = "notice"
)

// Streams reports whether activities of this kind are pieces of a longer text,
// each continuing the one before it, rather than a line of their own.
func (k ActivityKind) Streams() bool {
	return k == ActivityThinking || k == ActivityText
}

// Activity is one thing an agent did, reported while it did it.
type Activity struct {
	Kind ActivityKind
	// Agent names the sub-agent it came from, in the words of the agent that
	// started it. Empty for the agent itself.
	Agent string
	// Tool is the tool's name, for ActivityTool and ActivityToolError.
	Tool string
	// Text is the next piece of a text that streams, and one line otherwise:
	// long, if need be. It is cut to what fits a screen by who shows it, once
	// no credential is in it that a cut could leave the half of.
	Text string
	// End marks the last piece of one stretch of a text that streams. Its Text
	// may be empty.
	End bool
}

// StreamText returns what a provider hands the pieces of an answer it streams:
// each goes to OnToken and, as something the model says, to OnActivity,
// whichever are set.
func (o Options) StreamText() func(string) {
	return func(piece string) {
		if o.OnToken != nil {
			o.OnToken(piece)
		}
		if o.OnActivity != nil && piece != "" {
			o.OnActivity(Activity{Kind: ActivityText, Text: piece})
		}
	}
}

// OneLine folds every run of white space in s to a space and cuts the result to
// max runes, marking the cut: how a provider writes a tool call or an error,
// which may be megabytes over many lines, as the one line of an Activity.
func OneLine(s string, max int) string {
	cut := false
	// Enough bytes for max runes whatever they are, so that a megabyte of tool
	// output is not folded to show its beginning.
	if limit := 8 * max; len(s) > limit {
		s, cut = strings.ToValidUTF8(s[:limit], ""), true
	}
	s = strings.Join(strings.Fields(s), " ")
	n := 0
	for i := range s {
		if n == max {
			return strings.TrimRight(s[:i], " ") + "…"
		}
		n++
	}
	if cut {
		s += "…"
	}
	return s
}
