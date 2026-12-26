package provider

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Options for a completion request.
type Options struct {
	Model        string
	MaxTokens    int
	Timeout      time.Duration
	SystemPrompt string
	WorkDir      string
	// OnToken, if set, is called for each token chunk as it streams in.
	// When set, the provider should use streaming mode.
	// The full output is still returned in Result.Output.
	OnToken func(token string)

	// OnActivity, if set, is called with what the model is doing while the
	// call runs: its thinking as it is written, what it says between tool
	// calls, the tools it calls, and the same of the sub-agents it starts
	// (Task 20559). A project that exposes thinking sets it; without it the
	// provider is asked for nothing it was not asked for before.
	//
	// It is for people watching, never for judging the call: Result is the
	// same with and without it. For one Complete the calls come one at a time
	// and in order, on a goroutine of the provider's, and must return quickly,
	// since the harness's output waits for them. claudecode streams the CLI's
	// events for it; anthropic and openrouter report the thinking their models
	// return and what they say; the others what the model says, as far as the
	// call streams (StreamText).
	OnActivity func(Activity)

	// OnBackgroundWait, if set, is called once when the provider starts
	// waiting for work an agent harness left running after it exited. The
	// activity passed in is provisional: Waited and Drained are not yet known.
	//
	// It exists so a caller can surface the wait as it happens. Without it a
	// task blocked for twenty minutes on a training run the agent forgot to
	// wait for is indistinguishable, from the outside, from a task that is
	// simply slow — which is the confusion this whole mechanism exists to end.
	OnBackgroundWait func(activity BackgroundActivity)

	// Inference parameters — nil means "use provider default".
	// Temperature controls randomness (0 = deterministic, higher = more creative).
	// TopP is nucleus sampling threshold (0–1).
	// FrequencyPenalty reduces repetition (OpenAI only, 0–2).
	Temperature      *float64
	TopP             *float64
	FrequencyPenalty *float64

	// ExtendedThinking enables reasoning/thinking mode.
	// For Anthropic: sends a "thinking" block, {type: "adaptive"} for the
	// models from the 4.6 generation on and budget_tokens=ThinkingBudget for
	// older ones.
	// For OpenAI o1/o3/o4-mini: sets reasoning_effort based on ThinkingBudget.
	ExtendedThinking bool

	// ThinkingBudget is the token budget for reasoning/thinking content.
	// Anthropic: budget_tokens for the thinking block (default 8000) on models
	// older than the 4.6 generation. Later models refuse a budget, so it is not
	// sent to them.
	// OpenAI: maps to reasoning_effort ("low"/<4000, "medium"/<12000, "high"/>=12000).
	ThinkingBudget int

	// Effort is the model reasoning-effort level for providers that support
	// it. Valid values: "low", "medium", "high", "xhigh", "max"; empty means
	// provider default. Honored by claudecode (the claude CLI's --effort
	// flag), copilot (--reasoning-effort) and openrouter (the request's
	// reasoning effort, which uses the same five levels); other providers
	// ignore it.
	Effort string

	// ResumeSession asks a provider that keeps a conversation to continue the
	// one a previous Result.SessionID named instead of starting a new one; the
	// prompt is then the next message in it. Providers that keep none ignore
	// it. Honoured by claudecode (the CLI's --resume), which is how a task
	// whose agent ended its turn mid-work is given the turn back with its
	// context intact (Task 20349).
	ResumeSession string

	// ReadOnly asks a provider that runs an agent harness to give it only
	// tools that read — no edit, no write, no shell. The review gate sets it
	// (Task 20357): a reviewer that could rewrite the work it is judging
	// would not be reviewing it. Honoured by claudecode (--tools); HTTP
	// providers run no tools and ignore it.
	ReadOnly bool

	// Env adds variables to the environment of an agent harness process, on
	// top of the one it inherits. The review gate uses it to hold the agent's
	// pushes (Task 20357). Honoured by claudecode; HTTP providers spawn no
	// process and ignore it.
	Env []string

	// MCPConfig names a file of MCP servers to give the agent harness on top
	// of its own — cloop's knowledge tools for a run of a project with
	// knowledge sources (Task 20472). Honoured by claudecode (--mcp-config),
	// never for a ReadOnly call, whose tools are an allow-list; others ignore
	// it.
	MCPConfig string
}

// EffortLevels are the valid reasoning-effort levels accepted by
// Options.Effort, ordered from least to most effort. They mirror the claude
// CLI's --effort flag values.
var EffortLevels = []string{"low", "medium", "high", "xhigh", "max"}

// ValidEffort reports whether v is a valid Options.Effort value. The empty
// string is valid and means "provider default".
func ValidEffort(v string) bool {
	if v == "" {
		return true
	}
	for _, l := range EffortLevels {
		if v == l {
			return true
		}
	}
	return false
}

// Result from a completion request.
type Result struct {
	Output       string
	Duration     time.Duration
	Provider     string
	Model        string
	InputTokens  int // tokens in the prompt/input
	OutputTokens int // tokens in the completion/output
	// ThinkingTokens is the number of tokens used for reasoning/thinking content
	// (Anthropic extended thinking, OpenAI reasoning tokens). Estimated from output.
	ThinkingTokens int

	// CostUSD is what the provider itself said the call cost, in US dollars,
	// for a provider that reports it: OpenRouter puts the charge in every
	// response's usage. CostReported tells a reported zero (a free model)
	// from no report at all. Without a report, callers price the tokens from
	// pkg/cost's table, which does not know most models a router serves.
	CostUSD      float64
	CostReported bool

	// Background reports work the harness left running after it exited, for
	// providers that spawn one. nil means none was detected — which is also
	// what the HTTP providers report, since they spawn no processes at all.
	//
	// A non-nil value with Drained false means the output above cannot be
	// trusted as a finished result: the harness described work it had only
	// started. Callers that gate other work on this one must treat that as
	// incomplete rather than as success.
	Background *BackgroundActivity

	// SessionID names the conversation this call ran in, for a provider that
	// can continue it through Options.ResumeSession. Empty when it cannot.
	SessionID string

	// Shown reports that people watching the call have read its Output already,
	// as it was written (Options.OnActivity). Set by whoever showed it, not by
	// the provider, so that a caller about to print Output need not repeat it.
	Shown bool
}

// AddCost adds a further call's reported cost to r's, for a caller that sums
// several calls into one result. The sum counts as reported once either call
// reported a cost.
func (r *Result) AddCost(other *Result) {
	if r == nil || other == nil || !other.CostReported {
		return
	}
	r.CostUSD += other.CostUSD
	r.CostReported = true
}

// BackgroundActivity describes processes an agent harness left running when it
// exited, and what cloop did about them.
//
// This exists because an agent that starts a long job in the background and
// then reports success is indistinguishable, from its output alone, from one
// that actually finished the job. The distinction matters whenever a later
// task consumes the result: a training run still writing its checkpoint looks
// exactly like a finished one to the task that reads the model file.
type BackgroundActivity struct {
	// Detected is how many processes were still running once the harness had
	// exited and a short grace window had passed.
	Detected int
	// Commands names what was running, for operator diagnosis. Bounded, and
	// truncated to the kernel's 15-character process names.
	Commands []string
	// Waited is how long cloop blocked waiting for the work to finish.
	Waited time.Duration
	// Drained is true when the background work finished on its own within the
	// budget. The task's output can then be trusted: the work it started is
	// genuinely complete.
	Drained bool
	// Terminated is how many processes were killed after outliving the
	// budget. Zero when Drained, or when the operator opted to keep orphans.
	Terminated int
}

// Incomplete reports whether background work outlived its budget, meaning the
// task that started it has not actually finished.
func (b *BackgroundActivity) Incomplete() bool {
	return b != nil && b.Detected > 0 && !b.Drained
}

// Summary renders the activity as one line for annotations, logs and the UI.
func (b *BackgroundActivity) Summary() string {
	if b == nil || b.Detected == 0 {
		return ""
	}
	what := "process"
	if b.Detected != 1 {
		what = "processes"
	}
	names := ""
	if len(b.Commands) > 0 {
		names = " (" + strings.Join(b.Commands, ", ") + ")"
	}
	waited := b.Waited.Round(time.Second)
	if b.Drained {
		return fmt.Sprintf("waited %s for %d background %s%s to finish", waited, b.Detected, what, names)
	}
	if b.Terminated > 0 {
		return fmt.Sprintf("%d background %s%s still running after %s; terminated %d",
			b.Detected, what, names, waited, b.Terminated)
	}
	return fmt.Sprintf("%d background %s%s still running after %s", b.Detected, what, names, waited)
}

// Provider is the interface all AI backends must implement.
type Provider interface {
	Complete(ctx context.Context, prompt string, opts Options) (*Result, error)
	Name() string
	DefaultModel() string
}
