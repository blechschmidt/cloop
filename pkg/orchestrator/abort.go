package orchestrator

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/pm"
)

// This file implements the "aborted" task outcome (Task 20211).
//
// The orchestrator used to infer success from the agent process exiting: the
// `default:` arm of the signal switch promoted any unsignalled output to
// TaskDone. That turned every provider refusal into a completed task. Fourteen
// tasks in this project's own ledger are recorded as done whose entire stored
// summary is a provider error — "You've hit your limit · resets 2:50pm (UTC)",
// "You've hit your org's monthly usage limit", or the harness declining to run
// --dangerously-skip-permissions as root. Four of them left the working tree
// broken, and auto-evolve went on to plan follow-up work on the belief that
// they had shipped.
//
// An abort is not a fourth task status. A failed task is a judgement about the
// work; an aborted one is the absence of any work to judge, so it resets to
// pending and is recorded as its own event. The distinction matters because
// failed tasks are terminal in the plan's accounting while aborted ones must
// stay visibly retryable.

// AbortClass names why a run produced no usable work.
type AbortClass string

const (
	// AbortUsageLimit is a subscription or rate window the caller has
	// exhausted. These carry a reset time and are retryable by waiting.
	AbortUsageLimit = AbortClass(pm.RefusalUsageLimit)
	// AbortModelLimit is a limit on the model the run uses rather than on the
	// plan: "You've reached your Fable limit. Switch to another model to
	// continue." (Task 20555). Unrecognised, it recorded seven tasks in a row
	// as done, six of them three seconds apart, and the plan as complete. The
	// model's own window reopens by itself — but up to a week later, and its
	// message does not say when — while any other model carries on at once.
	// So the run pauses at once rather than spending another attempt on it,
	// until the window's reset when the usage API knows it, and for a person
	// otherwise.
	AbortModelLimit = AbortClass(pm.RefusalModelLimit)
	// AbortQuotaExceeded is a hard billing or organisation quota. Waiting
	// out the current window does not help; a human has to raise the cap.
	AbortQuotaExceeded = AbortClass(pm.RefusalQuotaExceeded)
	// AbortAuth is a credential the provider rejected.
	AbortAuth = AbortClass(pm.RefusalAuth)
	// AbortHarnessRefusal is the agent harness declining to start at all.
	AbortHarnessRefusal = AbortClass(pm.RefusalHarness)
	// AbortEmptyOutput is a provider that returned successfully with nothing
	// in it.
	AbortEmptyOutput AbortClass = "empty_output"
	// AbortZeroArtifact is a run whose persisted artifact is zero bytes.
	AbortZeroArtifact AbortClass = "zero_artifact"
	// AbortNoEvidence is a run that left no diff and no artifact behind and
	// never signalled TASK_DONE — nothing to show it did anything.
	AbortNoEvidence AbortClass = "no_evidence"
	// AbortNetwork is a harness that could not reach its provider at all —
	// "API Error: Can't reach the API server — check your internet or DNS
	// (EAI_AGAIN)". Found in Task 20345: a sandbox whose DNS could not
	// resolve returned exactly that, and the error text, being non-empty,
	// counted as an artifact and promoted the task to done.
	//
	// Not retryable. By the time the harness prints this it has already
	// retried, and a sandbox that cannot reach the provider is almost always
	// a configuration fault — a firewall, a resolver, a proxy — that the next
	// attempt will meet again. Pausing names it; retrying every minute would
	// burn the plan against it.
	AbortNetwork = AbortClass(pm.RefusalNetwork)
	// AbortUnfinishedTurn is an agent that ended its turn while waiting on
	// work it had started — "the suite is still running; I'll commit when it
	// reports" — and did not finish when given the turn back (Task 20349). In
	// a non-interactive run nothing reports back: ending the turn ended the
	// task. Promoting that to done is how finished-looking tasks left their
	// work uncommitted in the tree for the next task to trip over.
	//
	// Retryable: the next attempt starts from the tree this one left, and the
	// run's consecutive-abort ceiling stops a task that never finishes.
	AbortUnfinishedTurn AbortClass = "unfinished_turn"
	// AbortUncommittedWork is a task whose agent said it was done — or
	// finished without a signal — while the changes it made were still
	// uncommitted, or committed but not on their branch's upstream, under a
	// project's "done means committed" setting (Task 20370), and that did not
	// finish them when given the turn back. It is the symptom-side companion
	// of AbortUnfinishedTurn: phrase matching cannot catch every wording of
	// "I'll commit once it reports", but the tree it leaves behind is the same
	// whatever the wording.
	//
	// Retryable: the work stays exactly where the agent left it — nothing is
	// reverted or stashed — and the next attempt starts from it, held to it.
	// The run's consecutive-abort ceiling stops a task that never finishes,
	// pausing the run with the matching pause reason.
	AbortUncommittedWork AbortClass = "uncommitted_work"
)

// Retryable reports whether waiting is likely to make the next attempt
// succeed. Quota, auth and harness refusals need an operator, so the run
// should stop rather than burn the remaining tasks against the same wall.
func (c AbortClass) Retryable() bool {
	switch c {
	case AbortQuotaExceeded, AbortAuth, AbortHarnessRefusal, AbortNetwork:
		return false
	default:
		return true
	}
}

// Abort describes one aborted run.
type Abort struct {
	Class AbortClass
	// Reason is operator-facing prose naming what the provider said.
	Reason string
	// Evidence is the matched excerpt of the agent's output, so the event
	// journal records what was actually seen rather than our paraphrase.
	Evidence string
	// RetryAfter is when the limit lifts, when the message says so. Zero
	// otherwise.
	RetryAfter time.Time
	// Model is the model a model limit names ("Fable"), which is how its
	// reset is looked up in the usage API.
	Model string
	// Details are extra fields for the abort's event-journal row: what an
	// uncommitted_work abort found outstanding, for one.
	Details map[string]any
}

func (a Abort) String() string {
	if a.RetryAfter.IsZero() {
		return fmt.Sprintf("%s: %s", a.Class, a.Reason)
	}
	return fmt.Sprintf("%s: %s (retry after %s)", a.Class, a.Reason,
		a.RetryAfter.UTC().Format(time.RFC1123))
}

// ClassifyAbort decides whether an agent's output is a provider or harness
// refusal rather than work. It never inspects a response that signalled
// TASK_DONE — callers must check the signal first, because a completed task is
// allowed to *discuss* rate limits (several in this very project do).
//
// The refusals themselves are pm.ClassifyRefusal's, which the hub reads too
// when it merges what a run on an executor reports (Task 20555). An empty
// response is the one abort decided here: live, it is a provider that answered
// with nothing.
func ClassifyAbort(output string) (Abort, bool) {
	return classifyAbortAt(output, time.Now())
}

func classifyAbortAt(output string, now time.Time) (Abort, bool) {
	if strings.TrimSpace(output) == "" {
		return Abort{
			Class:  AbortEmptyOutput,
			Reason: "provider returned empty output",
		}, true
	}
	r, ok := pm.ClassifyRefusal(output, now)
	if !ok {
		return Abort{}, false
	}
	return Abort{
		Class:      AbortClass(r.Class),
		Reason:     r.Reason,
		Evidence:   r.Evidence,
		RetryAfter: r.RetryAfter,
		Model:      r.Model,
	}, true
}

// CompletionEvidence is what a run left behind, and is the only thing that may
// promote an unsignalled task to done.
type CompletionEvidence struct {
	// Summary is the agent's response.
	Summary string
	// Diff reports whether the repository changed while the task ran.
	Diff bool
	// ArtifactBytes is the size of the persisted artifact. For a run whose
	// artifact has not been written yet this is the length of the output
	// that is about to become one.
	ArtifactBytes int64
}

// Positive implements the completion rule: a task without a TASK_DONE signal
// reaches done only on a non-empty summary plus a non-empty diff or artifact.
func (e CompletionEvidence) Positive() bool {
	if strings.TrimSpace(e.Summary) == "" {
		return false
	}
	return e.Diff || e.ArtifactBytes > 0
}

// artifactSize returns the size of an already-persisted artifact, or -1 when
// there is no artifact to measure. Paths are resolved relative to workDir the
// same way the rest of the orchestrator resolves them.
func artifactSize(workDir, artifactPath string) int64 {
	if artifactPath == "" {
		return -1
	}
	p := artifactPath
	if !filepath.IsAbs(p) {
		p = filepath.Join(workDir, p)
	}
	fi, err := os.Stat(p)
	if err != nil {
		return -1
	}
	return fi.Size()
}

// decideUnsignalled returns the abort for a run that produced no TASK_*
// signal, or ok=false when the run may be accepted as implicitly done.
//
// It is the single place that answers "may this become done?", shared by the
// sequential and parallel loops so the two cannot drift apart — they already
// had independently written `default:` arms, which is how the parallel path
// acquired the same fail-open bug as the sequential one.
//
// workDir and artifactPath let it see an artifact that a previous phase
// already persisted; output is what is about to be persisted if none was. A
// zero-byte artifact on disk outranks the output: it means the run was
// recorded, and recorded nothing.
func decideUnsignalled(workDir, artifactPath, output string, diff bool) (Abort, bool) {
	if ab, ok := ClassifyAbort(output); ok {
		return ab, true
	}
	// Before the evidence rule, because an unfinished turn usually *has*
	// evidence: the diff it has not committed yet, and a summary that says so.
	if ev, ok := unfinishedTurnEvidence(output); ok {
		return Abort{
			Class: AbortUnfinishedTurn,
			Reason: "the agent ended its turn waiting on work it had started, and did not finish " +
				"when given the turn back",
			Evidence: ev,
		}, true
	}

	size := artifactSize(workDir, artifactPath)
	if size == 0 {
		return Abort{
			Class:    AbortZeroArtifact,
			Reason:   "run produced a zero-byte artifact",
			Evidence: artifactPath,
		}, true
	}
	if size < 0 {
		// No artifact on disk yet: the output is what will become one.
		size = int64(len(strings.TrimSpace(output)))
	}

	ev := CompletionEvidence{Summary: output, Diff: diff, ArtifactBytes: size}
	if ev.Positive() {
		return Abort{}, false
	}
	return Abort{
		Class:  AbortNoEvidence,
		Reason: "no TASK_DONE signal and no diff or artifact to show for the run",
	}, true
}
