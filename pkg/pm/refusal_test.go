package pm

import (
	"strings"
	"testing"
	"time"
	// The zone cases in TestParseResetTime need zoneinfo; embedding it in the
	// test binary keeps them independent of the machine's /usr/share/zoneinfo.
	_ "time/tzdata"
)

// The ledger corpus: summaries tasks were recorded as done on, verbatim. If the
// classifier stops recognising one, the orchestrator goes back to recording
// that refusal as completed work — and the hub to accepting it from an
// executor. pkg/orchestrator's abort tests run the same corpus through
// ClassifyAbort.
const (
	limitResetAfternoon = "You've hit your limit · resets 2:50pm (UTC)"
	orgMonthlyQuota     = "You've hit your org's monthly usage limit"
	weeklyLimitEvening  = "You've hit your weekly limit · resets 10pm (UTC)"
	weeklyLimitDated    = "You've hit your weekly limit · resets Aug 28, 10pm (UTC)"
	// What Claude Code answered seven tasks in a row with once an account's
	// included Fable usage was spent and no usage credits covered more. Each
	// was recorded as done in about three seconds, and the plan as complete
	// (Task 20555).
	fableLimit = "You've reached your Fable limit. Switch to another model to continue."
)

// TestClassifyRefusal_ModelAndCreditWalls pins the family Claude Code ends with
// "switch to another model": the walls of a model the account cannot use right
// now. Every wording below is Claude Code's own (2.1.319), in the -p form cloop
// runs and the interactive one, with and without the usage-credits link.
func TestClassifyRefusal_ModelAndCreditWalls(t *testing.T) {
	now := time.Date(2026, time.December, 15, 11, 54, 0, 0, time.UTC)
	tests := []struct {
		name      string
		output    string
		wantClass RefusalClass
		wantModel string
	}{
		{"the Fable limit, as the run recorded it", fableLimit, RefusalModelLimit, "Fable"},
		{"with the usage-credits link", "You've reached your Fable limit. Switch to another model, or manage usage credits at https://claude.ai/settings/usage, to continue.", RefusalModelLimit, "Fable"},
		{"interactive, with /usage-credits", "You've reached your Fable limit. Run /usage-credits to continue or switch models with /model.", RefusalModelLimit, "Fable"},
		{"interactive, /model only", "You’ve reached your Fable limit. /model to switch models.", RefusalModelLimit, "Fable"},
		{"Fable's, with the remedy reworded", "You've reached your Fable limit.", RefusalModelLimit, "Fable"},
		{"the next model metered the same way", "You've reached your Mythos 2 limit. Switch to another model to continue.", RefusalModelLimit, "Mythos 2"},
		{"after a long run, as its last words", strings.Repeat("Refactoring the config parser.\n", 300) + fableLimit, RefusalModelLimit, "Fable"},

		{"a model that needs usage credits", "Claude Opus 5.5 requires usage credits. Switch to another model to continue.", RefusalQuotaExceeded, ""},
		{"a model that needs usage credits, interactive", "Claude Opus 5.5 requires usage credits. Run /usage-credits to continue or switch models with /model.", RefusalQuotaExceeded, ""},
		{"credits used up", "You're out of usage credits. Switch to another model to continue.", RefusalQuotaExceeded, ""},
		{"credits used up, interactive", "You're out of usage credits. /model to switch models.", RefusalQuotaExceeded, ""},
		{"monthly spend limit", "You've hit your monthly spend limit. Switch to another model to continue.", RefusalQuotaExceeded, ""},
		{"a channel's monthly spend limit", "You've hit your channel's monthly spend limit. Switch to another model to continue.", RefusalQuotaExceeded, ""},
		{"a team's shared budget", "You've hit your team's shared budget. Switch to another model, or manage usage credits at https://claude.ai/admin-settings/usage, to continue.", RefusalQuotaExceeded, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ClassifyRefusal(tt.output, now)
			if !ok {
				t.Fatalf("ClassifyRefusal(%q) found no refusal: a task would be recorded as done on it", clipEvidence(tt.output, 120))
			}
			if got.Class != tt.wantClass {
				t.Errorf("class = %q, want %q (reason: %s)", got.Class, tt.wantClass, got.Reason)
			}
			if got.Model != tt.wantModel {
				t.Errorf("model = %q, want %q", got.Model, tt.wantModel)
			}
			if !got.RetryAfter.IsZero() {
				t.Errorf("RetryAfter = %s: none of these messages says when it lifts", got.RetryAfter)
			}
			if !strings.Contains(strings.ToLower(got.Reason), "switch the project's model") {
				t.Errorf("reason %q does not name the way on: another model carries on at once", got.Reason)
			}
			if got.Evidence == "" || strings.Contains(got.Evidence, "\n") {
				t.Errorf("evidence %q should be the one line the harness printed", got.Evidence)
			}
		})
	}

	fable, _ := ClassifyRefusal(fableLimit, now)
	if !strings.HasPrefix(fable.Reason, "Fable limit reached") {
		t.Errorf("reason = %q, want it to start by naming the model's limit", fable.Reason)
	}
	if fable.Evidence != fableLimit {
		t.Errorf("evidence = %q, want the harness's own words %q", fable.Evidence, fableLimit)
	}
}

// TestClassifyRefusal_ModelWallsAreNotProse keeps the new wordings from
// catching summaries that talk about limits and credits: the family is
// anchored on its remedy, and a window is not a model.
func TestClassifyRefusal_ModelWallsAreNotProse(t *testing.T) {
	now := time.Date(2026, time.December, 15, 11, 54, 0, 0, time.UTC)
	for _, out := range []string{
		"Documented that the premium tier requires usage credits, and how an admin turns them on.",
		"Added a banner for accounts that are out of usage credits; it links to the billing page.",
		"Rate limiting now backs off once a client has reached its request limit.",
		strings.Repeat("Analysed why seven tasks closed in three seconds.\n", 60) +
			"Their summary was the harness's Fable-limit message.\n" +
			strings.Repeat("Added the classifier and its tests.\n", 60) + "Build and vet are clean.",
	} {
		if got, ok := ClassifyRefusal(out, now); ok && (got.Class == RefusalModelLimit || got.Class == RefusalQuotaExceeded) {
			t.Errorf("ClassifyRefusal(%q) = %s (%s): prose is not a refusal", clipEvidence(out, 100), got.Class, got.Reason)
		}
	}

	// A window named where the model would be is no model limit, but with
	// the harness's remedy after it, it is the harness refusing all the same:
	// the plan's window, never work.
	for _, out := range []string{
		"You've reached your weekly limit. Switch to another model to continue.",
		"You've reached your usage limit. Switch to another model to continue.",
	} {
		got, ok := ClassifyRefusal(out, now)
		if !ok || got.Class != RefusalUsageLimit || got.Model != "" {
			t.Errorf("ClassifyRefusal(%q) = %+v (ok=%v), want a usage limit naming no model", out, got, ok)
		}
	}
}

// TestStoredRefusal is the stored-summary half the orchestrator's ledger sweep
// and the hub's merge both apply: only a done task, never an empty summary,
// and a record that still describes the summary is reused as it stands — a
// clearance included.
func TestStoredRefusal(t *testing.T) {
	now := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)

	done := &Task{ID: 5, Status: TaskDone, Result: fableLimit}
	rec, fresh := StoredRefusal(done, now)
	if rec == nil || !fresh {
		t.Fatalf("StoredRefusal(done on the Fable limit) = %+v, fresh=%v; want a fresh record", rec, fresh)
	}
	if rec.Class != string(RefusalModelLimit) || !rec.Blocks() {
		t.Errorf("record = %+v, want an uncleared model_limit", rec)
	}
	if !AbortAppliesTo(rec, done.Result) || !rec.DetectedAt.Equal(now) {
		t.Errorf("record = %+v, want it bound to the summary and detected now", rec)
	}

	done.Abort = rec
	rec.Clear("triage", "the work was re-landed by a later task")
	if again, fresh := StoredRefusal(done, now.Add(time.Hour)); again != rec || fresh {
		t.Errorf("a record that still describes the summary must be reused, clearance and all; got %+v fresh=%v", again, fresh)
	}

	for _, tk := range []*Task{
		nil,
		{ID: 1, Status: TaskPending, Result: fableLimit},
		{ID: 2, Status: TaskFailed, Result: fableLimit},
		{ID: 3, Status: TaskDone, Result: "   "},
		{ID: 4, Status: TaskDone, Result: "Implemented the CEL evaluator and its tests."},
	} {
		if rec, _ := StoredRefusal(tk, now); rec != nil {
			t.Errorf("StoredRefusal(%+v) = %+v, want none", tk, rec)
		}
	}
}

func TestParseResetTime(t *testing.T) {
	// A fixed "now" so the relative assertions below are deterministic.
	now := time.Date(2026, time.August, 27, 13, 0, 0, 0, time.UTC)

	tests := []struct {
		name   string
		msg    string
		want   time.Time
		wantOK bool
	}{
		{
			name:   "ledger: 2:50pm later the same day",
			msg:    limitResetAfternoon,
			want:   time.Date(2026, time.August, 27, 14, 50, 0, 0, time.UTC),
			wantOK: true,
		},
		{
			name:   "ledger: bare 10pm later the same day",
			msg:    weeklyLimitEvening,
			want:   time.Date(2026, time.August, 27, 22, 0, 0, 0, time.UTC),
			wantOK: true,
		},
		{
			name:   "ledger: dated Aug 28, 10pm",
			msg:    weeklyLimitDated,
			want:   time.Date(2026, time.August, 28, 22, 0, 0, 0, time.UTC),
			wantOK: true,
		},
		{
			name: "time already passed today rolls to tomorrow",
			msg:  "You've hit your limit · resets 9am (UTC)",
			// 09:00 is behind the 13:00 "now", so the next occurrence is
			// tomorrow — not eight hours in the past, which would hot-loop.
			want:   time.Date(2026, time.August, 28, 9, 0, 0, 0, time.UTC),
			wantOK: true,
		},
		{
			name:   "12am is midnight, not noon",
			msg:    "resets 12am (UTC)",
			want:   time.Date(2026, time.August, 28, 0, 0, 0, 0, time.UTC),
			wantOK: true,
		},
		{
			name:   "12pm is noon",
			msg:    "resets 12:30pm (UTC)",
			want:   time.Date(2026, time.August, 28, 12, 30, 0, 0, time.UTC),
			wantOK: true,
		},
		{
			name:   "'resets at' phrasing",
			msg:    "Limit reached; resets at 03:15 (UTC)",
			want:   time.Date(2026, time.August, 28, 3, 15, 0, 0, time.UTC),
			wantOK: true,
		},
		{
			name: "January date seen from December rolls to next year",
			msg:  "You've hit your weekly limit · resets Jan 3, 10pm (UTC)",
			// Evaluated against a December "now" below.
			wantOK: true,
		},
		// The harness prints the reset in its own zone and names it. Read as
		// UTC, east of Greenwich the run came back hours late, and west of it
		// the time looked past and was taken for tomorrow's (Task 20440).
		{
			name:   "zone east of UTC",
			msg:    "You've hit your session limit · resets 4pm (Europe/Berlin)",
			want:   time.Date(2026, time.August, 27, 14, 0, 0, 0, time.UTC), // 16:00 CEST
			wantOK: true,
		},
		{
			name:   "zone west of UTC whose clock time looks past in UTC",
			msg:    "You've hit your session limit · resets 9am (America/Los_Angeles)",
			want:   time.Date(2026, time.August, 27, 16, 0, 0, 0, time.UTC), // 09:00 PDT, not tomorrow
			wantOK: true,
		},
		{
			name:   "dated reset in a named zone",
			msg:    "You've hit your weekly limit · resets Aug 28, 10pm (Asia/Tokyo)",
			want:   time.Date(2026, time.August, 28, 13, 0, 0, 0, time.UTC),
			wantOK: true,
		},
		{
			name:   "unloadable zone reads as UTC, as before",
			msg:    "You've hit your limit · resets 2:50pm (Mars/Olympus_Mons)",
			want:   time.Date(2026, time.August, 27, 14, 50, 0, 0, time.UTC),
			wantOK: true,
		},
		{name: "no reset clause", msg: orgMonthlyQuota, wantOK: false},
		{name: "vague reset", msg: "resets soon", wantOK: false},
		{name: "weekday, not a time", msg: "resets Monday", wantOK: false},
		{name: "impossible hour", msg: "resets 47 (UTC)", wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ref := now
			if strings.Contains(tt.name, "December") {
				ref = time.Date(2026, time.December, 30, 13, 0, 0, 0, time.UTC)
			}
			got, ok := parseResetTime(tt.msg, ref)
			if ok != tt.wantOK {
				t.Fatalf("parseResetTime(%q) ok = %v, want %v (got %s)", tt.msg, ok, tt.wantOK, got)
			}
			if !ok {
				return
			}
			if !got.After(ref) {
				t.Errorf("reset time %s is not after now %s — retrying then would hot-loop", got, ref)
			}
			if !tt.want.IsZero() && !got.Equal(tt.want) {
				t.Errorf("parseResetTime(%q) = %s, want %s", tt.msg, got, tt.want)
			}
		})
	}
}
