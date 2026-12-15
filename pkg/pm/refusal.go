package pm

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// This file recognises the messages a provider or an agent harness returns in
// place of a task's work: a usage limit, a quota, a rejected credential, a
// harness that would not start (Tasks 20211, 20555).
//
// It lived in pkg/orchestrator until a run on an executor recorded seven tasks
// as done whose whole summary was "You've reached your Fable limit. Switch to
// another model to continue." The executor's sandbox ran an older cloop, so no
// fix to the orchestrator could have reached that run; the hub, which merges
// what the run reports, runs the newest build there is. So the hub judges a
// reported outcome too (pkg/executor/projectseed), and since two lists of what
// a refusal looks like would drift apart, there is one, here, beside the
// TaskAbort record it produces. pkg/orchestrator wraps it as ClassifyAbort.

// RefusalClass names the kind of wall a refusal is. The values are the
// orchestrator's abort classes and a TaskAbort's Class.
type RefusalClass string

const (
	// RefusalUsageLimit is a subscription or rate window the caller has
	// exhausted. These carry a reset time and are retryable by waiting.
	RefusalUsageLimit RefusalClass = "usage_limit"
	// RefusalModelLimit is a limit on one model rather than on the plan:
	// Claude Code's "You've reached your Fable limit. Switch to another model
	// to continue.", printed once the account's included usage of that model
	// is spent and no usage credits cover more (Task 20555). The model's own
	// window reopens by itself, a week at most from when it started, and any
	// other model carries on at once.
	RefusalModelLimit RefusalClass = "model_limit"
	// RefusalQuotaExceeded is a hard billing or organisation quota. Waiting
	// out the current window does not help; a human has to raise the cap.
	RefusalQuotaExceeded RefusalClass = "quota_exceeded"
	// RefusalAuth is a credential the provider rejected.
	RefusalAuth RefusalClass = "auth_refused"
	// RefusalNetwork is a harness that could not reach its provider at all.
	RefusalNetwork RefusalClass = "network_unreachable"
	// RefusalHarness is the agent harness declining to start at all.
	RefusalHarness RefusalClass = "harness_refused"
)

// Refusal is one recognised refusal.
type Refusal struct {
	Class RefusalClass
	// Reason is operator-facing prose naming what the provider said.
	Reason string
	// Evidence is the matched excerpt of the output, so a record says what
	// was actually seen rather than our paraphrase of it.
	Evidence string
	// RetryAfter is when the limit lifts, when the message says so. Zero
	// otherwise.
	RetryAfter time.Time
	// Model is the model a model limit names ("Fable"). Empty for every other
	// class.
	Model string
}

// refusalShortOutput bounds what counts as "the message is the whole response".
// Every corrupted summary in the ledger is a single line under 80 bytes; the
// margin is for harnesses that wrap a refusal in a little framing.
const refusalShortOutput = 2000

// refusalTailLines is how far back from the end a long response is scanned,
// matching CheckTaskSignal's convention: a real refusal is the last thing an
// agent says, and scanning the whole body would trip on any transcript that
// merely discusses rate limits — including this project's own tasks about rate
// limiting.
const refusalTailLines = 5

// refusalPattern is one recognised refusal. Matching is on a lowercased scan
// region, so needles must be lowercase.
type refusalPattern struct {
	class  RefusalClass
	needle string
	// re, when set, is matched instead of needle: for a refusal the harness
	// has worded more than one way, and is likely to reword again.
	re     *regexp.Regexp
	reason string
	// wholeOnly restricts the pattern to responses that are *entirely* the
	// message. Harness refusals happen before the agent produces anything,
	// so they are never a postscript to real work — and their needles
	// ("command not found") are common enough in genuine transcripts that
	// tail matching alone would misfire.
	wholeOnly bool
	// model says re's first group names a model, which reason (a format
	// with one verb per mention) is written around. A group that names a
	// window instead ("weekly") is no model: the match is the plan's usage
	// window.
	model bool
}

// switchModelRemedy is how Claude Code ends every refusal of a model the
// account cannot use right now. With -p, which is how cloop runs it: "Switch to
// another model to continue." or "Switch to another model, or manage usage
// credits at <url>, to continue."; interactively, "/model to switch models",
// "switch models with /model" or "Run /usage-credits to …". It is the anchor
// of that family: prose about credits or spend limits does not end this way.
const switchModelRemedy = `(?:switch to (?:another|a different) model|switch models|/model\b|/usage-credits\b)`

// modelLimitReason is the reason a model limit gives, around the model's name.
const modelLimitReason = "%s limit reached — the account's included %s usage is used up and no usage credits cover more; " +
	"switch the project's model to carry on before it resets"

// refusalPatterns is scanned in order, so specific entries precede general
// ones: "hit your org's monthly usage limit" is a quota, not the retryable
// five-hour window that the broader "usage limit" needle would classify it as.
var refusalPatterns = []refusalPattern{
	// --- Hard quotas: waiting does not help. ---
	{class: RefusalQuotaExceeded, needle: "org's monthly usage limit", reason: "organisation monthly usage limit reached"},
	{class: RefusalQuotaExceeded, needle: "org monthly usage limit", reason: "organisation monthly usage limit reached"},
	{class: RefusalQuotaExceeded, needle: "monthly usage limit", reason: "monthly usage limit reached"},
	{class: RefusalQuotaExceeded, needle: "credit balance is too low", reason: "provider credit balance exhausted"},
	{class: RefusalQuotaExceeded, needle: "insufficient_quota", reason: "provider reported insufficient quota"},
	{class: RefusalQuotaExceeded, needle: "exceeded your current quota", reason: "provider quota exceeded"},
	{class: RefusalQuotaExceeded, needle: "quota exceeded", reason: "provider quota exceeded"},
	{class: RefusalQuotaExceeded, needle: "billing_hard_limit_reached", reason: "provider billing limit reached"},
	// Claude Code's walls of usage credits, which a model the plan does not
	// include runs on (Task 20555). None of them lifts by waiting a few hours,
	// and every one names the way on: another model. The spend limits come
	// before the usage-window shapes below, which "you've hit your monthly
	// spend limit" would otherwise match as a window that reopens.
	{class: RefusalQuotaExceeded, re: regexp.MustCompile(`\brequires usage credits\b[^\n]{0,40}?` + switchModelRemedy),
		reason: "the model needs usage credits, which the account does not have — switch the project's model to one the plan includes, or turn usage credits on"},
	{class: RefusalQuotaExceeded, re: regexp.MustCompile(`\b(?:you(?:'|’|)re|you are) out of usage credits\b[^\n]{0,40}?` + switchModelRemedy),
		reason: "the account's usage credits are used up — switch the project's model to one the plan includes, or add credits"},
	{class: RefusalQuotaExceeded, re: regexp.MustCompile(`\byou(?:'|’|)ve hit your (?:channel(?:'|’)s )?monthly spend limit\b`),
		reason: "the monthly spend limit on usage credits is reached — switch the project's model to one the plan includes, or raise the limit"},
	{class: RefusalQuotaExceeded, re: regexp.MustCompile(`\byou(?:'|’|)ve hit your team(?:'|’)s shared budget\b`),
		reason: "the team's shared budget for usage credits is spent — switch the project's model to one the plan includes, or raise the budget"},

	// --- A limit on the model, not on the plan (Task 20555). ---
	// Claude Code's own wording, with the remedy that marks the family: any
	// model it meters this way gets the same sentence.
	{class: RefusalModelLimit, re: regexp.MustCompile(`\byou(?:(?:'|’|)ve| have) reached your ([a-z0-9][a-z0-9 .]{0,40}?) limit\b[^\n]{0,160}?` + switchModelRemedy),
		reason: modelLimitReason, model: true},
	// Fable's, with or without the remedy: the one that recorded seven tasks
	// as done in three seconds each.
	{class: RefusalModelLimit, re: regexp.MustCompile(`\breached your (fable) limit\b`), reason: modelLimitReason, model: true},

	// --- Usage windows: retryable once the window rolls over. ---
	{class: RefusalUsageLimit, needle: "hit your weekly limit", reason: "weekly subscription limit reached"},
	{class: RefusalUsageLimit, needle: "hit your 5-hour limit", reason: "five-hour subscription limit reached"},
	// Claude Code's current name for the five-hour window. Missing it is how
	// a task the limit cut off 39 minutes in was recorded as done, summary
	// "You've hit your session limit · resets 11:30pm (UTC)" (Task 20440).
	{class: RefusalUsageLimit, needle: "hit your session limit", reason: "five-hour session limit reached"},
	{class: RefusalUsageLimit, needle: "hit your usage limit", reason: "subscription usage limit reached"},
	{class: RefusalUsageLimit, needle: "hit your limit", reason: "subscription limit reached"},
	{class: RefusalUsageLimit, needle: "usage limit reached", reason: "subscription usage limit reached"},
	// The shapes behind the wordings above, for the next one. The window's
	// name has changed before ("5-hour" became "session"), and each rename
	// the needles did not know closed tasks as done. Anchored on the
	// harness's own phrasing — "you've hit your", "limit reached · resets" —
	// rather than on "limit", which any transcript about rate limiting says.
	{class: RefusalUsageLimit, re: regexp.MustCompile(`\byou(?:'|’|)ve hit your (?:[a-z0-9]+[ -]){1,3}limit\b|\byou have hit your (?:[a-z0-9]+[ -]){1,3}limit\b`), reason: "subscription limit reached"},
	{class: RefusalUsageLimit, re: regexp.MustCompile(`\blimit reached\s*[·∙•|-]\s*resets?\b`), reason: "subscription limit reached"},
	{class: RefusalUsageLimit, needle: "rate limit exceeded", reason: "provider rate limit exceeded"},
	{class: RefusalUsageLimit, needle: "rate_limit_error", reason: "provider rate limit exceeded"},
	{class: RefusalUsageLimit, needle: "too many requests", reason: "provider rate limit exceeded"},
	{class: RefusalUsageLimit, needle: "overloaded_error", reason: "provider overloaded"},

	// --- Credentials. ---
	{class: RefusalAuth, needle: "authentication_error", reason: "provider rejected the credentials"},
	{class: RefusalAuth, needle: "invalid api key", reason: "provider rejected the API key"},
	{class: RefusalAuth, needle: "invalid x-api-key", reason: "provider rejected the API key"},
	{class: RefusalAuth, needle: "invalid bearer token", reason: "provider rejected the bearer token"},
	{class: RefusalAuth, needle: "oauth token has expired", reason: "OAuth token expired — re-authenticate"},
	{class: RefusalAuth, needle: "oauth authentication is currently not supported", reason: "provider refused OAuth authentication"},
	{class: RefusalAuth, needle: "please run /login", reason: "harness requires re-authentication"},
	{class: RefusalAuth, needle: "invalid_api_key", reason: "provider rejected the API key"},
	{class: RefusalAuth, needle: "401 unauthorized", reason: "provider returned 401 Unauthorized"},
	{class: RefusalAuth, needle: "403 forbidden", reason: "provider returned 403 Forbidden"},

	// --- The provider could not be reached at all. ---
	{class: RefusalNetwork, needle: "can't reach the api server", reason: "the harness could not reach the provider's API — check the sandbox's network, firewall and DNS"},
	{class: RefusalNetwork, needle: "api error: connection error", reason: "the harness lost its connection to the provider's API"},
	// Whole responses only: a transcript about DNS may well end on the
	// resolver's error code without being one.
	{class: RefusalNetwork, needle: "eai_again", reason: "the harness could not resolve the provider's API host (DNS)", wholeOnly: true},

	// --- Harness refused to start. ---
	{class: RefusalHarness, needle: "cannot be used with root/sudo", reason: "harness refused to run under root/sudo", wholeOnly: true},
	{class: RefusalHarness, needle: "dangerously-skip-permissions cannot be used", reason: "harness refused --dangerously-skip-permissions", wholeOnly: true},
	{class: RefusalHarness, needle: "command not found", reason: "agent harness binary not found", wholeOnly: true},
	{class: RefusalHarness, needle: "executable file not found", reason: "agent harness binary not found", wholeOnly: true},
	{class: RefusalHarness, needle: "no such file or directory", reason: "agent harness could not start", wholeOnly: true},
}

// ClassifyRefusal decides whether an agent's output is a provider or harness
// refusal rather than work, judging any reset time it names as of now. An empty
// output is not a refusal here: what it means depends on whether it is a live
// answer or a stored summary, which is the caller's to know.
//
// It never inspects a response that signalled TASK_DONE — callers must check
// the signal first, because a completed task is allowed to *discuss* rate
// limits (several in this very project do).
func ClassifyRefusal(output string, now time.Time) (Refusal, bool) {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return Refusal{}, false
	}

	whole := len(trimmed) <= refusalShortOutput
	region := trimmed
	if !whole {
		region = tailLines(trimmed, refusalTailLines)
	}
	lower := strings.ToLower(region)

	for _, p := range refusalPatterns {
		if p.wholeOnly && !whole {
			continue
		}
		if !p.matches(lower) {
			continue
		}
		r := Refusal{
			Class:    p.class,
			Reason:   p.reason,
			Evidence: excerpt(region, p.matches),
		}
		if p.model {
			if name := modelNamed(p.re.FindStringSubmatch(lower)); name != "" {
				r.Model = name
				r.Reason = fmt.Sprintf(p.reason, name, name)
			} else {
				// A window where the model would be — "you've reached your
				// weekly limit. Switch to another model …" — is still the
				// harness refusing, with its remedy: the plan's window.
				r.Class, r.Reason = RefusalUsageLimit, "subscription limit reached"
			}
		}
		// Only usage windows publish a reset time; a quota message that
		// happens to contain a date is not a window that will reopen.
		if r.Class == RefusalUsageLimit {
			if t, ok := parseResetTime(region, now); ok {
				r.RetryAfter = t
			}
		}
		return r, true
	}
	return Refusal{}, false
}

// windowWords are what a limit names when it is a window or a budget rather
// than a model: "you've reached your weekly limit" is not a model called
// Weekly.
var windowWords = map[string]bool{
	"weekly": true, "week": true, "daily": true, "day": true, "monthly": true, "month": true,
	"hourly": true, "hour": true, "five": true, "session": true, "usage": true, "spend": true,
	"spending": true, "credit": true, "credits": true, "rate": true, "token": true, "tokens": true,
	"request": true, "requests": true, "plan": true, "subscription": true, "context": true,
	"budget": true, "quota": true, "free": true, "trial": true, "org": true, "team": true,
}

// modelNamed returns the model a model-limit match names, capitalised as a
// name ("fable" → "Fable"), or "" when the group names a window instead.
func modelNamed(m []string) string {
	if len(m) < 2 {
		return ""
	}
	words := strings.Fields(m[1])
	if len(words) == 0 {
		return ""
	}
	for i, w := range words {
		if windowWords[strings.Trim(w, ".")] {
			return ""
		}
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	return strings.Join(words, " ")
}

// tailLines returns the last n lines of s.
func tailLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// matches reports whether the pattern occurs in lower, a lowercased region.
func (p refusalPattern) matches(lower string) bool {
	if p.re != nil {
		return p.re.MatchString(lower)
	}
	return strings.Contains(lower, p.needle)
}

// excerpt returns the first line the pattern matches, trimmed and bounded, so
// a record keeps the provider's own words.
func excerpt(region string, matches func(lower string) bool) string {
	for _, line := range strings.Split(region, "\n") {
		if matches(strings.ToLower(line)) {
			return clipEvidence(strings.TrimSpace(line), 200)
		}
	}
	return clipEvidence(strings.TrimSpace(region), 200)
}

// clipEvidence bounds an excerpt to n bytes, marking the cut.
func clipEvidence(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// resetTimeRe matches the reset clause of a usage-limit message. The observed
// shapes are "resets 2:50pm (UTC)", "resets 10pm (UTC)" and
// "resets Aug 28, 10pm (UTC)"; the optional leading month/day group covers the
// third without requiring a separate pattern. The parenthesised zone is
// captured too: the harness renders the time in its own zone and names it.
var resetTimeRe = regexp.MustCompile(
	`(?i)resets?\s+(?:at\s+)?(?:([a-z]{3,9})\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)?(?:\s*\(([^()]{1,64})\))?`)

var monthByPrefix = map[string]time.Month{
	"jan": time.January, "feb": time.February, "mar": time.March,
	"apr": time.April, "may": time.May, "jun": time.June,
	"jul": time.July, "aug": time.August, "sep": time.September,
	"oct": time.October, "nov": time.November, "dec": time.December,
}

// parseResetTime extracts when a usage window reopens. It returns false
// whenever the message does not carry an unambiguous time — a wrong guess
// would either hot-loop against the wall or park the run for hours, and
// falling back to the caller's default backoff is better than either.
func parseResetTime(msg string, now time.Time) (time.Time, bool) {
	m := resetTimeRe.FindStringSubmatch(msg)
	if m == nil {
		return time.Time{}, false
	}
	monthStr, dayStr, hourStr, minStr, ampm, zone := m[1], m[2], m[3], m[4], strings.ToLower(m[5]), m[6]
	hour, err := strconv.Atoi(hourStr)
	if err != nil {
		return time.Time{}, false
	}
	minute := 0
	if minStr != "" {
		if minute, err = strconv.Atoi(minStr); err != nil {
			return time.Time{}, false
		}
	}
	switch ampm {
	case "am":
		if hour == 12 {
			hour = 0
		}
	case "pm":
		if hour != 12 {
			hour += 12
		}
	case "":
		// A bare hour is already 24-hour; anything above 23 is not a time.
	}
	if hour > 23 || minute > 59 {
		return time.Time{}, false
	}

	loc := resetZone(zone)
	nowIn := now.In(loc)

	if monthStr != "" && dayStr != "" {
		month, ok := monthByPrefix[strings.ToLower(monthStr)[:3]]
		if !ok {
			return time.Time{}, false
		}
		day, err := strconv.Atoi(dayStr)
		if err != nil || day < 1 || day > 31 {
			return time.Time{}, false
		}
		t := time.Date(nowIn.Year(), month, day, hour, minute, 0, 0, loc)
		// A date that already passed by more than a month is last year's
		// rendering of next year's reset (a December message naming January).
		if t.Before(nowIn.Add(-31 * 24 * time.Hour)) {
			t = t.AddDate(1, 0, 0)
		}
		return t, true
	}

	// Time only: the next occurrence of that clock time.
	t := time.Date(nowIn.Year(), nowIn.Month(), nowIn.Day(), hour, minute, 0, 0, loc)
	if !t.After(nowIn) {
		t = t.AddDate(0, 0, 1)
	}
	return t, true
}

// resetZone is the zone a reset clause's clock time is in.
//
// The harness renders the reset in its own time zone and names it in
// parentheses — "(UTC)" on a host set to UTC, as this hub's is, but
// "(Europe/Berlin)" on a developer's laptop. Reading every one as UTC put the
// wait out by the host's offset: east of Greenwich the run came back hours
// late, and west of it too early — or, when the clock time looked already
// past, a day late (Task 20440).
//
// A zone that is missing or cannot be loaded — an abbreviation, a host without
// zoneinfo — is read as UTC, as before, and the caller's ceiling bounds the
// damage.
func resetZone(name string) *time.Location {
	name = strings.TrimSpace(name)
	if name == "" || strings.EqualFold(name, "utc") {
		return time.UTC
	}
	// To LoadLocation "Local" means this process's zone, which is no zone a
	// harness prints.
	if strings.EqualFold(name, "local") {
		return time.UTC
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

// StoredRefusal returns the abort record a task's stored summary warrants, and
// whether that record was derived now rather than reused.
//
// Only done tasks are candidates: a failed or skipped task whose summary is a
// refusal is already visible as not-complete, which is the state a record
// exists to restore.
//
// An empty summary is deliberately not a signature. Live, an empty response is
// an abort and the orchestrator classifies it as one. Stored, it only means no
// summary was ever recorded — true of dozens of tasks that genuinely shipped.
// Treating absence as evidence here would reopen real work, so this demands a
// recognisable refusal and nothing less.
//
// A persisted record that still describes this exact summary is reused
// verbatim — that is the point of persisting it. The fingerprint is what makes
// the reuse safe: once the task runs again and its summary changes, the record
// stops matching and is re-derived, so neither a stale classification nor a
// stale clearance can outlive the text it judged.
func StoredRefusal(t *Task, now time.Time) (rec *TaskAbort, fresh bool) {
	if t == nil || t.Status != TaskDone {
		return nil, false
	}
	if strings.TrimSpace(t.Result) == "" {
		return nil, false
	}
	if AbortAppliesTo(t.Abort, t.Result) {
		return t.Abort, false
	}
	r, ok := ClassifyRefusal(t.Result, now)
	if !ok {
		return nil, false
	}
	return &TaskAbort{
		Class:              string(r.Class),
		Reason:             r.Reason,
		Evidence:           r.Evidence,
		DetectedAt:         now.UTC(),
		SummaryFingerprint: FingerprintSummary(t.Result),
	}, true
}
