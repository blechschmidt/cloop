package chat

// The dashboard's Chat tab (Task 20536): a message sent to the chat of a
// project is either a question about that project, which is answered, or an
// instruction, which is carried out by running one cloop command.
//
// `cloop chat reply`, on the project's executor, makes two model calls, and
// neither can act. The first is shown only the message, the conversation and
// the commands the chat can run, and says which of the two the message is
// (RoutePrompt, ParseRoute). For a question, the second is given the project:
// its goal, its plan, the tasks the message names in full with the files
// attached to them, its requirements and its memory. It may read the project's
// files to answer, but it has no tool that writes (AnswerPrompt). For an
// instruction, the hub runs the command the route names, after checking it
// against the same rules (CheckCommand).
//
// Before, the tab sent every message to `cloop do`, which can only turn text
// into a command. A question came back as the dispatcher's transcript around
// whatever it picked: `cloop ask` when the model thought of it, and
// `cloop status` when it did not.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
)

// What a route says a message is.
const (
	// RouteQuestion is a message to answer: a question, a request to show,
	// explain or summarise something, or anything that is not clearly an
	// instruction.
	RouteQuestion = "question"
	// RouteCommand is an instruction one cloop command carries out.
	RouteCommand = "command"
)

// Route is what the router decided about one message.
type Route struct {
	Kind        string   `json:"kind"`
	Command     string   `json:"command,omitempty"`
	Args        []string `json:"args,omitempty"`
	Explanation string   `json:"explanation,omitempty"`
}

// Bounds on what a conversation carries into a prompt, and on a command a
// route may name. The conversation travels to the executor as one argument,
// which Linux caps at 128 KiB, so the turns are bounded before they are
// encoded (RecentTurns).
const (
	// TurnBytes bounds one earlier turn: a long answer or command output is
	// kept from its start, which is what a follow-up refers to.
	TurnBytes = 4 << 10
	// HistoryBytes bounds the earlier turns together, kept from the latest.
	HistoryBytes = 24 << 10

	maxCommandArgs     = 64
	maxCommandArgBytes = 16 << 10
	maxExplanation     = 500
)

// refusedCommands are the cloop commands the chat never runs, each with the
// reason the hub gives when a route names one anyway. They need a terminal
// the chat does not have, run until stopped, act on the hub, its fleet or the
// host rather than on the project, or are runs and features, which the
// dashboard starts and keeps track of itself.
var refusedCommands = map[string]string{
	"do":         "it is a conversation of its own",
	"chat":       "it is a conversation of its own",
	"shell":      "it needs a terminal",
	"ai-pair":    "it needs a terminal",
	"listen":     "it needs a microphone",
	"voice":      "it needs a microphone",
	"context":    "it needs a terminal",
	"tui":        "it needs a terminal",
	"kanban":     "it needs a terminal",
	"watch":      "it runs until it is stopped",
	"tune":       "it needs a terminal",
	"completion": "it prints shell code",
	"help":       "it prints the command reference",
	"ui":         "it is a server",
	"serve":      "it is a server",
	"mcp":        "it is a server",
	"daemon":     "it runs until it is stopped",
	"agent":      "it is an agent of its own that runs until it is done",
	"hub":        "it administers the hub, not the project",
	"executor":   "it administers executors, not the project",
	"forward":    "it administers devices, not the project",
	"egress":     "it administers the hub's egress, not the project",
	"remote":     "it talks to a hub, not to the project",
	"login":      "it signs a terminal in to a hub",
	"logout":     "it signs a terminal out of a hub",
	"customer":   "it administers the hub's customers",
	"upgrade":    "it replaces the cloop binary",
	"db":         "it maintains the database file",
	"migrate":    "it rewrites the .cloop directory",
	"chaos":      "it injects failures",
	"init":       "it creates a project",
	"workspace":  "it switches between projects",
	"session":    "it switches the project's state",
	"run":        "runs are started and stopped with the dashboard's Run and Stop buttons",
	"feature":    "features are started from the dashboard's Features panel",
	"worktree":   "the project's worktrees belong to its runs and features",
}

// refusedSubcommands are subcommands the chat never runs, by command, with
// why: they need a terminal, follow something until it ends, or move work to
// another project.
var refusedSubcommands = map[string]map[string]string{
	"task": {
		"attach":      "it opens a shell in a running task's sandbox",
		"watch":       "it follows a task until the task ends",
		"time-travel": "it needs a terminal",
		"batch-edit":  "it needs a terminal",
		"deps":        "it needs a terminal",
		"relocate":    "it moves a task to another project",
	},
}

// confirmFlags are the flags that answer an instruction's own confirmation
// step, by command path. Nobody can answer a prompt in the chat: without the
// flag, `cloop task add` shows its interactive editor, reads the end of its
// input and adds nothing. The message is the decision (as `cloop do --yes`
// treats it).
var confirmFlags = map[string][]string{
	"task add":     {"--auto"},
	"task split":   {"--auto"},
	"task reorder": {"--auto"},
	"task merge":   {"--yes"},
	"task clone":   {"--yes"},
	"pivot":        {"--yes", "-y"},
	"plan edit":    {"--yes"},
	"rollback":     {"--yes", "-y"},
}

var commandNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

// CommandRefusal says why the chat does not run `cloop <name>`, or "" when it
// may.
func CommandRefusal(name string) string {
	return refusedCommands[name]
}

// CheckCommand reports whether the chat may run `cloop <command> <args...>`:
// a command name, one the chat runs, and arguments that keep it in the
// project the chat belongs to. The hub checks again what an executor's cloop
// routed, since that came from whichever build the executor runs.
func CheckCommand(command string, args []string) error {
	if !commandNamePattern.MatchString(command) {
		return fmt.Errorf("%q is not a cloop command", clip(command, 60))
	}
	if why := CommandRefusal(command); why != "" {
		return fmt.Errorf("the chat does not run `cloop %s`: %s", command, why)
	}
	if subs := refusedSubcommands[command]; subs != nil {
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if why := subs[a]; why != "" {
				return fmt.Errorf("the chat does not run `cloop %s %s`: %s", command, a, why)
			}
			break
		}
	}
	if len(args) > maxCommandArgs {
		return fmt.Errorf("`cloop %s` was given %d arguments, more than the chat passes (%d)", command, len(args), maxCommandArgs)
	}
	for _, a := range args {
		if len(a) > maxCommandArgBytes {
			return fmt.Errorf("an argument of `cloop %s` is longer than the chat passes (%d KiB)", command, maxCommandArgBytes>>10)
		}
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("an argument of `cloop %s` holds a NUL byte", command)
		}
		// The persistent flag that points a command at another registered
		// project. The chat acts on its own.
		if a == "--workspace" || strings.HasPrefix(a, "--workspace=") {
			return fmt.Errorf("the chat runs commands in its own project only, not with --workspace")
		}
	}
	return nil
}

// WithoutConfirmation adds to args the flag that answers the confirmation step
// of the command at path ("task add", "pivot"), when it has one and args do
// not already give it.
func WithoutConfirmation(path string, args []string) []string {
	flags := confirmFlags[path]
	if len(flags) == 0 {
		return args
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		for _, f := range flags {
			if a == f || strings.HasPrefix(a, f+"=") {
				return args
			}
		}
	}
	return append(append([]string(nil), args...), flags[0])
}

// CommandLine is `command args…` as the chat shows it under a reply, each
// argument that needs it in double quotes.
func CommandLine(command string, args []string) string {
	parts := []string{command}
	for _, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\n\"'\\$`") {
			a = strconv.Quote(a)
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

// RecentTurns keeps the latest turns of history that together fit in
// HistoryBytes, each clipped to TurnBytes, in their order. Turns in a role
// other than user or assistant, and empty ones, are dropped.
func RecentTurns(history []PlanMessage) []PlanMessage {
	var kept []PlanMessage
	used := 0
	for i := len(history) - 1; i >= 0; i-- {
		h := history[i]
		if h.Role != "user" && h.Role != "assistant" {
			continue
		}
		content := clip(strings.TrimSpace(h.Content), TurnBytes)
		if content == "" {
			continue
		}
		if used+len(content) > HistoryBytes {
			break
		}
		used += len(content)
		kept = append(kept, PlanMessage{Role: h.Role, Content: content})
	}
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}
	return kept
}

// RoutePrompt asks whether message is a question or an instruction. commands
// lists what the chat can run, one "name — what it does" line each. The
// router sees nothing of the project's contents: what it decides can run a
// command, so only the person who wrote the message steers it.
func RoutePrompt(message string, history []PlanMessage, commands []string) string {
	var b strings.Builder
	b.WriteString("You read one message sent to the chat of a cloop project. cloop is a Software Factory: " +
		"it keeps a project's plan as tasks and works them with an AI agent. The chat answers questions " +
		"about the project, and carries out instructions by running one cloop command.\n\n")
	b.WriteString("Decide which of the two the latest message is.\n\n")
	b.WriteString("## Commands the chat can run\n")
	for _, c := range commands {
		b.WriteString("  " + c + "\n")
	}
	b.WriteString("\nThe task subcommands: task add <title> [--desc <details>] [--priority N] | " +
		"task edit <id> [--title …] [--desc …] [--priority N] | task done|fail|skip|reset <id> | " +
		"task remove <id> | task move <id> up|down | task annotate <id> <note> | task tag|untag <id> <tag…> | " +
		"task split <id> | task merge <id> <id>…\n\n")
	if turns := RecentTurns(history); len(turns) > 0 {
		b.WriteString("## The conversation so far\n")
		writeTurns(&b, turns)
		b.WriteString("\n")
	}
	b.WriteString("## The latest message\n")
	b.WriteString(message)
	b.WriteString("\n\n## Rules\n")
	b.WriteString("1. A question is answered, never turned into a command. A request to show, list, find, " +
		"explain, summarise, compare or review something is a question too: \"what is left to do?\", " +
		"\"show me task 3\", \"why did task 7 fail?\", \"how does the login work?\".\n")
	b.WriteString("2. It is an instruction only when it asks the chat to change the project or to produce " +
		"something a command above produces: add, edit, remove, reorder or set the status of tasks, change " +
		"the goal, write a report or a changelog.\n")
	b.WriteString("3. When you are not sure, it is a question.\n")
	b.WriteString("4. For an instruction, pick one command from the list and give its arguments as a list " +
		"of strings, each flag and each value its own string. Never --workspace.\n\n")
	b.WriteString("## Reply\n")
	b.WriteString("Only one JSON object, with no prose and no code fence:\n")
	b.WriteString(`{"kind":"question"}` + "\nor\n")
	b.WriteString(`{"kind":"command","command":"<command>","args":["<arg>"],"explanation":"<what running it does, in one sentence>"}` + "\n")
	return b.String()
}

// ParseRoute reads the router's reply. known reports whether a command name is
// one the chat can run; nil accepts any CheckCommand allows. Whatever is not
// a well-formed route to such a command is a question: a question is answered
// by a call that cannot act, so misreading a reply can cost an answer but
// never runs a command nobody asked for.
func ParseRoute(output string, known func(string) bool) Route {
	question := Route{Kind: RouteQuestion}
	raw := strings.TrimSpace(stripFence(strings.TrimSpace(output)))
	start, end := strings.IndexByte(raw, '{'), strings.LastIndexByte(raw, '}')
	if start < 0 || end <= start {
		return question
	}
	var r struct {
		Kind        string   `json:"kind"`
		Command     string   `json:"command"`
		Args        []string `json:"args"`
		Explanation string   `json:"explanation"`
	}
	if json.Unmarshal([]byte(raw[start:end+1]), &r) != nil {
		return question
	}
	kind := strings.ToLower(strings.TrimSpace(r.Kind))
	if kind != RouteCommand && !(kind == "" && strings.TrimSpace(r.Command) != "") {
		return question
	}
	// "cloop task" and "task add" as the command: the words after the first
	// are its first arguments.
	words := strings.Fields(r.Command)
	if len(words) > 0 && words[0] == "cloop" {
		words = words[1:]
	}
	if len(words) == 0 {
		return question
	}
	name := words[0]
	var args []string
	args = append(append(args, words[1:]...), r.Args...)
	// `cloop ask` is a question, and the answer it would give is this chat's.
	if name == "ask" || CheckCommand(name, args) != nil || (known != nil && !known(name)) {
		return question
	}
	return Route{Kind: RouteCommand, Command: name, Args: args,
		Explanation: clip(strings.Join(strings.Fields(r.Explanation), " "), maxExplanation)}
}

// stripFence removes a ```json … ``` wrapping some models add anyway.
func stripFence(s string) string {
	if !strings.HasPrefix(s, "```") {
		return s
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	} else {
		return ""
	}
	if j := strings.LastIndex(s, "```"); j >= 0 {
		s = s[:j]
	}
	return s
}

// ── answering ───────────────────────────────────────────────────────────────

// ProjectBrief is what an answer is told about the project its chat belongs
// to. The command that builds it reads the project where the answer runs, so
// it describes the copy the answer can also read the files of.
type ProjectBrief struct {
	// Name is what the dashboard calls the project, Dir its working copy,
	// the answer's working directory.
	Name string
	Dir  string
	// State is the project's state; nil before it has any.
	State *state.ProjectState
	// Files are the files attached to the tasks the message names, by task.
	Files map[int][]TaskFile
	// Requirements is the requirement status section, Memory the project
	// memory as formatted for a prompt; either may be empty.
	Requirements string
	Memory       string
}

// TaskFile is one file attached to a task.
type TaskFile struct {
	Name      string
	MediaType string
	Size      int64
	// Input says a person gave the file to the task's agent to work from;
	// otherwise a run produced it.
	Input bool
	// Path is where the file is, relative to the project directory; empty
	// when it is not on this copy.
	Path string
	// Text is the file's content, when it is short text.
	Text string
}

// Budgets of the project context, in bytes. Together with the conversation
// they keep the prompt well inside any model's context; the answer can read
// what is not shown from the project's files.
const (
	planBudget      = 40 << 10
	namedBudget     = 32 << 10
	maxNamedTasks   = 5
	namedTextBytes  = 6 << 10
	listedTextBytes = 300
	resultTextBytes = 240
)

var taskRefPattern = regexp.MustCompile(`(?i)\btasks?\s*(?:no\.?|number|nr\.?)?\s*#?\s*(\d{1,7})((?:\s*(?:,|and|&|or|und)\s*#?\s*\d{1,7})*)|#(\d{1,7})\b`)
var digitsPattern = regexp.MustCompile(`\d{1,7}`)

// NamedTasks lists the tasks text names — "task 12", "tasks 3 and 4", "#7" —
// that plan has, in the order they are named, at most maxNamedTasks.
func NamedTasks(text string, plan *pm.Plan) []int {
	if plan == nil {
		return nil
	}
	have := map[int]bool{}
	for _, t := range plan.Tasks {
		if t != nil {
			have[t.ID] = true
		}
	}
	var ids []int
	seen := map[int]bool{}
	add := func(s string) {
		id, err := strconv.Atoi(s)
		if err != nil || !have[id] || seen[id] || len(ids) >= maxNamedTasks {
			return
		}
		seen[id] = true
		ids = append(ids, id)
	}
	for _, m := range taskRefPattern.FindAllStringSubmatch(text, -1) {
		if m[3] != "" {
			add(m[3])
			continue
		}
		add(m[1])
		for _, d := range digitsPattern.FindAllString(m[2], -1) {
			add(d)
		}
	}
	return ids
}

// AnswerPrompt is the whole prompt that answers message: the project, the
// conversation so far, and how to answer. One text, because claudecode, the
// default provider, takes no system prompt.
func AnswerPrompt(b ProjectBrief, history []PlanMessage, message string, named []int) string {
	var w strings.Builder
	name := b.Name
	if name == "" {
		name = "this project"
	}
	fmt.Fprintf(&w, "You are the chat on the cloop dashboard for the project %q. cloop is a Software Factory: "+
		"it keeps a project's plan as tasks and works them with an AI agent. Below is what cloop knows about "+
		"the project; after it, the conversation and the message to answer.\n\n", name)
	writeProject(&w, b)
	writePlan(&w, b.State, named)
	writeNamed(&w, b, named)
	if b.Requirements != "" {
		w.WriteString(strings.TrimSpace(b.Requirements) + "\n\n")
	}
	writeActivity(&w, b.State)
	if m := strings.TrimSpace(b.Memory); m != "" {
		w.WriteString(clip(m, 8<<10) + "\n\n")
	}
	if turns := RecentTurns(history); len(turns) > 0 {
		w.WriteString("## The conversation so far\n")
		writeTurns(&w, turns)
		w.WriteString("\n")
	}
	w.WriteString("## The message to answer\n")
	w.WriteString(message)
	w.WriteString("\n\n## How to answer\n")
	dir := b.Dir
	if dir == "" {
		dir = "the working directory"
	}
	fmt.Fprintf(&w, "- Answer it about this project, from what is above and, where it helps, from the project's "+
		"files: your working directory is the project's working copy (%s). Read, search and list files "+
		"(Read, Grep, Glob) when the question is about its code, documents or history. The files attached to "+
		"a task are under .cloop/attachments, at the paths listed with the task.\n", dir)
	w.WriteString("- You cannot change anything: you have no tool that writes, and nothing you say is run. " +
		"Never say you did something. If the user wants something done, say what to ask this chat for " +
		"(for example \"add a task to …\", \"mark task 12 done\") or which dashboard button does it: runs are " +
		"started and stopped with the Run and Stop buttons.\n")
	w.WriteString("- If neither this context nor the files answer the question, say so and say what is " +
		"missing. Do not guess.\n")
	w.WriteString("- Lead with the answer itself, and keep it short: a few sentences or a short list, unless " +
		"the user asks for detail. Refer to tasks as #ID and to code as path:line. Write plain text, short " +
		"paragraphs or \"-\" lists, with no Markdown headings, tables or bold: the chat shows text as it is.\n")
	return w.String()
}

func writeTurns(w *strings.Builder, turns []PlanMessage) {
	for _, t := range turns {
		who := "User"
		if t.Role == "assistant" {
			who = "Chat"
		}
		fmt.Fprintf(w, "%s: %s\n", who, t.Content)
	}
}

func writeProject(w *strings.Builder, b ProjectBrief) {
	w.WriteString("## The project\n")
	if b.Name != "" {
		fmt.Fprintf(w, "Name: %s\n", b.Name)
	}
	if b.Dir != "" {
		fmt.Fprintf(w, "Directory: %s\n", b.Dir)
	}
	s := b.State
	if s == nil {
		w.WriteString("cloop has no state for this project yet: no goal and no plan.\n\n")
		return
	}
	fmt.Fprintf(w, "Goal: %s\n", clip(strings.TrimSpace(s.Goal), 4<<10))
	if in := strings.TrimSpace(s.Instructions); in != "" {
		fmt.Fprintf(w, "Instructions for its agent: %s\n", clip(in, 2<<10))
	}
	status := s.Status
	if status == "" {
		status = "not started"
	}
	fmt.Fprintf(w, "Status: %s", status)
	if s.PauseReason != nil {
		why := string(s.PauseReason.Code)
		if s.PauseReason.Detail != "" {
			why += ": " + s.PauseReason.Detail
		}
		fmt.Fprintf(w, " (%s)", clip(why, 300))
	}
	w.WriteString("\n")
	if s.Provider != "" {
		fmt.Fprintf(w, "Agent: %s", s.Provider)
		if s.Model != "" {
			fmt.Fprintf(w, ", model %s", s.Model)
		}
		w.WriteString("\n")
	}
	if !s.CreatedAt.IsZero() {
		fmt.Fprintf(w, "Created: %s", s.CreatedAt.UTC().Format("2006-01-02"))
		if !s.UpdatedAt.IsZero() {
			fmt.Fprintf(w, ", last changed %s", s.UpdatedAt.UTC().Format("2006-01-02 15:04 UTC"))
		}
		w.WriteString("\n")
	}
	var opts []string
	if s.AutoEvolve {
		opts = append(opts, "auto-evolve")
	}
	if s.InnovateMode {
		opts = append(opts, "innovate")
	}
	if s.Parallel || s.MaxParallel > 1 {
		opts = append(opts, fmt.Sprintf("parallel (up to %d tasks)", max(s.MaxParallel, 1)))
	}
	if len(opts) > 0 {
		fmt.Fprintf(w, "Run options: %s\n", strings.Join(opts, ", "))
	}
	w.WriteString("\n")
}

// openStatus orders a task list: what is being worked on, what is still to
// do, what went wrong, then what is finished.
func openStatus(t *pm.Task) int {
	switch t.Status {
	case pm.TaskInProgress:
		return 0
	case pm.TaskPending, "":
		return 1
	case pm.TaskFailed, pm.TaskTimedOut:
		return 2
	default:
		return 3
	}
}

func writePlan(w *strings.Builder, s *state.ProjectState, named []int) {
	if s == nil || s.Plan == nil || len(s.Plan.Tasks) == 0 {
		if s != nil {
			w.WriteString("## The plan\nThe project has no tasks yet.\n\n")
		}
		return
	}
	tasks := make([]*pm.Task, 0, len(s.Plan.Tasks))
	counts := map[pm.TaskStatus]int{}
	for _, t := range s.Plan.Tasks {
		if t == nil {
			continue
		}
		tasks = append(tasks, t)
		st := t.Status
		if st == "" {
			st = pm.TaskPending
		}
		counts[st]++
	}
	// Open tasks by ID, the order they were added in; finished ones newest
	// first, which is what "what happened lately" asks about.
	sort.SliceStable(tasks, func(i, j int) bool {
		a, b := tasks[i], tasks[j]
		if oa, ob := openStatus(a), openStatus(b); oa != ob {
			return oa < ob
		}
		if openStatus(a) == 3 {
			ta, tb := finishedAt(a), finishedAt(b)
			if !ta.Equal(tb) {
				return ta.After(tb)
			}
			return a.ID > b.ID
		}
		return a.ID < b.ID
	})
	w.WriteString("## The plan\n")
	fmt.Fprintf(w, "%d tasks: %d done, %d in progress, %d pending, %d failed, %d timed out, %d skipped.\n",
		len(tasks), counts[pm.TaskDone], counts[pm.TaskInProgress], counts[pm.TaskPending],
		counts[pm.TaskFailed], counts[pm.TaskTimedOut], counts[pm.TaskSkipped])
	isNamed := map[int]bool{}
	for _, id := range named {
		isNamed[id] = true
	}
	start := w.Len()
	listed := 0
	for _, t := range tasks {
		var line strings.Builder
		fmt.Fprintf(&line, "- #%d [%s", t.ID, statusOf(t))
		if openStatus(t) < 3 && t.Priority > 0 {
			fmt.Fprintf(&line, ", P%d", t.Priority)
		}
		line.WriteString("] " + oneLine(t.Title, 300))
		if isNamed[t.ID] {
			line.WriteString(" (in full below)")
		}
		line.WriteString("\n")
		if !isNamed[t.ID] {
			if len(t.DependsOn) > 0 && openStatus(t) < 3 {
				fmt.Fprintf(&line, "  depends on %s\n", taskList(t.DependsOn))
			}
			if openStatus(t) < 2 {
				if d := oneLine(t.Description, listedTextBytes); d != "" {
					line.WriteString("  " + d + "\n")
				}
			} else if why := outcomeOf(t, resultTextBytes); why != "" {
				line.WriteString("  " + why + "\n")
			}
		}
		if w.Len()-start+line.Len() > planBudget {
			break
		}
		w.WriteString(line.String())
		listed++
	}
	if rest := len(tasks) - listed; rest > 0 {
		fmt.Fprintf(w, "… and %d older finished tasks not listed here. A task named by its number in the "+
			"message is shown in full below.\n", rest)
	}
	w.WriteString("\n")
}

func writeNamed(w *strings.Builder, b ProjectBrief, named []int) {
	if b.State == nil || b.State.Plan == nil || len(named) == 0 {
		return
	}
	byID := map[int]*pm.Task{}
	for _, t := range b.State.Plan.Tasks {
		if t != nil {
			byID[t.ID] = t
		}
	}
	w.WriteString("## The tasks the message names\n")
	start := w.Len()
	for _, id := range named {
		t := byID[id]
		if t == nil {
			continue
		}
		var d strings.Builder
		writeTaskInFull(&d, t, b.Files[id])
		if w.Len()-start+d.Len() > namedBudget {
			fmt.Fprintf(w, "Task #%d: not shown, the message names more than fits.\n\n", id)
			continue
		}
		w.WriteString(d.String())
	}
}

func writeTaskInFull(w *strings.Builder, t *pm.Task, files []TaskFile) {
	fmt.Fprintf(w, "### Task #%d: %s\n", t.ID, oneLine(t.Title, 500))
	fmt.Fprintf(w, "Status: %s", statusOf(t))
	if t.Priority > 0 {
		fmt.Fprintf(w, ", priority %d", t.Priority)
	}
	if t.Role != "" {
		fmt.Fprintf(w, ", role %s", t.Role)
	}
	if t.Assignee != "" {
		fmt.Fprintf(w, ", assigned to %s", t.Assignee)
	}
	w.WriteString("\n")
	if t.StartedAt != nil {
		fmt.Fprintf(w, "Started: %s", t.StartedAt.UTC().Format("2006-01-02 15:04 UTC"))
		if t.CompletedAt != nil {
			fmt.Fprintf(w, ", finished %s", t.CompletedAt.UTC().Format("2006-01-02 15:04 UTC"))
		}
		w.WriteString("\n")
	}
	if t.ExecutorID != "" {
		fmt.Fprintf(w, "Ran on executor %s", t.ExecutorID)
		if t.ExecutorKind != "" {
			fmt.Fprintf(w, " (%s)", t.ExecutorKind)
		}
		w.WriteString("\n")
	}
	if len(t.DependsOn) > 0 {
		fmt.Fprintf(w, "Depends on: %s\n", taskList(t.DependsOn))
	}
	if len(t.Requirements) > 0 {
		keys := make([]string, len(t.Requirements))
		for i, id := range t.Requirements {
			keys[i] = fmt.Sprintf("R-%d", id)
		}
		fmt.Fprintf(w, "Implements: %s\n", strings.Join(keys, ", "))
	}
	if len(t.Tags) > 0 {
		fmt.Fprintf(w, "Tags: %s\n", strings.Join(t.Tags, ", "))
	}
	if d := strings.TrimSpace(t.Description); d != "" {
		fmt.Fprintf(w, "Description:\n%s\n", clip(d, namedTextBytes))
	}
	if r := strings.TrimSpace(t.Result); r != "" {
		fmt.Fprintf(w, "Result (what its run reported):\n%s\n", clip(r, namedTextBytes))
	}
	if t.Abort != nil && t.Abort.Reason != "" {
		fmt.Fprintf(w, "Not counted as done: %s\n", clip(t.Abort.Reason, 600))
	}
	if f := strings.TrimSpace(t.FailureDiagnosis); f != "" {
		fmt.Fprintf(w, "Failure diagnosis: %s\n", clip(f, 2<<10))
	}
	if len(t.Annotations) > 0 {
		w.WriteString("Notes:\n")
		notes := t.Annotations
		if len(notes) > 8 {
			notes = notes[len(notes)-8:]
		}
		for _, a := range notes {
			fmt.Fprintf(w, "- %s, %s: %s\n", a.Timestamp.UTC().Format("2006-01-02"), a.Author, clip(strings.TrimSpace(a.Text), 800))
		}
	}
	if len(files) > 0 {
		w.WriteString("Files attached to it:\n")
		for _, f := range files {
			kind := "a file its run produced"
			if f.Input {
				kind = "a file given to its agent"
			}
			fmt.Fprintf(w, "- %s (%s, %s, %s)", oneLine(f.Name, 200), kind, f.MediaType, humanBytes(f.Size))
			if f.Path != "" {
				fmt.Fprintf(w, " at %s", f.Path)
			}
			w.WriteString("\n")
			if f.Text != "" {
				fmt.Fprintf(w, "  Its text:\n%s\n", indent(f.Text, "  | "))
			}
		}
	}
	w.WriteString("\n")
}

func writeActivity(w *strings.Builder, s *state.ProjectState) {
	if s == nil {
		return
	}
	recent := s.LastNSteps(3)
	if len(recent) == 0 {
		return
	}
	w.WriteString("## Recent activity\n")
	for _, step := range recent {
		fmt.Fprintf(w, "- %s", oneLine(step.Task, 200))
		if !step.Time.IsZero() {
			fmt.Fprintf(w, " (%s", step.Time.UTC().Format("2006-01-02 15:04 UTC"))
			if step.Duration != "" {
				fmt.Fprintf(w, ", took %s", step.Duration)
			}
			w.WriteString(")")
		}
		w.WriteString("\n")
		if out := strings.TrimSpace(step.Output); out != "" {
			fmt.Fprintf(w, "%s\n", indent(clipTail(out, 600), "  | "))
		}
	}
	w.WriteString("\n")
}

func statusOf(t *pm.Task) string {
	if t.Status == "" {
		return string(pm.TaskPending)
	}
	return string(t.Status)
}

// outcomeOf is the one line a finished task is listed with: why it failed or
// was not counted, or what its run reported.
func outcomeOf(t *pm.Task, n int) string {
	if t.Abort != nil && t.Abort.Reason != "" {
		return "not counted as done: " + oneLine(t.Abort.Reason, n)
	}
	if (t.Status == pm.TaskFailed || t.Status == pm.TaskTimedOut) && strings.TrimSpace(t.FailureDiagnosis) != "" {
		return "failure: " + oneLine(t.FailureDiagnosis, n)
	}
	if r := oneLine(t.Result, n); r != "" {
		return "result: " + r
	}
	return ""
}

func finishedAt(t *pm.Task) time.Time {
	if t.CompletedAt != nil {
		return *t.CompletedAt
	}
	if t.StartedAt != nil {
		return *t.StartedAt
	}
	return time.Time{}
}

func taskList(ids []int) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = "#" + strconv.Itoa(id)
	}
	return strings.Join(parts, ", ")
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}

// oneLine is s with its whitespace collapsed, clipped to n bytes.
func oneLine(s string, n int) string {
	return clip(strings.Join(strings.Fields(s), " "), n)
}

// clip cuts s to at most n bytes at a rune boundary, marking a cut with "…".
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - len("…")
	if cut < 0 {
		cut = 0
	}
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// clipTail keeps the last n bytes of s, where a step's outcome is.
func clipTail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := len(s) - n + len("…")
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	return "…" + s[cut:]
}

func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}
