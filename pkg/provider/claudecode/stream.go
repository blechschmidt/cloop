package claudecode

// stream.go runs the CLI so that what the model is doing can be watched while
// it does it (provider.Options.OnActivity, Task 20559).
//
// With --output-format text the CLI is silent until the turn is over, which for
// a task can be an hour. With stream-json it prints one JSON event per line as
// it goes: each piece of the model's thinking and text, each tool call and what
// it returned, and the same of the sub-agents it starts. An eventStream reads
// those lines and reports them.
//
// The call's outcome must not depend on whether somebody was watching. The
// last event of a turn carries the text that --output-format text prints, and
// eventStream.output rebuilds exactly what that format would have printed from
// it, errors included — so the auth classification in runCLI, the TASK_*
// signals and the refusal patterns all read what they always read.
//
// What the events say of tokens and cost is deliberately not returned. The
// text format reports none, so this provider never has; reporting them only
// while a project is watched would start charging budgets, and double-count a
// sandboxed run the hub's model relay already meters, on a switch that is
// about what is shown.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/provider"
)

// streamFlag is one of the flags a watched call adds. A CLI that does not know
// one answers every call that passes it with "unknown option", so a rejected
// flag is not passed again by this process: what is shown gets poorer, and the
// call works.
type streamFlag struct {
	name string
	args []string
	// required marks a flag without which there is no stream to read. Rejected,
	// calls go back to the text format and nothing is shown.
	required bool
	rejected atomic.Bool
}

var streamFlags = []*streamFlag{
	{name: "--output-format", args: []string{"stream-json"}, required: true},
	// The CLI refuses stream-json with --print unless it is verbose.
	{name: "--verbose", required: true},
	// Pieces of a message as they are written, rather than each message once
	// it is complete.
	{name: "--include-partial-messages"},
	// What sub-agents think and say. Without it only their tool calls arrive.
	{name: "--forward-subagent-text"},
	// The models from Claude Opus 4.7 on return their thinking blocks empty
	// unless a summary is asked for: without this flag, the stream shows that
	// the model thought and nothing of what. It changes what is returned, not
	// how much the model thinks or what the call costs.
	{name: "--thinking-display", args: []string{"summarized"}},
}

// streaming reports whether the CLI can be asked for events.
func streaming() bool {
	for _, f := range streamFlags {
		if f.required && f.rejected.Load() {
			return false
		}
	}
	return true
}

// outputArgs are the arguments that choose the CLI's output format: its events
// when somebody is watching, the final text otherwise.
func outputArgs(watched bool) []string {
	if !watched || !streaming() {
		return []string{"--output-format", "text"}
	}
	var args []string
	for _, f := range streamFlags {
		if !f.rejected.Load() {
			args = append(append(args, f.name), f.args...)
		}
	}
	return args
}

// rejectStreamFlag marks the stream flag a failed call was refused for, and
// reports whether there was one: "error: unknown option '--thinking-display'",
// or a value the CLI does not take.
func rejectStreamFlag(output string) bool {
	lower := strings.ToLower(output)
	if !strings.Contains(lower, "unknown option") && !strings.Contains(lower, "unknown argument") &&
		!strings.Contains(lower, "unrecognized option") && !strings.Contains(lower, "is invalid") {
		return false
	}
	for _, f := range streamFlags {
		if !f.rejected.Load() && strings.Contains(lower, f.name) {
			f.rejected.Store(true)
			return true
		}
	}
	return false
}

const (
	// maxEventBytes bounds one line of the stream. Events carry whole tool
	// results — a file the agent read, a screenshot in base64 — and are parsed
	// from memory; one longer than this is skipped. The event a turn ends with
	// holds what the model wrote in it, which is far below the bound.
	maxEventBytes = 32 << 20
	// maxPlainBytes bounds what is kept of lines that are not events, which
	// are read only when the CLI printed no result.
	maxPlainBytes = 64 << 10
	// maxSubjectRunes and maxLabelRunes bound what is reported of a tool call
	// and of a sub-agent's name. Less of either is shown (provider.Activity).
	maxSubjectRunes = 4 << 10
	maxLabelRunes   = 1 << 10
)

// eventStream reads the CLI's stream-json output. It is the command's Stdout:
// os/exec writes to it from one goroutine and has stopped once Wait returns, so
// nothing in it is locked.
type eventStream struct {
	emit func(provider.Activity)
	// dir is the call's working directory; paths under it are shown relative.
	dir string

	line     []byte // the line being read
	skipping bool   // it outgrew maxEventBytes: dropped up to its newline

	events  int      // lines that were events
	results []string // what the text format would have printed, per turn
	plain   []byte   // lines that were not events

	// answer and earlier are the last two things the agent itself said, for a
	// turn that ended without a result and for one cut off mid-answer.
	answer, earlier string

	// open is, per agent, the message whose pieces are arriving, so that the
	// complete message that follows is not shown a second time.
	open map[string]*openMessage
	// tools and agents name tool calls by their id: the tool, for the result
	// that says it failed, and what a call that started a sub-agent asked of
	// it, for the events that carry the call as their parent.
	tools, agents map[string]string
}

// openMessage is a message whose pieces are arriving.
type openMessage struct {
	id     string
	blocks map[int]provider.ActivityKind // by index: the block's kind
	shown  map[provider.ActivityKind]bool
}

func newEventStream(emit func(provider.Activity), dir string) *eventStream {
	return &eventStream{emit: emit, dir: dir,
		open: map[string]*openMessage{}, tools: map[string]string{}, agents: map[string]string{}}
}

// Write takes the CLI's output as it arrives. It never fails: an error here
// would close the CLI's stdout and end the task with it.
func (s *eventStream) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		piece, ended := p, i >= 0
		if ended {
			piece, p = p[:i], p[i+1:]
		} else {
			p = nil
		}
		if !s.skipping {
			if len(s.line)+len(piece) > maxEventBytes {
				s.skipping, s.line = true, nil
			} else {
				s.line = append(s.line, piece...)
			}
		}
		if ended {
			s.endLine()
		}
	}
	return n, nil
}

// close reads a last line that had no newline. Call it once the CLI is gone.
func (s *eventStream) close() {
	if len(s.line) > 0 || s.skipping {
		s.endLine()
	}
}

func (s *eventStream) endLine() {
	line := bytes.TrimSpace(s.line)
	s.line, s.skipping = s.line[:0], false
	// One large event must not hold its buffer for the rest of the call.
	if cap(s.line) > 1<<20 {
		s.line = nil
	}
	if len(line) == 0 {
		return
	}
	var ev cliEvent
	// A field whose type a later CLI changed is skipped and the rest of the
	// event read: ev.Type says whether there is one.
	if line[0] == '{' {
		_ = json.Unmarshal(line, &ev)
	}
	if ev.Type == "" {
		if room := maxPlainBytes - len(s.plain); room > 0 {
			s.plain = append(append(s.plain, line[:min(len(line), room)]...), '\n')
		}
		return
	}
	s.events++
	if ev.Type == "result" {
		s.result(line)
		return
	}
	s.remember(&ev)
	s.show(&ev)
}

// ── what the call returned ──────────────────────────────────────────────────

// incompleteNotice ends the answer the CLI gives for a reply the API cut off.
const incompleteNotice = "The response above may be incomplete."

// resultEvent is what a turn ends with: the text it would have printed.
type resultEvent struct {
	Subtype string          `json:"subtype"`
	IsError bool            `json:"is_error"`
	Result  string          `json:"result"`
	Errors  json.RawMessage `json:"errors"`
}

// result keeps what the turn that line ends would have printed. A CLI call has
// more than one turn when background work the agent started finished after its
// answer and the CLI told it so; the text format prints each.
func (s *eventStream) result(line []byte) {
	var ev resultEvent
	_ = json.Unmarshal(line, &ev)
	var errs []string
	_ = json.Unmarshal(ev.Errors, &errs)
	firstError := func(otherwise string) string {
		if len(errs) > 0 && strings.TrimSpace(errs[0]) != "" {
			return errs[0]
		}
		return otherwise
	}
	text := ev.Result
	switch ev.Subtype {
	case "success", "":
		if ev.IsError && strings.HasSuffix(text, incompleteNotice) && s.answer == text && s.earlier != "" {
			// "The response above" is what the agent said before the notice.
			text = s.earlier + "\n" + text
		}
	case "error_during_execution":
		text = "Execution error"
	case "error_max_turns":
		text = "Error: " + firstError("Reached max turns")
	case "error_max_budget_usd":
		text = "Error: Exceeded USD budget"
	case "error_max_structured_output_retries":
		text = "Error: " + firstError("Failed to provide valid structured output after maximum retries")
	default:
		if strings.TrimSpace(text) == "" {
			text = "Error: " + firstError(strings.ReplaceAll(ev.Subtype, "_", " "))
		}
	}
	if strings.TrimSpace(text) != "" {
		s.results = append(s.results, strings.TrimRight(text, "\n"))
	}
	s.answer, s.earlier = "", ""
}

// output is what --output-format text would have printed. exited reports a CLI
// that ended by itself with status 0: only then does the last thing the agent
// said stand in for a result the CLI did not print.
func (s *eventStream) output(exited bool) string {
	switch {
	case len(s.results) > 0:
		return strings.Join(s.results, "\n\n")
	case exited && s.answer != "":
		return s.answer
	default:
		return string(s.plain)
	}
}

// ── what is shown ───────────────────────────────────────────────────────────

// cliEvent is the part of the CLI's events this file reads.
type cliEvent struct {
	Type    string `json:"type"`
	Subtype string `json:"subtype"`
	// Parent is the tool call that started the sub-agent the event is from.
	Parent          string `json:"parent_tool_use_id"`
	TaskDescription string `json:"task_description"`
	SubagentType    string `json:"subagent_type"`

	// assistant, user
	Message *struct {
		ID      string          `json:"id"`
		Content json.RawMessage `json:"content"`
	} `json:"message"`

	// stream_event
	Event *struct {
		Type    string `json:"type"`
		Index   int    `json:"index"`
		Message *struct {
			ID string `json:"id"`
		} `json:"message"`
		Block *struct {
			Type string `json:"type"`
		} `json:"content_block"`
		Delta *struct {
			Type     string `json:"type"`
			Text     string `json:"text"`
			Thinking string `json:"thinking"`
		} `json:"delta"`
	} `json:"event"`

	// system: api_retry, compact_boundary
	Attempt     int             `json:"attempt"`
	MaxRetries  int             `json:"max_retries"`
	RetryDelay  float64         `json:"retry_delay_ms"`
	ErrorStatus int             `json:"error_status"`
	Error       json.RawMessage `json:"error"`
	Compacted   *struct {
		PreTokens int `json:"pre_tokens"`
	} `json:"compact_metadata"`
}

// contentBlock is one block of a message.
type contentBlock struct {
	Type     string          `json:"type"`
	Text     string          `json:"text"`
	Thinking string          `json:"thinking"`
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Input    json.RawMessage `json:"input"`
	// tool_result
	ToolUseID string          `json:"tool_use_id"`
	IsError   bool            `json:"is_error"`
	Content   json.RawMessage `json:"content"`
}

func blocksOf(raw json.RawMessage) []contentBlock {
	var blocks []contentBlock
	if json.Unmarshal(raw, &blocks) != nil {
		return nil // a message whose content is a plain string: a prompt
	}
	return blocks
}

// remember keeps what the agent itself said, which output may need.
func (s *eventStream) remember(ev *cliEvent) {
	if ev.Type != "assistant" || ev.Parent != "" || ev.Message == nil {
		return
	}
	var said []string
	for _, b := range blocksOf(ev.Message.Content) {
		if b.Type == "text" && b.Text != "" {
			said = append(said, b.Text)
		}
	}
	if len(said) > 0 {
		s.answer, s.earlier = strings.Join(said, "\n"), s.answer
	}
}

// show reports ev to whoever is watching. A panic in here — an event no version
// of the CLI has printed yet, a bug in what draws it — ends the showing, never
// the call: this runs on a goroutine of os/exec's, where it would take the
// whole run down.
func (s *eventStream) show(ev *cliEvent) {
	if s.emit == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			s.emit = nil
			fmt.Fprintf(os.Stderr, "claudecode: what the agent is doing is no longer shown for this call: %v\n%s\n", r, debug.Stack())
		}
	}()
	switch ev.Type {
	case "stream_event":
		s.piece(ev)
	case "assistant":
		s.message(ev)
	case "user":
		s.toolResults(ev)
	case "system":
		s.notice(ev)
	}
}

// agent is the name the sub-agent an event is from goes by, "" for the agent
// itself.
func (s *eventStream) agent(ev *cliEvent) string {
	if ev.Parent == "" {
		return ""
	}
	for _, name := range []string{ev.TaskDescription, s.agents[ev.Parent], ev.SubagentType} {
		if name = provider.OneLine(name, maxLabelRunes); name != "" {
			return name
		}
	}
	return "sub-agent"
}

// piece shows the next piece of a message being written.
func (s *eventStream) piece(ev *cliEvent) {
	e := ev.Event
	if e == nil {
		return
	}
	m := s.open[ev.Parent]
	if e.Type == "message_start" || m == nil {
		m = &openMessage{blocks: map[int]provider.ActivityKind{}, shown: map[provider.ActivityKind]bool{}}
		if e.Message != nil {
			m.id = e.Message.ID
		}
		s.open[ev.Parent] = m
	}
	switch e.Type {
	case "content_block_start":
		if e.Block != nil {
			switch e.Block.Type {
			case "thinking":
				m.blocks[e.Index] = provider.ActivityThinking
			case "text":
				m.blocks[e.Index] = provider.ActivityText
			}
		}
	case "content_block_delta":
		if e.Delta == nil {
			return
		}
		a := provider.Activity{Agent: s.agent(ev)}
		switch e.Delta.Type {
		case "thinking_delta":
			a.Kind, a.Text = provider.ActivityThinking, e.Delta.Thinking
		case "text_delta":
			a.Kind, a.Text = provider.ActivityText, e.Delta.Text
		}
		if a.Text != "" {
			m.shown[a.Kind] = true
			s.emit(a)
		}
	case "content_block_stop":
		if kind := m.blocks[e.Index]; m.shown[kind] {
			s.emit(provider.Activity{Kind: kind, Agent: s.agent(ev), End: true})
		}
		delete(m.blocks, e.Index)
	}
}

// message shows a complete message: its tool calls, and what it says and
// thinks unless the pieces of it were shown as they came. A sub-agent's
// messages only arrive complete.
func (s *eventStream) message(ev *cliEvent) {
	if ev.Message == nil {
		return
	}
	who := s.agent(ev)
	var shown map[provider.ActivityKind]bool
	if m := s.open[ev.Parent]; m != nil && m.id != "" && m.id == ev.Message.ID {
		shown = m.shown
	}
	for _, b := range blocksOf(ev.Message.Content) {
		switch b.Type {
		case "thinking":
			if b.Thinking != "" && !shown[provider.ActivityThinking] {
				s.emit(provider.Activity{Kind: provider.ActivityThinking, Agent: who, Text: b.Thinking, End: true})
			}
		case "text":
			if b.Text != "" && !shown[provider.ActivityText] {
				s.emit(provider.Activity{Kind: provider.ActivityText, Agent: who, Text: b.Text, End: true})
			}
		case "tool_use", "server_tool_use":
			name, subject := toolCall(b.Name, b.Input, s.dir)
			if b.ID != "" {
				s.tools[b.ID] = name
				if startsAgent(b.Name) {
					s.agents[b.ID] = subject
				}
			}
			s.emit(provider.Activity{Kind: provider.ActivityTool, Agent: who, Tool: name, Text: subject})
		}
	}
}

// toolResults shows the tools that failed. What a tool returned otherwise —
// the contents of a file, the output of a command — is not shown: it is not
// what the agent did, there is a great deal of it, and it is where a project's
// own secrets are.
func (s *eventStream) toolResults(ev *cliEvent) {
	if ev.Message == nil {
		return
	}
	for _, b := range blocksOf(ev.Message.Content) {
		if b.Type != "tool_result" {
			continue
		}
		name := s.tools[b.ToolUseID]
		delete(s.tools, b.ToolUseID)
		if b.IsError {
			s.emit(provider.Activity{Kind: provider.ActivityToolError, Agent: s.agent(ev), Tool: name, Text: firstLine(b.Content)})
		}
	}
}

// notice shows what the CLI says for itself: an API call it repeats, which
// otherwise looks like an agent thinking for minutes, and a conversation it
// compacted.
func (s *eventStream) notice(ev *cliEvent) {
	var text string
	switch ev.Subtype {
	case "api_retry":
		var why string
		_ = json.Unmarshal(ev.Error, &why)
		why = strings.ReplaceAll(provider.OneLine(why, 60), "_", " ")
		text = "the API call failed"
		if ev.ErrorStatus > 0 {
			text += fmt.Sprintf(" with HTTP %d", ev.ErrorStatus)
		}
		if why != "" {
			text += " (" + why + ")"
		}
		text += "; repeating it"
		if d := time.Duration(ev.RetryDelay * float64(time.Millisecond)).Round(time.Second); d > 0 {
			text += " in " + d.String()
		}
		if ev.MaxRetries > 0 {
			text += fmt.Sprintf(", attempt %d of %d", ev.Attempt, ev.MaxRetries)
		}
	case "compact_boundary":
		text = "the conversation was compacted"
		if ev.Compacted != nil && ev.Compacted.PreTokens > 0 {
			text += fmt.Sprintf(" at %d tokens", ev.Compacted.PreTokens)
		}
	default:
		return
	}
	s.emit(provider.Activity{Kind: provider.ActivityNotice, Agent: s.agent(ev), Text: text})
}

// ── a tool call in one line ─────────────────────────────────────────────────

// startsAgent reports whether a tool can start a sub-agent: Agent, which was
// called Task, and Skill, for the skills that run in one.
func startsAgent(tool string) bool { return tool == "Agent" || tool == "Task" || tool == "Skill" }

// toolSubject names, per tool, the input that says what a call is about.
var toolSubject = map[string][]string{
	"Bash":         {"command"},
	"PowerShell":   {"command"},
	"Read":         {"file_path"},
	"Write":        {"file_path"},
	"Edit":         {"file_path"},
	"MultiEdit":    {"file_path"},
	"NotebookEdit": {"notebook_path"},
	"Grep":         {"pattern"},
	"Glob":         {"pattern"},
	"WebFetch":     {"url"},
	"WebSearch":    {"query"},
	"Agent":        {"description", "subagent_type"},
	"Task":         {"description", "subagent_type"},
	"Skill":        {"skill"},
}

// anySubject is where a tool this file does not know — an MCP server's, a later
// CLI's — is likely to say it.
var anySubject = []string{"description", "title", "subject", "query", "pattern", "command", "file_path", "path", "url", "name"}

// toolCall returns the name a tool is shown under and what the call is about.
func toolCall(tool string, input json.RawMessage, dir string) (name, subject string) {
	name = tool
	// mcp__<server>__<tool>
	if rest, ok := strings.CutPrefix(tool, "mcp__"); ok {
		name = strings.Replace(rest, "__", "/", 1)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(input, &fields) != nil {
		return name, ""
	}
	str := func(key string) string {
		var v string
		_ = json.Unmarshal(fields[key], &v)
		return strings.TrimSpace(v)
	}
	keys, known := toolSubject[tool]
	if !known {
		keys = anySubject
	}
	for _, key := range keys {
		if subject = str(key); subject == "" {
			continue
		}
		if strings.HasSuffix(key, "path") {
			subject = relativeTo(dir, subject)
		}
		break
	}
	if tool == "Grep" || tool == "Glob" {
		if in := relativeTo(dir, str("path")); in != "" && in != "." {
			subject += " in " + in
		}
	}
	return name, provider.OneLine(subject, maxSubjectRunes)
}

// relativeTo shows path relative to dir when it is inside it.
func relativeTo(dir, path string) string {
	if dir == "" || !filepath.IsAbs(path) {
		return path
	}
	if rel, err := filepath.Rel(dir, path); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
		return rel
	}
	return path
}

// exitCode is the line the CLI puts above the output of a command that failed.
var exitCode = regexp.MustCompile(`^Exit code \d+$`)

// firstLine returns the first line of a tool result that says something — a
// string, or the first text block of a list — and for a command that failed
// the exit code with the first line of what it printed.
func firstLine(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		for _, b := range blocksOf(raw) {
			if b.Type == "text" {
				text = b.Text
				break
			}
		}
	}
	// The CLI wraps some errors in a tag of its own.
	text = strings.NewReplacer("<tool_use_error>", "", "</tool_use_error>", "").Replace(text)
	if len(text) > 4<<10 {
		text = text[:4<<10]
		for len(text) > 0 && !utf8.ValidString(text) {
			text = text[:len(text)-1]
		}
	}
	first := ""
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		if first == "" && exitCode.MatchString(l) {
			first = l
			continue
		}
		if first != "" {
			l = first + ": " + l
		}
		return provider.OneLine(l, maxSubjectRunes)
	}
	return first
}
