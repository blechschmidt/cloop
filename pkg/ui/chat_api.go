package ui

// chat_api.go: the dashboard's Chat tab (Task 20536). A message sent to a
// project's chat is a question about that project, which is answered, or an
// instruction, which is carried out by running one cloop command.
//
// The hub dispatches `cloop chat reply` to the project's executor with the
// caller's Claude account, as it does the plan assistant's `cloop plan chat`
// (Task 20442). That subcommand reads the message with one model call and,
// for a question, answers it with a second that is given the project and can
// read its files but has no tool that writes. For an instruction it reports
// the command; the hub checks it (chat.CheckCommand) and runs it as a
// workload of its own on the same executor, which is how `cloop do` ran
// commands for this tab before.
//
// Before, every message went to `cloop do`, which can only turn text into a
// command: a question came back as the dispatcher's transcript around the
// output of whatever it picked, `cloop ask` on a good day and `cloop status`
// on another. A cloop too old to know `chat reply` is still asked that way.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/chat"
	"github.com/blechschmidt/cloop/pkg/clijson"
)

const (
	// chatReplyCallTimeout is the time `cloop chat reply` has for its two
	// model calls; chatReplyDispatchTimeout adds the workload's start.
	chatReplyCallTimeout     = 4 * time.Minute
	chatReplyDispatchTimeout = chatReplyCallTimeout + time.Minute

	// maxChatMessageBytes bounds a message. It travels to the executor as one
	// argument, which Linux caps at 128 KiB.
	maxChatMessageBytes = 32 << 10

	// maxChatHistoryArgBytes bounds the earlier turns as they travel, encoded,
	// in the same kind of argument.
	maxChatHistoryArgBytes = 96 << 10

	// maxChatReplyBytes bounds what a reply keeps of a command's output, which
	// is held in the hub's memory with the conversation.
	maxChatReplyBytes = 64 << 10
)

// Kinds of reply.
const (
	chatKindAnswer  = "answer"
	chatKindCommand = "command"
)

// chatReply is what POST /api/chat answers.
type chatReply struct {
	OK bool `json:"ok"`
	// Kind is chatKindAnswer for a question answered and chatKindCommand for
	// an instruction carried out; empty when the message got neither.
	Kind     string `json:"kind,omitempty"`
	Response string `json:"response"`
	// Action is the command an instruction ran, as `cloop <action>`.
	Action string `json:"action,omitempty"`
}

// chatReplyResult is what `cloop chat reply --json` reports (cmd/chat_reply.go).
type chatReplyResult struct {
	Kind        string   `json:"kind"`
	Answer      string   `json:"answer"`
	Command     string   `json:"command"`
	Args        []string `json:"args"`
	Explanation string   `json:"explanation"`
}

// handleChat answers or carries out one message sent to a project's chat.
// POST /api/chat  {"message":"..."}
func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	workDir := s.resolveWorkDir(r)
	if s.routeProjectAffinity(w, r, ownerChat, workDir) {
		return
	}
	var req struct {
		Message string `json:"message"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		jsonErr(w, "message required", http.StatusBadRequest)
		return
	}
	if len(msg) > maxChatMessageBytes {
		jsonErr(w, fmt.Sprintf("message too long (max %d KiB)", maxChatMessageBytes>>10), http.StatusBadRequest)
		return
	}

	// Whatever would refuse the dispatch is answered first, with the status
	// its kind carries — a sandbox with no Claude login is the 409 the
	// dashboard opens the credential dialog on — and before the message is
	// stored: a refused request leaves no half of a conversation behind.
	clear := s.harnessClearanceFor(r, workDir)
	if s.refuseModelCallDispatch(w, clear) {
		return
	}

	key := s.chatKey(r, workDir)
	earlier := s.chatTurns(key)
	s.appendChatMessage(key, ChatMessage{Role: "user", Content: msg, Timestamp: time.Now()})
	reply := s.replyToChat(r, workDir, msg, earlier)
	s.appendChatMessage(key, ChatMessage{Role: "assistant", Content: reply.Response, Timestamp: time.Now(), Action: reply.Action})
	jsonOK(w, reply)
}

// replyToChat asks the project's executor about msg and carries out what it
// says: the answer, or the command. Each dispatch settles a clearance of its
// own (tests/arch).
func (s *Server) replyToChat(r *http.Request, workDir string, msg string, earlier []chat.PlanMessage) chatReply {
	history, err := encodeChatTurns(earlier)
	if err != nil {
		return chatReply{Response: "Failed: the conversation could not be encoded: " + err.Error()}
	}
	// Where the requirements stand, for questions about them. Best effort.
	reqs, rerr := requirementStatusFor(workDir)
	if rerr != nil {
		fmt.Fprintf(os.Stderr, "ui: chat for %s goes without the requirement status: %v\n", workDir, rerr)
	}
	args := append([]string{"chat", "reply", "--message=" + msg, "--history=" + history,
		"--timeout", chatReplyCallTimeout.String(), "--json"}, requirementsStatusArgs(reqs)...)
	out, runErr := runCloopSubcommandFor(r.Context(), s.selfExe(), workDir, chatReplyDispatchTimeout,
		s.claudeEnvResolver(r), s.harnessClearanceFor(r, workDir), args...)
	if runErr != nil && olderChatCloop(out) {
		return s.chatThroughDo(r, workDir, msg)
	}

	var res chatReplyResult
	payload, perr := clijson.Extract(out)
	if perr == nil {
		var failed modelCallFailure
		if json.Unmarshal(payload, &failed) == nil && failed.Error != "" {
			return chatReply{Response: "Failed: " + failed.Error}
		}
		if runErr == nil {
			if uerr := json.Unmarshal(payload, &res); uerr != nil {
				return chatReply{Response: "Failed: could not read the reply: " + uerr.Error()}
			}
		}
	}
	if runErr != nil {
		return chatReply{Response: "Failed: " + modelCallReason(out, runErr)}
	}
	if perr != nil {
		return chatReply{Response: "Failed: " + perr.Error()}
	}

	switch res.Kind {
	case chat.RouteQuestion:
		answer := strings.TrimSpace(res.Answer)
		if answer == "" {
			return chatReply{Response: "Failed: the model returned an empty answer"}
		}
		return chatReply{OK: true, Kind: chatKindAnswer, Response: clipChatReply(answer)}
	case chat.RouteCommand:
		return s.runChatCommand(r, workDir, res)
	}
	return chatReply{Response: fmt.Sprintf("Failed: the reply was neither an answer nor a command (kind %q)", res.Kind)}
}

// runChatCommand runs the command an instruction routed to, on the project's
// executor, after holding it to the chat's rules again: the route came from
// whichever cloop the executor runs.
func (s *Server) runChatCommand(r *http.Request, workDir string, res chatReplyResult) chatReply {
	line := chat.CommandLine(res.Command, res.Args)
	if err := chat.CheckCommand(res.Command, res.Args); err != nil {
		return chatReply{Kind: chatKindCommand, Action: line, Response: "Not run: " + err.Error()}
	}
	argv := append([]string{res.Command}, res.Args...)
	out, err := runCloopSubcommandFor(r.Context(), s.selfExe(), workDir, chatSubprocessTimeout,
		s.claudeEnvResolver(r), s.harnessClearanceFor(r, workDir), argv...)
	text := clipChatReply(strings.TrimSpace(string(out)))
	if err != nil {
		if text != "" {
			text += "\n\n"
		}
		return chatReply{Kind: chatKindCommand, Action: line, Response: text + "Failed: " + err.Error()}
	}
	if text == "" {
		text = "Done."
		if res.Explanation != "" {
			text = "Done: " + res.Explanation
		}
	}
	return chatReply{OK: true, Kind: chatKindCommand, Action: line, Response: text}
}

// chatThroughDo is the tab as it was: the message to `cloop do`, which
// interprets it as a command and runs it. For an executor whose cloop does not
// know `chat reply` — a device's own, older binary.
//
// --yes is not a convenience here, it is the only way this works at all:
// `cloop do` otherwise asks "Execute the command above? [y/N]" on a stdin
// that no executor connects to a terminal, reads nothing, and cancels every
// message (Task 48). "--" ends the flags, so a message that opens with a dash
// is the instruction to interpret and not an option.
func (s *Server) chatThroughDo(r *http.Request, workDir string, msg string) chatReply {
	out, err := runCloopSubcommandFor(r.Context(), s.selfExe(), workDir, chatSubprocessTimeout,
		s.claudeEnvResolver(r), s.harnessClearanceFor(r, workDir), "do", "--yes", "--", msg)
	text := clipChatReply(strings.TrimSpace(string(out)))
	if text == "" {
		if err == nil {
			text = "Command executed successfully."
		} else {
			text = "Failed: " + err.Error()
		}
	}
	return chatReply{OK: err == nil, Response: text}
}

// olderChatCloop reports whether out says the cloop that ran `chat reply`
// does not know it.
func olderChatCloop(out []byte) bool {
	return bytes.Contains(out, []byte("unknown flag: --message")) ||
		bytes.Contains(out, []byte(`unknown command "reply"`))
}

// encodeChatTurns is the earlier turns as `--history` carries them: the latest
// that fit (chat.RecentTurns), and fewer still if their encoding would not fit
// in one argument.
func encodeChatTurns(earlier []chat.PlanMessage) (string, error) {
	turns := chat.RecentTurns(earlier)
	if turns == nil {
		turns = []chat.PlanMessage{}
	}
	for {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		// A '<' is three bytes, not six, so a turn quoting HTML or Go
		// generics costs what it is.
		enc.SetEscapeHTML(false)
		if err := enc.Encode(turns); err != nil {
			return "", err
		}
		if buf.Len() <= maxChatHistoryArgBytes || len(turns) == 0 {
			return strings.TrimSpace(buf.String()), nil
		}
		turns = turns[1:]
	}
}

// clipChatReply bounds a reply kept in the conversation.
func clipChatReply(s string) string {
	if len(s) <= maxChatReplyBytes {
		return s
	}
	cut := maxChatReplyBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n… (cut: longer than the chat keeps)"
}

// chatKey names the conversation a request belongs to: its project's, and on
// a hub with single sign-on the caller's own within it, so nobody is shown
// another person's questions or answered in the light of them.
func (s *Server) chatKey(r *http.Request, workDir string) string {
	if !s.oidcEnabled() {
		return workDir
	}
	return workDir + "\x00" + s.viewerKey(r)
}

// chatTurns is the conversation kept under key, as the turns a reply is
// given.
func (s *Server) chatTurns(key string) []chat.PlanMessage {
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	hist := s.chatHistories[key]
	turns := make([]chat.PlanMessage, 0, len(hist))
	for _, m := range hist {
		turns = append(turns, chat.PlanMessage{Role: m.Role, Content: m.Content})
	}
	return turns
}

// appendChatMessage adds msg to the conversation kept under key and trims it
// to the most recent maxChatHistoryPerWorkDir entries. The trim copies into a
// fresh slice so the dropped messages' backing array is released to the GC —
// a plain re-slice would keep the entire prior history pinned in memory for
// the lifetime of the daemon.
func (s *Server) appendChatMessage(key string, msg ChatMessage) {
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	hist := append(s.chatHistories[key], msg)
	if len(hist) > maxChatHistoryPerWorkDir {
		keep := make([]ChatMessage, maxChatHistoryPerWorkDir)
		copy(keep, hist[len(hist)-maxChatHistoryPerWorkDir:])
		hist = keep
	}
	s.chatHistories[key] = hist
}

// handleChatHistory returns the caller's conversation in the project's chat.
// GET /api/chat/history
func (s *Server) handleChatHistory(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	// The history is held by the hub member that served the conversation
	// (Task 20354).
	if s.routeToOwner(w, r, ownerChat, workDir) {
		return
	}
	key := s.chatKey(r, workDir)
	s.chatMu.Lock()
	hist := s.chatHistories[key]
	h := make([]ChatMessage, len(hist))
	copy(h, hist)
	s.chatMu.Unlock()
	jsonOK(w, h)
}

// handleChatHistoryClear forgets the caller's conversation in the project's
// chat, so the next message starts a new one.
// DELETE /api/chat/history
func (s *Server) handleChatHistoryClear(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	if s.routeToOwner(w, r, ownerChat, workDir) {
		return
	}
	key := s.chatKey(r, workDir)
	s.chatMu.Lock()
	delete(s.chatHistories, key)
	s.chatMu.Unlock()
	jsonOK(w, map[string]bool{"ok": true})
}
