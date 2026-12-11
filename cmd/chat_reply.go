package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/attachments"
	"github.com/blechschmidt/cloop/pkg/chat"
	"github.com/blechschmidt/cloop/pkg/clijson"
	"github.com/blechschmidt/cloop/pkg/memory"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/spf13/cobra"
)

var (
	chatReplyMessage      string
	chatReplyHistory      string
	chatReplyProvider     string
	chatReplyModel        string
	chatReplyTimeout      time.Duration
	chatReplyJSON         bool
	chatReplyRequirements string
)

// chatRouteTimeout bounds the first of the two model calls: reading which kind
// of message it is takes a short answer.
const chatRouteTimeout = 90 * time.Second

// chatInlineTextBytes bounds the text of one attached file an answer is shown,
// and chatInlineFiles how many of a task's files are shown that way.
const (
	chatInlineTextBytes = 6 << 10
	chatInlineFiles     = 3
)

// chatReplyResult is what `cloop chat reply --json` reports: the answer to a
// question, or the command an instruction asks for, which the hub runs after
// checking it (chat.CheckCommand).
type chatReplyResult struct {
	Kind        string   `json:"kind"`
	Answer      string   `json:"answer,omitempty"`
	Command     string   `json:"command,omitempty"`
	Args        []string `json:"args,omitempty"`
	Explanation string   `json:"explanation,omitempty"`
}

// chatReplyCmd answers, or routes, one message sent to the dashboard's Chat
// tab (Task 20536), on the executor the project runs on and with the caller's
// Claude account, like the plan assistant's `cloop plan chat`. Neither of its
// two model calls can act: the first reads the message and says whether it is
// a question or an instruction; for a question, the second answers it from the
// project's state and files with tools that only read. An instruction is
// reported as the command it asks for. Hidden: the conversation arrives as an
// argument, which is the hub's to build.
var chatReplyCmd = &cobra.Command{
	Use:    "reply",
	Short:  "Internal: answer or route one message of the dashboard's chat",
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		fail := func(err error) error {
			if chatReplyJSON {
				return failFramed(err)
			}
			return err
		}
		workdir, _ := os.Getwd()
		msg := strings.TrimSpace(chatReplyMessage)
		if msg == "" {
			return fail(fmt.Errorf("--message is required"))
		}
		var history []chat.PlanMessage
		if strings.TrimSpace(chatReplyHistory) != "" {
			if err := json.Unmarshal([]byte(chatReplyHistory), &history); err != nil {
				return fail(fmt.Errorf("--history is not a JSON list of {role, content}: %w", err))
			}
		}
		if chatReplyTimeout <= 0 {
			return fail(fmt.Errorf("--timeout must be positive"))
		}

		// A project with no state yet is still answered: the prompt says so.
		s, _ := state.Load(workdir)
		prov, model, err := helperProvider(workdir, s, chatReplyProvider, chatReplyModel)
		if err != nil {
			return fail(fmt.Errorf("provider: %w", err))
		}
		ctx, cancel := context.WithTimeout(context.Background(), chatReplyTimeout)
		defer cancel()

		// Which is it? The router sees the message, the conversation and the
		// commands, nothing of the project's contents.
		lines, known := chatCommands(rootCmd)
		routeTimeout := chatRouteTimeout
		if chatReplyTimeout < routeTimeout {
			routeTimeout = chatReplyTimeout
		}
		routeCtx, routeCancel := context.WithTimeout(ctx, routeTimeout)
		res, err := prov.Complete(routeCtx, chat.RoutePrompt(msg, history, lines), provider.Options{
			Model:    model,
			WorkDir:  workdir,
			Timeout:  routeTimeout,
			ReadOnly: true,
		})
		routeCancel()
		if err != nil {
			return fail(fmt.Errorf("reading the message: %w", err))
		}
		output := ""
		if res != nil {
			output = res.Output
		}
		route := chat.ParseRoute(output, known)
		if route.Kind == chat.RouteCommand {
			route.Args = chat.WithoutConfirmation(commandPath(route.Command, route.Args), route.Args)
			out := chatReplyResult{Kind: chat.RouteCommand, Command: route.Command, Args: route.Args, Explanation: route.Explanation}
			if chatReplyJSON {
				return clijson.Emit(os.Stdout, out)
			}
			fmt.Printf("cloop %s\n", chat.CommandLine(route.Command, route.Args))
			if route.Explanation != "" {
				fmt.Println(route.Explanation)
			}
			return nil
		}

		// A question: answered from the project, by a call that only reads.
		var plan *pm.Plan
		if s != nil {
			plan = s.Plan
		}
		named := chat.NamedTasks(msg, plan)
		if len(named) == 0 {
			// "Why did it fail?" names the task the last turn was about.
			for i := len(history) - 1; i >= 0 && i >= len(history)-2 && len(named) == 0; i-- {
				named = chat.NamedTasks(history[i].Content, plan)
			}
		}
		brief := chat.ProjectBrief{Name: filepath.Base(workdir), Dir: workdir, State: s, Files: chatTaskFiles(workdir, named)}
		given := cmd.Flags().Changed("requirements")
		if given || s != nil {
			if reqs, err := plannerRequirementStatus(workdir, plan, chatReplyRequirements, given); err != nil {
				fmt.Fprintf(os.Stderr, "warning: the requirement status is unreadable, answering without it: %v\n", err)
			} else if !reqs.Empty() {
				brief.Requirements = reqs.Section()
			}
		}
		if mem, err := memory.Load(workdir); err == nil && mem != nil {
			brief.Memory = mem.FormatForPrompt(10)
		}
		remaining := chatReplyTimeout
		if dl, ok := ctx.Deadline(); ok {
			remaining = time.Until(dl)
		}
		if remaining <= 0 {
			return fail(fmt.Errorf("no time is left to answer within --timeout %s", chatReplyTimeout))
		}
		res, err = prov.Complete(ctx, chat.AnswerPrompt(brief, history, msg, named), provider.Options{
			Model:    model,
			WorkDir:  workdir,
			Timeout:  remaining,
			ReadOnly: true,
		})
		if err != nil {
			return fail(err)
		}
		answer := ""
		if res != nil {
			answer = strings.TrimSpace(res.Output)
		}
		if answer == "" {
			return fail(errors.New("the model returned an empty answer"))
		}
		if chatReplyJSON {
			return clijson.Emit(os.Stdout, chatReplyResult{Kind: chat.RouteQuestion, Answer: answer})
		}
		fmt.Println(answer)
		return nil
	},
}

// chatCommands lists the top-level commands the chat can run, one
// "name — what it does" line each, and reports whether a name is one of them.
func chatCommands(root *cobra.Command) ([]string, func(string) bool) {
	names := map[string]bool{}
	var lines []string
	for _, c := range root.Commands() {
		name := c.Name()
		if c.Hidden || name == "ask" || chat.CommandRefusal(name) != "" || !c.IsAvailableCommand() {
			continue
		}
		names[name] = true
		line := name
		if c.Short != "" {
			line += " — " + c.Short
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	return lines, func(name string) bool { return names[name] }
}

// commandPath is the path of the command `cloop <command> <args...>` runs,
// "task add" for `cloop task add …`, as far as rootCmd resolves it.
func commandPath(command string, args []string) string {
	c, _, err := rootCmd.Find(append([]string{command}, args...))
	if err != nil || c == nil || c == rootCmd {
		return command
	}
	return strings.TrimPrefix(c.CommandPath(), rootCmd.Name()+" ")
}

// chatTaskFiles lists the files attached to the named tasks, with the text of
// the short ones. Best effort: a project with no database or store has none.
func chatTaskFiles(workdir string, named []int) map[int][]chat.TaskFile {
	if len(named) == 0 {
		return nil
	}
	dbPath := state.DBPath(workdir)
	if _, err := os.Stat(dbPath); err != nil {
		return nil
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil
	}
	defer db.Close()
	out := map[int][]chat.TaskFile{}
	store := statedb.AttachmentStoreDir(dbPath)
	for _, id := range named {
		rows, err := db.TaskAttachments(id)
		if err != nil {
			continue
		}
		inline := 0
		for _, row := range rows {
			f := chat.TaskFile{Name: row.Name, MediaType: row.MediaType, Size: row.Size,
				Input: row.Role == statedb.AttachmentRoleInput}
			if row.Unavailable == "" && statedb.ValidAttachmentID(row.ID) {
				if rel, err := filepath.Rel(workdir, filepath.Join(store, row.ID)); err == nil {
					f.Path = rel
				}
				if inline < chatInlineFiles {
					if text := attachmentText(dbPath, row); text != "" {
						f.Text = text
						inline++
					}
				}
			}
			out[id] = append(out[id], f)
		}
	}
	return out
}

// attachmentText is the start of an attached file when it reads as text, or
// "". The file is opened through the store's checks (attachments.Open): the
// store is in a workload's reach.
func attachmentText(dbPath string, row statedb.AttachmentRow) string {
	if strings.HasPrefix(strings.ToLower(row.MediaType), "image/") {
		return ""
	}
	f, _, err := attachments.Open(dbPath, row)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, chatInlineTextBytes)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return ""
	}
	buf = buf[:n]
	if bytes.IndexByte(buf, 0) >= 0 {
		return ""
	}
	// A cut inside a character drops its start.
	for i := 0; i < utf8.UTFMax && len(buf) > 0 && !utf8.Valid(buf); i++ {
		buf = buf[:len(buf)-1]
	}
	if !utf8.Valid(buf) {
		return ""
	}
	text := strings.TrimSpace(string(buf))
	if int64(n) < row.Size {
		text += "\n… (the first " + attachments.HumanBytes(int64(n)) + " of " + attachments.HumanBytes(row.Size) + ")"
	}
	return text
}

func init() {
	chatReplyCmd.Flags().StringVar(&chatReplyMessage, "message", "", "The message to answer")
	chatReplyCmd.Flags().StringVar(&chatReplyHistory, "history", "", "Earlier turns, as a JSON list of {role, content}")
	chatReplyCmd.Flags().StringVar(&chatReplyProvider, "provider", "", "AI provider to use (default: the project's)")
	chatReplyCmd.Flags().StringVar(&chatReplyModel, "model", "", "Model override for the AI provider")
	chatReplyCmd.Flags().DurationVar(&chatReplyTimeout, "timeout", 4*time.Minute, "Time for both model calls together")
	chatReplyCmd.Flags().BoolVar(&chatReplyJSON, "json", false, "Report the answer or the command as framed JSON, for the hub")
	chatReplyCmd.Flags().StringVar(&chatReplyRequirements, "requirements", "", "The requirement status summary, as JSON (the hub's)")
	chatCmd.AddCommand(chatReplyCmd)
}
