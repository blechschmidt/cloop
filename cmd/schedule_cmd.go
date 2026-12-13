package cmd

// `cloop schedule` (Task 20546): a project's schedules from a terminal — add,
// list, show, edit, pause, resume, run now, history and rm.
//
// Two places hold the same schedules, and the command works with either:
//
//   - Local (the default): the project in the current directory, and the
//     control plane of the hub that serves it — the project's own directory,
//     or --hub-dir. This is the hub's operator with the files in front of
//     them, as `cloop task recurring` is: what they make is owned by the
//     project's owner and acts for them, and nothing asks whose it is.
//   - Remote (--project, or --hub): a project on a hub, through the
//     dashboard's own routes with the session `cloop login` stored, so the
//     hub decides exactly as it would for the dashboard's buttons — a viewer
//     may list and not change, an edit of somebody else's schedule needs
//     --take-over, adding and removing one may ask for a recent sign-in.
//
// Every definition is checked here first with the hub's own parser
// (pkg/schedule): a cron expression that could never fire, a zone this
// machine does not know or a schedule that would fire more often than every
// five minutes is refused before anything is sent or written.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/hubclient"
	"github.com/blechschmidt/cloop/pkg/requirements"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

var (
	schedHub, schedToken, schedProject, schedHubDir string
	schedJSON                                       bool

	schedName, schedCron, schedTZ, schedTitle, schedDesc string
	schedOverlap, schedMissed, schedReview, schedPreset  string
	schedPriority, schedMaxMinutes, schedLimit           int
	schedTags, schedReqs                                 []string
	schedDisabled, schedTakeOver                         bool
)

const scheduleLong = `A schedule adds a task to a project at set times — a security scan every
Monday, a dependency update every Tuesday — and the hub that serves the project
starts a run for it when none is going, acting for the schedule's owner.

Without --project or --hub, the commands work on the project in the current
directory and the control plane of the hub that serves it: the project's own
directory, unless --hub-dir names the hub's. With --project (its name, index or
path, as ` + "`cloop remote projects`" + ` lists them) they work on a project on a hub,
as the identity this terminal signed in as with ` + "`cloop login`" + `; the hub is the
default one, or --hub.

A schedule is named by its name or its id. Cron expressions have five fields —
minute, hour, day of month, month, day of week — read in --tz, an IANA zone;
a schedule may not fire more often than every five minutes.`

var scheduleCmd = &cobra.Command{
	Use:   "schedule",
	Short: "Add tasks to a project at set times: security scans, patching, deployments",
	Long:  scheduleLong,
}

var scheduleAddCmd = &cobra.Command{
	Use:   "add [name]",
	Short: "Add a schedule",
	Long: `Add a schedule to the project. Start from a preset with --preset, or give the
expression and the task yourself:

    cloop schedule add --preset security-scan --tz Europe/Berlin
    cloop schedule add "Nightly tests" --cron "0 2 * * *" --tz UTC \
        --title "Run the full test suite" --desc "Run it and file each failure as a task."
    cloop schedule add --preset update-deployment --tz Europe/Berlin   # off until you resume it

Presets: ` + strings.Join(schedule.PresetKeys(), ", ") + `. A preset's settings are a starting
point; any flag given overrides them. --review before puts a human review gate
ahead of each firing's task, so nothing of it runs until someone approves;
--review only makes each firing a review gate and nothing else.`,
	Args: cobra.MaximumNArgs(1),
	RunE: runScheduleAdd,
}

var scheduleListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the project's schedules, with each one's next and last firing",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		b, err := openSchedules(cmd)
		if err != nil {
			return err
		}
		defer b.close()
		list, err := b.list(remoteContext(cmd))
		if err != nil {
			return b.wrap(err)
		}
		out := cmd.OutOrStdout()
		if schedJSON {
			return json.NewEncoder(out).Encode(list)
		}
		if list.Feature {
			fmt.Fprintln(out, list.Note)
			return nil
		}
		if len(list.Schedules) == 0 {
			fmt.Fprintf(out, "%s has no schedules. Add one with `cloop schedule add`.\n", b.where())
			return nil
		}
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tSTATE\tFIRES\tNEXT\tLAST\tID")
		for _, s := range list.Schedules {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", truncateField(s.Name, 32), scheduleState(s),
				truncateField(orDash(s.Describe), 48), orDash(s.NextRunZone), lastFiringWords(s.Last), s.ID)
		}
		return w.Flush()
	},
}

var scheduleShowCmd = &cobra.Command{
	Use:   "show <schedule>",
	Short: "Show a schedule: when it fires next, the task it creates, its last firing",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		b, err := openSchedules(cmd)
		if err != nil {
			return err
		}
		defer b.close()
		s, err := resolveSchedule(remoteContext(cmd), b, args[0])
		if err != nil {
			return err
		}
		if schedJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(s)
		}
		printSchedule(cmd.OutOrStdout(), s)
		return nil
	},
}

var scheduleEditCmd = &cobra.Command{
	Use:   "edit <schedule>",
	Short: "Change a schedule: only what the flags name",
	Long: `Change a schedule. Only what the flags name changes; --name renames it. A
schedule acts for its owner, so on a hub a change to someone else's needs
--take-over, which makes it yours: its runs act for you from then on.`,
	Args: cobra.ExactArgs(1),
	RunE: runScheduleEdit,
}

var schedulePauseCmd = &cobra.Command{
	Use:   "pause <schedule>",
	Short: "Pause a schedule: it fires no more until resumed",
	Args:  cobra.ExactArgs(1),
	RunE:  func(cmd *cobra.Command, args []string) error { return runScheduleSwitch(cmd, args[0], false) },
}

var scheduleResumeCmd = &cobra.Command{
	Use:   "resume <schedule>",
	Short: "Resume a schedule from its next firing after now",
	Long: `Resume a schedule: it fires again from its next firing after now. On a hub,
resuming someone else's schedule needs --take-over, which makes it yours.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error { return runScheduleSwitch(cmd, args[0], true) },
}

var scheduleRunCmd = &cobra.Command{
	Use:   "run <schedule>",
	Short: "Fire a schedule now: create its task, and start a run when none is going",
	Long: `Fire a schedule now, out of turn: its task is created now, and a run of the
project is started when none is going — on a hub acting for you, locally for the
schedule's owner, at the next pass of the hub that serves the project. Its next
scheduled firing stays where it was. While an earlier task of the schedule is
unfinished, its overlap policy refuses this as it would refuse a firing.`,
	Args: cobra.ExactArgs(1),
	RunE: runScheduleNow,
}

var scheduleHistoryCmd = &cobra.Command{
	Use:   "history <schedule>",
	Short: "List a schedule's firings, newest first: what each created, or why it was skipped",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		b, err := openSchedules(cmd)
		if err != nil {
			return err
		}
		defer b.close()
		ctx := remoteContext(cmd)
		s, err := resolveSchedule(ctx, b, args[0])
		if err != nil {
			return err
		}
		h, err := b.history(ctx, s.ID, schedLimit)
		if err != nil {
			return b.wrap(err)
		}
		out := cmd.OutOrStdout()
		if schedJSON {
			return json.NewEncoder(out).Encode(h)
		}
		if len(h.Firings) == 0 {
			fmt.Fprintf(out, "%s has not fired yet.\n", s.Name)
			return nil
		}
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "FIRED\tOUTCOME\tTASK\tRUN\tREASON")
		for _, f := range h.Firings {
			when := orDash(f.FireAtZone)
			if f.RequestedBy != "" {
				when += " (run now, acting for " + f.RequestedBy + ")"
			}
			task := "-"
			if f.TaskID > 0 {
				task = fmt.Sprintf("#%d", f.TaskID)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", when, f.Outcome, task, orDash(f.Run), truncateField(orDash(f.Reason), 80))
		}
		return w.Flush()
	},
}

var scheduleRmCmd = &cobra.Command{
	Use:     "rm <schedule>",
	Aliases: []string{"remove", "delete"},
	Short:   "Delete a schedule; the tasks it created stay",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		b, err := openSchedules(cmd)
		if err != nil {
			return err
		}
		defer b.close()
		ctx := remoteContext(cmd)
		s, err := resolveSchedule(ctx, b, args[0])
		if err != nil {
			return err
		}
		if err := b.remove(ctx, s.ID); err != nil {
			return b.wrap(err)
		}
		if schedJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"ok": true, "id": s.ID, "name": s.Name})
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Deleted schedule %q. It fires no more; the tasks it created stay.\n", s.Name)
		return nil
	},
}

// ── the commands' work ──────────────────────────────────────────────────────

func runScheduleAdd(cmd *cobra.Command, args []string) error {
	spec := schedule.Spec{Enabled: true, Overlap: schedule.OverlapSkip, Missed: schedule.MissedRunOnce}
	if key := strings.TrimSpace(schedPreset); key != "" {
		p, ok := schedule.PresetByKey(key)
		if !ok {
			return fmt.Errorf("no preset %q: the presets are %s", key, strings.Join(schedule.PresetKeys(), ", "))
		}
		spec = p.Spec
	}
	if len(args) == 1 {
		spec.Name = args[0]
	}
	if err := applyScheduleFlags(cmd, &spec); err != nil {
		return err
	}
	if cmd.Flags().Changed("disabled") {
		spec.Enabled = !schedDisabled
	}
	if strings.TrimSpace(spec.TZ) == "" {
		// This machine's zone, as `cloop task recurring` has it: the person at
		// the terminal says when, by their own clock.
		spec.TZ = schedule.HostZone()
	}
	if strings.TrimSpace(spec.Name) == "" {
		return errors.New("a schedule needs a name: give it as the argument, or start from --preset")
	}
	if strings.TrimSpace(spec.Template.Title) == "" {
		spec.Template.Title = spec.Name
	}
	c, err := checkScheduleSpec(spec)
	if err != nil {
		return err
	}
	b, err := openSchedules(cmd)
	if err != nil {
		return err
	}
	defer b.close()
	s, err := b.create(remoteContext(cmd), c.Spec)
	if err != nil {
		return b.wrap(err)
	}
	out := cmd.OutOrStdout()
	if schedJSON {
		return json.NewEncoder(out).Encode(s)
	}
	fmt.Fprintf(out, "Added schedule %q (%s) to %s: it fires %s.\n", s.Name, s.ID, b.where(), orDash(s.Describe))
	if s.Enabled {
		fmt.Fprintf(out, "  Next: %s.\n", orDash(s.NextRunZone))
	} else {
		fmt.Fprintf(out, "  It is paused: `cloop schedule resume %s` turns it on.\n", quoteArg(s.Name))
	}
	b.afterWrite(out)
	return nil
}

func runScheduleEdit(cmd *cobra.Command, args []string) error {
	b, err := openSchedules(cmd)
	if err != nil {
		return err
	}
	defer b.close()
	ctx := remoteContext(cmd)
	s, err := resolveSchedule(ctx, b, args[0])
	if err != nil {
		return err
	}
	spec := s.Spec
	if err := applyScheduleFlags(cmd, &spec); err != nil {
		return err
	}
	if cmd.Flags().Changed("name") {
		spec.Name = schedName
	}
	c, err := checkScheduleSpec(spec)
	if err != nil {
		return err
	}
	got, err := b.update(ctx, s.ID, c.Spec, schedTakeOver)
	if err != nil {
		return b.wrap(err)
	}
	out := cmd.OutOrStdout()
	if schedJSON {
		return json.NewEncoder(out).Encode(got)
	}
	fmt.Fprintf(out, "Changed schedule %q: it fires %s.\n", got.Name, orDash(got.Describe))
	if got.Enabled {
		fmt.Fprintf(out, "  Next: %s.\n", orDash(got.NextRunZone))
	}
	if b.remote() && s.Owner != got.Owner {
		fmt.Fprintf(out, "  It is yours now: its runs act for %s.\n", got.Owner)
	}
	return nil
}

func runScheduleSwitch(cmd *cobra.Command, ref string, enabled bool) error {
	b, err := openSchedules(cmd)
	if err != nil {
		return err
	}
	defer b.close()
	ctx := remoteContext(cmd)
	s, err := resolveSchedule(ctx, b, ref)
	if err != nil {
		return err
	}
	got, err := b.setEnabled(ctx, s.ID, enabled, schedTakeOver)
	if err != nil {
		return b.wrap(err)
	}
	out := cmd.OutOrStdout()
	if schedJSON {
		return json.NewEncoder(out).Encode(got)
	}
	if !enabled {
		fmt.Fprintf(out, "Paused schedule %q: it fires no more until it is resumed.\n", got.Name)
		return nil
	}
	fmt.Fprintf(out, "Resumed schedule %q: next %s.\n", got.Name, orDash(got.NextRunZone))
	if b.remote() && s.Owner != got.Owner {
		fmt.Fprintf(out, "  It is yours now: its runs act for %s.\n", got.Owner)
	}
	b.afterWrite(out)
	return nil
}

func runScheduleNow(cmd *cobra.Command, args []string) error {
	b, err := openSchedules(cmd)
	if err != nil {
		return err
	}
	defer b.close()
	ctx := remoteContext(cmd)
	s, err := resolveSchedule(ctx, b, args[0])
	if err != nil {
		return err
	}
	r, err := b.run(ctx, s.ID)
	if err != nil {
		return b.wrap(err)
	}
	out := cmd.OutOrStdout()
	if schedJSON {
		return json.NewEncoder(out).Encode(r)
	}
	fmt.Fprintf(out, "Fired schedule %q now: it created task #%d.\n", s.Name, r.TaskID)
	fmt.Fprintf(out, "  %s\n", runWords(r.Run, r.Reason))
	b.afterWrite(out)
	return nil
}

// applyScheduleFlags writes the definition flags given into spec.
func applyScheduleFlags(cmd *cobra.Command, spec *schedule.Spec) error {
	f := cmd.Flags()
	if f.Changed("cron") {
		spec.Cron = schedCron
	}
	if f.Changed("tz") {
		spec.TZ = schedTZ
	}
	if f.Changed("title") {
		spec.Template.Title = schedTitle
	}
	if f.Changed("desc") {
		spec.Template.Description = schedDesc
	}
	if f.Changed("priority") {
		spec.Template.Priority = schedPriority
	}
	if f.Changed("max-minutes") {
		spec.Template.MaxMinutes = schedMaxMinutes
	}
	if f.Changed("tag") {
		spec.Template.Tags = nil
		for _, t := range schedTags {
			for _, part := range strings.Split(t, ",") {
				if part = strings.TrimSpace(part); part != "" && !strings.EqualFold(part, "none") {
					spec.Template.Tags = append(spec.Template.Tags, part)
				}
			}
		}
	}
	if f.Changed("requirement") {
		spec.Template.Requirements = nil
		if !(len(schedReqs) == 1 && strings.EqualFold(strings.TrimSpace(schedReqs[0]), "none")) {
			ids, err := requirements.ParseRefs(schedReqs)
			if err != nil {
				return err
			}
			spec.Template.Requirements = ids
		}
	}
	if f.Changed("review") {
		switch strings.ToLower(strings.TrimSpace(schedReview)) {
		case "none", "":
			spec.Template.HumanGate, spec.Template.GateBefore = false, false
		case "before":
			spec.Template.HumanGate, spec.Template.GateBefore = true, true
		case "only":
			spec.Template.HumanGate, spec.Template.GateBefore = true, false
			spec.Template.MaxMinutes, spec.Template.Requirements = 0, nil
		default:
			return fmt.Errorf("--review is none, before or only, not %q", schedReview)
		}
	}
	if f.Changed("overlap") {
		spec.Overlap = schedule.Overlap(schedOverlap)
	}
	if f.Changed("missed") {
		spec.Missed = schedule.Missed(schedMissed)
	}
	return nil
}

// checkScheduleSpec checks spec with the hub's own parser and floor, here,
// before anything is sent or written.
func checkScheduleSpec(spec schedule.Spec) (*schedule.Compiled, error) {
	c, err := spec.Compile(schedule.Limits{})
	if err != nil {
		return nil, errors.New(strings.ReplaceAll(err.Error(), "invalid schedule: ", ""))
	}
	return c, nil
}

// resolveSchedule names one of the project's schedules by its id or name.
func resolveSchedule(ctx context.Context, b scheduleBackend, ref string) (hubclient.Schedule, error) {
	ref = strings.TrimSpace(ref)
	list, err := b.list(ctx)
	if err != nil {
		return hubclient.Schedule{}, b.wrap(err)
	}
	for _, s := range list.Schedules {
		if s.ID == ref {
			return s, nil
		}
	}
	for _, s := range list.Schedules {
		if strings.EqualFold(s.Name, ref) {
			return s, nil
		}
	}
	return hubclient.Schedule{}, fmt.Errorf("%s has no schedule %q (see `cloop schedule list`)", b.where(), ref)
}

// ── what is printed ─────────────────────────────────────────────────────────

func scheduleState(s hubclient.Schedule) string {
	switch {
	case s.Problem != "":
		return "cannot fire"
	case s.Enabled && s.Due:
		return "due"
	case s.Enabled:
		return "enabled"
	case s.Note != "":
		return "disabled by cloop"
	}
	return "paused"
}

func lastFiringWords(f *hubclient.ScheduleFiring) string {
	if f == nil {
		return "-"
	}
	switch {
	case f.TaskID > 0:
		return fmt.Sprintf("#%d %s", f.TaskID, orDash(f.Run))
	case strings.HasPrefix(f.Outcome, "skipped_"):
		return strings.TrimPrefix(f.Outcome, "skipped_") + " skip"
	}
	return f.Outcome
}

// runWords says what a firing did about a run.
func runWords(run, reason string) string {
	with := func(s string) string {
		if reason != "" {
			return s + ": " + reason
		}
		return s
	}
	switch schedule.Run(run) {
	case schedule.RunStarted:
		return "A run of the project started for it."
	case schedule.RunHanded:
		return "The hub member holding the project's device started a run for it."
	case schedule.RunQueued:
		return with("Its run waits in the executor pool's queue")
	case schedule.RunJoined:
		return "A run of the project was already going, and takes it up."
	case schedule.RunGate:
		return "It is a review gate: approve it, then start a run."
	case schedule.RunHeld:
		return with("No run was started")
	case schedule.RunRefused:
		return with("No run was started")
	case schedule.RunFailed:
		return with("The run could not be started")
	case schedule.RunSettled:
		return with("Its run was settled already")
	}
	return "The hub that serves the project decides its run at its next pass, within 15 seconds."
}

func printSchedule(out io.Writer, s hubclient.Schedule) {
	fmt.Fprintf(out, "%s  (%s)\n", s.Name, s.ID)
	fmt.Fprintf(out, "  State:     %s\n", scheduleState(s))
	if s.Note != "" {
		fmt.Fprintf(out, "  Why:       %s\n", s.Note)
	}
	if s.Problem != "" {
		fmt.Fprintf(out, "  Problem:   %s\n", s.Problem)
	}
	fmt.Fprintf(out, "  Fires:     %s  (%q in %s)\n", orDash(s.Describe), s.Cron, s.TZ)
	fmt.Fprintf(out, "  Acts for:  %s\n", s.Owner)
	for i, t := range s.Next {
		label := "  Next:      "
		if i > 0 {
			label = "             "
		}
		fmt.Fprintf(out, "%s%s  (%s UTC)\n", label, t.Zone, t.At.UTC().Format("2006-01-02 15:04"))
	}
	fmt.Fprintf(out, "  Task:      %s\n", s.Template.Title)
	switch {
	case s.Template.GateOnly():
		fmt.Fprintf(out, "  Review:    each firing is a human review gate, and nothing else\n")
	case s.Template.HumanGate:
		fmt.Fprintf(out, "  Review:    a human review gate holds each firing's task until someone approves\n")
	}
	if s.Template.Priority > 0 {
		fmt.Fprintf(out, "  Priority:  %d\n", s.Template.Priority)
	}
	if len(s.Template.Tags) > 0 {
		fmt.Fprintf(out, "  Tags:      %s\n", strings.Join(s.Template.Tags, ", "))
	}
	if len(s.Template.Requirements) > 0 {
		fmt.Fprintf(out, "  Implements: %s\n", requirementKeys(s.Template.Requirements))
	}
	if s.Template.MaxMinutes > 0 {
		fmt.Fprintf(out, "  Time limit: %d minutes\n", s.Template.MaxMinutes)
	}
	fmt.Fprintf(out, "  Overlap:   %s    Missed runs: %s\n", s.Overlap, s.Missed)
	if s.Last != nil {
		fmt.Fprintf(out, "  Last:      %s — %s", orDash(s.Last.FireAtZone), lastFiringWords(s.Last))
		if s.Last.Reason != "" {
			fmt.Fprintf(out, " (%s)", s.Last.Reason)
		}
		fmt.Fprintln(out)
	}
	if desc := strings.TrimSpace(s.Template.Description); desc != "" {
		fmt.Fprintf(out, "\n%s\n", desc)
	}
}

// ── where the schedules are ─────────────────────────────────────────────────

// scheduleBackend is the project the commands work on: local or on a hub.
type scheduleBackend interface {
	list(ctx context.Context) (*hubclient.ScheduleList, error)
	create(ctx context.Context, spec schedule.Spec) (*hubclient.Schedule, error)
	update(ctx context.Context, id string, spec schedule.Spec, takeOver bool) (*hubclient.Schedule, error)
	setEnabled(ctx context.Context, id string, enabled, takeOver bool) (*hubclient.Schedule, error)
	remove(ctx context.Context, id string) error
	run(ctx context.Context, id string) (*hubclient.ScheduleRun, error)
	history(ctx context.Context, id string, limit int) (*hubclient.ScheduleHistory, error)
	// where names the project; remote reports a hub's.
	where() string
	remote() bool
	// wrap renders an error for the terminal; afterWrite says what a change
	// still waits for.
	wrap(err error) error
	afterWrite(out io.Writer)
	close()
}

// openSchedules opens the project the flags name: on a hub with --project or
// --hub, else the one in the current directory.
func openSchedules(cmd *cobra.Command) (scheduleBackend, error) {
	if strings.TrimSpace(schedProject) != "" || strings.TrimSpace(schedHub) != "" {
		if strings.TrimSpace(schedHubDir) != "" {
			return nil, errors.New("--hub-dir is for a project on this machine; --project and --hub name one on a hub")
		}
		return openRemoteSchedules(cmd)
	}
	return openLocalSchedules()
}

// remoteSchedules is a project on a hub.
type remoteSchedules struct {
	c *hubclient.Client
	p hubclient.Project
}

func openRemoteSchedules(cmd *cobra.Command) (*remoteSchedules, error) {
	if strings.TrimSpace(schedProject) == "" {
		return nil, errors.New("name the project on the hub with --project (its name, index or path; see `cloop remote projects`)")
	}
	c, err := hubClientFor(schedHub, schedToken)
	if err != nil {
		return nil, err
	}
	p, err := c.ResolveProject(remoteContext(cmd), schedProject)
	if err != nil {
		return nil, remoteErr(c, err)
	}
	return &remoteSchedules{c: c, p: p}, nil
}

func (r *remoteSchedules) list(ctx context.Context) (*hubclient.ScheduleList, error) {
	return r.c.Schedules(ctx, r.p.Idx)
}

func (r *remoteSchedules) create(ctx context.Context, spec schedule.Spec) (*hubclient.Schedule, error) {
	return r.c.CreateSchedule(ctx, r.p.Idx, spec)
}

func (r *remoteSchedules) update(ctx context.Context, id string, spec schedule.Spec, takeOver bool) (*hubclient.Schedule, error) {
	return r.c.UpdateSchedule(ctx, r.p.Idx, id, spec, takeOver)
}

func (r *remoteSchedules) setEnabled(ctx context.Context, id string, enabled, takeOver bool) (*hubclient.Schedule, error) {
	return r.c.SetScheduleEnabled(ctx, r.p.Idx, id, enabled, takeOver)
}

func (r *remoteSchedules) remove(ctx context.Context, id string) error {
	return r.c.DeleteSchedule(ctx, r.p.Idx, id)
}

func (r *remoteSchedules) run(ctx context.Context, id string) (*hubclient.ScheduleRun, error) {
	return r.c.RunSchedule(ctx, r.p.Idx, id)
}

func (r *remoteSchedules) history(ctx context.Context, id string, limit int) (*hubclient.ScheduleHistory, error) {
	return r.c.ScheduleHistory(ctx, r.p.Idx, id, limit)
}

func (r *remoteSchedules) where() string        { return fmt.Sprintf("%s on %s", r.p.Name, r.c.Base) }
func (r *remoteSchedules) remote() bool         { return true }
func (r *remoteSchedules) afterWrite(io.Writer) {}
func (r *remoteSchedules) close()               {}

func (r *remoteSchedules) wrap(err error) error {
	if ae, ok := hubclient.AsAPIError(err); ok && ae.Status == http.StatusConflict {
		if takeOver, _ := ae.Details["take_over"].(bool); takeOver {
			return fmt.Errorf("%s\nRun it again with --take-over to make it yours", ae.Message)
		}
	}
	return remoteErr(r.c, err)
}

// localSchedules is the project in the current directory and the control
// plane of the hub that serves it.
type localSchedules struct {
	project, hubDir string
	cp, pdb         *statedb.DB
	// owner is whom a schedule made here acts for: the project's owner, or
	// the hub's one operator; actor whom the audit rows name.
	owner, actor string
}

func openLocalSchedules() (*localSchedules, error) {
	wd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("resolve the working directory: %w", err)
	}
	project, err := filepath.Abs(wd)
	if err != nil {
		return nil, fmt.Errorf("resolve the project's path: %w", err)
	}
	pdbPath := state.DBPath(project)
	if _, err := os.Stat(pdbPath); err != nil {
		return nil, fmt.Errorf("no cloop project in %s (no %s): run 'cloop init' first, or name a project on a hub "+
			"with --project", project, pdbPath)
	}
	hubDir := project
	if strings.TrimSpace(schedHubDir) != "" {
		if hubDir, err = filepath.Abs(schedHubDir); err != nil {
			return nil, fmt.Errorf("resolve --hub-dir: %w", err)
		}
	}
	cpPath := state.DBPath(hubDir)
	if _, err := os.Stat(cpPath); err != nil {
		return nil, fmt.Errorf("no cloop control plane in %s (no %s): give --hub-dir the directory the hub runs in",
			hubDir, cpPath)
	}
	pdb, err := statedb.Open(pdbPath)
	if err != nil {
		return nil, fmt.Errorf("open the project's database: %w", err)
	}
	cp, err := statedb.Open(cpPath)
	if err != nil {
		_ = pdb.Close()
		return nil, fmt.Errorf("open the hub's control plane: %w", err)
	}
	l := &localSchedules{project: project, hubDir: hubDir, cp: cp.AsControlPlane(), pdb: pdb.AsProject(),
		owner: scheduleOwner(registryOwner(project)), actor: operatorActor()}
	// What still carries a recurrence from before schedules becomes one
	// first, as the hub does at its start.
	if _, err := statedb.MigrateLegacyRecurrence(l.cp, l.pdb, project,
		statedb.LegacyRecurrenceOptions{Owner: registryOwner(project), Actor: l.actor}); err != nil {
		l.close()
		return nil, fmt.Errorf("move the project's recurring tasks into schedules: %w", err)
	}
	return l, nil
}

func (l *localSchedules) list(context.Context) (*hubclient.ScheduleList, error) {
	scs, err := l.cp.Schedules(l.project)
	if err != nil {
		return nil, err
	}
	last, err := l.cp.LastFirings(l.project)
	if err != nil {
		return nil, err
	}
	floor, _ := schedule.Limits{}.Floor()
	out := &hubclient.ScheduleList{Project: filepath.Base(l.project), Path: l.project, Schedules: []hubclient.Schedule{},
		CanManage: true, CanRun: true, You: l.owner, Presets: schedule.Presets(),
		MinIntervalMinutes: int(floor / time.Minute), MaxSchedules: statedb.MaxSchedulesPerProject}
	now := time.Now()
	for _, sc := range scs {
		v := localScheduleView(sc, l.owner, now)
		if f, ok := last[sc.ID]; ok {
			fv := localFiringView(f, sc)
			v.Last = &fv
		}
		out.Schedules = append(out.Schedules, v)
	}
	return out, nil
}

func (l *localSchedules) change() statedb.ScheduleChange {
	return statedb.ScheduleChange{Actor: l.actor, ProjectDB: l.pdb}
}

func (l *localSchedules) create(_ context.Context, spec schedule.Spec) (*hubclient.Schedule, error) {
	sc, err := l.cp.CreateSchedule(l.project, l.owner, spec, l.change())
	if err != nil {
		return nil, err
	}
	v := localScheduleView(sc, l.owner, time.Now())
	return &v, nil
}

func (l *localSchedules) update(_ context.Context, id string, spec schedule.Spec, _ bool) (*hubclient.Schedule, error) {
	sc, err := l.cp.UpdateSchedule(l.project, id, spec, l.change())
	if err != nil {
		return nil, err
	}
	v := localScheduleView(sc, l.owner, time.Now())
	return &v, nil
}

func (l *localSchedules) setEnabled(_ context.Context, id string, enabled, _ bool) (*hubclient.Schedule, error) {
	sc, err := l.cp.SetScheduleEnabled(l.project, id, enabled, l.change())
	if err != nil {
		return nil, err
	}
	v := localScheduleView(sc, l.owner, time.Now())
	return &v, nil
}

func (l *localSchedules) remove(_ context.Context, id string) error {
	_, err := l.cp.DeleteSchedule(l.project, id, l.change())
	return err
}

// run fires the schedule now, acting for its owner as its firings do: the
// task is created here, and the hub's dispatcher decides its run at its next
// pass, taking this process for one that has stopped.
func (l *localSchedules) run(_ context.Context, id string) (*hubclient.ScheduleRun, error) {
	sc, err := l.cp.Schedule(l.project, id)
	if err != nil {
		return nil, err
	}
	inst, err := l.pdb.ScheduleInstances(id)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	claim, err := l.cp.FireNow(l.project, id, inst, statedb.RunNowOptions{
		ClaimedBy: fmt.Sprintf("cli:%s/%d", host, os.Getpid()), RequestedBy: sc.Owner, Actor: l.actor, DecideRun: true})
	if err != nil {
		return nil, err
	}
	done, err := statedb.FinishFiring(l.cp, l.pdb, claim, l.actor)
	if err != nil {
		return nil, err
	}
	return &hubclient.ScheduleRun{Firing: localFiringView(done, sc), TaskID: done.TaskID, Run: done.Run}, nil
}

func (l *localSchedules) history(_ context.Context, id string, limit int) (*hubclient.ScheduleHistory, error) {
	sc, err := l.cp.Schedule(l.project, id)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	fs, err := l.cp.ScheduleFirings(l.project, id, limit)
	if err != nil {
		return nil, err
	}
	out := &hubclient.ScheduleHistory{ID: sc.ID, Name: sc.Name, TZ: sc.TZ, Deleted: !sc.Live(),
		Firings: []hubclient.ScheduleFiring{}}
	for _, f := range fs {
		out.Firings = append(out.Firings, localFiringView(f, sc))
	}
	return out, nil
}

func (l *localSchedules) where() string { return "the project at " + l.project }
func (l *localSchedules) remote() bool  { return false }

func (l *localSchedules) wrap(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(strings.NewReplacer("invalid schedule: ", "", "statedb: ", "").Replace(err.Error()))
}

func (l *localSchedules) afterWrite(io.Writer) { noteIfNoHub(l.hubDir) }

func (l *localSchedules) close() {
	if l.pdb != nil {
		_ = l.pdb.Close()
	}
	if l.cp != nil {
		_ = l.cp.Close()
	}
}

// localScheduleView is sc as the hub's API shows it, made here.
func localScheduleView(sc statedb.Schedule, you string, now time.Time) hubclient.Schedule {
	v := hubclient.Schedule{ID: sc.ID, Spec: sc.Spec, Owner: sc.Owner, NextRunAt: sc.NextRunAt, Note: sc.Note,
		LegacyTaskID: sc.LegacyTaskID, CreatedAt: sc.CreatedAt, CreatedBy: sc.CreatedBy, UpdatedAt: sc.UpdatedAt,
		UpdatedBy: sc.UpdatedBy, Yours: statedb.SameScheduleOwner(sc.Owner, you)}
	c, err := sc.CompileForFiring()
	if err != nil {
		v.Problem = strings.ReplaceAll(err.Error(), "invalid schedule: ", "")
		return v
	}
	v.Describe = c.Describe()
	if !sc.NextRunAt.IsZero() {
		v.NextRunZone = sc.NextRunAt.In(c.Loc).Format("Mon 2 Jan 2006, 15:04 MST")
		v.Due = !sc.NextRunAt.After(now)
		for _, t := range append([]time.Time{sc.NextRunAt}, c.NextTimes(sc.NextRunAt, 4)...) {
			v.Next = append(v.Next, hubclient.ScheduleTime{At: t.UTC(), Zone: t.In(c.Loc).Format("Mon 2 Jan 2006, 15:04 MST")})
		}
	}
	return v
}

// localFiringView is firing f of schedule sc as the hub's API shows it.
func localFiringView(f statedb.Firing, sc statedb.Schedule) hubclient.ScheduleFiring {
	v := hubclient.ScheduleFiring{FireAt: f.FireAt, Outcome: f.Outcome, TaskID: f.TaskID, Run: f.Run, Reason: f.Reason,
		Late: f.Late, Coalesced: f.Coalesced, RequestedBy: f.RequestedBy, ActsFor: f.Owner, ClaimedAt: f.ClaimedAt}
	if v.ActsFor == "" {
		v.ActsFor = sc.Owner
	}
	if loc, err := schedule.LoadZone(sc.TZ); err == nil {
		v.FireAtZone = f.FireAt.In(loc).Format("Mon 2 Jan 2006, 15:04 MST")
	}
	return v
}

func init() {
	pf := scheduleCmd.PersistentFlags()
	// No backticks in a flag's usage: pflag would read the quoted words as the
	// flag's value name.
	pf.StringVar(&schedProject, "project", "", "A project on a hub: its name, index or path (default: the project in this directory)")
	pf.StringVar(&schedHub, "hub", "", "Hub URL (default: the default hub from cloop login, or CLOOP_HUB_URL); implies a project on a hub")
	pf.StringVar(&schedToken, "token", "", "API token to use instead of the stored session (with --hub)")
	pf.StringVar(&schedHubDir, "hub-dir", "", "For the project in this directory: the directory of the hub that serves it (default: the project's own)")
	pf.BoolVar(&schedJSON, "json", false, "Print JSON")

	for _, c := range []*cobra.Command{scheduleAddCmd, scheduleEditCmd} {
		f := c.Flags()
		f.StringVar(&schedCron, "cron", "", `Cron expression, five fields (e.g. "0 9 * * 1" = every Monday at 09:00)`)
		f.StringVar(&schedTZ, "tz", "", "IANA time zone the expression is read in (default for add: this machine's)")
		f.StringVar(&schedTitle, "title", "", "Title of the task each firing creates (default for add: the schedule's name)")
		f.StringVar(&schedDesc, "desc", "", "Description of the task each firing creates")
		f.IntVar(&schedPriority, "priority", 0, "The task's priority, 1 the highest (0: the end of the queue)")
		f.StringArrayVar(&schedTags, "tag", nil, "A tag for the task (repeatable, or comma-separated; 'none' clears them)")
		f.StringArrayVar(&schedReqs, "requirement", nil, "A requirement the task implements, R-3 or 3 (repeatable; 'none' clears them)")
		f.StringVar(&schedReview, "review", "", "Human review: none, before (a review gate holds each firing's task) or only (each firing is a review gate)")
		f.IntVar(&schedMaxMinutes, "max-minutes", 0, "The task's time limit in minutes (0: the project's default)")
		f.StringVar(&schedOverlap, "overlap", "", "While an earlier task is unfinished: skip (default) or queue_one")
		f.StringVar(&schedMissed, "missed", "", "A firing the hub missed: run_once (default) or skip")
	}
	scheduleAddCmd.Flags().StringVar(&schedPreset, "preset", "", "Start from a preset: "+strings.Join(schedule.PresetKeys(), ", "))
	scheduleAddCmd.Flags().BoolVar(&schedDisabled, "disabled", false, "Add it paused")
	scheduleEditCmd.Flags().StringVar(&schedName, "name", "", "Rename it")
	for _, c := range []*cobra.Command{scheduleEditCmd, scheduleResumeCmd} {
		c.Flags().BoolVar(&schedTakeOver, "take-over", false, "On a hub: make someone else's schedule yours, so its runs act for you")
	}
	scheduleHistoryCmd.Flags().IntVar(&schedLimit, "limit", 0, "How many firings, newest first (default 50)")

	scheduleCmd.AddCommand(scheduleAddCmd, scheduleListCmd, scheduleShowCmd, scheduleEditCmd, schedulePauseCmd,
		scheduleResumeCmd, scheduleRunCmd, scheduleHistoryCmd, scheduleRmCmd)
	rootCmd.AddCommand(scheduleCmd)
}
