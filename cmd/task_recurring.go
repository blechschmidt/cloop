package cmd

// `cloop task recurring` — kept as an alias for the schedule made from a task
// (Task 20544).
//
// It used to put a cron expression on the task itself, which a running
// orchestrator then reset to pending when it came due: nothing fired while the
// project was idle, and each firing wrote over the outcome of the last.
// Schedules replaced that. This command now makes, changes, shows or deletes
// the schedule a task belongs to, in the hub's control plane, and prints a
// deprecation notice: cobra's, from Deprecated, on every use.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/hublease"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	recurringCron   string
	recurringClear  bool
	recurringTZ     string
	recurringHubDir string
)

var taskRecurringCmd = &cobra.Command{
	Use:   "recurring <id>",
	Short: "Make a schedule that creates a task like this one at every firing (deprecated)",
	Long: `Schedules replace recurring tasks. This command now makes, changes, shows or
deletes the schedule a task belongs to. The hub fires a schedule even while the
project is idle, and every firing creates a new task from this one's title,
description, priority, tags and requirements, so each firing keeps its own
outcome instead of resetting the task.

The schedule is made in the control plane of the hub that serves the project:
the project's own directory, unless --hub-dir names the hub's. It is owned by
the project's owner, skips a firing while an earlier task of it is unfinished,
and runs a missed firing once.

The cron format is: "min hour dom mon dow"
  min  — minute       (0-59)
  hour — hour         (0-23)
  dom  — day-of-month (1-31)
  mon  — month        (1-12 or jan-dec)
  dow  — day-of-week  (0-7 or sun-sat, 0 and 7 = Sunday)

Supported: *, ranges (1-5), lists (1,2,3), steps after a range or * (*/15),
and @hourly, @daily, @weekly, @monthly and @yearly. A schedule may not fire
more often than every five minutes. It is read in --tz, an IANA zone, which
defaults to this machine's.

Examples:
  cloop task recurring 3 --cron "0 9 * * 1"                    # every Monday at 09:00
  cloop task recurring 3 --cron "0 9 * * 1-5" --tz Europe/Berlin
  cloop task recurring 3 --cron "0 */6 * * *"                  # every 6 hours
  cloop task recurring 3                                       # show the schedule
  cloop task recurring 3 --clear                               # delete the schedule`,
	Deprecated: "schedules replace recurring tasks: it now makes, changes or deletes the schedule the task belongs to, " +
		"which creates a new task at every firing",
	Args: cobra.ExactArgs(1),
	RunE: runTaskRecurring,
}

func runTaskRecurring(cmd *cobra.Command, args []string) error {
	id, err := strconv.Atoi(args[0])
	if err != nil || id < 1 {
		return fmt.Errorf("invalid task ID %q: must be a positive number", args[0])
	}
	if recurringClear && recurringCron != "" {
		return errors.New("give --cron to set a schedule or --clear to delete it, not both")
	}
	workdir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("resolve the working directory: %w", err)
	}
	project, err := filepath.Abs(workdir)
	if err != nil {
		return fmt.Errorf("resolve the project's path: %w", err)
	}
	pdbPath := state.DBPath(project)
	if _, err := os.Stat(pdbPath); err != nil {
		return fmt.Errorf("no cloop project in %s (no %s): run 'cloop init' or 'cloop run' first", project, pdbPath)
	}
	pdb, err := statedb.Open(pdbPath)
	if err != nil {
		return fmt.Errorf("open the project's database: %w", err)
	}
	defer pdb.Close()
	pdb = pdb.AsProject()
	if _, err := pdb.LoadTask(id); err != nil {
		return fmt.Errorf("task %d: %w", id, err)
	}

	hubDir := project
	if strings.TrimSpace(recurringHubDir) != "" {
		if hubDir, err = filepath.Abs(recurringHubDir); err != nil {
			return fmt.Errorf("resolve --hub-dir: %w", err)
		}
	}
	cpPath := state.DBPath(hubDir)
	if _, err := os.Stat(cpPath); err != nil {
		return fmt.Errorf("no cloop control plane in %s (no %s): give --hub-dir the directory the hub runs in", hubDir, cpPath)
	}
	cp, err := statedb.Open(cpPath)
	if err != nil {
		return fmt.Errorf("open the hub's control plane: %w", err)
	}
	defer cp.Close()
	cp = cp.AsControlPlane()

	owner := registryOwner(project)
	actor := operatorActor()
	change := statedb.ScheduleChange{Actor: actor, ProjectDB: pdb}

	// What still carries a recurrence from before schedules — this task's,
	// if anything set one — becomes a schedule first.
	if _, err := statedb.MigrateLegacyRecurrence(cp, pdb, project,
		statedb.LegacyRecurrenceOptions{Owner: owner, Actor: actor}); err != nil {
		return fmt.Errorf("move the project's recurring tasks into schedules: %w", err)
	}
	task, err := pdb.LoadTask(id)
	if err != nil {
		return fmt.Errorf("task %d: %w", id, err)
	}
	var current *statedb.Schedule
	if task.ScheduleID != "" {
		switch s, err := cp.Schedule(project, task.ScheduleID); {
		case err == nil:
			current = &s
		case !errors.Is(err, statedb.ErrScheduleNotFound):
			return fmt.Errorf("read task %d's schedule: %w", id, err)
		}
	}
	live := current != nil && current.Live()

	switch {
	case recurringClear:
		if !live {
			color.New(color.Faint).Printf("Task %d belongs to no schedule; nothing to delete.\n", id)
			return nil
		}
		gone, err := cp.DeleteSchedule(project, current.ID, change)
		if err != nil {
			return fmt.Errorf("delete schedule %s: %w", current.ID, err)
		}
		color.New(color.FgYellow).Printf("Task %d: schedule %q deleted; it fires no more. The tasks it created stay.\n",
			id, gone.Name)
		return nil

	case recurringCron != "":
		var s statedb.Schedule
		if live {
			spec := current.Spec
			spec.Cron, spec.Enabled = recurringCron, true
			if strings.TrimSpace(recurringTZ) != "" {
				spec.TZ = recurringTZ
			}
			if s, err = cp.UpdateSchedule(project, current.ID, spec, change); err != nil {
				return fmt.Errorf("change schedule %s: %w", current.ID, err)
			}
		} else {
			reqs, err := pdb.ExistingRequirementIDs(task.Requirements)
			if err != nil {
				return err
			}
			spec := statedb.ScheduleSpecFromTask(task, reqs)
			spec.Cron, spec.TZ = recurringCron, recurringTZ
			if strings.TrimSpace(spec.TZ) == "" {
				spec.TZ = schedule.HostZone()
			}
			if s, err = cp.CreateSchedule(project, scheduleOwner(owner), spec, change); err != nil {
				return fmt.Errorf("make a schedule from task %d: %w", id, err)
			}
			if _, err := pdb.LinkTaskToSchedule(id, s.ID, actor); err != nil {
				return fmt.Errorf("made schedule %s, and could not make task %d its first task: %w", s.ID, id, err)
			}
		}
		color.New(color.FgGreen).Printf("Task %d: schedule %q fires %s.\n", id, s.Name, describeSchedule(s))
		fmt.Printf("  Every firing creates a new task from task %d; the next is %s.\n", id, nextFiring(s))
		noteIfNoHub(hubDir)
		return nil
	}

	color.New(color.FgWhite, color.Bold).Printf("Task %d: %s\n", task.ID, task.Title)
	if !live {
		color.New(color.Faint).Printf("  Belongs to no schedule.\n")
		fmt.Printf("  Use --cron <expr> to make one, e.g.: --cron \"0 9 * * 1\"\n")
		return nil
	}
	color.New(color.FgCyan).Printf("  Schedule:  %q (%s)\n", current.Name, current.ID)
	color.New(color.FgCyan).Printf("  Fires:     %s\n", describeSchedule(*current))
	if current.Enabled {
		color.New(color.FgGreen).Printf("  Next:      %s\n", nextFiring(*current))
	} else {
		color.New(color.FgYellow).Printf("  Disabled.  %s\n", current.Note)
	}
	return nil
}

// registryOwner returns the owner the hub's registry records for the project
// at path, "" for a project nobody owns or the registry does not list.
func registryOwner(path string) string {
	entries, _ := multiui.Load()
	for _, e := range entries {
		if abs, err := filepath.Abs(e.Path); err == nil && abs == path {
			return e.Owner
		}
	}
	return ""
}

// scheduleOwner is whom a schedule of a project with that owner acts for.
func scheduleOwner(owner string) string {
	if strings.TrimSpace(owner) == "" {
		return schedule.LocalOwner
	}
	return owner
}

// describeSchedule renders a schedule's expression and zone.
func describeSchedule(s statedb.Schedule) string {
	return fmt.Sprintf("on %q in %s", s.Cron, s.TZ)
}

// nextFiring renders a schedule's next firing in its zone, and says when it
// is already due: a missed firing waits for the hub to claim it.
func nextFiring(s statedb.Schedule) string {
	if s.NextRunAt.IsZero() {
		return "not scheduled"
	}
	at := s.NextRunAt
	if loc, err := schedule.LoadZone(s.TZ); err == nil {
		at = at.In(loc)
	}
	out := at.Format("2006-01-02 15:04 MST")
	if !s.NextRunAt.After(time.Now()) {
		out += " (due)"
	}
	return out
}

// noteIfNoHub says when no hub has ever served hubDir: a schedule fires from a
// hub's dispatcher, so one stored where no hub runs waits until one does.
func noteIfNoHub(hubDir string) {
	st, err := hublease.Inspect(hublease.Options{DBPath: state.DBPath(hubDir)})
	if err != nil || st.Present {
		return
	}
	fmt.Fprintf(os.Stderr, "note: no cloop hub has run in %s. A schedule fires from the hub that serves its project,\n"+
		"      so this one fires once `cloop ui` runs there; give --hub-dir the hub's directory if it runs elsewhere.\n", hubDir)
}

func init() {
	taskRecurringCmd.Flags().StringVar(&recurringCron, "cron", "", `5-field cron expression (e.g. "0 9 * * 1" = every Monday at 09:00)`)
	taskRecurringCmd.Flags().BoolVar(&recurringClear, "clear", false, "Delete the schedule the task belongs to")
	taskRecurringCmd.Flags().StringVar(&recurringTZ, "tz", "", "IANA time zone the expression is read in (default: this machine's)")
	taskRecurringCmd.Flags().StringVar(&recurringHubDir, "hub-dir", "", "Directory of the hub that serves the project (default: the project's own)")
	taskCmd.AddCommand(taskRecurringCmd)
}
