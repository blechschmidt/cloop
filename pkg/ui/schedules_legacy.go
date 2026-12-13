package ui

// schedules_legacy.go: the hub moves recurring tasks into schedules (Task
// 20544).
//
// A task's legacy recurrence (plan_tasks.recurrence) used to be honoured by a
// running orchestrator, which reset the task to pending when it came due.
// That path is gone: schedules live in the hub's control plane, which a run
// cannot reach, and fire from there. So the hub moves every registered
// project's recurring tasks into schedules itself — shortly after it starts
// leading, and hourly after that, since an older build can still set one —
// owned by the project's owner (statedb.MigrateLegacyRecurrence). A leader
// duty: the migration is safe to run twice at once, but there is no reason
// for every member to.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	// legacyRecurrenceStartupDelay lets the hub's start settle first.
	legacyRecurrenceStartupDelay = 30 * time.Second
	// legacyRecurrenceInterval is how often the hub looks again.
	legacyRecurrenceInterval = time.Hour
)

// watchLegacyRecurrence runs migrateLegacyRecurrence after the startup delay
// and every legacyRecurrenceInterval, until ctx ends.
func (s *Server) watchLegacyRecurrence(ctx context.Context) {
	defer recoverGoroutine("watchLegacyRecurrence")
	timer := time.NewTimer(legacyRecurrenceStartupDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		s.migrateLegacyRecurrence(ctx)
		timer.Reset(legacyRecurrenceInterval)
	}
}

// migrateLegacyRecurrence moves the recurring tasks of every registered
// project whose database the hub can read into schedules. A project with none
// costs one query; one whose database is elsewhere — on the device it runs
// on — is skipped, and moved when a hub that holds it looks.
func (s *Server) migrateLegacyRecurrence(ctx context.Context) {
	cp, err := s.controlPlaneDB()
	if err != nil {
		s.logLegacyRecurrence(s.WorkDir, fmt.Sprintf("could not open the control plane: %v", err), true)
		return
	}
	defer cp.Close()
	seen := map[string]bool{}
	for _, e := range s.allProjectEntries() {
		if ctx.Err() != nil {
			return
		}
		path, err := filepath.Abs(e.Path)
		if err != nil || seen[path] {
			continue
		}
		seen[path] = true
		s.migrateProjectRecurrence(cp, path)
	}
}

// migrateProjectRecurrence moves one project's recurring tasks.
func (s *Server) migrateProjectRecurrence(cp *statedb.DB, path string) {
	dbPath := state.DBPath(path)
	if _, err := os.Stat(dbPath); err != nil {
		return
	}
	pdb, err := statedb.Open(dbPath)
	if err != nil {
		s.logLegacyRecurrence(path, fmt.Sprintf("could not open the project's database: %v", err), true)
		return
	}
	defer pdb.Close()
	made, err := statedb.MigrateLegacyRecurrence(cp, pdb.AsProject(), path, statedb.LegacyRecurrenceOptions{
		Owner: s.projectOwner(path),
		Actor: "cloop",
	})
	if len(made) > 0 {
		// The dispatcher reads the new schedules now, not at its next poll.
		s.schedulesChanged()
	}
	for _, sc := range made {
		what := "fires " + sc.Cron + " in " + sc.TZ
		if !sc.Enabled {
			what = "is disabled: " + sc.Note
		}
		s.logLegacyRecurrence(path, fmt.Sprintf("moved task %d's recurrence into schedule %q (%s), which %s",
			sc.LegacyTaskID, sc.Name, sc.ID, what), false)
	}
	if err != nil {
		s.logLegacyRecurrence(path, fmt.Sprintf("could not move every recurring task into a schedule: %v", err), true)
	}
}

// logLegacyRecurrence records what the migration did or could not do.
func (s *Server) logLegacyRecurrence(workDir, msg string, warn bool) {
	line := fmt.Sprintf("schedules [%s] %s", workDir, msg)
	if s == nil || s.Log == nil {
		fmt.Fprintln(os.Stderr, line)
		return
	}
	fields := map[string]interface{}{"work_dir": workDir, "component": "schedules"}
	if warn {
		s.Log.Warn(logger.EventStep, 0, line, fields)
		return
	}
	s.Log.Info(logger.EventStep, 0, line, fields)
}
