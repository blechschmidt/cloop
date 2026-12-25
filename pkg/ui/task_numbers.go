package ui

// task_numbers.go gives a task added on the hub its number and its place
// (Task 57).
//
// Both used to be read off the hub's copy of the plan, one past the highest it
// holds. While a run works on a device that is not the plan anybody is looking
// at: the dashboard shows the device's, laid over the hub's (overlaySeededRun),
// and for a project whose run planned its own tasks the hub's copy is empty. On
// 2026-12-24 somebody added a task to a project showing fifteen. It became task
// #1, at priority 1, in front of everything; the run's own #1, long finished, was
// shown as #16 from then on, because the hub's numbers win; and they deleted it
// and tried again, with the same result.
//
// So a new task goes after what is shown. A number is then free on both sides
// when the run comes back, except for a task the run creates meanwhile, which
// the merge renumbers as it always has.

import (
	"github.com/blechschmidt/cloop/pkg/state"
)

// newTaskPlace returns the number a task added to workDir's plan now takes, and
// the priority that puts it at the end. ps, the hub's copy, is not changed.
func (s *Server) newTaskPlace(workDir string, ps *state.ProjectState) (id, priority int) {
	view := *ps
	s.overlaySeededRunPlan(workDir, &view)
	if view.Plan == nil {
		return 1, 1
	}
	for _, t := range view.Plan.Tasks {
		if t != nil {
			priority = max(priority, t.Priority)
		}
	}
	return view.Plan.NextTaskID(), priority + 1
}
