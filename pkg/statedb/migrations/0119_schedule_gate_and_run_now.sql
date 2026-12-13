-- 0119_schedule_gate_and_run_now: a review gate ahead of a schedule's task,
-- and firings a person asked for (Task 20546).
--
--   project_schedules.task_gate_before
--           1 when each firing creates its task behind a human review gate:
--           the gate first in the queue, then the task, so nothing of the
--           firing runs until a person approves. task_human_gate is 1 as
--           well — and a build before this one, which knows only that
--           column, makes each firing a gate and no task: what it cannot
--           do, it leaves undone rather than run unreviewed.
--   schedule_firings.requested_by
--           who asked for a firing out of turn ("Run now"): the identity its
--           run acts for, which a later pass that decides the run for a
--           process that stopped acts for too. '' for a firing at its
--           scheduled time, whose run acts for the schedule's owner.
--
-- Two columns appended to tables 0116 created and no older build rewrites,
-- each with a default and no constraint: additive (schema_compat.go). Builds
-- before this one never name them. IF NOT EXISTS is the migration runner's
-- (addcolumn.go).

ALTER TABLE project_schedules ADD COLUMN IF NOT EXISTS task_gate_before INTEGER NOT NULL DEFAULT 0;
ALTER TABLE schedule_firings ADD COLUMN IF NOT EXISTS requested_by TEXT NOT NULL DEFAULT '';
