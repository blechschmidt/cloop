-- 0117_task_schedule: which schedule firing created a task (Task 20544).
--
-- plan_tasks.schedule_id — the project_schedules row (0116, in the hub's
-- control plane) whose firing created the task, '' for every other task. Also
-- set on a recurring task when it is migrated into a schedule, which makes it
-- the schedule's first task.
--
-- plan_tasks.fire_at — the firing that created it, RFC 3339 UTC like the
-- other task times, NULL for a task no firing created (the migrated recurring
-- task among them). A firing creates its task once: the hub claims it in
-- schedule_firings, whose primary key is (schedule_id, fire_at), and creates
-- the task in a transaction that first looks for one with this pair.
--
-- That pair is not a unique index here, though it is what one would say. On
-- plan_tasks a unique index is a rule every older build's writes would have to
-- satisfy without knowing it, so schema_compat.go reads it as breaking and
-- every such build would refuse the database, and a run that copied an
-- instance into a second task would fail to save its whole plan. The ledger's
-- key is the fence instead, with the plain index below for the look-up.
--
-- IF NOT EXISTS is the migration runner's (addcolumn.go), as in 0087.
--
-- Two appends to plan_tasks, so additive-columns (schema_compat.go): builds
-- from Task 20388 on keep both columns, every build before refuses the
-- database, as for 0087.

ALTER TABLE plan_tasks ADD COLUMN IF NOT EXISTS schedule_id TEXT NOT NULL DEFAULT '';
ALTER TABLE plan_tasks ADD COLUMN IF NOT EXISTS fire_at TEXT;

-- "this schedule's tasks", for its overlap policy and a firing's look-up.
CREATE INDEX IF NOT EXISTS idx_plan_tasks_schedule
    ON plan_tasks(schedule_id, fire_at) WHERE schedule_id <> '';
