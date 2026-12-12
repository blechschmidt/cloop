-- 0116_project_schedules: per-project schedules, and the firings they claimed
-- (Task 20544).
--
-- A schedule fires a cron expression in a time zone (pkg/schedule), and every
-- firing creates a new task in its project from the schedule's template, so
-- each firing's outcome is kept rather than written over. Both tables live in
-- the hub's control plane, keyed by project path like project_readers and
-- project_members, and are never read from a project's own database: a run
-- that shares its project's directory can write that file, and the hub acts
-- on a schedule as its owner. The tasks themselves are the project's, in its
-- plan_tasks (0117).
--
-- project_schedules, one row per schedule:
--
--   id                    "sch_" and 24 random hex digits.
--   project               the project's absolute, cleaned path on the hub.
--   owner                 the identity the schedule acts for: an OwnerKey
--                         (lower-case email, or sub:<subject>), or "local" on a
--                         hub without sign-in and for a schedule migrated from
--                         a project nobody owns. Set when it is created.
--   name                  unique among the project's live schedules, ignoring
--                         ASCII case.
--   cron, tz              the expression and the IANA zone it is read in.
--   enabled               1 or 0. A disabled schedule has no next_run_at.
--   task_*                the template: title, description, priority (0 puts
--                         each task at the end of the queue), tags and
--                         requirement ids as JSON arrays, human_gate (1: each
--                         firing creates a human review gate), max_minutes.
--   overlap_policy        skip or queue_one: what a firing does while an
--                         earlier task of the schedule is unfinished.
--   missed_policy         skip or run_once: what a firing claimed too late
--                         does.
--   next_run_at           the next firing, fixed-width UTC text, '' when
--                         disabled. A claim compares and swaps it: the firing
--                         is the one whose claim moved it.
--   last_fired_at         the last firing that created a task, and that task's
--   last_instance_task_id id in the project.
--   legacy_task_id        the recurring task (plan_tasks.recurrence) this
--                         schedule was migrated from, once, or 0.
--   note                  why cloop left the schedule disabled: a migrated
--                         expression the engine refuses. '' otherwise.
--   created_*, updated_*  when and by whom; deleted_* when it was deleted, ''
--   deleted_*             while it stands. A deleted schedule's row is kept,
--                         so the tasks it created still say what made them.
--
-- schedule_firings, one row per firing claimed, the ledger of what each did:
--
--   schedule_id, fire_at  the firing, fire_at as fixed-width UTC text. The
--                         primary key: a firing is claimed once, by one
--                         process, whatever races to it.
--   outcome               pending (a task is to be created and not recorded
--                         yet), created, skipped_overlap or skipped_missed.
--   task_id               the task created, once recorded.
--   template              the template as claimed, JSON, while pending: what
--                         a process that finds the claim unfinished creates.
--                         '' once recorded.
--   late, coalesced       whether the claim came later than the grace, and
--                         how many later due firings it covered.
--   claimed_at, claimed_by when, and which process.
--
-- Bounded by its writer: a schedule keeps its newest 1000 firings.
--
-- Two new tables, created IF NOT EXISTS, with indexes only on them: an older
-- hub sharing the control plane never names them. Additive in
-- schema_compat.go's sense.
CREATE TABLE IF NOT EXISTS project_schedules (
    id                    TEXT    NOT NULL PRIMARY KEY,
    project               TEXT    NOT NULL DEFAULT '',
    owner                 TEXT    NOT NULL DEFAULT '',
    name                  TEXT    NOT NULL DEFAULT '',
    cron                  TEXT    NOT NULL DEFAULT '',
    tz                    TEXT    NOT NULL DEFAULT 'UTC',
    enabled               INTEGER NOT NULL DEFAULT 0,
    task_title            TEXT    NOT NULL DEFAULT '',
    task_description      TEXT    NOT NULL DEFAULT '',
    task_priority         INTEGER NOT NULL DEFAULT 0,
    task_tags             TEXT    NOT NULL DEFAULT '[]',
    task_requirements     TEXT    NOT NULL DEFAULT '[]',
    task_human_gate       INTEGER NOT NULL DEFAULT 0,
    task_max_minutes      INTEGER NOT NULL DEFAULT 0,
    overlap_policy        TEXT    NOT NULL DEFAULT 'skip',
    missed_policy         TEXT    NOT NULL DEFAULT 'skip',
    next_run_at           TEXT    NOT NULL DEFAULT '',
    last_fired_at         TEXT    NOT NULL DEFAULT '',
    last_instance_task_id INTEGER NOT NULL DEFAULT 0,
    legacy_task_id        INTEGER NOT NULL DEFAULT 0,
    note                  TEXT    NOT NULL DEFAULT '',
    created_at            TEXT    NOT NULL DEFAULT '',
    created_by            TEXT    NOT NULL DEFAULT '',
    updated_at            TEXT    NOT NULL DEFAULT '',
    updated_by            TEXT    NOT NULL DEFAULT '',
    deleted_at            TEXT    NOT NULL DEFAULT '',
    deleted_by            TEXT    NOT NULL DEFAULT ''
);

-- One live schedule per name in a project.
CREATE UNIQUE INDEX IF NOT EXISTS idx_project_schedules_name
    ON project_schedules(project, name COLLATE NOCASE) WHERE deleted_at = '';

-- A recurring task is migrated into one schedule, whatever races to it.
CREATE UNIQUE INDEX IF NOT EXISTS idx_project_schedules_legacy
    ON project_schedules(project, legacy_task_id) WHERE legacy_task_id > 0;

-- "what is due", hub-wide, read by the dispatcher.
CREATE INDEX IF NOT EXISTS idx_project_schedules_due
    ON project_schedules(next_run_at) WHERE enabled = 1 AND deleted_at = '';

-- "this project's schedules".
CREATE INDEX IF NOT EXISTS idx_project_schedules_project
    ON project_schedules(project);

CREATE TABLE IF NOT EXISTS schedule_firings (
    schedule_id TEXT    NOT NULL,
    fire_at     TEXT    NOT NULL,
    outcome     TEXT    NOT NULL DEFAULT '',
    task_id     INTEGER NOT NULL DEFAULT 0,
    template    TEXT    NOT NULL DEFAULT '',
    late        INTEGER NOT NULL DEFAULT 0,
    coalesced   INTEGER NOT NULL DEFAULT 0,
    claimed_at  TEXT    NOT NULL DEFAULT '',
    claimed_by  TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (schedule_id, fire_at)
);

-- "claims nobody finished", read by whoever fires next.
CREATE INDEX IF NOT EXISTS idx_schedule_firings_pending
    ON schedule_firings(outcome, claimed_at) WHERE outcome = 'pending';
