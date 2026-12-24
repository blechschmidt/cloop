-- 0123_project_executor_removals: where a project's work was when the hub
-- stopped knowing.
--
-- Deleting an executor also deletes every project_executors row that pointed
-- at it (executors.go, DeleteExecutor), so that no project is left pinned to
-- an executor this hub no longer has. That cascade is right and it is also
-- lossy: a project bound to a *device* keeps its working copy on that device
-- and nothing of it on the hub, so dropping the binding silently turns "this
-- project's work lives on device D" into "this project is unbound", which
-- every later reader resolves to the default executor and the hub's own,
-- empty, directory for the project.
--
-- On 2026-12-23 that cost a project its work: pallium-go was bound at
-- creation to a remote device, thirteen tasks of a Go port were written in
-- that device's working copy, the device was removed from the hub on
-- 2026-12-13, and the move that followed read the hub's empty directory as
-- the source, captured an empty tar, seeded the target with it and finished
-- "done" with no blocker and no warning.
--
--   project_executor_removals
--           One row per project whose binding a deletion dropped: which
--           executor held it, what that executor was called, where on the
--           device the working copy was, when the project was bound and
--           when the binding was dropped. The row is a record, not a
--           binding: nothing resolves a run through it. The move preflight
--           reads it to refuse a move that would carry nothing away from a
--           project whose work was last somewhere else (pkg/projectmove).
--
-- One new table and one index: additive (schema_compat.go). A build before
-- this one never names it, and deletes bindings as it always did.

CREATE TABLE IF NOT EXISTS project_executor_removals (
    project_path  TEXT PRIMARY KEY,
    executor_id   TEXT NOT NULL DEFAULT '',
    executor_name TEXT NOT NULL DEFAULT '',
    executor_kind TEXT NOT NULL DEFAULT '',
    work_dir      TEXT NOT NULL DEFAULT '',
    bound_at      TEXT NOT NULL DEFAULT '',
    removed_at    TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_project_executor_removals_executor
    ON project_executor_removals(executor_id);
