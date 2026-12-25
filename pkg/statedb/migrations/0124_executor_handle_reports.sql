-- 0124_executor_handle_reports: what a run on another machine last said of its
-- project (Task 57).
--
-- A run carried out as a seed works on a copy of the project, and until it ends
-- the hub knows of the plan it made and the tasks it finished only what its
-- device reports while it goes. Those reports were held in the memory of the
-- hub process that received them. On 2026-12-25 a hub restarted for its nightly
-- build at 04:39 with a run of nine hours in flight: the new process followed
-- the run, and knew none of what it had done. The device did not repeat itself,
-- because nothing in its plan had changed, and when its agent was restarted at
-- 06:11 the run ended with nothing to merge: seven finished tasks were gone
-- from the project.
--
--   executor_handle_reports
--           The latest report of each workload whose project the hub sent out,
--           exactly as it arrived: a progress report (interim) while the run
--           goes, and the run's outcome from its arrival until the hub has
--           merged it. One row per workload, replaced by each report and
--           deleted when it is collected, so the table holds about as many rows
--           as there are runs in flight on devices. A row whose workload is no
--           longer tracked and that nobody collected is pruned by age.
--
-- One new table: additive (schema_compat.go). A build before this one never
-- names it, and loses the reports with its process as it always did.

CREATE TABLE IF NOT EXISTS executor_handle_reports (
    executor_id TEXT NOT NULL,
    handle_id   TEXT NOT NULL,
    interim     INTEGER NOT NULL DEFAULT 1,
    data        BLOB NOT NULL,
    error       TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (executor_id, handle_id)
);
