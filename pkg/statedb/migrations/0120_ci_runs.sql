-- 0120_ci_runs: runs CI/CD pipelines started in the cloop sandboxes their
-- rule names (Task 20548).
--
-- A pipeline admitted by a rule with sandboxes cannot relay to Anthropic from
-- its runner. It hands the hub a task instead: the hub adds it to the rule's
-- project and runs the project in a sandbox whose access list names the rule,
-- acting for the pipeline and for no person. One row per such request, in the
-- hub's control plane, never in the project's own database, which a run
-- sharing the project's directory can write: the row says which pipeline a
-- task belongs to, and so which session may read its outcome.
--
--   id           the run's public id, which the pipeline polls by
--   session_id   the CI session that started it; only that session reads it
--   rule_id      the rule that admitted the pipeline, rule_name its name then
--   project      the project's path; task_id the task added to it
--   pipeline     who the pipeline is (repository@ref (workflow)), run_url its
--                Actions run, repository the repository alone
--   executor_id  the executor the run was decided for
--   decision     what became of the run: started, joined (the project's run
--                already going takes the task), handed (another hub member,
--                holding the project's device, started it), held, refused,
--                failed; '' until decided
--   reason       why, for anything but started and joined
--
-- One new table: additive (schema_compat.go). Bounded by count, like
-- ci_exchanges.

CREATE TABLE IF NOT EXISTS ci_runs (
    id           TEXT PRIMARY KEY,
    session_id   TEXT NOT NULL,
    rule_id      TEXT NOT NULL,
    rule_name    TEXT NOT NULL DEFAULT '',
    project      TEXT NOT NULL,
    task_id      INTEGER NOT NULL,
    pipeline     TEXT NOT NULL DEFAULT '',
    repository   TEXT NOT NULL DEFAULT '',
    run_url      TEXT NOT NULL DEFAULT '',
    executor_id  TEXT NOT NULL DEFAULT '',
    decision     TEXT NOT NULL DEFAULT '',
    reason       TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    decided_at   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS ci_runs_session ON ci_runs(session_id);
CREATE INDEX IF NOT EXISTS ci_runs_project ON ci_runs(project, created_at);
CREATE INDEX IF NOT EXISTS ci_runs_created ON ci_runs(created_at);
