-- 0118_schedule_firing_reason: why a firing was skipped, and what became of
-- the run it was to start (Task 20545).
--
-- The hub's leader now fires schedules (pkg/scheduler): it claims each due
-- firing, creates its task and, when the project has no run, starts one
-- acting for the schedule's owner. Two things a firing's ledger row did not
-- say until now:
--
--   reason  why a firing was skipped, in words the project's readers may see:
--           an earlier task of the schedule unfinished, a firing claimed too
--           late, a gate the run would have to pass refusing it (a budget,
--           the owner's Claude credential, a held customer), or the owner no
--           longer being someone the hub may act for. And, for a firing that
--           created its task, why its run was not started. '' otherwise.
--   run     what the firing did about a run once its task existed: started,
--           queued (for an executor pool's runner), handed (to the hub member
--           holding the project's device), joined (a run was already in
--           progress, and takes the task up), gate (the task is a review
--           gate, which no run is started for), held (a review gate earlier
--           in the plan stops any run first), refused (a gate refused the
--           run after all), failed (the dispatch failed) or settled (the
--           task was no longer waiting when a recovery came to start its
--           run). due while a run is to be decided and nobody has taken the
--           decision — a claimant that stopped before deciding, which a later
--           pass finishes — and deciding while a process decides it. '' for
--           a skipped firing, and one whose claimant asked for no run.
--   decided_by, decided_at
--           which process took the decision of the run, and when: a
--           compare-and-swap from due to deciding, so of the processes that
--           reach one firing's run exactly one decides it, and one that
--           stopped while deciding is taken over once it is gone or a minute
--           has passed.
--
-- Four columns appended to a table 0116 created and no older build rewrites,
-- each with a default and no constraint, and a partial index on that table:
-- additive (schema_compat.go). Builds before this one never name them, and
-- their writes leave them ''. IF NOT EXISTS is the migration runner's
-- (addcolumn.go).

ALTER TABLE schedule_firings ADD COLUMN IF NOT EXISTS reason TEXT NOT NULL DEFAULT '';
ALTER TABLE schedule_firings ADD COLUMN IF NOT EXISTS run TEXT NOT NULL DEFAULT '';
ALTER TABLE schedule_firings ADD COLUMN IF NOT EXISTS decided_by TEXT NOT NULL DEFAULT '';
ALTER TABLE schedule_firings ADD COLUMN IF NOT EXISTS decided_at TEXT NOT NULL DEFAULT '';

-- "runs nobody has decided", read by every pass of the dispatcher.
CREATE INDEX IF NOT EXISTS idx_schedule_firings_undecided
    ON schedule_firings(claimed_at) WHERE run IN ('due', 'deciding');
