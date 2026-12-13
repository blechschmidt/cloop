-- 0121_ci_rule_sandboxed: whether a CI/CD pipeline rule's pipelines run their
-- agent in cloop sandboxes (Task 20548).
--
--   ci_pipeline_rules.sandboxed
--           1 when the rule's pipelines get no relay to Anthropic and hand the
--           hub tasks to run in the executors whose access lists name the rule
--           instead. Set by whoever edits the rule, with the rule's own
--           permission, and never inferred from the access lists: an
--           executor's manager who takes the rule off the executor's list does
--           not turn its pipelines back into ones that spend the hub's
--           Anthropic credential.
--
-- One column appended to a table no writer replaces (its writer is an upsert
-- naming its columns), with a default and no constraint: additive
-- (schema_compat.go). A build before this one never names it, and mints relay
-- sessions for every rule as it always did.

ALTER TABLE ci_pipeline_rules ADD COLUMN IF NOT EXISTS sandboxed INTEGER NOT NULL DEFAULT 0;
