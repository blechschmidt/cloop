-- 0115_secret_injection_bindings: where the hub's egress proxy may present a
-- proxy-only credential, and for which project (Task 20537).
--
-- An egress_credential secret is never granted, leased or delivered: no
-- workload holds it. The egress proxy presents it on a run's behalf to the
-- destinations an injection binding names, for the one project the binding is
-- for. A row here is that binding.
--
-- Columns:
--   id              random "ibd_" + 24 hex, minted by pkg/secretbroker.
--   secret_id       the broker_secrets row presented. Not a foreign key: a
--                   deleted secret's bindings stay as history, ended, and
--                   the deletion ends them in its own transaction.
--   project_id      the project, by its hub path, normalised as a grant's
--                   project subject is. Never a wildcard.
--   destinations    JSON array of {scheme, host, port, path_prefix, methods},
--                   validated and normalised by the broker.
--   owner           the secret's owner when it is personal, '' for a shared
--                   one: a binding left behind still says whose credential it
--                   presented.
--   created_at, created_by
--                   RFC 3339 UTC, and who bound it.
--   unbound_at, unbound_by, unbound_cause, unbound_reason
--                   when, by whom and why the binding ended; '' while it
--                   stands. A row is never deleted or rewritten, only ended.
--   suspended_at, suspended_by
--                   when the secret's owner was deactivated at the identity
--                   provider and which SCIM credential did it, as for a
--                   grant (Task 20415); '' while not suspended.
--
-- A new table: an older hub sharing this control plane reads none of it and
-- presents nothing, which is what a hub without the feature does anyway.
-- Additive in schema_compat.go's sense.
CREATE TABLE IF NOT EXISTS secret_injection_bindings (
    id             TEXT NOT NULL PRIMARY KEY,
    secret_id      TEXT NOT NULL,
    project_id     TEXT NOT NULL,
    destinations   TEXT NOT NULL DEFAULT '[]',
    owner          TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL DEFAULT '',
    created_by     TEXT NOT NULL DEFAULT '',
    unbound_at     TEXT NOT NULL DEFAULT '',
    unbound_by     TEXT NOT NULL DEFAULT '',
    unbound_cause  TEXT NOT NULL DEFAULT '',
    unbound_reason TEXT NOT NULL DEFAULT '',
    suspended_at   TEXT NOT NULL DEFAULT '',
    suspended_by   TEXT NOT NULL DEFAULT ''
);

-- "what does this project's proxy present", read per proxied request.
CREATE INDEX IF NOT EXISTS idx_secret_injection_bindings_project
    ON secret_injection_bindings(project_id, unbound_at);

-- "where is this secret presented", read when it is deleted or its owner
-- leaves.
CREATE INDEX IF NOT EXISTS idx_secret_injection_bindings_secret
    ON secret_injection_bindings(secret_id);
