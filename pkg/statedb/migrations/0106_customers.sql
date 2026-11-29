-- 0106_customers: customer accounts, a tenant above people, teams, projects
-- and executor pools (Task 20522).
--
-- A hub run by a service provider for several organisations needs a boundary
-- above the people and resources it already knows about: everything one
-- customer owns must be out of reach of every other customer's people, however
-- those people were shared, mapped or promoted. A customer is that boundary.
-- A hub with no row in customers behaves exactly as it did before this
-- migration; pkg/customer and authz.CustomerAllows say what one changes.
--
-- customers          one row per customer account. Created, suspended,
--                    resumed and closed by the hub's administrators only.
--   id               "cus_" and 24 hex digits; what every owner column names.
--   slug             the stable name people type, unique, lowercase letters,
--                    digits, "-", "_" and ".".
--   name             the display name.
--   status           active, suspended or closed. A suspended customer's
--                    projects start no new run and its people reach none of
--                    its resources until it is resumed; a closed one never
--                    comes back, and what it owns stays out of everybody's
--                    reach but the hub administrators'.
--   billing_contact  free text: who receives the invoices.
--   idp_group        optional: everyone whose ID token carries this group
--                    claim value belongs to the customer, compared the way a
--                    team's idp_group is.
--   scim_group       optional: everyone the identity provider provisioned into
--                    this SCIM group belongs to it.
--   created_at/by, updated_at/by, status_changed_at/by, status_reason,
--   closed_at        RFC 3339 UTC and the acting identity.
--
-- customer_members   the people added to a customer by name, in
--                    oidcauth.Identity.OwnerKey's namespace (a lowercased
--                    email, or "sub:<subject>"), each with a role:
--                    customer.admin or customer.member.
--
-- project_customers  which customer owns a project. Projects live in the hub's
--                    registry file rather than in a table, so their owner
--                    column lives here, keyed by the project's hub path the
--                    way project_members and project_readers are. A project
--                    with no row, or a row whose customer_id is NULL, belongs
--                    to no customer.
--
-- executors.customer_id, executor_pools.customer_id, teams.customer_id
--                    the customer that owns the row; NULL for none. A pool's
--                    runners and a device's virtual executors belong to their
--                    pool's and their device's customer.
--
-- Additive in schema_compat.go's sense: new tables, and nullable columns on
-- tables no build rewrites, each added through the runner's idempotent
-- ADD COLUMN (addcolumn.go). An older binary sharing this control plane never
-- reads any of it; it knows no customers, and enforces none.

CREATE TABLE IF NOT EXISTS customers (
    id                TEXT PRIMARY KEY,
    slug              TEXT NOT NULL,
    name              TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'active',
    billing_contact   TEXT NOT NULL DEFAULT '',
    idp_group         TEXT NOT NULL DEFAULT '',
    scim_group        TEXT NOT NULL DEFAULT '',
    created_at        TEXT NOT NULL DEFAULT '',
    created_by        TEXT NOT NULL DEFAULT '',
    updated_at        TEXT NOT NULL DEFAULT '',
    updated_by        TEXT NOT NULL DEFAULT '',
    status_changed_at TEXT NOT NULL DEFAULT '',
    status_changed_by TEXT NOT NULL DEFAULT '',
    status_reason     TEXT NOT NULL DEFAULT '',
    closed_at         TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_customers_slug ON customers(slug);

CREATE TABLE IF NOT EXISTS customer_members (
    customer_id  TEXT NOT NULL,
    identity_key TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'customer.member',
    added_at     TEXT NOT NULL DEFAULT '',
    added_by     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (customer_id, identity_key)
);

-- "which customers is this person in": offboarding and the CLI.
CREATE INDEX IF NOT EXISTS idx_customer_members_identity ON customer_members(identity_key);

CREATE TABLE IF NOT EXISTS project_customers (
    project_path TEXT PRIMARY KEY,
    customer_id  TEXT,
    assigned_at  TEXT NOT NULL DEFAULT '',
    assigned_by  TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_project_customers_customer ON project_customers(customer_id);

ALTER TABLE executors ADD COLUMN IF NOT EXISTS customer_id TEXT;

CREATE INDEX IF NOT EXISTS idx_executors_customer ON executors(customer_id);

ALTER TABLE executor_pools ADD COLUMN IF NOT EXISTS customer_id TEXT;

CREATE INDEX IF NOT EXISTS idx_executor_pools_customer ON executor_pools(customer_id);

ALTER TABLE teams ADD COLUMN IF NOT EXISTS customer_id TEXT;

CREATE INDEX IF NOT EXISTS idx_teams_customer ON teams(customer_id);
