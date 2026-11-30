-- 0111_customer_budgets: per-customer cost control (Task 20527).
--
-- A customer's spend is in the usage ledger (0108) and the cloud costs passed
-- through to it (0110). These tables say how much of it the customer may
-- spend, and what happens when it has: budgets per calendar month, credit it
-- bought in advance, the standing of its billing account, and the hold the
-- hub keeps on its runs while any of them stops it. New tables only.
--
-- customer_budgets     one row per customer with a budget or credit.
--   currency           the ISO 4217 code, lower case, every amount of the row
--                      and of the customer's credit is in: the hub's billing
--                      currency when the budget was set.
--   mode               hard_stop (a reached cap holds the customer's runs) or
--                      allow_overage (the provider's caps only alert).
--   caps               the provider's monthly caps, a JSON object from scope
--                      (total, model, compute, cloud) to amount. Set by a hub
--                      administrator alone.
--   thresholds         the alert thresholds, a JSON array of percentages of a
--                      cap.
--   internal_caps      the customer's own monthly caps, set by its
--                      administrators at or below the provider's; they
--                      always stop runs.
--   created_*/updated_* when and by whom the provider's half last changed;
--   internal_updated_* the customer's half.
--
-- customer_credit_grants
--                      the customer's prepaid credit, one row per grant: an
--                      append-only ledger. The credit left is the sum of the
--                      grants less every spend since the first one.
--   amount             in the budget's currency; a negative amount corrects
--                      an earlier grant.
--
-- customer_billing     the customer's billing status: active, past_due or
--                      suspended, as the billing system or a hub
--                      administrator set it. No row is active.
--   source             who said so: "api", "cli", or the billing system.
--
-- customer_budget_holds
--                      the hold the hub keeps on a customer's runs, one row
--                      per held customer: written by the cluster leader when
--                      a hold starts or changes and deleted when it lifts, in
--                      the transaction that writes the audit row recording
--                      it, so each start and end is recorded once.
--   code               the most severe reason (budget_cap, credit_exhausted,
--                      billing_past_due, billing_suspended); reasons all of
--                      them, a JSON array.
--   period             the budget period it was decided in, "2006-01".
--   resumes_at         when it lifts by itself ('' when only a person or the
--                      billing system lifts it).
--   since              when it started.
--
-- customer_budget_alerts
--                      one row per alert threshold announced: written in the
--                      transaction that records the alert's notice for the
--                      notifier and its audit row, so an alert goes out once
--                      per threshold, cap and period whichever member leads,
--                      and however long the notifier keeps its notices.
--   alert_key          the crossing's key: customer, period, source, scope,
--                      threshold and cap.
--   period             the budget period, "2006-01", or "credit" for a
--                      threshold of the prepaid credit.
--
-- customer_budget_stopped
--                      the runs a hold stopped, one row per project directory
--                      (a feature's own): a run told at a task boundary that
--                      its customer is held, a run the hub stopped because it
--                      could not be told, a pause the hub would have resumed.
--                      The hub resumes exactly these once the hold lifts, and
--                      deletes the row; a run that was only refused at its
--                      start is not one of them, and waits for a person.

CREATE TABLE IF NOT EXISTS customer_budgets (
    customer_id          TEXT PRIMARY KEY,
    currency             TEXT NOT NULL,
    mode                 TEXT NOT NULL,
    caps                 TEXT NOT NULL DEFAULT '{}',
    thresholds           TEXT NOT NULL DEFAULT '[]',
    internal_caps        TEXT NOT NULL DEFAULT '{}',
    created_at           TEXT NOT NULL DEFAULT '',
    created_by           TEXT NOT NULL DEFAULT '',
    updated_at           TEXT NOT NULL DEFAULT '',
    updated_by           TEXT NOT NULL DEFAULT '',
    internal_updated_at  TEXT NOT NULL DEFAULT '',
    internal_updated_by  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS customer_credit_grants (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id TEXT NOT NULL,
    amount      REAL NOT NULL,
    currency    TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    granted_at  TEXT NOT NULL,
    granted_by  TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_customer_credit_grants_customer ON customer_credit_grants(customer_id, id);

CREATE TABLE IF NOT EXISTS customer_billing (
    customer_id TEXT PRIMARY KEY,
    status      TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL DEFAULT '',
    changed_at  TEXT NOT NULL DEFAULT '',
    changed_by  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS customer_budget_holds (
    customer_id TEXT PRIMARY KEY,
    code        TEXT NOT NULL,
    reasons     TEXT NOT NULL DEFAULT '[]',
    detail      TEXT NOT NULL DEFAULT '',
    period      TEXT NOT NULL DEFAULT '',
    resumes_at  TEXT NOT NULL DEFAULT '',
    since       TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL DEFAULT '',
    updated_by  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS customer_budget_alerts (
    alert_key   TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    period      TEXT NOT NULL DEFAULT '',
    recorded_at TEXT NOT NULL DEFAULT '',
    recorded_by TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS customer_budget_stopped (
    project     TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    stopped_at  TEXT NOT NULL DEFAULT '',
    stopped_by  TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_customer_budget_stopped_customer ON customer_budget_stopped(customer_id);
