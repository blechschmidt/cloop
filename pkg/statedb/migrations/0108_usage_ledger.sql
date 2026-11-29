-- 0108_usage_ledger: the per-customer usage ledger the hub meters (Task 20524).
--
-- A hub run for several customers has to say what each of them used: model
-- spend, executor time, storage and egress. Everything here is written by hub
-- processes from what they observed themselves — a relayed response's token
-- counts, a run's dispatch and settlement, a pool controller's report of its
-- volumes — and never from a file an executor wrote. pkg/metering decides what
-- is recorded; this migration only gives it somewhere to put it.
--
-- usage_events       one row per metered fact, append-only. Nothing updates a
--                    row once it is written; the janitor deletes raw rows that
--                    are older than retention.usage_event_days once they are
--                    folded into the rollups below.
--   seq              insertion order. The rollup reads events past the last
--                    seq it folded, so each event is counted there once.
--   id               the event's idempotency key: a digest of where it came
--                    from (pkg/metering.EventID), the same for every hub
--                    process that records the same fact. Inserted with
--                    INSERT OR IGNORE, so two members recording one run, or a
--                    member retrying after a restart, write it once.
--   customer_id      the customer that used it: the owner of the project, or
--                    of the pool for pool storage; 'provider' when no
--                    customer owns it.
--   project          the hub path of the project (a feature's is its
--                    project's), '' when the usage belongs to none.
--   run_id           the run the usage belongs to, '' when none.
--   executor_id      the executor that ran it, or 'pool:<id>' for a pool's
--                    runner or volumes, '' when none.
--   kind             model_tokens, model_cost_usd, executor_seconds,
--                    storage_gb_hours or egress_bytes.
--   quantity, unit   how much, in tokens, usd, seconds, gb_hours or bytes.
--   unit_price       USD per unit when it was recorded; quantity * unit_price
--                    is the event's amount. A later price change does not
--                    reprice what was recorded.
--   source           which part of the hub recorded it: model_relay,
--                    ci_relay, run_outcome, run_meter, helper, pool_storage
--                    or egress_proxy.
--   occurred_at      when the usage happened (for a span, when it began), in
--                    unix microseconds UTC, so ranges and hour buckets are
--                    integer arithmetic.
--   recorded_at/by   when, and by which hub process (its cluster member id).
--
-- usage_rollup_hourly, usage_rollup_daily
--                    sums of usage_events per UTC hour and day, customer,
--                    project, executor, kind and unit. Maintained by the
--                    cluster leader alone, by adding each event once, so a
--                    rollup still holds what retention since deleted.
--   bucket           the hour's or day's start, unix seconds UTC.
--   amount_usd       the sum of quantity * unit_price.
--   events           how many events were added.
--
-- usage_rollup_state the last usage_events.seq folded into the rollups.
--
-- usage_meters       one row per run whose executor time is metered: the
--                    run's runtime meter. The hub process holding the run
--                    marks it alive each minute and records each slice of
--                    time once it is over; whichever process settles the run
--                    records the last slice and closes it. A process that
--                    adopts the run after a restart carries on from the last
--                    slice recorded, so nothing is counted twice and the time
--                    in between is not lost.
--   metered_to       the end of the time recorded so far, unix microseconds.
--   observed_at/by   when a hub process last saw the run live, and which.
--   handle_executor, handle_id
--                    the workload, as the hub's executors know it.
--   state            open or closed; close_reason settled (the run ended) or
--                    unobserved (no hub process saw it for a long time; it is
--                    reopened if a process still holds the run).
--
-- usage_cost_cursors one row per project directory: the last row of its cost
--                    ledger the hub has booked as usage, and the run new rows
--                    are attributed to.
--   mirror_ledger    1 when the hub writes the run's rows into its own cost
--                    ledger in ~/.config/cloop, because the run's process
--                    writes its copy somewhere the hub never reads: inside a
--                    container, or in the home the host sandbox gave it.
--   hub_caps         1 when the hub holds the run to the host-wide daily caps
--                    in ~/.config/cloop, which a run on the hub's own host
--                    reads for itself unless the host sandbox confines it.
--   relayed          1 when the model relay served the run and recorded its
--                    spend from the API's own counts: its rows, its own claim
--                    of the same spend, are moved past and not booked.
--   payer            the identity the hub resolved for the run, which a row
--                    the hub writes into its own cost ledger is filed under.
--
-- Additive in schema_compat.go's sense: new tables only. An older binary
-- sharing this control plane never reads or writes them; it meters nothing.

CREATE TABLE IF NOT EXISTS usage_events (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    id           TEXT NOT NULL,
    customer_id  TEXT NOT NULL,
    project      TEXT NOT NULL DEFAULT '',
    run_id       TEXT NOT NULL DEFAULT '',
    executor_id  TEXT NOT NULL DEFAULT '',
    kind         TEXT NOT NULL,
    quantity     REAL NOT NULL DEFAULT 0,
    unit         TEXT NOT NULL,
    unit_price   REAL NOT NULL DEFAULT 0,
    source       TEXT NOT NULL,
    occurred_at  INTEGER NOT NULL,
    recorded_at  INTEGER NOT NULL,
    recorded_by  TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_usage_events_id ON usage_events(id);

CREATE INDEX IF NOT EXISTS idx_usage_events_occurred ON usage_events(occurred_at);

CREATE INDEX IF NOT EXISTS idx_usage_events_customer ON usage_events(customer_id, occurred_at);

CREATE INDEX IF NOT EXISTS idx_usage_events_run ON usage_events(run_id);

CREATE TABLE IF NOT EXISTS usage_rollup_hourly (
    bucket       INTEGER NOT NULL,
    customer_id  TEXT NOT NULL,
    project      TEXT NOT NULL DEFAULT '',
    executor_id  TEXT NOT NULL DEFAULT '',
    kind         TEXT NOT NULL,
    unit         TEXT NOT NULL,
    quantity     REAL NOT NULL DEFAULT 0,
    amount_usd   REAL NOT NULL DEFAULT 0,
    events       INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, customer_id, project, executor_id, kind, unit)
);

CREATE INDEX IF NOT EXISTS idx_usage_rollup_hourly_customer ON usage_rollup_hourly(customer_id, bucket);

CREATE TABLE IF NOT EXISTS usage_rollup_daily (
    bucket       INTEGER NOT NULL,
    customer_id  TEXT NOT NULL,
    project      TEXT NOT NULL DEFAULT '',
    executor_id  TEXT NOT NULL DEFAULT '',
    kind         TEXT NOT NULL,
    unit         TEXT NOT NULL,
    quantity     REAL NOT NULL DEFAULT 0,
    amount_usd   REAL NOT NULL DEFAULT 0,
    events       INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, customer_id, project, executor_id, kind, unit)
);

CREATE INDEX IF NOT EXISTS idx_usage_rollup_daily_customer ON usage_rollup_daily(customer_id, bucket);

CREATE TABLE IF NOT EXISTS usage_rollup_state (
    name        TEXT PRIMARY KEY,
    last_seq    INTEGER NOT NULL DEFAULT 0,
    updated_at  INTEGER NOT NULL DEFAULT 0,
    updated_by  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS usage_meters (
    run_id          TEXT PRIMARY KEY,
    kind            TEXT NOT NULL,
    source          TEXT NOT NULL,
    customer_id     TEXT NOT NULL,
    project         TEXT NOT NULL DEFAULT '',
    executor_id     TEXT NOT NULL DEFAULT '',
    handle_executor TEXT NOT NULL DEFAULT '',
    handle_id       TEXT NOT NULL DEFAULT '',
    unit_price      REAL NOT NULL DEFAULT 0,
    slice_seconds   INTEGER NOT NULL DEFAULT 3600,
    started_at      INTEGER NOT NULL,
    metered_to      INTEGER NOT NULL,
    observed_at     INTEGER NOT NULL,
    observed_by     TEXT NOT NULL DEFAULT '',
    state           TEXT NOT NULL DEFAULT 'open',
    closed_at       INTEGER NOT NULL DEFAULT 0,
    close_reason    TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_usage_meters_handle ON usage_meters(handle_executor, handle_id);

CREATE INDEX IF NOT EXISTS idx_usage_meters_state ON usage_meters(state, observed_at);

CREATE TABLE IF NOT EXISTS usage_cost_cursors (
    project_path   TEXT PRIMARY KEY,
    last_cost_row  INTEGER NOT NULL DEFAULT 0,
    run_id         TEXT NOT NULL DEFAULT '',
    customer_id    TEXT NOT NULL DEFAULT '',
    project        TEXT NOT NULL DEFAULT '',
    executor_id    TEXT NOT NULL DEFAULT '',
    mirror_ledger  INTEGER NOT NULL DEFAULT 0,
    hub_caps       INTEGER NOT NULL DEFAULT 0,
    relayed        INTEGER NOT NULL DEFAULT 0,
    payer          TEXT NOT NULL DEFAULT '',
    updated_at     INTEGER NOT NULL DEFAULT 0
);
