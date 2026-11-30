-- 0110_cloud_cost: passing a cloud's bill through to the customers whose
-- dedicated nodes it is for (Task 20526).
--
-- A pool can run on nodes of its own (0109's node_lifecycle). The cloud bills
-- the provider for them, and pkg/cloudcost records that cost in the usage
-- ledger (0108) in two steps: an estimate of each node-hour as the nodes run,
-- priced at the cloud's public rate, and the cloud's own figure once its
-- billing has the day, which replaces the estimate. The ledger only appends,
-- so replacing is reversing: every estimate of a day the cloud's billing
-- reported is answered by an event with the opposite quantity, and a figure
-- the cloud later revises by the reversal of the earlier one. These tables are
-- the record that decides each of those steps once, however many hub processes
-- take them: written in the transaction that writes the ledger's events.
--
-- cloud_cost_prices   the public price of a VM size in a region, cached for a
--                     day (one row per provider, region, size and currency).
--   unit_price        per hour, in currency.
--   found             0 when the cloud publishes no such price, which is
--                     cached too, so a size the cloud does not sell is not
--                     asked for again every pass.
--   meter, product    the cloud's names for the price, for the record.
--   effective_at      when the cloud's price took effect.
--   fetched_at/by     when, and by which hub process, it was read.
--
-- cloud_cost_estimate_cursors
--                     one row per dedicated node: how far its hours have been
--                     estimated. Moved in the transaction that writes the
--                     hours' estimates, so each hour is estimated once.
--
-- cloud_cost_estimates
--                     one row per estimate event: a stretch of one node's life
--                     within one hour, its node-hours and price, and — once
--                     the cloud's billing reported its day — the event that
--                     reversed it.
--   event_id          the estimate's usage_events id.
--   day               the UTC day it falls in, unix seconds.
--   from_at, to_at    the stretch, unix microseconds.
--   priced            0 for hours the cloud publishes no price for: recorded
--                     as node-hours at no price.
--   reversal_id       the usage_events id of its reversal; '' while it stands.
--   reversed_scope    the billing scope whose figures replaced it.
--
-- cloud_cost_days     one row per billing scope and UTC day the cloud's
--                     billing was asked about.
--   covered_at        when the scope first reported figures for the day; 0
--                     while it reported none.
--   final_at          when the day was asked about for the last time with
--                     figures in: the estimates its figures matched no pool
--                     of are replaced then, and nothing is estimated for it
--                     after; 0 before.
--   synced_at         when a sync last asked about it.
--   revision          how many syncs changed what the ledger holds for it.
--   lines             how many billed lines the last sync found.
--
-- cloud_cost_lines    what the cloud billed on a day, per resource, as the
--                     last sync that found figures for the day read it, from
--                     whichever scope it asked: replaced with each such sync.
--   customer_tag, pool_tag
--                     the resource's cloop-customer and cloop-pool tags, as
--                     the cloud reported them ('' when it has none).
--   currency          the currency billed, lower case.
--   cost, cost_usd    the amount exactly as the cloud reported it, and its
--                     USD equivalent as the cloud converted it (usd_known 0
--                     when it gave none).
--   customer_id       whom the hub attributed it to: a customer, 'provider'
--                     for the provider's own pools, or 'provider-overhead'.
--   pool_id           the hub pool it was attributed to, '' for none.
--   attribution       why: record (the resource is the scale set of nodes
--                     the hub recorded for the pool that day), tags (both
--                     tags agree with the hub's record), pool (the pool tag,
--                     the hub's record naming its customer), customer (a
--                     customer tag alone), or for overhead untagged,
--                     unknown_customer, unknown_pool, tag_mismatch,
--                     pool_moved or ambiguous.
--
-- cloud_cost_postings what the usage ledger holds for one day, customer,
--                     pool, currency and kind (cloud_cost_actual or
--                     cloud_cost_markup): the amount, the revision it was
--                     posted at and its event. A sync whose figure differs
--                     reverses that event and posts the new one — whichever
--                     scope it asked, so a hub whose scope changed replaces
--                     what the old one posted rather than posting it again.
--   scope             the scope whose sync posted it last.
--   usd_rate          USD per unit of currency, as the cloud converted it.
--   markup_percent    for a markup, the percentage it was charged at.
--   event_id          the standing posting's usage_events id; '' when the
--                     amount was reversed to nothing.
--
-- cloud_cost_syncs    one row per provider and billing scope: how its syncs
--                     went.
--   first_attempt_at  the first sync's start: what a sync that never
--                     succeeded is stale since.
--   last_success_at   the last sync that finished.
--   last_error        why the last attempt failed, '' when it did not.
--   last_from, last_to
--                     the UTC days the last successful sync asked about,
--                     [from, to), unix seconds.
--   throttled         how often the last attempt was told to wait (HTTP 429).
--   retry_at          the earliest a sync is tried again after one the
--                     cloud asked to wait longer than the hub waits; 0 for
--                     none.
--
-- Times are INTEGER, as in 0108 and 0109: unix microseconds, days unix
-- seconds.
--
-- Additive in schema_compat.go's sense: new tables only. An older build
-- sharing this control plane never reads or writes them.

CREATE TABLE IF NOT EXISTS cloud_cost_prices (
    provider     TEXT NOT NULL,
    region       TEXT NOT NULL,
    sku          TEXT NOT NULL,
    currency     TEXT NOT NULL,
    unit_price   REAL NOT NULL DEFAULT 0,
    found        INTEGER NOT NULL DEFAULT 0,
    meter        TEXT NOT NULL DEFAULT '',
    product      TEXT NOT NULL DEFAULT '',
    effective_at INTEGER NOT NULL DEFAULT 0,
    fetched_at   INTEGER NOT NULL DEFAULT 0,
    fetched_by   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (provider, region, sku, currency)
);

CREATE TABLE IF NOT EXISTS cloud_cost_estimate_cursors (
    provider     TEXT NOT NULL,
    pool_id      TEXT NOT NULL,
    node_uid     TEXT NOT NULL,
    estimated_to INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, pool_id, node_uid)
);

CREATE TABLE IF NOT EXISTS cloud_cost_estimates (
    event_id       TEXT PRIMARY KEY,
    provider       TEXT NOT NULL,
    pool_id        TEXT NOT NULL,
    node_uid       TEXT NOT NULL,
    node_name      TEXT NOT NULL DEFAULT '',
    customer_id    TEXT NOT NULL,
    resource_id    TEXT NOT NULL DEFAULT '',
    vm_size        TEXT NOT NULL DEFAULT '',
    region         TEXT NOT NULL DEFAULT '',
    day            INTEGER NOT NULL,
    from_at        INTEGER NOT NULL,
    to_at          INTEGER NOT NULL,
    hours          REAL NOT NULL DEFAULT 0,
    unit_price     REAL NOT NULL DEFAULT 0,
    priced         INTEGER NOT NULL DEFAULT 0,
    recorded_at    INTEGER NOT NULL DEFAULT 0,
    reversal_id    TEXT NOT NULL DEFAULT '',
    reversed_at    INTEGER NOT NULL DEFAULT 0,
    reversed_scope TEXT NOT NULL DEFAULT ''
);

-- "this day's estimates still standing": what a sync of the day reverses.
CREATE INDEX IF NOT EXISTS idx_cloud_cost_estimates_day ON cloud_cost_estimates(provider, day, reversal_id);

-- "this customer's estimates in this period": the report.
CREATE INDEX IF NOT EXISTS idx_cloud_cost_estimates_customer ON cloud_cost_estimates(customer_id, day);

CREATE TABLE IF NOT EXISTS cloud_cost_days (
    provider   TEXT NOT NULL,
    scope      TEXT NOT NULL,
    day        INTEGER NOT NULL,
    covered_at INTEGER NOT NULL DEFAULT 0,
    final_at   INTEGER NOT NULL DEFAULT 0,
    synced_at  INTEGER NOT NULL DEFAULT 0,
    revision   INTEGER NOT NULL DEFAULT 0,
    lines      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, scope, day)
);

CREATE TABLE IF NOT EXISTS cloud_cost_lines (
    provider     TEXT NOT NULL,
    scope        TEXT NOT NULL,
    day          INTEGER NOT NULL,
    resource_id  TEXT NOT NULL,
    customer_tag TEXT NOT NULL DEFAULT '',
    pool_tag     TEXT NOT NULL DEFAULT '',
    currency     TEXT NOT NULL,
    cost         REAL NOT NULL DEFAULT 0,
    cost_usd     REAL NOT NULL DEFAULT 0,
    usd_known    INTEGER NOT NULL DEFAULT 0,
    customer_id  TEXT NOT NULL,
    pool_id      TEXT NOT NULL DEFAULT '',
    attribution  TEXT NOT NULL DEFAULT '',
    synced_at    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, day, resource_id, customer_tag, pool_tag, currency)
);

-- "this customer's billed lines in this period", overhead's among them.
CREATE INDEX IF NOT EXISTS idx_cloud_cost_lines_customer ON cloud_cost_lines(customer_id, day);

CREATE TABLE IF NOT EXISTS cloud_cost_postings (
    provider       TEXT NOT NULL,
    scope          TEXT NOT NULL,
    day            INTEGER NOT NULL,
    customer_id    TEXT NOT NULL,
    pool_id        TEXT NOT NULL DEFAULT '',
    currency       TEXT NOT NULL,
    kind           TEXT NOT NULL,
    revision       INTEGER NOT NULL DEFAULT 0,
    amount         REAL NOT NULL DEFAULT 0,
    usd_rate       REAL NOT NULL DEFAULT 0,
    markup_percent REAL NOT NULL DEFAULT 0,
    event_id       TEXT NOT NULL DEFAULT '',
    posted_at      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, day, customer_id, pool_id, currency, kind)
);

-- "has this pool's day been billed": the estimate's question.
CREATE INDEX IF NOT EXISTS idx_cloud_cost_postings_pool ON cloud_cost_postings(provider, day, pool_id);

-- "this customer's billed figures in this period": the report and the gauges.
CREATE INDEX IF NOT EXISTS idx_cloud_cost_postings_customer ON cloud_cost_postings(customer_id, day);

CREATE TABLE IF NOT EXISTS cloud_cost_syncs (
    provider         TEXT NOT NULL,
    scope            TEXT NOT NULL,
    first_attempt_at INTEGER NOT NULL DEFAULT 0,
    last_attempt_at  INTEGER NOT NULL DEFAULT 0,
    last_success_at  INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT NOT NULL DEFAULT '',
    last_by          TEXT NOT NULL DEFAULT '',
    last_from        INTEGER NOT NULL DEFAULT 0,
    last_to          INTEGER NOT NULL DEFAULT 0,
    last_lines       INTEGER NOT NULL DEFAULT 0,
    throttled        INTEGER NOT NULL DEFAULT 0,
    retry_at         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, scope)
);
