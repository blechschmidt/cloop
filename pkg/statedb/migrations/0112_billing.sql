-- 0112_billing: reporting customers' usage to a billing system, and taking
-- their account standing from it (Task 20528).
--
-- The usage ledger (0108) records what each customer used and the cloud cost
-- passed through to it (0110); budgets (0111) say how much of it a customer may
-- spend. These tables are the hub's side of billing it: which account at the
-- billing system each customer is, what the hub has reported to that account
-- and with which idempotency key, and which of the billing system's
-- notifications it has acted on. pkg/billing decides what is reported and when;
-- this migration only gives it somewhere to put it.
--
-- billing_accounts     one row per customer the hub bills through a billing
--                      system (pkg/billing's provider, "stripe").
--   provider           the billing system.
--   provider_customer_id
--                      the customer's ID there ("cus_…"); '' while the link is
--                      pending: the hub asked the billing system to create the
--                      customer and has not heard back yet.
--   state              pending or linked.
--   link_gen           how many times the customer was linked: part of the
--                      idempotency key of the request that creates it there,
--                      so linking again after an unlink creates a new one.
--   status             the account's standing as the billing system reports
--                      it: active, trialing, past_due, unpaid or canceled; ''
--                      until it reports one (a customer with no subscription).
--   status_detail      the billing system's own words for it, for people.
--   subscription_id    the subscription the status is read from.
--   status_at          when the hub last read the status, unix microseconds.
--   sync_seq           how many status reads the hub began; applied_seq the
--                      read whose status stands. A read applies only over an
--                      older one, so two hub processes acting on two
--                      notifications at once never leave the older answer.
--   report_from        unix seconds: usage before this hour is never reported
--                      to the account. The hour it was linked, unless the
--                      administrator who linked it said otherwise.
--   linked_at/by, created_at/by, updated_at/by
--                      when and by whom; times unix microseconds.
--
-- billing_sync         the journal of what the hub sends the billing system:
--                      one row per request, written before it is sent, with
--                      the request frozen in it and an idempotency key derived
--                      from what it reports. Whichever hub process sends it —
--                      the cluster leader, a new leader after the first died
--                      mid-report, the same process after a restart — sends
--                      exactly this request under exactly this key, which the
--                      billing system answers once.
--   sync_key           what the row reports: kind, provider, customer, subject,
--                      period and revision. The primary key, so planning the
--                      same report twice writes it once.
--   kind               customer (creating the customer's account), usage (a
--                      meter event: usage the ledger recorded in one hour,
--                      beyond what earlier rows reported) or pass_through (an
--                      invoice item: the cloud cost passed through for one
--                      day, pool and currency, or its markup, beyond what
--                      earlier rows invoiced).
--   subject            usage: the ledger's kind; pass_through: the pool,
--                      currency and kind of the posting it invoices.
--   period_start/end   the hour or the day reported, unix seconds, [start, end).
--   revision           1 for the first row of a subject and period, 2 for what
--                      the ledger gained after it, and so on.
--   quantity           usage: the quantity reported, in the ledger's unit;
--                      pass_through: the amount of the cloud's figure it
--                      invoices, in the currency the cloud billed in
--                      (currency) — exactly the amount invoiced, in whole
--                      minor units, when that is the billing currency.
--   request            the request as the provider-neutral line it was planned
--                      as, JSON; never changed once written.
--   idempotency_key    the key it is sent under.
--   state              pending (to send), sent (the billing system confirmed
--                      it), unconfirmed (sent at least once without an answer,
--                      longer ago than the billing system keeps idempotency
--                      keys: sending it again could bill it twice, so a person
--                      decides) or skipped (not to be sent: a person decided
--                      so, or the customer was unlinked; it counts as
--                      reported, so the same usage is never planned again).
--   attempts, first_attempt_at, last_attempt_at, next_attempt_at
--                      how often and when it was sent, and when it is next
--                      due; unix microseconds.
--   uncertain_since    the first attempt whose outcome the hub could not learn
--                      (no answer, a server error); 0 while every attempt was
--                      answered.
--   claimed_by, claimed_until
--                      the hub process sending it, and until when no other
--                      may.
--   provider_ref       what the billing system calls it ("evt_…", "ii_…").
--   last_error         why the last attempt failed, '' when it did not.
--   created_at/by, done_at, resolved_by
--                      when it was planned and by which process, when it was
--                      sent or settled, and who settled an unconfirmed row.
--
-- billing_webhook_events
--                      the billing system's notifications the hub took in, by
--                      event ID: a notification delivered again — the billing
--                      system retries, and an attacker could replay one — is
--                      answered from here and not acted on twice.
--   state              received (taken in, being acted on or failed and
--                      waiting for the billing system's retry), processed or
--                      ignored (nothing to act on: an event the hub does not
--                      use, or for an account it does not bill).
--   outcome            what acting on it did, for people.
--   created            when the billing system created it, unix seconds.
--
-- Additive in schema_compat.go's sense: new tables only. An older binary
-- sharing this control plane never reads or writes them; it bills nothing.

CREATE TABLE IF NOT EXISTS billing_accounts (
    customer_id          TEXT PRIMARY KEY,
    provider             TEXT NOT NULL,
    provider_customer_id TEXT NOT NULL DEFAULT '',
    state                TEXT NOT NULL,
    link_gen             INTEGER NOT NULL DEFAULT 0,
    status               TEXT NOT NULL DEFAULT '',
    status_detail        TEXT NOT NULL DEFAULT '',
    subscription_id      TEXT NOT NULL DEFAULT '',
    status_at            INTEGER NOT NULL DEFAULT 0,
    sync_seq             INTEGER NOT NULL DEFAULT 0,
    applied_seq          INTEGER NOT NULL DEFAULT 0,
    report_from          INTEGER NOT NULL DEFAULT 0,
    linked_at            INTEGER NOT NULL DEFAULT 0,
    linked_by            TEXT NOT NULL DEFAULT '',
    created_at           INTEGER NOT NULL DEFAULT 0,
    created_by           TEXT NOT NULL DEFAULT '',
    updated_at           INTEGER NOT NULL DEFAULT 0,
    updated_by           TEXT NOT NULL DEFAULT ''
);

-- "which customer is this account": a notification names the billing
-- system's customer.
CREATE INDEX IF NOT EXISTS idx_billing_accounts_provider_customer ON billing_accounts(provider, provider_customer_id);

CREATE TABLE IF NOT EXISTS billing_sync (
    sync_key         TEXT PRIMARY KEY,
    provider         TEXT NOT NULL,
    customer_id      TEXT NOT NULL,
    kind             TEXT NOT NULL,
    subject          TEXT NOT NULL DEFAULT '',
    period_start     INTEGER NOT NULL DEFAULT 0,
    period_end       INTEGER NOT NULL DEFAULT 0,
    revision         INTEGER NOT NULL DEFAULT 0,
    quantity         REAL NOT NULL DEFAULT 0,
    currency         TEXT NOT NULL DEFAULT '',
    request          TEXT NOT NULL DEFAULT '{}',
    idempotency_key  TEXT NOT NULL,
    state            TEXT NOT NULL,
    attempts         INTEGER NOT NULL DEFAULT 0,
    first_attempt_at INTEGER NOT NULL DEFAULT 0,
    last_attempt_at  INTEGER NOT NULL DEFAULT 0,
    next_attempt_at  INTEGER NOT NULL DEFAULT 0,
    uncertain_since  INTEGER NOT NULL DEFAULT 0,
    claimed_by       TEXT NOT NULL DEFAULT '',
    claimed_until    INTEGER NOT NULL DEFAULT 0,
    provider_ref     TEXT NOT NULL DEFAULT '',
    last_error       TEXT NOT NULL DEFAULT '',
    created_at       INTEGER NOT NULL DEFAULT 0,
    created_by       TEXT NOT NULL DEFAULT '',
    done_at          INTEGER NOT NULL DEFAULT 0,
    resolved_by      TEXT NOT NULL DEFAULT ''
);

-- "what is due to send": the sender's question.
CREATE INDEX IF NOT EXISTS idx_billing_sync_due ON billing_sync(state, next_attempt_at);

-- "what was reported of this subject in this period": the planner's question.
CREATE INDEX IF NOT EXISTS idx_billing_sync_subject ON billing_sync(provider, customer_id, kind, subject, period_start);

CREATE TABLE IF NOT EXISTS billing_webhook_events (
    provider     TEXT NOT NULL,
    event_id     TEXT NOT NULL,
    event_type   TEXT NOT NULL DEFAULT '',
    created      INTEGER NOT NULL DEFAULT 0,
    customer_id  TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL,
    outcome      TEXT NOT NULL DEFAULT '',
    attempts     INTEGER NOT NULL DEFAULT 0,
    received_at  INTEGER NOT NULL DEFAULT 0,
    received_by  TEXT NOT NULL DEFAULT '',
    processed_at INTEGER NOT NULL DEFAULT 0,
    last_error   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (provider, event_id)
);

-- "what came in lately": the status page, and pruning.
CREATE INDEX IF NOT EXISTS idx_billing_webhook_events_received ON billing_webhook_events(received_at);
