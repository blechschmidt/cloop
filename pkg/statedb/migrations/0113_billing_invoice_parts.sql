-- 0113_billing_invoice_parts: what each invoice the hub makes covers (Task
-- 20529).
--
-- A billing system with meters (Stripe, 0112) is sent one journal row per
-- customer, meter and hour, and each row says by itself what it reported. A
-- billing system that bills by invoice (PayPal) is sent one row per customer
-- and billing period — the invoice — whose lines sum the usage of many days
-- and kinds. This table keeps, for each invoice row, what it covers: one part
-- per kind of usage, or cloud cost subject, and day, with the amount of it
-- the invoice billed. The planner reads it back as it reads 0112's rows for
-- meters: what the ledger holds for a day beyond what the parts invoiced is
-- billed on the next invoice, as a correction, and nothing is billed twice.
--
-- billing_sync_parts   one row per part of an invoice row of billing_sync.
--   sync_key           the invoice row (billing_sync.sync_key).
--   part               the part's number within the invoice, from 1.
--   provider, customer_id
--                      the invoice row's, repeated so the planner's question
--                      is answered from this table's index alone.
--   kind               usage (usage the ledger recorded, priced by it) or
--                      pass_through (cloud cost passed through, or its
--                      markup).
--   subject            usage: the ledger's kind; pass_through: the cloud, the
--                      pool, the currency the cloud billed in and the
--                      posting's kind (pkg/billing.PassThroughSubject).
--   period_start/end   the day the part covers, unix seconds, [start, end): a
--                      first day can start at the hour the customer was
--                      linked.
--   revision           1 for the first part of a subject and day, 2 for what
--                      the ledger gained after it, and so on.
--   quantity           what the part billed: usage, the ledger's amount in
--                      USD; pass_through, the amount of the cloud's figure in
--                      the currency it billed in (currency). Summed over every
--                      part of every invoice row — pending, sent, unconfirmed
--                      or skipped alike — it is what the hub billed of the
--                      subject and day.
--   usage              usage: the ledger's quantity in its own unit
--                      (seconds, GiB-hours, bytes), for the invoice's words;
--                      0 otherwise.
--   currency           pass_through: the currency of quantity.
--
-- A part is written in the transaction that plans its invoice row, never
-- changed afterwards, and deleted with its row when the journal is pruned.
--
-- Additive in schema_compat.go's sense: a new table only. An older binary
-- sharing this control plane never reads or writes it, and bills nothing by
-- invoice.

CREATE TABLE IF NOT EXISTS billing_sync_parts (
    sync_key     TEXT NOT NULL,
    part         INTEGER NOT NULL,
    provider     TEXT NOT NULL,
    customer_id  TEXT NOT NULL,
    kind         TEXT NOT NULL,
    subject      TEXT NOT NULL,
    period_start INTEGER NOT NULL,
    period_end   INTEGER NOT NULL,
    revision     INTEGER NOT NULL DEFAULT 1,
    quantity     REAL NOT NULL DEFAULT 0,
    usage        REAL NOT NULL DEFAULT 0,
    currency     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (sync_key, part)
);

-- "what was invoiced of this subject on this day": the planner's question.
CREATE INDEX IF NOT EXISTS idx_billing_sync_parts_subject ON billing_sync_parts(provider, customer_id, kind, subject, period_start);
