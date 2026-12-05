-- 0114_budget_shares: let a person share their daily budget with named people
-- on the hub (Task 20535).
--
-- On a hub with single sign-on every person has a daily budget: the tokens and
-- estimated dollars their runs may spend in a UTC day (ui.quotas
-- daily_token_budget and daily_cost_usd, counted in quota_counters). A run
-- bills the person it runs for, and once that person's budget is spent the hub
-- refuses their next run and stops the one in flight.
--
-- budget_shares is the list of people a person lets spend from their own
-- budget. A row says owner lets sharee's runs draw on owner's daily budget
-- once sharee's own is spent, up to the caps the row carries for each UTC day.
-- Only the owner writes rows; the owner, or the person themselves, removes
-- them, and an offboarding removes every row naming the person either way.
--
-- Columns:
--   owner            whose budget is shared: an owner key (a lowercased email,
--                    or "sub:<issuer subject>"), the key their quota counters
--                    are kept under.
--   owner_sub        the owner's identity-provider subject when they made or
--                    last changed the share, so a deny on either spelling of
--                    them stops it while they are signed out.
--   sharee           the person who may spend from it, in the same namespace.
--   daily_usd_cap    how many estimated dollars a day the sharee may draw; 0
--                    for no cap of the share's own (the owner's budget still
--                    bounds it).
--   daily_token_cap  how many tokens a day the sharee may draw; 0 for none.
--   created_at, created_by, updated_at
--                    RFC 3339 UTC, and who made the row.
--
-- budget_share_usage counts what each sharee drew on each share in a UTC day
-- (day is the quota day bucket, YYYY-MM-DD). It is what holds a share to its
-- caps, and what the owner and the sharee see as "used today". The owner's own
-- quota counters are charged the same amount at the same time.
--
-- Two new tables: an older hub that shares this control plane reads neither,
-- so it shares no budget and charges each run to the person it runs for, as
-- before. Additive in schema_compat.go's sense.
CREATE TABLE IF NOT EXISTS budget_shares (
    owner           TEXT NOT NULL,
    owner_sub       TEXT NOT NULL DEFAULT '',
    sharee          TEXT NOT NULL,
    daily_usd_cap   REAL NOT NULL DEFAULT 0,
    daily_token_cap REAL NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL DEFAULT '',
    updated_at      TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (owner, sharee)
);

-- "who shares their budget with me", read whenever a person's own budget is
-- spent and their run looks for another to bill.
CREATE INDEX IF NOT EXISTS idx_budget_shares_sharee ON budget_shares(sharee);

CREATE TABLE IF NOT EXISTS budget_share_usage (
    owner      TEXT NOT NULL,
    sharee     TEXT NOT NULL,
    day        TEXT NOT NULL,
    tokens     REAL NOT NULL DEFAULT 0,
    usd        REAL NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (owner, sharee, day)
);

-- Pruning the days that are over.
CREATE INDEX IF NOT EXISTS idx_budget_share_usage_day ON budget_share_usage(day);
