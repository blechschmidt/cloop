-- 0105_secret_shares: let the owner of a personal Claude credential share it
-- with named people on the hub (Task 20533).
--
-- A personal secret (0039) has so far been spendable by its owner alone, and a
-- personal Claude credential granted to a project counts only for the runs its
-- owner starts — everyone else's runs are leased without it. That is the right
-- default, and it left one thing a team could not do: one person who holds a
-- Claude plan letting named colleagues' runs use it, without turning the token
-- into a shared secret every maintainer can see and grant to anything.
--
-- broker_secret_shares is that list. A row says the secret's owner shared it
-- with one person: that person may see that the secret exists (never its
-- value), may grant it to the projects and executors they manage, and their
-- runs count it as their own Claude credential. Only the owner writes rows;
-- the owner, or the person themselves, removes them.
--
-- Columns:
--   secret_id  the broker_secrets row shared. Removed with it, in the same
--              transaction as the secret's deletion (statedb.deleteBrokerSecret).
--   identity   the person it is shared with, in the OwnerKey namespace owners
--              use: a lowercased email, or "sub:<issuer subject>".
--   shared_by  who shared it — its owner, as the audit trail names them.
--   shared_at  RFC 3339 UTC.
--
-- broker_grants.delegate names the person a share let create a grant: empty for
-- a grant its secret's owner (or, for a shared secret, a maintainer) made, and
-- the sharer's colleague otherwise. It is what lets them see and revoke the
-- grants they made of somebody else's credential, and what stopping a share
-- revokes. Written when the grant is inserted and never changed afterwards.
--
-- A new table and one column with an empty default: an older hub that shares
-- this control plane reads neither, so it shares nothing and counts nothing
-- shared. Additive in schema_compat.go's sense.
CREATE TABLE IF NOT EXISTS broker_secret_shares (
    secret_id TEXT NOT NULL,
    identity  TEXT NOT NULL,
    shared_by TEXT NOT NULL DEFAULT '',
    shared_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (secret_id, identity)
);

-- "what is shared with me", for the Secrets panel and for offboarding.
CREATE INDEX IF NOT EXISTS idx_broker_secret_shares_identity ON broker_secret_shares(identity);

ALTER TABLE broker_grants ADD COLUMN delegate TEXT NOT NULL DEFAULT '';

-- "which grants did this person make of other people's credentials", for
-- stopping a share and for offboarding.
CREATE INDEX IF NOT EXISTS idx_broker_grants_delegate ON broker_grants(delegate);
