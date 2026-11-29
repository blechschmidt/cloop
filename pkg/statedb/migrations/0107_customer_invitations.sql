-- 0107_customer_invitations: invitations into a customer, sent by its
-- administrators (Task 20523).
--
-- A customer's administrators (customer.admin) invite people by email. The
-- person follows the link, signs in through the hub's identity provider as
-- that address, and joins the customer at the role the invitation names. An
-- invitation is single-use and expires; nothing of the link is stored but a
-- SHA-256 of its token.
--
-- customer_invitations  one row per invitation.
--   id            "inv_" and 24 hex digits; what the dashboard and the CLI
--                 name an invitation by. Not a secret.
--   customer_id   the customer the person joins.
--   email         the lowercased address the invitation is for. Only a
--                 signed-in identity whose email is this one may accept it.
--   role          customer.admin or customer.member, the role they join at.
--   token_hash    hex SHA-256 of the token in the link. The token itself is
--                 shown once, to whoever created the invitation.
--   sender_key    the member key of the customer.admin who sent it, or ''
--                 when a hub administrator or the operator did. An
--                 invitation a customer's administrator sent is accepted only
--                 while they still administer the customer: removing or
--                 demoting them voids what they sent.
--   created_at/by, expires_at  RFC 3339 UTC and the acting identity.
--   accepted_at/by             when it was used, and the member key of the
--                              person who used it. Set once: a second use
--                              finds it accepted.
--   revoked_at/by              when an administrator withdrew it, or a new
--                              invitation for the same address replaced it.
--
-- customer_departures  the people a customer's administrators took off it.
--                 Somebody a customer's administrator removes is not
--                 released from the customer boundary: until a hub
--                 administrator lets them go, they stand as if they still
--                 belonged to a customer, and reach nothing. Otherwise a
--                 removal would hand them whatever the role policy gives
--                 people in no customer, and a customer's administrator,
--                 with a second account, could release themselves.
--   departed_at/by  when, and by whom.
--
-- Additive in schema_compat.go's sense: new tables no older binary reads.
-- A build from before them does not hold a departed person; it knows no
-- invitation either.

CREATE TABLE IF NOT EXISTS customer_invitations (
    id           TEXT PRIMARY KEY,
    customer_id  TEXT NOT NULL,
    email        TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'customer.member',
    token_hash   TEXT NOT NULL,
    sender_key   TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL DEFAULT '',
    created_by   TEXT NOT NULL DEFAULT '',
    expires_at   TEXT NOT NULL DEFAULT '',
    accepted_at  TEXT NOT NULL DEFAULT '',
    accepted_by  TEXT NOT NULL DEFAULT '',
    revoked_at   TEXT NOT NULL DEFAULT '',
    revoked_by   TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_customer_invitations_token ON customer_invitations(token_hash);

CREATE INDEX IF NOT EXISTS idx_customer_invitations_customer ON customer_invitations(customer_id, created_at);

CREATE TABLE IF NOT EXISTS customer_departures (
    customer_id  TEXT NOT NULL,
    identity_key TEXT NOT NULL,
    departed_at  TEXT NOT NULL DEFAULT '',
    departed_by  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (customer_id, identity_key)
);

CREATE INDEX IF NOT EXISTS idx_customer_departures_identity ON customer_departures(identity_key);
