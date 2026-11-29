-- 0109_node_lifecycle: the nodes customer-dedicated executor pools ran on
-- (Task 20525).
--
-- A pool can ask its Kubernetes executor controller for dedicated nodes: a
-- node pool of its own in the cluster (an AKS agent pool, or nodes an operator
-- labelled), labelled and tainted with the pool's customer and the pool, so no
-- other customer's runner can be placed there. The nodes are what the cloud
-- bills, so the hub keeps a record of each one: when it was created, when it
-- became ready, when it went, what it was, and whose it was.
--
-- The controller reports the nodes over its pool credential
-- (POST /api/pool-controller/nodes). It never says whose a node is: the hub
-- writes the customer that owns the pool when the node is first recorded, from
-- its own executor_pools row.
--
-- node_lifecycle    one row per node of a pool, keyed by the node object's
--                   UID: a node deleted and created again under the same name
--                   is a second row.
--   pool_id         the hub pool whose dedicated nodes these are.
--   node_uid        the Kubernetes node object's metadata.uid.
--   node_name       the node's name, which AKS also calls the machine name.
--   customer_id     the customer that owned the pool when the node was first
--                   recorded; '' for a pool no customer owns. Written once.
--   credential_id   the controller credential that reported the node last:
--                   a report that lists every live node closes only the rows
--                   of its own credential, and those of a credential no
--                   longer live once they have gone unreported for a while.
--   provisioner     aks or static: who made the node.
--   node_pool       the agent pool (or the operator's group) it belongs to.
--   vm_size         the VM size, such as Standard_D4s_v5.
--   region, zone    where it ran.
--   resource_id     the cloud's ID of the machine: for AKS, the virtual
--                   machine scale set instance's Azure resource ID.
--   created_at      when the node object was created, unix microseconds UTC.
--   ready_at        when it first reported Ready; 0 while it never has.
--   deleted_at      when it went; 0 while it is live.
--   deletion        observed (the controller saw the node deleted),
--                   inferred (a full report no longer listed it, so it went
--                   between two reports, and deleted_at is when it was last
--                   seen: the earliest time it can have gone; a later report
--                   of the node corrects the guess) or pool_revoked
--                   (the pool was revoked, and its record ends then).
--   first_seen_at   when the hub first heard of it.
--   last_seen_at    when a report last listed it live.
--
-- Times are INTEGER unix microseconds, as in the usage ledger (0108), so the
-- lifetime overlapping a billing period is integer arithmetic.
--
-- Additive in schema_compat.go's sense: one new table no older build knows.

CREATE TABLE IF NOT EXISTS node_lifecycle (
    pool_id       TEXT NOT NULL,
    node_uid      TEXT NOT NULL,
    node_name     TEXT NOT NULL DEFAULT '',
    customer_id   TEXT NOT NULL DEFAULT '',
    credential_id TEXT NOT NULL DEFAULT '',
    provisioner   TEXT NOT NULL DEFAULT '',
    node_pool     TEXT NOT NULL DEFAULT '',
    vm_size       TEXT NOT NULL DEFAULT '',
    region        TEXT NOT NULL DEFAULT '',
    zone          TEXT NOT NULL DEFAULT '',
    resource_id   TEXT NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL DEFAULT 0,
    ready_at      INTEGER NOT NULL DEFAULT 0,
    deleted_at    INTEGER NOT NULL DEFAULT 0,
    deletion      TEXT NOT NULL DEFAULT '',
    first_seen_at INTEGER NOT NULL DEFAULT 0,
    last_seen_at  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (pool_id, node_uid)
);

-- "which nodes did this customer have in this period": cost attribution.
CREATE INDEX IF NOT EXISTS idx_node_lifecycle_customer ON node_lifecycle(customer_id, created_at);

-- "which of this pool's nodes are live": closing the ones a full report left out.
CREATE INDEX IF NOT EXISTS idx_node_lifecycle_live ON node_lifecycle(pool_id, deleted_at);
