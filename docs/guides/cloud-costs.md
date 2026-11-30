# Cloud costs of dedicated nodes

An executor pool can run on nodes of its own: an AKS agent pool, or nodes you
label, that only one customer's runs use (see
[customer-dedicated nodes](kubernetes-executor-controller.md#give-a-customers-pool-nodes-of-its-own)).
Azure bills you for those nodes. With `cloud_cost` configured, the hub passes
that bill through to the customer the nodes were for: it records the cost in
the customer's [usage](usage-ledger.md), first as an estimate while the nodes
run, then as the figure Azure actually billed once Azure's billing has it.

A customer's [budget](customer-budgets.md) can cap this spend, with the
`cloud` scope or the total.

Nothing is passed through until you configure it. With it on, the hub asks two
things of Azure: the public Retail Prices API for the price of a VM size, and
the Cost Management Query API for what a subscription or resource group was
billed.

## How the cost is recorded

**Estimates.** The hub keeps a record of every dedicated node: its customer, VM
size, region, and when it came and went. The cluster leader prices each hour of
each node at Azure's pay-as-you-go Linux price for its size and region, and
records it as usage of kind `cloud_compute_estimate`, in node hours, against
the customer the hub recorded the node for. It reads each price once a day. A
live node's hours are recorded once each hour is over and a controller has
reported the node after it, so hours nobody saw are never billed. A node that
went is recorded to the minute it went.

The price is in USD, the currency Microsoft prices Azure in. A VM size Azure
publishes no price for (a node on a cluster that is not on Azure, for example)
is recorded in node hours at no price.

**The billed figures.** Once a day the leader asks Cost Management what Azure
billed on each day, per resource, together with each resource's `cloop-customer`
and `cloop-pool` tags. The AKS provisioner tags every agent pool it creates with
both, and AKS puts the tags on the pool's scale set. Each resource's cost is
recorded as `cloud_cost_actual`, in the currency Azure billed it in and with
the amount exactly as Azure reported it. Where Azure also reports the amount in
USD, the event carries that conversion, so the USD totals of a usage report
include it.

**Billed figures replace the estimates they match.** The usage ledger never
changes an event it holds. So when Azure's figures for a pool's day arrive, the
hub answers every estimate of that pool and day with an event of the opposite
quantity, and records the billed figure beside it. From then on the day counts
what Azure billed for the pool. This applies to the pool's nodes inside the
scope, and to nodes with no Azure resource ID, which the hub assumes the pool's
figures include. A node whose resource lies outside the scope is in no figure
the hub reads, so it keeps its estimate. A pool whose figures have not arrived
keeps its estimate, even when other pools' figures for the same day are in. On a
day's last re-query, the estimates no figure matched are replaced too, for the
nodes inside the scope. By then Azure has said all it will about the day, and
cost it did not attribute to the pool is the provider's overhead, not the
customer's estimate. A day Azure never reports at all keeps its estimates. Today
is never asked about: its figures are still coming in, and the estimate is the
better number until tomorrow.

Azure reports cost late and keeps revising the last few days, so every sync asks
about the last three days again (`requery_days`). If a day's figure changed, the
hub reverses the figure it recorded and records the new one. If it did not
change, nothing is written. A sync after the hub was down starts three days
before the end of the last sync that worked, so every day is asked about the
same number of times. The first sync looks back 31 days (`backfill_days`).

Each of these steps is recorded once, whichever hub process takes it. The
decision and the events it writes are made in one database transaction, so
`cloop cost cloud sync` run at the same moment as the leader, or a leader that
restarts half-way, records nothing twice.

## Whose cost it is

The hub's own record decides first. A billed resource that is the machine of a
node the hub recorded for a pool that day, or the scale set of an agent pool the
AKS provisioner made for it, goes to that pool's customer that day, whatever its
tags say (recorded as `record`). That covers the nodes themselves, which are
most of the cost, and re-tagging them cannot move it. A scale set a node you
labelled yourself happens to sit in may be shared with other workloads, so it is
not matched this way. Its cost follows its tags, and an untagged one is
overhead. If the pool has moved to another customer while its nodes stayed (a
static pool you relabelled), the hub's record of those nodes still names the old
customer. Their machines then follow their tags too, and tags that contradict the
record go to overhead, never to either customer.

For any other resource, its tags say whose it is. The hub checks them against
its own record of which customer owned the pool that day, and only gives the
cost to a customer when the two agree:

| The resource carries | It goes to | Recorded as |
| --- | --- | --- |
| `cloop-pool` naming a pool the hub knows, and `cloop-customer` naming that pool's customer that day | the pool's customer | `tags` |
| `cloop-pool` naming a pool the hub knows, and no `cloop-customer` | the pool's customer that day | `pool` |
| `cloop-customer` alone, naming a customer the hub knows | that customer | `customer` |
| `cloop-customer: provider` | the provider's own usage (`provider`) | `customer` |
| neither tag | provider overhead | `untagged` |
| `cloop-customer` naming nobody the hub knows | provider overhead | `unknown_customer` |
| `cloop-pool` naming a pool the hub has no record of | provider overhead | `unknown_pool` |
| `cloop-customer` naming someone other than the pool's customer | provider overhead | `tag_mismatch` |
| `cloop-pool` naming a pool whose nodes belonged to two customers that day | provider overhead | `pool_moved` |
| tags that changed during the day in a way Azure's answer does not untangle | provider overhead | `ambiguous` |

Provider overhead is a bucket of its own, `provider-overhead`. It is reported as
such and never spread over the customers, so a customer is billed only for what
is provably theirs, and you see what you carry yourself: the cluster's control
plane, its system node pool, load balancers and public IPs nobody tagged, and
anything tagged wrongly.

A resource whose `cloop-customer` tag contradicts its pool's owner lands in
overhead, not on either customer's bill. Beyond that the hub believes the tags,
so whoever can write tags in the scope can direct cost at a customer: a resource
tagged with a customer's ID alone, or with a pool and its real owner, is billed
to that customer. Keep tag writes in the scope (Contributor, or
`Microsoft.Resources/tags/write`) to the provider's own administrators and the
executor controller's identity. Tag what you create for a customer outside the
node pools yourself, such as a public IP for one customer's service, with
`cloop-customer` (the customer's ID, which `cloop customer show` prints) and, if
it belongs to a pool, `cloop-pool`.

## Markup

A customer can be charged a markup on what Azure billed for it. It is recorded
as its own kind, `cloud_cost_markup`, beside the billed figure and never mixed
into it, so an invoice can show the pass-through and the markup as two lines.
There is no markup unless you set one:

```yaml
cloud_cost:
  markup_percent:
    acme: 12.5        # a customer's slug or ID
```

The markup follows the billed figure: when Azure revises a day, both are
reversed and recorded again. The provider's own usage and the overhead are never
charged one. Estimates carry no markup.

## Charging twice

The hub's own prices for executor time and pool storage
([`metering.prices`](usage-ledger.md#prices-and-resolution)) are recorded beside
the cloud's figures, not instead of them. If a customer's runs on its dedicated
nodes are charged both `executor_hour_usd` and the nodes' cloud cost, they pay
for the same machines twice. Decide what each price covers: for example, keep
`executor_hour_usd` for runs on shared executors and let the cloud's bill cover
the dedicated nodes, or set it to cover only what the bill does not. The same
holds for `storage_gb_hour_usd` if you tag the pool's runner volumes, whose
disks Azure bills too.

## Setting it up on Azure

The hub needs an identity that may read cost on the scope, and nothing else.
This is not the executor controller's identity, which changes agent pools and
has no reason to read your bill.

1. Choose the scope: the subscription, or a resource group in it (the AKS
   cluster's node resource group, `MC_…`, holds the nodes). A management group
   or a billing account works too.
2. Give the hub's identity the built-in **Cost Management Reader** role on that
   scope.
3. Tell the hub how to sign in.

**With workload identity** (the hub runs in AKS): federate a user-assigned
identity with the hub's ServiceAccount and label the hub's Pods
`azure.workload.identity/use: "true"`. The webhook gives the Pod a token file
and sets `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and `AZURE_FEDERATED_TOKEN_FILE`,
which the hub reads. No secret is stored anywhere.

```bash
az identity create -g <resource group> -n cloop-hub-cost
az role assignment create --role "Cost Management Reader" \
  --assignee-object-id "$(az identity show -g <resource group> -n cloop-hub-cost --query principalId -o tsv)" \
  --assignee-principal-type ServicePrincipal \
  --scope /subscriptions/<subscription ID>
```

```yaml
cloud_cost:
  provider: azure
  azure:
    scope: /subscriptions/<subscription ID>
    auth: workload-identity
```

**With a client secret** (the hub runs anywhere else): register an application,
give its service principal the role, and store the secret in the hub's secret
store, never in the configuration file:

```bash
az ad sp create-for-rbac --name cloop-hub-cost --role "Cost Management Reader" \
  --scopes /subscriptions/<subscription ID>
printf 'AZURE_CLIENT_SECRET=%s\n' '<the password it printed>' > /tmp/azure-cost.env
cloop secret mint azure-cost --kind env --file /tmp/azure-cost.env
shred -u /tmp/azure-cost.env
```

```yaml
cloud_cost:
  provider: azure
  azure:
    scope: /subscriptions/<subscription ID>
    auth: client-secret
    tenant_id: <tenant ID>
    client_id: <application (client) ID>
    client_secret_ref: azure-cost#AZURE_CLIENT_SECRET
```

The secret must be a shared secret: the hub presents it as itself. It is opened
only when the hub needs a new token, about once an hour, and never handed to an
executor. A `client_secret:` written into the configuration is refused at load,
and the whole section with it.

Then see what a sync would record, without writing anything:

```bash
cloop cost cloud sync --dry-run
```

It prints each day's lines and whom they would go to. When that looks right,
leave it to the leader, or run `cloop cost cloud sync` to record it now. The
leader estimates every quarter hour and syncs once a day (`sync_interval`, at
most 24 hours), an hour after a sync that failed, or when Azure said after one
it throttled. Each sync also reaches back to the earliest day Azure reported
that has not had its last re-query, so a narrow `cloop cost cloud sync --days 1`
never makes the leader skip one. Cost Management asks for no more than one query a day; each sync
makes two, for the reason in [Limits](#limits).

The full list of keys is in the
[configuration reference](../reference/configuration.md#cloud-costs-cloud_cost).

## Reading the figures

```bash
cloop cost cloud report                                  # this month, every customer and the overhead
cloop cost cloud report --customer acme --from 2026-11-01 --to 2026-12-01
cloop cost cloud report --customer provider-overhead --json
```

For each customer the report shows what Azure billed, the markup on it as its own
line, the estimate of the days Azure has not billed yet, and each day's status:
`estimated`, `billed_revisable` (billed, and asked about again for a few more
days, so the figure may still change) or `billed`. Last comes the provider
overhead, by reason, with its largest lines and their resource IDs, so you can
find what nobody tagged.

`cloop usage report` lists the same events among the rest of each customer's
usage, by kind: the billed amounts in their currency, and the USD totals.

## Watching it

The estimates keep coming whatever Azure's billing does, so a sync that stopped
working is easy to miss: the figures go on looking plausible, but none of them is
what Azure billed. `cloop hub doctor` and the dashboard's Hub health panel fail
the `cloudcost.sync` check once the last successful sync is more than 48 hours
old, and warn when the last attempt failed while the one before worked. The
[metrics](../operations/metrics.md#cloud-cost) give the same as
`cloop_cloud_cost_sync_age_seconds`, and this month's overhead as
`cloop_cloud_cost_unattributed`.

When Azure throttles the hub (HTTP 429), the hub waits as long as Azure asks, up
to ten minutes, and then tries again. If Azure asks for longer, the sync ends,
says so in `cloop hub doctor`, and the leader tries again once the wait is over.

If the hub cannot sign in at all, for example because its Pod lost the workload
identity label, the estimates go on (prices need no sign-in) and every sync
records why it failed, so the doctor fails the hub once 48 hours have passed.

## How long it is kept

The events are the usage ledger's and are kept as it keeps them
(`retention.usage_event_days` and `retention.usage_hourly_days`). The record that
decides which days were replaced and what was posted is kept as long as the raw
events, but never less than 70 days, which is longer than any sync looks back.

## Limits

- **Two queries per sync.** Cost Management groups a query by at most two
  things, and the hub needs three: the resource, `cloop-customer` and
  `cloop-pool`. So it asks twice for the same days, once per tag, and joins the
  answers by day and resource.
- **One scope per hub.** Give each hub a scope of its own. A second hub's pools
  in the same scope are pools this hub has no record of, and their cost lands in
  this hub's overhead as `unknown_pool`.
- **Which estimates a scope replaces.** For a subscription or resource group
  scope, the hub replaces only the estimates of nodes whose Azure resource ID
  lies inside it. A management group or billing account scope does not say
  which subscriptions it holds, so the hub treats every Azure node as covered
  by it. Nodes with no Azure resource ID (on a cluster that is not on Azure)
  keep their estimates.
- **No USD figure on some accounts.** If the scope's account does not report
  cost in USD, the hub asks again without it, says so in the sync's output, and
  records the amounts in their own currency with no USD equivalent. They are then
  missing from the USD totals of a usage report, though `cloop cost cloud report`
  shows them.
- **A day with no figures keeps its estimate.** A sync that finds nothing for a
  day leaves its lines, its estimates and anything already posted alone, so an
  empty answer never wipes out a figure. A pool's day stops being estimated once
  Azure reports a figure for the pool, or once the day was asked about for the
  last time.
- **A scope change.** The ledger holds one figure per customer, pool, currency
  and day, built from every scope's lines. A sync replaces what any scope
  reported for the resources inside its own scope, and leaves another scope's
  lines outside it alone. So a hub moved to a wider or narrower scope neither
  posts a day twice nor loses the old scope's figures for resources the new one
  does not hold.
- **Not yet run against a live subscription.** The hub's Azure client has been
  tested against a stand-in for Azure's APIs, built from Microsoft's
  documentation of them. Run `cloop cost cloud sync --dry-run` before relying on
  the figures, and compare the first month with Azure's own cost analysis.
