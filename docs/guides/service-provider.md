# Running a hub for your customers

This guide is for a service provider: you run one cloop hub, and several
customer organisations use it. Each customer's people sign in and see only
their own projects. Their runs execute on cloud nodes that only that customer's
work uses. Azure bills you for those nodes, and the hub passes each customer's
share through to them, together with what they spent on models and the hub's
own resources. Stripe or PayPal bills the customer, and a monthly budget or an
unpaid invoice can stop a customer's runs without touching anyone else's.

The steps below set that up in the order the pieces depend on each other. Each
step links to the guide that covers it in full. The last sections explain how
to read the invoices and what to do when something goes wrong.

| Step | What you end up with |
| --- | --- |
| [1. Sign-in for everyone](#1-sign-in-for-everyone) | single sign-on on the hub, so that customers' people and teams exist |
| [2. Customers, people and teams](#2-customers-people-and-teams) | a customer per organisation, its administrators, its teams and its projects |
| [3. Azure identities and roles](#3-azure-identities-and-roles) | one identity for the executor controller and one for the hub, each with the least access it needs |
| [4. A pool and nodes per customer](#4-a-pool-and-nodes-per-customer) | an executor pool per customer whose runs land only on that customer's AKS nodes |
| [5. Tags](#5-tags) | Azure resources tagged so their cost can be given to the right customer |
| [6. Passing Azure's bill through](#6-passing-azures-bill-through) | each customer's node cost recorded in its usage, estimated first and then as billed |
| [7. Stripe or PayPal](#7-stripe-or-paypal) | each customer billed through one of them |
| [8. Budgets and credit](#8-budgets-and-credit) | caps that hold a customer's runs and nodes when its spend or its account says so |
| [9. Reading invoices](#9-reading-invoices) | what each line on a customer's invoice is, and where it came from |

## 1. Sign-in for everyone

A customer's people are identities that sign in to the hub with your identity
provider, and a team is a set of them. Configure
[OIDC single sign-on](../security/model.md#configuring-oidc-single-sign-on)
before you create any customer: a hub without it has no people to put in a
customer and refuses to create teams. Make your own operators hub
administrators with `oidc.admin_emails` or a role mapping. Customers' people
need no role mapping: belonging to a customer is what lets them in.

## 2. Customers, people and teams

Create one customer per organisation. On the hub host, from the hub's
directory:

```console
$ cloop customer create acme --name "Acme Corporation" --billing-contact billing@acme.example \
    --idp-group acme-users --reason "contract signed"
$ cloop customer member add acme alice@acme.example --role customer.admin --reason "Acme's administrator"
$ cloop customer assign acme --project /srv/projects/acme-web --reason "Acme's application"
$ cloop customer team create acme engineering --name "Engineering" --reason "Acme's developers"
$ cloop customer team add acme engineering bob@acme.example --reason "developer"
$ cloop customer team share acme engineering /srv/projects/acme-web --role operator --reason "they work on it"
```

In the dashboard the same is **Settings → Customers**, and the Billing tab's
**New customer** dialog creates a customer together with its billing account,
budget and executor pool in one go.

- The **billing contact** receives PayPal invoices. A customer billed through
  PayPal needs one.
- People join a customer in three ways: by name (`member add`), by a group
  claim in their ID token (`--idp-group`), or through SCIM provisioning
  (`--scim-group`, see [SCIM provisioning](scim-provisioning.md)). A
  customer's administrators can also invite people from Settings → Customer.
- A customer's **team** is named `<customer>.<name>` and can be shared only
  with that customer's projects. The hub refuses to share a project with
  another customer's team, and being on a team never takes a person of one
  customer across to another's projects.
- **Assign** every project, executor and pool a customer uses to that
  customer. A customer's executors and pools run that customer's projects
  only.

Once a hub has a customer, the boundary between customers is enforced
everywhere: a person who belongs to one customer reaches nothing another
customer owns, whatever role they hold, and nothing the hub keeps for itself.
[Customers](../security/model.md#customers) in the security model lists the
rules, and [customer isolation, end to end](../security/model.md#customer-isolation-end-to-end)
how they carry through to nodes and bills.

## 3. Azure identities and roles

Two programs talk to Azure, and each gets its own identity with only the access
it needs. Neither identity can do the other's job.

| Identity | What it does | Role | Scope |
| --- | --- | --- | --- |
| the executor controller's | creates, grows, shrinks and deletes the AKS agent pools that hold customers' nodes | a custom role with exactly the four agent pool actions: `agentPools/read`, `agentPools/write`, `agentPools/delete` and `agentPools/deleteMachines/action` | the AKS managed cluster |
| the hub's | reads what Azure billed, to pass it through to customers | **Cost Management Reader** | the subscription, or the cluster's node resource group (`MC_…`) |

Prefer workload identity for both: a user-assigned managed identity with a
federated credential for the program's Kubernetes ServiceAccount. Nothing
secret is then stored anywhere; the program exchanges the token Kubernetes
gives its Pod for an Azure token. The controller's federated credential names
the ServiceAccount `system:serviceaccount:<namespace>:<release>-cloop-executor-controller`
and the AKS cluster's OIDC issuer. The commands and the custom role's JSON are
in the controller guide, [on AKS](kubernetes-executor-controller.md#on-aks),
and the hub's in [setting it up on Azure](cloud-costs.md#setting-it-up-on-azure).
A hub that does not run in Kubernetes signs in with a client secret, which
goes in the hub's secret store, never in its configuration file.

Do not give either role to the AKS kubelet identity, which every node carries
and every Pod on a node can ask for a token of. Runners run customers' code.

Who may write tags in the scope matters too: the hub trusts tags on resources
it has no record of (see [5. Tags](#5-tags)). Keep `Microsoft.Resources/tags/write`,
and roles such as Contributor that include it, to your own administrators and
the controller's identity.

## 4. A pool and nodes per customer

Give each customer an executor pool of its own, and give the pool nodes of its
own. Create the pool for the customer from the dashboard (the Executors tab's
**Add Kubernetes pool**, or the customer's **New customer** dialog), or over the
API with the customer named, so that it is the customer's before its controller
credential exists:

```console
$ curl -sS -X POST https://hub.example.com/api/executor-pools -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"name":"acme-pool","max_runners":4,"customer":"acme","credential":true}'
```

The answer holds the controller credential, once, and the Helm commands that
install the controller. A pool you made without a customer can be given to one
with `cloop customer assign acme --pool <pool ID> --reason "…"` while it has no
runners. Bind each of the customer's projects to it on the project's Overview,
in the **Executor** card, or over the API:

```console
$ curl -sS -X POST "https://hub.example.com/api/projects/<project index>/executor" \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d '{"executor_id":"pool:<pool ID>"}'
```

Install the controller on your AKS cluster with its Helm chart and the `aks`
node provisioner, signed in with the identity from step 3, and ask for nodes in
the pool's ExecutorPool:

```yaml
spec:
  customer: <the customer's ID, which `cloop customer show acme` prints>
  dedicatedNodes:
    vmSize: Standard_D4s_v5
    minNodes: 0          # nodes kept however idle the pool is
    maxNodes: 4
    scaleDownDelay: 10m  # how long a node holds no runner before it goes
```

The controller then keeps one AKS agent pool per customer pool. Its nodes are
labelled and tainted `cloop.io/customer` and `cloop.io/pool`; the pool's
runners select and tolerate exactly those, and every other runner keeps off
every customer's nodes. The customer comes from the hub, over the pool's
credential, never from the ExecutorPool object, so editing the object cannot
put one customer's runs on another's nodes. Nodes come when runs are queued
and go when they have held no runner for `scaleDownDelay`.
[Give a customer's pool nodes of its own](kubernetes-executor-controller.md#give-a-customers-pool-nodes-of-its-own)
covers the fields, what happens when you change them, and
[what protects the dedicated nodes, and what does not](kubernetes-executor-controller.md#what-protects-the-dedicated-nodes-and-what-does-not).

Every pool run needs a harness credential granted to its project (for example a
customer's own Claude credential, as a personal secret, or one you grant): the
hub never hands a runner its own login.

## 5. Tags

Cost Management reports cost per resource with the resource's tags. The hub
gives each resource's cost to a customer only when its own record, or tags it
can check, say whose it is.

The controller tags every agent pool it creates, and AKS copies the tags to the
pool's scale set:

| Tag | Value |
| --- | --- |
| `cloop-customer` | the customer's ID (`cus_…`), or `provider` for a pool no customer owns |
| `cloop-pool` | the hub pool's ID |
| `cloop-hub` | the hub's own ID |
| `cloop-namespace`, `cloop-executorpool` | the ExecutorPool that keeps the agent pool. The controller changes and deletes only agent pools whose tags name it |

You do not tag the nodes yourself. The hub recognises a node's machine and its
scale set from its own record of the node and bills them to the pool's
customer whatever their tags say, so a node cannot be retagged onto another
customer's bill.

Tag what you create for one customer outside the agent pools: a disk, a public
IP, a database. `cloop-customer` names the customer; add `cloop-pool` when it
belongs to a pool, and the hub checks that the pool is that customer's. A
`cloop-customer` that contradicts the pool's owner sends the cost to your
overhead, never to either customer. Untagged resources, such as the cluster's
control plane, its system node pool and shared load balancers, are your
overhead too, reported apart and never spread over customers.
[Whose cost it is](cloud-costs.md#whose-cost-it-is) has the full table.

## 6. Passing Azure's bill through

With `cloud_cost` set, the hub records each customer's node cost in its usage:
an estimate of every node-hour at Azure's public price while the nodes run,
then, once Azure's billing has the day, exactly what Azure billed. The billed
figure replaces the estimates of the same pool and day one for one: each
estimate is answered by a reversal, so the day counts what Azure billed and
nothing else.

```yaml
cloud_cost:
  provider: azure
  azure:
    scope: /subscriptions/<subscription ID>
    auth: workload-identity
  markup_percent:
    acme: 10        # charged as a line of its own, on what Azure billed
```

Check what a sync would record before you rely on it: `cloop cost cloud sync
--dry-run`. If you charge executor time with `metering.prices` as well, decide
what each price covers, or a customer pays twice for its dedicated nodes
([charging twice](cloud-costs.md#charging-twice)). The rest is in
[cloud costs of dedicated nodes](cloud-costs.md).

## 7. Stripe or PayPal

A hub bills through Stripe, PayPal, or both, each customer through one of
them. A hub administrator sets either up over the API, after a recent sign-in:
`PUT /api/billing/stripe` or `PUT /api/billing/paypal` stores the credentials
in the hub's secret store and the rest in the configuration
([billing systems](../reference/configuration.md#billing-systems-billingproviders)).
`GET /api/billing` shows what is set up, the webhook URL to give the billing
system and the events to subscribe it to. The dashboard has no form for this.

### Stripe

Stripe gets each customer's usage on its Billing Meters, an event per customer,
kind of usage and hour, and the cloud cost passed through as invoice items, a
day at a time once Azure's figure for the day is final. Stripe then puts both
on the customer's invoice.

1. In Stripe, create a restricted key with write access to customers, meter
   events, invoice items, Checkout Sessions and customer portal sessions, and
   read access to subscriptions and invoices, or use the secret key.
2. Create a meter for each kind of usage you bill, with aggregation **sum**,
   customer mapping on the payload key `stripe_customer_id` and the value key
   `value`, and attach a metered price to each. The event names go in the
   hub's `billing.stripe.meters`: for example `executor_seconds` reported as
   hours (`divide_by: 3600`) and `model_cost_usd` as dollars.
3. Add a webhook endpoint at `https://<hub>/api/billing/stripe/webhook` for the
   `customer.subscription.*`, `customer.deleted`, `checkout.session.completed`
   and `invoice.*` payment events (`GET /api/billing` lists them), and send its
   signing secret (`whsec_…`) with the key, the meters and any prices in one
   `PUT /api/billing/stripe` (`secret_key`, `webhook_secret`, `meters`).
4. Link each customer: **Edit billing…** on its Billing view, or
   `cloop customer billing connect acme --provider stripe`. The hub creates the
   Stripe customer, or links one that exists with `--provider-customer-id`.
   `--report-from` reports usage from an earlier hour, up to the usage lookback
   (72 hours by default).

The customer subscribes and pays on Stripe's own pages, opened from its Billing
view (checkout and the customer portal). No card detail passes through the
hub.

### PayPal

PayPal bills by invoice: the hub makes one per customer and calendar month, a
day after the month ends, with a line per kind of usage at the hub's prices
and, for the cloud cost, a line per pool and one for its markup, and PayPal
sends it to the customer's billing contact.

1. Create a REST app in PayPal's developer dashboard, and send its client ID
   and secret to `PUT /api/billing/paypal` (`client_id`, `client_secret`),
   with the settings below.
2. Add a webhook at `https://<hub>/api/billing/paypal/webhook` for the
   `INVOICING.INVOICE.*` and `BILLING.SUBSCRIPTION.*` events, and send the ID
   PayPal shows for it as `webhook_id` (it is kept in
   `billing.paypal.webhook_id`). Without it every notification is refused.
3. Choose the payment term (`payment_term`), how many days past its due date an
   unpaid invoice turns the customer from past due to suspended
   (`suspend_after_days`; both hold its runs), and the invoice number prefix.
4. Link each customer with `--provider paypal`. A customer that leaves PayPal,
   unlinked or moved to Stripe, is first sent a closing invoice for everything
   no invoice has billed yet. Its cloud cost covers the days before the one it
   leaves on whose figures are final by then; later days are not on it.

### What the hub takes from them

A billing system's notification only tells the hub to look. On each one the hub
reads the customer's subscriptions (Stripe) or outstanding invoices (PayPal)
back from the billing system and takes the customer's standing from that.
`active` lets its runs go. `past_due` holds the customer, and so does
`suspended`: a Stripe subscription that is unpaid or canceled, or a PayPal
invoice overdue past `suspend_after_days`. A held customer's new runs are
refused and its running runs stop at their next task boundary (see
[8. Budgets and credit](#8-budgets-and-credit)). A notification is refused
unless the billing system signed it, recently, and is acted on once.
[Billing webhooks](../security/model.md#billing-webhooks) in the security
model explains the checks.

## 8. Budgets and credit

Give each customer a monthly budget, and optionally prepaid credit:

```console
$ cloop customer budget set acme --total 5000 --cloud 2000 --mode hard_stop --reason "contract 2026"
$ cloop customer budget set acme --credit-add 1000 --credit-note "PO 4711" --reason "prepaid"
$ cloop customer budget show acme
```

When a hard cap is reached, the credit is used up, or the billing system says
the account is past due or unpaid, the customer is held. Its new runs are
refused, its running runs stop at their next task boundary, and its executor
pools start no runner and add no node; idle nodes go, even below `minNodes`.
Other customers are not affected. When the hold lifts, because the month ended,
you raised the cap or the customer paid, the hub restarts the runs it stopped.
A run of a pool whose access list names who may use it waits for someone on
the list to press Run instead, as does one whose pool is gone or revoked, or
belongs to someone who may not read the project.
[Customer budgets and credit](customer-budgets.md) covers the scopes, the
alerts and the currencies.

## 9. Reading invoices

What a customer is billed comes from the hub's usage ledger, each fact recorded
once. The billing journal, which a hub administrator reads at
`GET /api/billing/journal` (there is no dashboard view or command for it), has
a row for everything the hub reported, with its state: `pending`, `sent`,
`unconfirmed` or `skipped`.

**On Stripe**, usage arrives as meter events, one per customer, kind and hour,
timed at the last second of the hour. Usage the ledger records after its hour
was reported, such as a run on a device that settled late, arrives as another
event for the same hour, never as the hour again. Each event's identifier is
derived from the journal row's key, so Stripe refuses a second event under it.
The cloud cost arrives as invoice items, one per day, pool and kind:

| Item | What it is |
| --- | --- |
| "Azure compute for pool …, <day> (UTC), at cost." | what Azure billed for the pool's resources that day, in the currency Azure billed it in, or converted (the description then says at what rate) |
| "Markup of …% on Azure compute for pool …, <day> (UTC)." | the customer's markup on that figure |

Each description also says where to find the figure in Azure: the Cost
Management scope and the `cloop-pool` tag. Each item's metadata names the
journal key (`cloop_sync_key`), the day, the pool, the kind
(`cloud_cost_actual` or `cloud_cost_markup`), the amount in Azure's currency
(`source_amount`) and the revision. When Azure revises a day after it was
invoiced, a new item for the difference follows, with the next revision
number, a description that starts "Correction 1: Azure revised its bill.", and
the difference as its `source_amount`.

**On PayPal**, each monthly invoice is numbered `<prefix>-<YYMM>-<10 characters>`,
derived from its journal key, so the hub can always find the one it made.
Its lines:

| Line | What it is |
| --- | --- |
| Model usage, <month> | model spend at the cost the hub recorded for each call |
| Executor runtime, <month> | executor time at `metering.prices.executor_hour_usd`, with the hours in the description |
| Storage, Egress | runner volume GiB-hours and egress, at their prices |
| Azure compute, pool …, <month>, at cost | what Azure billed for the pool's resources on the days of the month whose figures are final |
| Markup on Azure compute, pool … | the markup on that |

A line whose name gives days rather than a month bills days an earlier invoice
did not have yet: usage recorded late, or Azure figures that became final after
their month was invoiced. A figure Azure revised down is taken off the total as
a credit.

**Exactly once.** Every report is sent under a key derived from what it
reports: the customer, the kind, the hour or day, and a revision. If the hub
dies after the billing system applied a report and before the hub heard back,
the hub process that sends it next sends the same request again, and Stripe
answers it from its memory of the key, or the hub finds the PayPal invoice by
its number, instead of billing it twice. A report whose outcome stays unknown
for longer than the billing system remembers keys is not sent blind: it turns
`unconfirmed`, and an administrator checks the billing system and settles it
with `POST /api/billing/journal/resolve`, naming the row's `key` and an
`action`: `delivered`, `resend` or `skip`.

## How this is tested

[`tests/serviceprovider`](../../tests/serviceprovider/README.md) runs all of the
above with real processes: a hub with two customers, each with a team, a
project and a pool; the controller from its Helm chart in a k3s cluster, signed
in to a stand-in for Azure with its federated token; nodes that the stand-in
brings up and removes when the controller asks; and stand-ins for Cost
Management, Retail Prices, Stripe and PayPal, all reached over TLS on a private
address. It checks that each customer's runs land only on its own tainted
nodes, that the node-hour estimates are replaced one for one by the billed
figures, that usage and cloud cost reach Stripe and PayPal exactly once when
the hub is killed mid-send, that a hard budget holds one customer while the
other's run goes on, that a past-due account holds its customer until it
pays, that forged and stale notifications are refused, and that a
notification delivered twice is acted on once. It has not been run against a
real Azure subscription, Stripe account or PayPal account.
