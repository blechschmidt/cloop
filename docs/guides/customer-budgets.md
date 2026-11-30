# Customer budgets and credit

A hub that runs work for several customers can cap what each of them spends.
You give a customer a monthly budget, optionally sell it credit in advance, and
record whether its billing account is in good standing. When a customer reaches
a cap that stops runs, uses up its credit, or its account is past due or
suspended, the hub holds its runs: new ones are refused, runs that are going
stop at their next task boundary, and its executor pools start no new runners
and add no nodes. The hold lifts by itself when the month ends, or as soon as
you raise the cap, add credit or settle the account.

Spend is read from the [usage ledger](usage-ledger.md), including the cloud's
bill for a customer's [dedicated nodes](cloud-costs.md).

## What a budget holds

| Part | What it is | Who sets it |
| --- | --- | --- |
| Caps | A monthly amount per scope: `total`, `model`, `compute` and `cloud`. A scope without a cap is not limited. | A hub administrator |
| Mode | `hard_stop`: a reached cap holds the customer's runs. `allow_overage`: the caps only send alerts. | A hub administrator |
| Alert thresholds | Percentages of a cap at which an alert goes out. 50, 80 and 100 by default; up to 10 values from 1 to 1000. | A hub administrator |
| Internal caps | Caps the customer keeps for itself, each at or below the provider's cap on the same scope and on the total. They always hold runs when reached, whatever the mode. | The customer's administrators (or a hub administrator for them) |
| Prepaid credit | A balance drawn down by every spend from the first grant on. It holds runs once used up, whatever the mode. | A hub administrator |
| Billing status | `active`, `past_due` or `suspended`. Past due and suspended hold runs. | A hub administrator, until a billing integration sets it |

The scopes count these [ledger kinds](usage-ledger.md#what-is-recorded):

| Scope | Counts |
| --- | --- |
| `model` | `model_cost_usd` (and `model_tokens`, which carry no price) |
| `compute` | `executor_seconds`, `storage_gb_hours` and `egress_bytes`, at the hub's [metering prices](usage-ledger.md#prices-and-resolution) |
| `cloud` | `cloud_compute_estimate`, `cloud_cost_actual` and `cloud_cost_markup` |
| `total` | everything above, and any kind the ledger adds later |

A month is a calendar month in UTC. A cap of 0 allows no spend in its scope at
all, so the customer is held from the start of the month.

## Setting a budget

On the hub host, from the hub's directory:

```console
$ cloop customer budget set acme --total 5000 --model 3000 --reason "contract 2026"
$ cloop customer budget set acme --mode allow_overage --thresholds 50,80,100,120 --reason "pay as you go"
$ cloop customer budget set acme --clear model --reason "model spend no longer capped"
$ cloop customer budget set acme --credit-add 1000 --credit-note "PO 4711" --reason "prepaid"
$ cloop customer budget set acme --billing-status past_due --reason "invoice 2026-11 overdue"
$ cloop customer budget set acme --internal --model 2000 --reason "acme's own limit"
$ cloop customer budget show acme
```

`show` prints this month's spend by scope, every cap with its share, the credit
left, the billing status and whether the customer is held, and why. Add `--json`
for scripts. A flag you leave out keeps its value. `--credit-add` with a
negative amount corrects an earlier grant; the grants may not add up to less
than nothing. Every change is written with its audit row, and running hub
processes re-evaluate the customer at once.

Over HTTP, for the dashboard and for scripts with an API token:

| Method and path | Who | What it does |
| --- | --- | --- |
| `GET /api/customers/{id}/budget` | hub administrators, the customer's administrators | The budget, this month's spend and caps, thresholds crossed, credit and its grants, billing status and hold |
| `PUT /api/customers/{id}/budget` | hub administrators | Sets the provider's caps (`caps`, replaced whole), `mode`, `thresholds` and `currency` |
| `DELETE /api/customers/{id}/budget` | hub administrators | Clears the provider's caps and keeps everything else |
| `PUT /api/customers/{id}/budget/internal` | the customer's administrators, hub administrators | Sets the customer's own caps (`caps`, replaced whole) |
| `POST /api/customers/{id}/credit` | hub administrators | Grants credit: `amount`, `note` |
| `PUT /api/customers/{id}/billing` | hub administrators | Records the billing `status` and its `reason` |

On a hub with single sign-on, the hub administrators' writes need a recent
sign-in ([recent sign-in for privileged actions](../security/model.md#recent-sign-in-for-privileged-actions)).
The customer's administrators set their own caps from a signed-in session, not
with an API token. Anyone else in the customer gets 403, and people outside it
get the 404 a customer that does not exist gets.

## When a customer is held

- **New runs are refused.** Every way a run starts asks: Start in the dashboard,
  the CLI, an automatic resume, a failover, an executor pool's queue, and the
  dashboard's helpers such as Split. The answer is `409` with code
  `customer_budget`, and the project is paused with the pause reason
  `customer_budget`. Its card says why, for example "held by its customer's
  budget", with the detail naming every cause (but no amounts: everyone who can
  read the project sees it, and the figures are for those who can read the
  budget). A start that was refused is not started later by the hub: press
  Run again once the hold lifts.
- **Runs that are going stop at their next task boundary.** A run of a
  customer's project is given a session to ask the hub, before each task,
  whether its customer is held. A held run pauses itself there with the same
  reason, so no task is cut off half-way. A task that is running when the cap
  is reached finishes, and can spend past the cap.
- **Runs that cannot ask, or do not stop, are stopped.** A run whose executor
  cannot reach the hub (no network, or no `ui.external_url` for a remote
  executor) has no such session, and the hub process holding it stops it once
  its customer is held. A run that can ask but is still going an hour into the
  hold (a task longer than that, or an older build that never asks) is stopped
  too. Either way the task it was working on goes back to pending, the
  project's journal says why, and the run is resumed with the others when the
  hold lifts.
- **CI pipelines relay nothing.** A [CI pipeline](ci-pipelines.md) whose rule
  names a held customer's project is refused a relay session at the token
  exchange (`409 customer_budget`), and a session minted before the hold has
  its calls refused.
- **Executor pools stop growing.** The pool feed tells the controller of a held
  customer's pool that there is no demand and no room. The controller starts no
  runner, idle runners are retired after the pool's scale-down delay, and the
  pool's [dedicated nodes](kubernetes-executor-controller.md#give-a-customers-pool-nodes-of-its-own)
  are removed once they have held no runner for the node scale-down delay, even
  below `minNodes`. A busy runner keeps its node until its run stops. Runs that
  were queued for the pool are taken out of the queue and their projects
  paused. A controller older than this hub that asks for runners anyway is
  refused with `409 executor_pool_customer_held`.

### When the hold lifts

A hold of reached caps alone lifts when the month ends. The runs it stopped
carry the end of the month as their resume time, and the hub restarts them
then, as it restarts a run paused for a Claude Code usage cap.

A hold also lifts as soon as its causes are gone: you raise or clear the cap,
switch to `allow_overage`, add credit, or set the billing status back to
`active`. The cluster leader notices within a minute (at once for a change made
through the dashboard or the CLI) and restarts the runs the hold stopped: the
ones that paused at a task boundary and the ones the hub stopped, each once,
acting for the person who started the run. Used-up credit and a past-due or
suspended account never lift with the month.

Both kinds of restart follow `ui.auto_resume_on_cap_reset`: with it off, every
stopped run waits for a person to press Run. A project bound to an executor
pool is restarted by queueing its run for the pool, as Start does, and the
runner that takes it acts for the person who started the run. The run waits
for someone to press Run instead, and its card says why, when the pool's
access list names who may use it (that list is checked against the person
pressing Start, and the hub's own restart has nobody to check), when the pool
is gone or revoked, or when the pool's owner may not read the project.

A suspended customer's running runs stop at their next task boundary in the
same way, and are restarted once the customer is resumed and nothing else
holds it.

## How exact the figures are

The hub decides from the ledger as it stands. Model spend and the hub's own
resources are recorded as they happen. Cloud cost is recorded as an estimate of
each node-hour until the cloud's billing reports the day, usually about a day
later, and then replaced by the billed figure. So a cap that includes cloud
spend is approximate by up to one day of cloud spend: a customer can be held a
little early or a little late, and the figure can move when the bill arrives.
Spend is read in whole hours, and credit is drawn down from the start of the
hour it was granted in.

## Currencies

Budgets and credit are kept in the hub's billing currency, USD unless you set
another one:

```yaml
billing:
  currency: eur
  usd_rate: 0.92    # how many EUR one US dollar buys
```

A cloud's figure billed in the billing currency counts at the amount billed.
Everything the ledger prices in USD (model spend, the hub's resources, the cloud
estimates) counts at `usd_rate`. A figure billed in a third currency that the
cloud gave no USD amount for cannot be converted; `show` lists it as left out.
If the hub has no rate into a budget's currency (you changed `billing.currency`
after setting the budget), the budget cannot be checked, and a customer whose
caps or credit would stop its runs is held until you fix the configuration or
set the budget again.

## Alerts

When a customer's spend this month crosses one of its thresholds, the cluster
leader records an alert once per threshold, cap and month, whichever hub process
leads at the time. A new leader taking over during the month does not announce
a threshold again. Changing a cap makes a new cap, whose thresholds are
announced again. The prepaid credit's thresholds are announced once per amount
granted.

Alerts go through the approvals notifier's
[webhooks](../reference/configuration.md#approval-notifications-notifications)
as the event `budget.threshold`. A webhook with no `events` list gets them. To
send one customer's alerts to a channel its administrators read, give a webhook
`customers`: it then gets only notices about those customers.

```yaml
notifications:
  webhooks:
    - name: finance
      type: slack
      url_env: CLOOP_NOTIFY_FINANCE
      events: [budget.threshold]
    - name: acme-admins
      type: teams
      url_env: CLOOP_NOTIFY_ACME
      customers: [acme]
```

A `json` webhook gets the alert as `kind: budget` with a `budget` object: the
customer, the period, the cap's `source` (`provider`, `internal` or `credit`),
`scope`, `threshold`, `cap`, `spent`, `currency`, and `recipients`, the
customer's administrators by name, for a receiver that routes alerts to people.
Open dashboards are told that budgets changed.

## The Billing tab

The dashboard's **Billing** tab shows what each customer spends, as the hub
records it. What you see depends on who you are:

- **A hub administrator** sees the Customers view: every customer's month so
  far, split into models, the hub's own executor time (with volume storage and
  egress), and the cloud cost of the customer's own nodes, both as the hub
  estimated it and as the cloud billed it. Each row shows the customer's
  most-used cap, the billing system it is billed through, and its pools with
  the nodes that are up. Under the table are what the hub's own projects and
  pools spent, and the cloud cost no customer could be given, with the Azure
  resource IDs behind it. Press a customer to open its Billing view.
- **A customer's administrators** see their own customer's Billing view and
  nothing of any other customer: spend per day over a period (this month, last
  month, the last 30 or 90 days, or days you pick), split by kind, by project
  or by pool; the budget's caps and the alerts it sent; each dedicated node's
  hours and estimated cost, with its Azure resource ID; what the cloud billed
  per resource; and the invoices, each linking to its page at Stripe or
  PayPal. **Export CSV** downloads every day's ledger totals by project,
  executor and kind; **Export JSON** downloads the whole view with them.
- **Anyone else**, a customer's plain members included, is not offered the
  tab, and the routes behind it answer them 403. People outside a customer get
  the 404 a customer that does not exist gets.

The hub pushes the tab what changes: new spend (at most once a minute, as the
ledger rolls up), a budget, credit or billing change, an invoice, the cloud's
next sync, and a dedicated node coming or going. Nothing on the tab is polled.

A hub administrator adds a customer with **New customer**. The dialog is the
Executors tab's **Add Kubernetes pool** dialog with the customer's fields in
front: its name, the billing system it is billed through (a new account at
Stripe or PayPal, or one that exists), a monthly budget, a markup on its cloud
cost, and an executor pool of its own, with
[nodes of its own](kubernetes-executor-controller.md#give-a-customers-pool-nodes-of-its-own)
if you want them. Each step is shown as it finishes. If one fails, fix what it
says and press **Retry**, which goes on from that step. **Edit billing…** on a
customer's view changes its billing system, budget and markup later.

The same from the hub host:

```console
$ cloop customer billing show acme
$ cloop customer billing usage acme --from 2026-11-01 --to 2026-11-30 --csv > acme-november.csv
$ cloop customer billing connect acme --provider stripe
$ cloop customer billing invoices acme
$ cloop customer billing markup acme 12.5 --reason "contract 2026"
$ cloop customer nodes acme --all
```

Over HTTP:

| Method and path | Who | What it does |
| --- | --- | --- |
| `GET /api/billing/overview` | hub administrators | Every customer's month so far, the hub's own spend and the cloud cost no customer could be given |
| `GET /api/customers/{id}/billing/summary` | hub administrators, the customer's administrators | One customer's month so far |
| `GET /api/customers/{id}/billing/usage` | hub administrators, the customer's administrators | Spend by day, project and pool over `from` to `to` (days, UTC, at most 93), the dedicated nodes and the billed resources |
| `GET /api/customers/{id}/billing/export` | hub administrators, the customer's administrators | The same as a download, `format=csv` or `format=json` |
| `PUT /api/customers/{id}/markup` | hub administrators | Sets the markup on the customer's cloud cost: `percent`, 0 to remove it |

The markup is kept in `cloud_cost.markup_percent` in the hub's configuration.
On a hub with a per-instance overlay, only the customer's own keys are written
to the overlay, so what `config.yaml` says about other customers still
applies, including later edits. Removing a markup that `config.yaml` sets
writes a 0 for it in the overlay, because an overlay can override a key but
not delete it. In a CSV export a text cell that
starts with `=`, `+`, `-` or `@` gets a leading `'`, so a spreadsheet shows a
project's name rather than running it as a formula.

## The audit trail

Every write and every decision is recorded on the hub's trail
([`customer.*`](../reference/audit-events.md#customer)):

- `customer.budget.set`, `customer.budget.internal_set`,
  `customer.credit.grant` and `customer.billing.set` for each change, with who
  made it and how (`api` or `cli`);
- `customer.budget.hold` and `customer.budget.release` when a hold starts,
  changes its reasons, or lifts, once per change;
- `customer.budget.run_held` for each run that was refused, paused at a task
  boundary, or stopped because it could not be told;
- `customer.budget.threshold` for each alert;
- `customer.markup.set` when a hub administrator sets or removes a customer's
  markup.

## Limits

- **Calendar months in UTC only.** There is no other budget period.
- **The provider's own projects have no budget.** Budgets belong to customers;
  a project no customer owns is never held.
- **Internal caps have no dashboard control.** A customer's administrators set
  them over HTTP; the Billing tab shows them. A held project's pause shows on
  its card.
- **A run can only be asked between tasks.** A task that is running when the
  hold starts keeps its model calls, through the model relay too, until it
  ends or the hold is an hour old. Stop the project if that matters more.
