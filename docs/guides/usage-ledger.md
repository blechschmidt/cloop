# Usage and billing data

A hub that runs work for several customers records what each of them used:
model spend, executor time, storage and egress. You read it with
`cloop usage report`, per customer and per project, over any period. The
records are the input for invoices and for cost limits
([customer budgets](customer-budgets.md)), so the hub measures everything
itself and records each fact once, even when several hub processes see it or a
process restarts half-way.

## What is recorded

Every record is a **usage event**: a quantity of one kind of usage, the
customer, project, run and executor it belongs to, the price per unit when it
was recorded, and where the hub measured it.

| Kind | Unit | Measured |
| --- | --- | --- |
| `model_tokens` | tokens | per model call, input, output and cache tokens together |
| `model_cost_usd` | usd | the same calls, priced per model and per kind of token |
| `executor_seconds` | seconds | from a run's dispatch to its end, and each dashboard helper call |
| `storage_gb_hours` | gb_hours | the volume capacity of an executor pool, by the hour |
| `egress_bytes` | bytes | what a run sent and received through the hub's egress proxy |
| `cloud_compute_estimate` | node_hours | each hour of a customer's dedicated node, priced at Azure's public rate, until Azure's figure for the day arrives |
| `cloud_cost_actual` | the currency billed (`eur`, `usd`, …) | what Azure billed for a customer's resources each day |
| `cloud_cost_markup` | the currency billed | a markup charged on that, as a line of its own |

The three cloud kinds are recorded only with `cloud_cost` on; see
[Cloud costs of dedicated nodes](cloud-costs.md). They are the only kinds that
can be negative: when Azure's figure for a day arrives, the hub reverses the
day's estimates with events of the opposite quantity rather than changing them,
and a revised figure reverses the one before it.

Where the numbers come from:

- **Model spend** is read from the Anthropic API's own token counts when a run
  goes through the [model relay](../reference/configuration.md#the-model-relay-for-sandboxed-runs)
  (source `model_relay`) or a CI pipeline goes through the
  [CI relay](ci-pipelines.md) (source `ci_relay`). For any other run it comes
  from the cost rows the run adds to its project's cost ledger (source
  `run_outcome`). Those amounts are the run's own report; the relay exists so
  that you do not have to trust them.
- **Executor time** is the time between the hub dispatching a run and the hub
  settling it (source `run_meter`). A dashboard helper call, such as Split or
  plan chat, is recorded as one span (source `helper`).
- **Storage** is the capacity a pool's controller reports for its runners'
  volumes, recorded once for each hour (source `pool_storage`). A pool whose
  controller stops reporting records nothing for those hours, and a report more
  than six hours old records nothing at all.
- **Egress** is the total a run's session on the hub's egress proxy moved,
  recorded when the session ends (source `egress_proxy`).

`model_tokens` events have no price. The cost of a call is its
`model_cost_usd` event, so a report never counts the same call twice.

## Who the usage belongs to

Usage is recorded under the customer that owns the project (a feature belongs
to its project's customer), whatever executor ran it. Pool storage goes to the
pool's customer. CI relay calls go to the customer of the project the CI rule
names. Anything no customer owns, including a hub with no customers at all, is
recorded under `provider`.

Who a run belongs to comes from the hub's own records at dispatch time, never
from anything the run wrote. A run that writes another customer's name into
its cost rows still bills its own customer. Whether the model relay serves a
run is recorded at dispatch too, so a relayed run's own cost rows are never
counted on top of what the relay measured.

## Reading a report

Run it in the hub's directory, or pass `--workdir`:

```bash
cloop usage report                                    # every customer, this month so far
cloop usage report --customer acme --from 2026-11-01 --to 2026-12-01
cloop usage report --customer provider --json
```

`--from` and `--to` take a date (midnight UTC) or an RFC 3339 time and are read
to whole hours. `--customer` takes a slug, an id, `provider`, or
`provider-overhead` for cloud cost attributed to no customer. The report
lists each customer's total per kind, the amount in USD at the prices recorded,
and the same per project. `--json` prints the same data for scripts.

The command reads the control-plane database directly, so it is for an
administrator on the hub host.

## Prices and resolution

Model calls are priced from cloop's model price table. You set the prices of the
hub's own resources in the hub's `config.yaml` (or an instance overlay):

```yaml
metering:
  prices:
    executor_hour_usd: 0.40     # per hour a run holds an executor
    storage_gb_hour_usd: 0.0002 # per GiB of pool volume capacity, per hour
    egress_gb_usd: 0.09         # per GiB through the egress proxy
  runtime_slice_seconds: 3600   # how much run time one event records
```

Each event keeps the price that applied when it was recorded, so changing a
price affects usage from then on and never reprices what is already recorded.
Unset prices record the usage at no price.

A run's time is recorded one slice at a time once each slice is over, and the
rest when the run ends. With the default of an hour, a run that takes three
hours and ten minutes is four events. A shorter slice (it must divide an hour,
for example 60 or 300) shows a long run's time in the ledger sooner and writes
more events.

## How long it is kept

The cluster leader adds every new event to hourly and daily totals each
minute. The janitor then deletes raw events after
`retention.usage_event_days` (default 90) and hourly totals after
`retention.usage_hourly_days` (default 400). Daily totals are kept. An event is
never deleted before it has been added to the totals, so a report over an old
period is still complete. For the part of a period older than the hourly
totals, the report counts whole UTC days and says so.

Set either key to `-1` to keep everything.

## When hub processes stop or restart

Each event has an id derived from the fact it records: a relayed response, a
cost row, a slice of a run's time, an hour of a pool's storage. The ledger
writes each id once, so two hub processes recording the same fact, or one
process retrying after a restart, leave one event.

A run's time is kept on a meter. The hub process holding the run marks it as
live every minute and records each slice when it is over. If that process dies
and another one adopts the run, the new one continues from the last slice
recorded, including the time in between. If no process is seen holding the run
for 15 minutes, the cluster leader closes the meter at the last time a process
saw the run live, so a run that died with its hub process is not billed for
time nobody observed. If a process turns out to hold the run after all, it
reopens the meter and records the time it missed. A run that ended while no
process was watching it is billed up to two minutes past the last time one saw
it live, whatever finish time its executor reports.

A cost row, a slice of a run's time or an hour of pool storage that cannot be
written because the database is busy is written on the hub's next pass. A
relayed response is tried again for a few seconds; one that still cannot be
written is counted in `cloop_usage_events_dropped_total`.

## Runs confined by the host sandbox

A run on the hub's own host that the
[host sandbox](../security/model.md#the-host-sandbox) confines gets a home
directory of its own. Its process used to write its copy of the hub-wide cost
ledger (`~/.config/cloop/costs.jsonl`) there, where the hub never read it, and
could not read the hub-wide daily budget either. Now the hub writes that run's
cost rows into its own ledger when it records them, so the Budget tab and the
hub-wide daily caps include them. It takes each row the way it takes a remote
run's result: negative amounts count as nothing, the cost is priced again from
the token counts, long text is cut short, and the row is filed under the person
the hub billed for the run. The hub also holds the run to those caps: when the
hub-wide budget, or the project's percentage of it, is spent, the hub stops the
run and says why in the run's log. It checks once a minute, so a confined run
started while the budget is already spent runs until that check. The same rows
are written for a container run on the hub's host, which keeps its home inside
the container; container runs are still not held to the hub-wide caps.

## What is not measured

- A run that does not go through the model relay reports its own spend, and a
  run can under-report. The `claudecode` provider reports no tokens at all, so
  only the relay measures Claude Code runs.
- Storage is measured per pool. The volumes of a pool that no customer owns are
  recorded under `provider`, even when they hold several customers' projects.
- Egress outside the hub's egress proxy, and time an executor spends on
  anything the hub did not dispatch, are not recorded.
- `cloop_usage_events_dropped_total` counts usage a hub process observed but
  could not write; see [Metrics](../operations/metrics.md#usage-ledger).
