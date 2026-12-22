# Scheduled tasks

A schedule adds a task to a project at set times: a security scan every Monday
night, a dependency update once a month, a deployment every Thursday morning
that waits for someone to approve it. When a schedule's time comes, the hub
creates the task in the project and, if the project is not running, starts a
run for it. The run acts for the person who owns the schedule, with their
Claude account, their quota and their budget, so a schedule can do no more than
its owner could do by pressing **Run**.

Every firing is recorded: the task it created and what became of the run, or
why it created nothing.

## Adding a schedule

In the dashboard, open the project's **Tasks** tab and click **Show
schedules** above the task list. **New schedule** opens the form:

- **Start from**: a preset (a security scan, patch management, or an update
  deployment) or a blank schedule. A preset fills in the rest of the form, and
  you can change any of it.
- **When**: the name, the cron expression and the time zone. The form shows the
  expression in words and the next five times it fires.
- **The task each firing creates**: its title, description, priority, tags,
  time limit and the [requirements](requirements.md) it implements.
- **Review and policies**: whether a [review gate](human-review-gates.md) holds
  each firing's task, what a firing does while an earlier task is unfinished,
  and what happens to a firing the hub missed while it was down.

Each schedule's row shows when it fires next and what its last firing did,
with **Run now**, **History**, **Edit**, **Pause** (or **Resume**) and
**Delete**.

From a terminal, `cloop schedule` does the same. It works on the project in
the current directory, or on a project on a hub with `--project`:

```bash
cloop schedule add "Nightly tests" --cron "0 2 * * *" --tz Europe/Berlin \
    --title "Run the full test suite" --desc "File each failure as a task."
cloop schedule list
cloop schedule history "Nightly tests"
```

The [command reference](../reference/commands.md#cloop-schedule) lists every
subcommand and flag. Over HTTP, the routes are under
`/api/projects/{idx}/schedules` (see the [HTTP API](../reference/http-api.md)).

Reading a project's schedules takes read access to the project. Adding,
changing, pausing and deleting one takes maintainer access (`project.write`),
and **Run now** starts a run, so it also takes `run.start`. On a hub with
single sign-on, adding, deleting and taking over a schedule ask for a
[recent sign-in](../security/model.md#recent-sign-in-for-privileged-actions).
A project can have up to 100 schedules. A [feature](features.md) has none of
its own: add the schedule to the project the feature belongs to.

## When it fires: cron expressions

A schedule's expression has the five fields of a crontab:

| Field | Values |
| --- | --- |
| minute | 0-59 |
| hour | 0-23 |
| day of month | 1-31 |
| month | 1-12, or `jan` to `dec` |
| day of week | 0-7, or `sun` to `sat` (0 and 7 are both Sunday) |

Each field is a comma-separated list. An item is `*`, a value, a range such as
`8-18`, or `*` or a range followed by a step: `*/15` is every fifteenth
minute, `8-18/2` every second hour from 08:00 to 18:00.

| Expression | Fires |
| --- | --- |
| `0 3 * * 1` | Mondays at 03:00 |
| `30 1 * * 1-5` | Monday to Friday at 01:30 |
| `0 4 1 * *` | the first day of each month at 04:00 |
| `0 */6 * * *` | every six hours, on the hour |
| `0 9 1,15 * *` | the 1st and the 15th of each month at 09:00 |
| `@weekly` | Sundays at 00:00 |

The macros `@hourly`, `@daily` (or `@midnight`), `@weekly`, `@monthly` and
`@yearly` (or `@annually`) stand for the expressions crontab gives them.

Some expressions are refused when you save them:

- anything that would fire more often than every five minutes, such as
  `*/2 * * * *`. Every firing creates a task, and every task is a run of an
  agent;
- an expression that can never fire, such as `0 0 31 2 *`;
- a step after a single value (`5/10`), which crons disagree about;
- a range that wraps around (`fri-mon`). Write `fri-sat,sun-mon` instead;
- `@reboot`, which means nothing for a schedule.

When both day fields are restricted, a day matches if either one does, as in
Vixie cron. `0 9 1 * 1` fires on the first of each month and on every Monday.
A field that starts with `*` counts as unrestricted, so `0 9 */2 * 1` fires
only on Mondays that fall on an odd day of the month. Because of this rule,
cron cannot say "the first Tuesday of the month": `0 4 1-7 * 2` fires on each
of the first seven days and on every Tuesday.

## Time zones

A schedule's expression is read in its time zone, which is an IANA name such
as `Europe/Berlin` or `America/New_York`, or `UTC`. The dashboard starts with
your browser's zone, `cloop schedule add` with the zone of the machine you run
it on, and a request to the HTTP API that names no zone gets `UTC`. `Local` is
refused, because the processes that read a schedule need not agree on what it
means.

On the nights the clocks change, every expression still fires at most once for
each time it names:

- A time the clocks skip, such as 02:30 when they jump from 02:00 to 03:00,
  fires once at the moment of the jump. Several skipped times collapse into
  that one firing.
- A time that happens twice, such as 01:30 when the clocks go back from 02:00
  to 01:00, fires once, the first time it comes round. An expression that
  fires every 15 minutes does not fire again during the repeated hour.

The dashboard shows each firing in the schedule's own zone, and the preview
in the form also in your own time. The HTTP API gives every time in UTC as
well.

## While an earlier task is unfinished

A firing that comes due while an earlier task of the same schedule is still
pending or running is decided by the schedule's overlap policy:

| Policy | What a firing does |
| --- | --- |
| `skip` (the default) | Creates nothing while any task of the schedule is pending or running. The history shows the firing as `skipped_overlap`. |
| `queue_one` | Lets one more task wait. A firing that finds the earlier tasks only running creates a new one; a firing that finds one still pending is skipped. |

A review gate that nobody has approved yet counts as pending. So with `skip`,
a weekly deployment that waits behind its gate does not pile up a second
deployment the following week.

## Firings the hub missed

A firing is on time when the hub fires it within ten minutes of its time. A
firing the hub fires later than that was missed: the hub was down, or (on a
hub of several processes) none of them was leading. The schedule's missed-run
policy decides what a missed firing does:

| Policy | What a missed firing does |
| --- | --- |
| `run_once` | Creates one task, however many times the schedule should have fired meanwhile. |
| `skip` | Creates nothing. The history shows the firing as `skipped_missed`. |

New schedules use `run_once` in the dashboard and with `cloop schedule add`. A
request to the HTTP API that leaves the policy out gets `skip`. The update
deployment preset uses `skip`, so a deployment that was due while the hub was
down is not made up later; the next firing deploys whatever is newest then.

Either way, one firing stands for every time that came due while the hub was
away, and the schedule goes on from its next time after now. A schedule that
was due three times during an outage fires once when the hub comes back, never
three times in a row. In the history the HTTP API returns, such a firing has
`late` set and `coalesced` counting the other times it stood for.

## Who a scheduled run acts for

A schedule acts for its owner, and its owner is the person who created it.
When a firing starts a run, the run acts for the owner as if they had pressed
**Run** themselves:

- it uses the owner's Claude login on the hub
  ([per-person Claude Code logins](../security/claude-code-identity.md)) or
  their Copilot credential;
- it counts against the owner's quotas and daily budget, including budgets
  colleagues [share with them](budget-sharing.md);
- it may only use an executor whose access list admits the owner.

Before each firing the hub checks that it may still act for the owner on the
project. The owner must not have been offboarded, suspended at the identity
provider or denied on the hub, must still be a maintainer of the project, and
must be inside the project's customer if it has one. If any of that has
changed, the firing creates nothing (`skipped_owner`) and the hub turns the
schedule off. Its row then says **Turned off by cloop** with the reason, and
the hub's [approval webhooks](../reference/configuration.md#approval-notifications-notifications)
receive a `schedule.disabled` event. A maintainer of the project can take the
schedule over, which makes them its owner, or delete it.

When the owner's role on the project comes from a claim of the identity
provider, such as a group, and they have not signed in to the hub recently,
the hub cannot tell whether they still hold it. Their firings are then skipped
as refused, and the schedule stays on until they sign in again.

Some changes are the owner's to make, because they decide what the owner's
account will run:

- Editing a schedule and resuming a paused one are refused for anyone else
  (409) unless they take it over. The dashboard asks you to confirm that the
  schedule becomes yours; on the command line, pass `--take-over`. From then
  on, its runs act for you.
- Pausing and deleting a schedule act for nobody, so any maintainer may.
- **Run now** fires a schedule out of turn, and its run acts for you, the
  person who pressed it. The schedule's next firing stays where it was.

A hub without sign-in has one operator, and every schedule acts for them. Its
owner shows as `local`.

## What a firing checks before it creates a task

A firing that would start a run first asks the questions the **Run** button
asks, for the schedule's owner. If one of them says no, the firing creates
nothing, its history entry is `skipped_refused`, and the reason says which
check refused it:

- the project's customer has its runs held, by a [budget cap](customer-budgets.md),
  used-up credit or its billing status;
- the project is being [moved to another executor](moving-projects.md);
- the owner has no Claude or Copilot credential the run may use;
- the executor or executor pool the project is bound to cannot be used, or
  its access list does not admit the owner;
- the owner has used up their daily budget, or already has as many runs going
  as their quota allows;
- the project's or the host's daily budget is spent;
- the hub's disk, or the project's, is below its free-space floor;
- the owner's Claude subscription is past the project's usage caps.

For example:

```text
skipped_refused  acme's runs are held: it reached its monthly total budget; the hold lifts when the budget period ends, 2027-01-01 00:00 UTC
skipped_refused  the schedule's owner has used up their daily budget
skipped_refused  daily USD budget exceeded: spent $2.5000 of $1.0000 project limit — run 'cloop budget status' for details
```

A refused firing is not tried again: the next one asks again.

When the task is created, the hub decides the run. If the project is already
running, the run picks the task up in its turn (`joined`). A run on the hub's
own host that had already finished its last task and was ending when the task
appeared never sees it, so when that run ends the hub decides the task's run
again, once. The hub also looks again right after it records `joined`: if the
run has ended by then, it decides the task's run again at once. If a review gate
earlier in the plan is waiting for approval, or someone stopped the project,
no run is started (`held`), and the task waits for someone to start one. A
project bound to an [executor pool](kubernetes-executor-controller.md) queues
its run for a runner (`queued`). Otherwise the hub starts a run acting for the
owner (`started`), applying the checks above again, since they may have
changed since the firing.

## Reading the history

**History** in the dashboard and `cloop schedule history` list a schedule's
firings, newest first:

| Outcome | Meaning |
| --- | --- |
| `created` | The firing created its task. The run column says what happened about a run. |
| `skipped_overlap` | An earlier task of the schedule was still pending or running. |
| `skipped_missed` | The firing was missed while the hub was down, and the schedule skips missed firings. |
| `skipped_refused` | A check the run would have to pass refused it. The reason says which. |
| `skipped_owner` | The hub may no longer act for the schedule's owner on the project. The schedule was turned off. |
| `pending` | The hub is creating the firing's task. |

The record of each firing is kept for 90 days, then deleted
(`retention.schedule_firing_days` in the
[configuration](../reference/configuration.md#row-tables)). The tasks a firing created
belong to the project and stay. Deleting a schedule keeps its tasks too.

The audit trail has a row for each change and each firing:
[`schedule.create`](../reference/audit-events.md#schedule),
[`schedule.update`](../reference/audit-events.md#schedule),
[`schedule.delete`](../reference/audit-events.md#schedule),
[`schedule.fired`](../reference/audit-events.md#schedule),
[`schedule.skipped`](../reference/audit-events.md#schedule),
[`schedule.disabled`](../reference/audit-events.md#schedule) and
[`schedule.run`](../reference/audit-events.md#schedule). The hub's
[metrics](../operations/metrics.md) count firings by outcome and runs by what
was decided, and measure how late each firing was claimed.

## Worked examples

### A weekly security scan

The security scan preset fires on Mondays at 03:00 and creates a task that
runs the project's dependency and vulnerability scanners (`govulncheck`,
`npm audit`, `pip-audit`, `osv-scanner` and the like) and a secret scanner, and
files each finding as a task of its own. It changes no code.

```bash
cloop schedule add --preset security-scan --tz Europe/Berlin
```

In the dashboard, choose **Security scan** under **Start from** and check the
time zone. The preset skips a firing while the previous scan is unfinished, and
runs a missed scan once when the hub comes back.

The scanners must be available where the project's runs happen: in the
[sandbox image](../reference/sandbox.md) for a container executor, or on the
machine for a host or device. A scan that finds a scanner missing says so in
its output. The findings are ordinary tasks, so the next run works on them,
or you can review them first and delete what you do not want fixed.

### Monthly patch management

The patch management preset updates every dependency to the newest version its
declared range allows, builds the project, runs its tests and opens a pull
request with the result. It never crosses a major version, and it does not
merge the pull request. The preset fires every Tuesday; to run it once a month
instead, on the first of the month at 04:00:

```bash
cloop schedule add "Monthly patches" --preset patch-management \
    --cron "0 4 1 * *" --tz Europe/Berlin
```

The run pushes a branch and opens a pull request, so the project needs write
access to its repository and permission to open pull requests: a GitHub App or
token granted to the project (see [Secrets and egress](secrets.md)). With the
[git interception proxy](../git-interception-proxy.md) you can let it push new
branches but never the default branch. If nothing needs updating, the task
says so and opens no pull request.

### A gated update deployment

The update deployment preset deploys the newest release with the project's own
deployment procedure, checks that it is healthy, and rolls back if it is not.
Two things keep it from deploying by surprise:

- It is added paused. Nothing fires until someone resumes it.
- Each firing creates a [review gate](human-review-gates.md) ahead of the
  deployment task. The run stops at the gate until a person approves it, and
  nothing of the deployment runs before that.

```bash
cloop schedule add --preset update-deployment --tz Europe/Berlin
cloop schedule resume "Automated update deployment"
```

On Thursdays at 06:00 the firing adds two tasks: a gate titled "Review before
it runs: Deploy the latest update" and the deployment task, which depends on
the gate. Approve the gate with **Approve & continue** in the Tasks tab, or
`cloop task gate approve <id>` and then `cloop run`. Until then the run stops
at the gate. If nobody approves it before the next Thursday, that firing is
skipped as an overlap, so deployments never queue up. A deployment due while
the hub was down is skipped too, because the preset's missed-run policy is
`skip`.

To use a gate with a schedule of your own, choose **A review gate before the
task** under **Human review**, or pass `--review before`. `--review only`
makes each firing a gate and nothing else: a reminder to check something by
hand.

## When the hub is down

Nothing fires while the hub is down. When it starts again, the hub fires each
schedule that came due meanwhile once, a few seconds after it starts: on time
if it is back within ten minutes of the firing's time, otherwise as a missed
firing, which `run_once` turns into one task and `skip` into none. A hub that
was down for a day does not work through a day of firings.

A hub of several processes (see [Hub cluster](../architecture/hub-cluster.md))
fires schedules from its leader alone, and each firing creates at most one
task:

- The hub records each firing by its schedule and its time before it creates
  the task, and only one process can record it.
- If the process that recorded a firing stops before the task exists, the
  next leader creates the task: at once when the process is known to be gone,
  otherwise a minute later.
- A leader that stalls, and comes back after another process has taken over
  and created the task, finds the task and creates no second one.

A run a firing started is a run like any other. What happens to it when its
hub process stops is described in [Hub cluster](../architecture/hub-cluster.md).

Removing a project from the hub deletes its schedules.

## How this is tested

The `tests/schedule` suite runs real hub processes with single sign-on and a
stand-in for Claude Code, and moves the clock the hubs fire schedules by, so
that hours of firings take about two minutes. It checks that a
schedule fires on time and its run finishes on the project's executor acting
for the owner, that a firing is skipped while the previous task runs, that a
hub stopped across two firings creates one catch-up task, that a schedule
whose owner was removed from the project fires nothing and is turned off, that
a held customer or a spent budget skips a firing with that reason, and that
two hub processes never fire a schedule twice, even when the leader is killed
or frozen in the middle of a firing. Run it with `make test-schedule`.
