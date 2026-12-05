# Sharing your daily budget

On a hub with single sign-on, each person has a daily budget: the tokens and
estimated dollars the runs they start may spend in a UTC day. An administrator
sets these limits with `daily_token_budget` and `daily_cost_usd` under
`ui.quotas` (see [quotas](../security/model.md#quotas-how-much-not-whether)).
When your budget is used up, the hub refuses your next run and stops the one
you have going at its next task.

You can let colleagues use your budget. Once their own budget for the day is
used up, their runs carry on, and the hub charges what they spend to your
budget. You choose who, and how much each of them may use per day.

## How it works

- Your runs always spend your own budget first. A budget a colleague shared
  with you is used only after yours is gone.
- If several colleagues share with you, your runs use the share that was made
  first, then the next one.
- A share can have a daily cap in dollars, in tokens, or both. With no cap, the
  person can use whatever is left of your budget that day.
- What they spend counts against your budget. Once your own budget is used up,
  by your runs or theirs, nobody's runs can draw on it until it resets at
  midnight UTC.
- Your budget never pays more than you allowed. If a colleague's run reports
  more spend than your share has room for, the rest is charged to them.
- A colleague whose administrator set their daily limit to 0 can't use a
  shared budget either: 0 means they may not spend at all.
- A share gives nobody your Claude login or any other credential. Your
  colleague's runs still sign in the way they always do. To let their runs use
  your Claude credential, share it from the Secrets page instead: see
  [sharing your Claude credential](secrets.md#sharing-your-claude-credential-with-colleagues).

A share stops paying when you stop it, when your colleague gives it back, when
your own budget for the day is used up, and when you are denied on the hub or
suspended at your identity provider. On a hub that serves several customers,
you can share only with people of your own customer, or, if you belong to
none, with people who belong to none. If your customers take their members
from groups at your identity provider, the person you share with has to be
signed in when you share, and the share pays only while both of you have a
live sign-in, because that is where the hub reads your groups from.

## Sharing from the Budget tab

1. Open **Budget**. **Your Daily Budget**, at the top, shows what you have
   spent today against your limits, and when they reset.
2. Under **You share your budget with**, enter your colleague's email. If your
   identity provider releases no email, use `sub:<subject>`.
3. Optionally enter **Dollars a day** and **Tokens a day**. Leave them empty
   or at 0 for no cap of the share's own.
4. Press **Share my budget**. If you signed in more than two hours ago, the
   hub asks you to confirm it is you first.

To change the caps, press **Edit** next to the person and **Save caps**. To end
the share, press **Stop**. A run of theirs that was spending your budget moves
to another budget shared with them at its next booking, or stops.

Your colleague sees your share under **Shared with you**: the cap you set,
what they used today and what is left for them. They can press **Give back**
to end it.

You can share your budget with up to 100 people. Making or changing a share
needs the permission to start runs (`run.start`) at hub level, and you have to
do it signed in: an API token can't make a share. Anyone can stop or give back
a share they are part of, whatever their role, and a token can too.

## What your colleague sees in a run

When their own budget runs out and a run starts spending yours, the run's log
says so once:

```text
cloop: bob@example.com's daily budget is spent — this run carries on, on the budget alice@example.com shared with them
```

If every budget is used up, the run stops at its next task and the log names
each shared budget and why it could not pay.

## Over the HTTP API

`GET /api/budget/shares` returns your own daily budget, the people you share
it with and what each used today, and the budgets shared with you with what is
left of each. It answers only for the person asking.

`PUT /api/budget/shares/{identity}` with `{"daily_usd_cap": 5,
"daily_token_cap": 0}` makes or changes a share; it takes a signed-in session,
as the Budget tab sends. Ending a share works with an API token too, which
acts for the person who minted it:

```console
$ curl -s -X DELETE -H "Authorization: Bearer $CLOOP_TOKEN" \
    https://hub.example.com/api/budget/shares/bob@example.com
$ curl -s -X DELETE -H "Authorization: Bearer $CLOOP_TOKEN" \
    https://hub.example.com/api/budget/shared-with-me/alice@example.com
```

Giving back a share ends every share that person made with you, under your
email and your subject alike.

## For administrators

- To turn sharing off, set `ui.quotas.budget_sharing: false` in the hub's
  config and restart it. The shares people made are kept but pay for nothing,
  and nobody can make or change one. People can still stop and give back the
  shares they are part of.
- Every change is in the audit trail: `quota.budget_share`,
  `quota.budget_unshare`, and `quota.budget_share_used` when a run starts
  spending a shared budget.
- Offboarding someone removes every share of their budget and every share
  naming them (`user.offboard_budget_share`).
- A lower daily limit doesn't stop a person's runs while colleagues share
  budgets with them: their runs carry on, on those. To stop them, set their
  limit to 0 or deny them.
- If limits come from group or role claims, a hub that has just restarted
  does not know a person's real limit until they make a request. Until then
  it keeps charging their runs to their own budget, and their own shares do
  not pay for colleagues.

The security details are in
[sharing a daily budget](../security/model.md#sharing-a-daily-budget).
