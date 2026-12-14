# OpenRouter

[OpenRouter](https://openrouter.ai) serves models from many vendors (Anthropic,
OpenAI, Google, Meta, Mistral and others) behind one API and one key. With the
`openrouter` provider, cloop sends each model call through OpenRouter: you pick
a model by its OpenRouter slug, optionally name fallback models and say which
of OpenRouter's upstream providers may serve your requests, and you pay for
what OpenRouter reports each call cost.

This guide covers using it on your own machine, using it on a hub (from the
dashboard and from a terminal), the settings it takes, how a hub keeps your key
safe, and what it can't do.

- [What the provider does](#what-the-provider-does)
- [On your own machine](#on-your-own-machine)
- [Choosing a model](#choosing-a-model)
- [Fallback models and provider routing](#fallback-models-and-provider-routing)
- [All the settings](#all-the-settings)
- [On a hub: setting it up](#on-a-hub-setting-it-up)
- [On a hub: adding your key and running a project](#on-a-hub-adding-your-key-and-running-a-project)
- [How the key is protected on a hub](#how-the-key-is-protected-on-a-hub)
- [Spend and credit](#spend-and-credit)
- [When a call fails](#when-a-call-fails)
- [Limits](#limits)
- [How this is tested](#how-this-is-tested)

## What the provider does

The `openrouter` provider is cloop itself calling OpenRouter's chat completions
API (`POST /api/v1/chat/completions`), the way the `anthropic` and `openai`
providers call theirs. It sends a task's prompt to the model, streams the answer
back, and reads the `TASK_DONE`, `TASK_FAILED` or `TASK_SKIPPED` signal at the
end of it.

The model gets no tools. It can't read or edit files, run commands or commit:
what it returns is text. That suits the work cloop does with a model's answer
alone: turning a goal into a plan, splitting and revising tasks, drafting
requirements, reviewing another agent's changes in the
[review gate](review-gate.md), and tasks whose result is the text itself. For
work that has to change a repository, use `claudecode` or `copilot`, which run
an agent with tools in the project directory (see
[Providers](../getting-started/providers.md)).

## On your own machine

Create a key at [openrouter.ai/settings/keys](https://openrouter.ai/settings/keys)
(it starts `sk-or-v1-`), then:

```bash
cloop init --provider openrouter --skip-clarify "Plan the move to the new billing API"
export OPENROUTER_API_KEY=sk-or-v1-…
cloop config set openrouter.model anthropic/claude-opus-5.5
cloop doctor
cloop run
```

`cloop doctor` asks OpenRouter about the key with `GET /api/v1/key`, which
costs nothing, and says whether the key works and how much credit it has left.

cloop takes the key from the first of these that is set:

1. `CLOOP_OPENROUTER_API_KEY`
2. `OPENROUTER_API_KEY`
3. `openrouter.api_key` in `.cloop/config.yaml`

`CLOOP_OPENROUTER_API_KEY` comes first so that a shell that exports
`OPENROUTER_API_KEY` for other tools doesn't decide which account cloop spends.
A key from the environment is never written into `config.yaml`, even when
another setting is saved. `cloop config set openrouter.api_key <key>` writes it
into the file, which cloop keeps at mode `0600`; on a shared machine, prefer the
environment.

## Choosing a model

OpenRouter has no default model, so a project on OpenRouter needs one:
`openrouter.model` in `config.yaml`, `--model` for one run, or the model picker
in the dashboard. `cloop config validate` reports a missing one as an error.

A model is named by its slug, `author/model`. OpenRouter writes version numbers
with a dot, so Claude Opus 5.5 is `anthropic/claude-opus-5.5`; Anthropic's own
ID, `claude-opus-5-5`, is refused. A slug can start with `~` for an alias that follows a
family's newest model (`~anthropic/claude-opus-latest`) and end with a variant
such as `:free` or `:nitro`. The list of models and their slugs is at
[openrouter.ai/models](https://openrouter.ai/models). cloop refuses a model
that is not a slug when you set it, and says what the slug would look like:

```console
$ cloop config set openrouter.model claude-opus-5-5
Error: openrouter.model "claude-opus-5-5" has no author: OpenRouter names models author/model, such as anthropic/claude-opus-5.5 or openai/gpt-5
```

The reasoning effort (`--effort`, or the project's effort setting) is sent as
OpenRouter's `reasoning.effort` and takes the same five values as for the other
providers: `low`, `medium`, `high`, `xhigh` and `max`. With `--think`, cloop
sends a reasoning token budget in its place: `--think-budget` tokens, 8,000
unless you say otherwise. A model that doesn't reason ignores both.

## Fallback models and provider routing

**Fallback models.** `openrouter.models` lists up to ten models that OpenRouter
tries, in order, when the model fails (it is down, rate limited, or refuses the
request). The call is billed on whichever model answered, and cloop records
that model with the call's cost. Each fallback is one more model a failing call
can be billed on, so list only models you are willing to pay for.

```bash
cloop config set openrouter.models "openai/gpt-5,google/gemini-2.5-pro"
```

**Provider routing.** Most models are served by more than one upstream
provider. `openrouter.provider_prefs` is sent with every request as
OpenRouter's `provider` object and decides which of them may serve it:

| Key | What it does |
| --- | --- |
| `order` | provider slugs to try first, in order: `anthropic`, `deepinfra/turbo`, `google-vertex/us-east5` |
| `only` | use these providers and no others |
| `ignore` | never use these providers |
| `allow_fallbacks` | `false` stops OpenRouter from trying providers outside `order` |
| `require_parameters` | `true` sends a request only to providers that support every parameter in it |
| `data_collection` | `deny` keeps requests away from providers that store prompts or may train on them; `allow` is OpenRouter's default |
| `zdr` | `true` sends requests only to endpoints that retain no data |
| `sort` | rank providers by `price`, `throughput` or `latency` instead of OpenRouter's load balancing |
| `max_price.prompt`, `max_price.completion` | the most a request may cost, in US dollars per million tokens; OpenRouter refuses a request no provider is that cheap for |

Each list takes up to 32 provider slugs. For example, to keep a project's
prompts away from providers that keep them, and to pay at most $5 per million
prompt tokens:

```bash
cloop config set openrouter.provider_prefs.data_collection deny
cloop config set openrouter.provider_prefs.zdr true
cloop config set openrouter.provider_prefs.max_price.prompt 5
```

An empty value clears a setting again: `cloop config set
openrouter.provider_prefs.zdr ""`. In `config.yaml` the same settings look
like this:

```yaml
provider: openrouter
openrouter:
    model: anthropic/claude-opus-5.5
    models: [openai/gpt-5, google/gemini-2.5-pro]
    provider_prefs:
        order: [anthropic, google-vertex]
        allow_fallbacks: false
        data_collection: deny
        max_price:
            prompt: 5
            completion: 25
    title: Acme build agents
```

If no provider meets the preferences, OpenRouter answers `503` and the task
fails saying so; relax `only`, `ignore`, `data_collection`, `zdr` or
`max_price`, or add fallback models.

## All the settings

Everything under `openrouter:` in `.cloop/config.yaml`. `cloop config set`
takes each key below except the inference parameters, checks the whole section
before saving, and `cloop config validate` checks it again.

| Key | Default | Meaning |
| --- | --- | --- |
| `api_key` | none | The key, `sk-or-v1-…`. The environment variables above win over it. |
| `model` | none | The model slug runs use. Required. |
| `models` | none | Fallback model slugs, at most 10. |
| `base_url` | `https://openrouter.ai/api/v1` | The API root the key is sent to: `https`, or `http` to a loopback address such as a local gateway. A URL with a user name, a query or a fragment is refused, and so is a cloud metadata address. |
| `provider_prefs.*` | none | The routing preferences in the table above. |
| `referer`, `title` | none | Sent as the `HTTP-Referer` and `X-Title` headers (and `X-OpenRouter-Title`), which name your app on openrouter.ai. Nothing is sent when they are empty. |
| `temperature` | the model's | 0 to 2. Edit the file; `--temperature` sets it for one run. |
| `top_p` | the model's | 0 to 1. Edit the file. |
| `max_tokens` | the model's | The longest answer, sent as `max_completion_tokens`. Edit the file. |

## On a hub: setting it up

On a hub, a project's runs usually happen on an executor that isolates them
from the hub: a container, a Kubernetes Pod, an enrolled machine or a pool
runner. An `openrouter` run there reaches OpenRouter only through the hub's
[model relay](../reference/configuration.md#the-model-relay-for-sandboxed-runs),
which holds the key and sends the run's calls on with it. Without the relay
such a run is refused before it starts, with `409 openrouter_relay_unavailable`.

The relay rides the git proxy's listener by default. An administrator turns
both on in the hub's `config.yaml` and restarts the hub:

```yaml
executors:
    git_proxy:
        enabled: true
        listen_addr: 0.0.0.0:8443
        advertise_url: https://hub.internal:8443
        tls: auto
    model_relay:
        enabled: true
        # openrouter_models: ["anthropic/*", "openai/gpt-5*"]   # default: every model
        # openrouter_upstream_base_url: https://openrouter.ai   # or your gateway in front of it
```

`advertise_url` is the address sandboxes reach the hub at; the relay is at
`<advertise_url>/_openrouter`. With `tls: auto` the hub issues the listener's
certificate itself and hands each run its CA, which the provider trusts for the
relay and nothing else. Two settings concern OpenRouter alone:

- `openrouter_models` is the hub's model allowlist for OpenRouter runs, as globs
  over slugs (`*` stops at the `/`). A call is relayed only when its model and
  every fallback in it match. It applies to the whole hub; there is no
  per-project narrowing of it.
- `openrouter_upstream_base_url` points the relay, and the dashboard's catalog
  and credit lookups, at a gateway in front of OpenRouter: an `https` origin, or
  loopback, with no path.

An enrolled machine needs an agent that speaks protocol v35 or later to be
pointed at the relay; an older one is refused with the same 409 until you
upgrade it from the Executors panel. The relay's other settings are described
in the [configuration reference](../reference/configuration.md#the-model-relay-for-sandboxed-runs).

A project run on the hub's own host needs no relay: the run gets the key
itself (see below).

## On a hub: adding your key and running a project

**In the dashboard:**

1. Create the project with **New project** and choose the `openrouter`
   provider. The model field searches OpenRouter's catalog by slug or name and
   shows each model's context length and price per million tokens. If the
   catalog can't be read, type the slug in full.
2. On the project's **Overview**, click the **OpenRouter key** card and paste
   your key. The hub stores it as your personal secret and grants it to the
   project in one step, for 30 days unless you choose another period. If you
   already stored a key, choose it there instead.
3. Click **Run**.

You can change the model later in the Overview's **Provider & Model** dialog,
or in **Settings**, which has an OpenRouter model field.

The **Secrets** tab has an OpenRouter key card of its own, titled *Your
OpenRouter key* on a hub with single sign-on and *The hub's OpenRouter key* on
one without. It adds, replaces and deletes the key; a project's **OpenRouter
key** card then offers it to grant. Replacing a key keeps the secret and its
grants, so the projects it is granted to go on using the new one. On a hub with
single sign-on, each of these asks you to sign in again if your last sign-in
was not recent.

**From a terminal**, on the hub's own machine, an administrator can store a
key and grant it to a project. On a hub without single sign-on this is how the
hub's key is set up:

```console
$ cloop secret mint team-openrouter --kind openrouter_api_key --file key.txt
$ cloop secret grant team-openrouter --to project:/srv/app --ttl 720h
```

`mint` refuses anything that is not one key starting `sk-or-`, so a key pasted
with its variable name or quotes around it is caught there.

On your own machine, with a terminal signed in to the hub (`cloop login`),
`cloop remote init --provider openrouter --model anthropic/claude-opus-5.5`
creates a hub project from your checkout. If you have exactly one OpenRouter
key stored on the hub it is granted to the new project, or name it with
`--claude-secret`.

## How the key is protected on a hub

**Storage.** A key is kept as an `openrouter_api_key` secret, encrypted at rest
like every secret on the hub. No page and no answer of the hub's shows it
again. The dashboard shows its name and the figures OpenRouter reports for it,
and never the masked label that OpenRouter's key endpoint returns.

**In a sandbox.** A run in a container, a Pod, on an enrolled machine or on a
pool runner gets no key at all. It gets the relay's address in
`CLOOP_OPENROUTER_RELAY_URL`, a session token in `CLOOP_OPENROUTER_RELAY_TOKEN`
that is good for that run's calls only, and, under `tls: auto`, the hub's CA in
`CLOOP_OPENROUTER_RELAY_CA`. The provider sends its calls to the relay, and the
relay sends them to OpenRouter with your key. The token is scrubbed from the
run's output, a push that carries it is refused, and it stops working when the
run ends. A sandboxed run of a project on another provider has any OpenRouter
key its project holds taken out of its environment.

**Whose key a run spends.** On a hub with single sign-on, a key you store from
the dashboard is a personal secret, and it counts only for runs you start. A
colleague's key granted to the same project doesn't count for your runs, and
the hub's own key, in its environment or its configuration, counts for
nobody's. If no key counts for you, your run is refused before anything is
dispatched with `409 harness_credential_missing`, and the dashboard opens the
card that grants one. You can share your key with named colleagues from the
Secrets tab; their runs then spend it only through grants they make
themselves. An automatic resume or failover of your run acts for you too: with
no key of yours it waits, paused `starter_unavailable`, and spends no one
else's.

A key an administrator stores for the whole hub (with `cloop secret mint`, as
above) is not anyone's personal secret. Granted to a project, it counts for
every run of that project, whoever starts it. Use one when a team shares an
OpenRouter account on purpose.

**On the hub's own host.** A run gets your key in `OPENROUTER_API_KEY`, because
there is no sandbox to keep it out of. On a hub with single sign-on, the
OpenRouter variables the hub's own environment sets are blanked from what the
run inherits, and the run is pinned to send the key to OpenRouter, or to the
hub's `openrouter_upstream_base_url`, whatever `base_url` the project's
`config.yaml` names.

**What the relay checks.** Every model a call can be billed on (its model and
each fallback) must match `openrouter_models`, and a call that names no model
is refused. Only chat completions are relayed: a run can't reach OpenRouter's
key, credit or account endpoints through the relay. Each call is held to the
daily budgets of the person the run acts for and to the holds on the project's
customer.

The [secrets guide](secrets.md#an-openrouter-key) goes through each of these in
more detail, and the [security model](../security/model.md#what-is-not-mitigated)
lists what remains.

## Spend and credit

OpenRouter reports what each call cost, in US dollars, and that figure is what
cloop records. cloop doesn't price the tokens itself, so models it has no price
for are still charged correctly. For a key that brings its own provider account
(BYOK), the cost is OpenRouter's fee plus what that provider charged.

On your own machine the cost lands in the project's cost ledger and counts
against the daily limits you set with `cloop budget set`, like any other
provider's.

On a hub, the relay records each relayed call once on the
[usage ledger](usage-ledger.md) (source `model_relay`, keyed on the generation
id OpenRouter gives the answer), charges it to the daily counters of the person
the run acts for, and refuses the next call once their daily budget is spent.
The run's own report of its spend is not counted again on top. When the run
ends, the project's cost ledger is brought to the relay's figure if the two
differ. An answer that ends before OpenRouter says what it cost, such as a
stream the run broke off, is still billed to the key, so the relay asks
OpenRouter for that generation's cost by its id over the next eleven minutes.

The dashboard shows your key's credit: what is left under its limit, and what
it spent today, this week, this month and in all, on the **Budget** tab and on
the Overview of an OpenRouter project. The hub reads these from OpenRouter at
most once a minute and pushes them to your open dashboards.

## When a call fails

| OpenRouter answers | What cloop does |
| --- | --- |
| `401` | The key was refused: the task fails, saying so. Check the key, or replace it on the Secrets tab. |
| `402` | The key is out of credits: the task fails with "out of credits (HTTP 402) — add credits at https://openrouter.ai/settings/credits or raise the key's credit limit", followed by OpenRouter's own message. It is not retried and not marked done. |
| `403` | Moderation flagged the input, or a guardrail on the key refused the request: the task fails with the reason. |
| `408`, `429`, `502`, `503` | Retried up to three attempts with a growing pause, as long as no part of the answer has arrived yet. They count against the provider's circuit breaker. |

A `402` fails one task and the run goes on with the next, which fails the same
way; after three failures in a row the run stops. Once you have added credits,
turn on **Retry Failed** on the Overview (or run `cloop run --retry-failed`)
and start the run again: the failed tasks go back to pending first.

No error message carries the key. cloop removes it, and anything else shaped
like a credential, from what OpenRouter sends back before it is shown or
stored.

## Limits

- **No tools.** The model answers with text and can't change the repository;
  see [What the provider does](#what-the-provider-does).
- **On an enrolled machine or in a Pod, `config.yaml` stays behind.** The hub
  sends such a run the project's provider and model and nothing else of its
  configuration, which can hold keys. Fallback models, routing preferences,
  attribution headers and the inference parameters apply where the run reads
  the project's own `config.yaml`: on the hub's own host, in a container
  executor, which works on the project's directory, or when the repository
  commits `.cloop/config.yaml`.
- **Only an `openrouter` project reaches OpenRouter from a sandbox.** A
  `claudecode` project whose review gate names an OpenRouter reviewer gets no
  OpenRouter key in its sandbox, so the reviewer can't run there. On the hub's
  own host it can.
- **One model allowlist for the whole hub.** `openrouter_models` can't be
  narrowed per project.
- **A cost OpenRouter never reports is charged nothing.** If OpenRouter has not
  said what a generation cost about eleven minutes after it, the call is
  charged $0, and the hub's log and the project's history name the generation.
  A lookup still waiting when its hub process stops is not taken over by
  another.
- **Budgets are checked before each call.** A call's cost is known only when it
  ends, so the call that crosses a daily budget is charged in full; the next one
  is refused.
- **Credit figures can be a minute old.**

## How this is tested

The `tests/openrouter` suite runs the real processes on one machine: a hub with
single sign-on that runs nothing on its own host, an enrolled machine whose
work the hub can't see, and a stand-in for openrouter.ai with TLS that records
the key every request carried. Four people use it. One pastes a key into the
project's card and another stores one on the Secrets tab; a third, and the
administrator, have none. It checks that:

- a run completes its tasks through the relay with its starter's key, and that
  key is in none of the workload's environments, its files or the lease
  directory while a call is held open;
- every request that reached the stand-in carried the starter's key and came
  through a relay session the hub opened for that person's run; the hub's own
  key and a relay token never reached it;
- a `429` is retried, and each generation the stand-in billed is on the usage
  ledger once, at the cost it reported, and on the person's daily counter and
  the project's cost ledger once, including for a run that takes two tasks at
  a time and doesn't stream;
- a `402` fails its task with the reason and what to do, and charges nothing;
- a person without a key, and the administrator, are refused with
  `409 harness_credential_missing`, and nothing reaches the machine or the
  stand-in;
- afterwards no form of any key is in any file the hub, the machine or the runs
  wrote, in the hub's or the agent's log, or in a row of the project's history,
  the hub's audit trail or the provider call log.

Run it with `make test-openrouter`. It needs only Linux, and takes about a
minute, most of it building cloop. CI runs it on every push with a build that
has the race detector on.
