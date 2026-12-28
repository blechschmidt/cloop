# Watching an agent think

A run prints what its agent answered once the agent is done. A task can take an
hour, and until it ends you know that it is running and not much more. With
**expose thinking** on, a project shows what its agent is thinking, what it
says and which tools it calls while it works, in the dashboard and in the
terminal.

The setting is per project and off by default.

## Turning it on

In the dashboard, open a project's **Overview**. Under *Active Options*, press
💭 **Expose Thinking**. Press it again to turn it off.

From the command line, in the project directory:

```bash
cloop run --expose-thinking          # turn it on, then run
cloop run --expose-thinking=false    # turn it off, then run
cloop status                         # has a "Thinking:" line while on
```

The setting is stored in the project's state, not in `config.yaml`. It travels
with the project to an [isolating executor](../architecture/executors.md), and
a [feature](features.md) created while it is on starts with it on.

## Where to look

| Where | What it shows |
|---|---|
| **Overview → Live Output** | Everything, in the order it happens. *Thinking only* hides the rest. |
| **Tasks**, under each running task | What its agent is doing now, in one line. After a few seconds without anything new it also says for how long, so you can tell a test suite that takes ten minutes from an agent that is stuck. |
| **The details of a running task** | That task's thinking, answers and tool calls alone, as they happen. |
| **A terminal** | The same lines, from `cloop run` itself or from `cloop remote logs --follow` against a hub. |

The dashboard draws what an agent thinks and says as Markdown, as it does with [a
task's output](../getting-started/web-ui.md#reading-what-an-agent-wrote). In a
terminal it looks like this:

```text
  💭#12 The loader rejects unknown keys, so the struct needs the field.
  🔧#12 Read pkg/config/config.go
  💭#12‹find callers of Load› They are in cmd and in pkg/ui.
  ✗#12 Bash Exit code 1: undefined: cfg.Retries
  💬#12 The field is there now. I'll run the tests.
```

| Mark | Meaning |
|---|---|
| 💭 | The model is thinking. |
| 💬 | It says something: a remark between two steps, or its answer. |
| 🔧 | It calls a tool. The line has the tool and what it was called with: a path, a command, a search. |
| ✗ | A tool failed. The line has the first line of the error. |
| ⏳ | It is waiting: the API is overloaded and the call is being repeated, or the conversation is being compacted. |

The number is the task. A name in `‹ ›` says that it was not the task's own
agent: a sub-agent it started, or the [review gate](review-gate.md)'s reviewer.

What a tool returned is not shown, only that it was called and, if it failed,
the first line of the error. File contents and command output are where a
project's secrets usually are.

## What the thinking is

Claude's API returns a *summary* of the model's thinking, written by a model.
It never returns the reasoning itself. Asking for the summary doesn't change how
much the model thinks, and the call costs the same.

What there is to see depends on the [provider](../getting-started/providers.md):

| Provider | Thinking | Answers | Tool calls |
|---|---|---|---|
| `claudecode` | yes | as they are written | yes, those of its sub-agents too |
| `anthropic` | yes, for models that think | as they are written | it has no tools |
| `openrouter` | if the model's vendor returns it | as they are written | it has no tools |
| `ollama` | if the model has a thinking mode | as they are written | it has no tools |
| `copilot` | no, the CLI doesn't print it | as they are written | no |
| `openai` | no, the API doesn't return it | when complete | it has no tools |

## When a change takes effect

- **Switched on**, it applies from the run's next call to the model. With
  `claudecode` a task is one call, so a task that is already going stays silent
  and the next one is shown.
- **Switched off**, a run on the hub's own host stops showing within a few
  seconds, in the middle of a task too.
- **A run on a device or in a cluster** works on a copy of the project that was
  sent with it, so it takes the setting when it starts and keeps it until it
  ends. Stop and start the run to change it sooner.

When a hub is restarted, the runs on its host go on and the restarted hub shows
their output again. What they printed while no hub was running is lost, and a
line in Live Output says where the gap is.

## Who can see it

Everyone who may see the project. An agent that reads a file thinks about what
is in it, so its thoughts can quote source code, names, hostnames and whatever
else it came across. Leave the setting off for a project whose viewers should
not see that.

Credentials are removed twice. The values a run was given are replaced by
`[redacted]`, as in the rest of its output, and anything that has the
[shape of a known credential](../reference/credential-patterns.md) is masked as
well. A password that looks like an ordinary word can still appear.

cloop stores none of it. A hub keeps the last 500 lines of each project's output
in memory for pages opened later, and leaves these lines out of its own log. The
task's result and the event history are the same with the setting on or off. In a
container or a Pod, though, a run's output is also the container's log, which
the runtime keeps until the container is removed and which a cluster may
collect.

`project.expose_thinking` in the [audit trail](../reference/audit-events.md)
records who switched it in the dashboard, and when.

## If nothing appears

- **The task was already going** when you switched it on. See
  [above](#when-a-change-takes-effect). The dashboard says so when a run has been
  silent for a while.
- **The Claude Code CLI is old.** cloop asks it for more than older versions
  know, and runs a version that refuses a flag without that flag. What is then
  missing is the thinking of sub-agents (it needs Claude Code 2.1.211 or later),
  the text of the thinking, or everything. Update the CLI with `claude update`
  on the machine the run is on.
- **The run is on a device with an older cloop.** It ignores the setting.
  Upgrade the device from the Executors tab.

## For scripts

`POST /api/options/toggle` with `{"flag":"expose_thinking","value":true}` does
what the badge does, and `GET /api/state` has the setting as `expose_thinking`.

With `cloop run --log-json` each line is a log entry with `"event":"activity"`.
Its `msg` is the text, `kind` says what it is (`thinking`, `text`, `tool`,
`tool_error` or `notice`), and `task_id`, `agent` and `tool` say whose it is. A
long thought arrives in pieces: an entry with `"more":true` is continued by the
next one with the same task, agent and kind.

With `--stream`, the answer is shown with the rest instead of token by token.
