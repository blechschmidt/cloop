package auditaction

import "github.com/blechschmidt/cloop/pkg/authz"

// registry is the single source of truth for every action name the hub writes
// to audit_events.
//
// Declaration order is page order. Entries are grouped by family, and families
// are ordered so a reader moves through the system the way an incident does:
// what the plan did, what ran it, what it was given, what it was allowed to
// reach, who authorised it, and who administered the hub. Within a family the
// generated page sorts by name, so adding an entry never reshuffles its
// neighbours.
//
// Adding an action:
//
//  1. Add the constant and the registry entry here, together. Both, or
//     tests/arch/auditaction_test.go fails on the emission site.
//  2. Emit it by referencing the constant — never by writing the literal
//     again. That is the whole point.
//  3. Run `make docs-audit` to regenerate docs/reference/audit-events.md.
//
// Every entry names authz.PermAuditRead because the trail is read through one
// pair of admin-only endpoints. See Entry.Read for why the field exists per
// entry rather than as a package constant.
var registry = []Entry{
	// ── task ───────────────────────────────────────────────────────────────
	// The plan's own mutations. These are the highest-volume rows in the
	// table by a wide margin and the only ones pkg/eventlog/replay.go can
	// rebuild a task tree from, which is why they are audit rows rather than
	// UI-journal rows.
	{
		Action:    ActionTaskUpsert,
		Home:      HomeProject,
		Entity:    "task",
		Trigger:   "A task is created, or a saved task's audited fields differ from the ones already stored.",
		Payload:   []string{"id", "title", "status", "priority", "role", "description"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Emitted from the diff SaveState computes inside its own transaction, " +
			"not from the plan — a byte-identical re-save produces no row. Before that " +
			"diff existed this action was 99.7% of a 1.09M-row table.",
	},
	{
		Action:    ActionTaskDelete,
		Home:      HomeProject,
		Entity:    "task",
		Trigger:   "A task disappears from the plan between two saves, or is deleted outright.",
		Payload:   []string{"id"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionTaskStatus,
		Home:      HomeProject,
		Entity:    "task",
		Trigger:   "Somebody flips a task's status by hand, rather than the orchestrator moving it.",
		Payload:   []string{"id", "old_status", "new_status"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:  ActionTaskDispatch,
		Home:    HomeProject,
		Entity:  "task",
		Trigger: "A task is handed to an executor, recording where it will run and what it was given.",
		Payload: []string{
			"task_id", "title", "project", "run_id", "executor_id", "executor_kind",
			"isolation", "requested_image", "pinned_image", "image_digest", "image_provenance",
			"verified_digest", "spec_sha256", "setup_sha256", "lease_ids", "read_only_projects", "recorded_by",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "This and task.finish are what make \"where did this task run, and what " +
			"credentials did it hold\" answerable from audit_events alone, without " +
			"joining the executor tables. image_digest is the digest pinned_image names. " +
			"A run carried out as a seed — on a Kubernetes Pod or a device — writes its own " +
			"rows into a copy of the project that never comes back, so the hub writes them " +
			"when it merges the run's outcome, recorded_by \"hub\" (Task 20457). " +
			"read_only_projects are the other projects the run was given to read, by their " +
			"paths on the hub, because their readers lists named its project (Task 20501); " +
			"an empty list on a hub-dispatched run says it was given none.",
	},
	{
		Action:  ActionTaskFinish,
		Home:    HomeProject,
		Entity:  "task",
		Trigger: "A dispatched task reaches a terminal outcome — done, failed, skipped, timed out, or aborted.",
		Payload: []string{
			"task_id", "outcome", "title", "project", "run_id", "executor_id",
			"executor_kind", "isolation", "reason", "started_at", "completed_at",
			"duration_ms", "abort_class", "abort_cleared", "fail_count", "write_back_commit",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`outcome` carries the terminal status; `reason` carries why, when there is one.",
	},
	{
		Action:    ActionTaskQuarantine,
		Home:      HomeProject,
		Entity:    "task",
		Trigger:   "Failover marks a task as a suspected node killer: two or more distinct executors went unreachable while it was running.",
		Payload:   []string{"task_id", "title", "kind", "nodes", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`nodes` lists each executor that went down under the task with when it went unreachable. " +
			"A marked task runs again only after an explicit reset, recorded as task.quarantine_release.",
	},
	{
		Action:    ActionTaskQuarantineRelease,
		Home:      HomeProject,
		Entity:    "task",
		Trigger:   "An explicit reset returns a suspected node killer to pending, clearing its mark and the losses behind it.",
		Payload:   []string{"task_id", "kind", "nodes", "marked_at", "via"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`via` names the reset — the dashboard, `cloop task reset`, `cloop task bulk reset`; the actor is who pressed it.",
	},
	{
		Action:    ActionTaskGateApprove,
		Home:      HomeProject,
		Entity:    "task",
		Trigger:   "A person approves a human review gate in the task list, letting the run continue past it, or pre-approves a task that requires approval.",
		Payload:   []string{"task_id", "title", "kind", "waiting", "via"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`kind` is `human_gate` for a review gate and empty for a task. `waiting` is true when a run had " +
			"stopped at the gate. `via` names where it was approved: the dashboard or `cloop task gate approve`.",
	},
	{
		Action:    ActionTaskAttachmentDelete,
		Home:      HomeProject,
		Entity:    "task",
		Trigger:   "A person deletes a file attached to a task, from the dashboard or with `cloop task attachments remove`.",
		Payload:   []string{"id", "attachment_id", "name", "size", "sha256"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "A run attaching its files is not audited: they are recorded in the project's event journal, which names the run. A person attaching one is (`task.attachment_add`). A file deleted with its task is covered by that task's `task.delete`.",
	},
	{
		Action:    ActionTaskAttachmentAdd,
		Home:      HomeProject,
		Entity:    "task",
		Trigger:   "A person attaches a file to a task: uploads an input file for its agent in the dashboard (POST /api/tasks/{id}/attachments), or attaches one with `cloop task attachments add` or `cloop task add --input-file` (Task 20511).",
		Payload:   []string{"id", "attachment_id", "name", "size", "sha256", "role", "via"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`role` is `input` for a file every attempt at the task is given, and empty for one attached for the record. " +
			"`via` names where it was attached: the dashboard, `cloop task attachments add` or `cloop task add`. " +
			"A run's own files are recorded in the project's event journal, not here.",
	},

	// ── run ────────────────────────────────────────────────────────────────
	{
		Action:  ActionRunCapPaused,
		Home:    HomeProject,
		Entity:  "plan",
		Trigger: "A Claude Code subscription cap stops the run before it dispatches its next task — a configured cap, or a window used up while budget.block_extra_usage holds the run out of extra usage (`cap` 100).",
		Payload: []string{
			"project", "windows", "utilization", "cap", "resumes_at", "detail",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Distinct from state.save's bare \"paused\" status because a cap is the " +
			"one pause that ends by itself: `resumes_at` is the window's reset from " +
			"the OAuth usage API, and it is what run.cap_resumed is later matched against.",
	},
	{
		Action:    ActionRunCapResumed,
		Home:      HomeProject,
		Entity:    "plan",
		Trigger:   "The hub restarts a cap-paused run after its window rolled over, without a human — or, for the extra-usage pause an older build recorded as a spent budget, once the usage API shows the window open (no `resumes_at`). Also a run it restarts at once: one a readers change stopped, and one that finished the plan it was sent while tasks were added or reset on the hub (`paused_detail` names them).",
		Payload:   []string{"project", "paused_detail", "resumes_at", "resumed_at", "acted_for", "acted_for_basis"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The only action recording work that a machine started on its own initiative, " +
			"so \"who restarted this project\" stays answerable from the trail alone. On a hub with single sign-on " +
			"`acted_for` names whom the run acts for, on their own Claude account, and `acted_for_basis` how that " +
			"was decided: `starter`, the person the resumed run was started for as recorded at its dispatch (no " +
			"`acted_for` when it was started acting for no one), `owner`, the project's owner, for a run older than " +
			"that record, or `unknown`, nobody nameable, on an executor that needs no Claude home. A resume that " +
			"could not act for them is not restarted, and leaves no row.",
	},
	{
		Action:    ActionRunAdoptRequested,
		Home:      HomeProject,
		Entity:    "plan",
		Trigger:   "Somebody asks a project's running host-process run to adopt the hub's build at its next task boundary.",
		Payload:   []string{"project", "request_id", "pid", "run_build", "hub_build", "behind"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Gated like starting a run. The request names the run's process, so it is acted on by " +
			"that run or by none; what the run then did is its run.reexecuted row, or a refusal in " +
			"the project's journal.",
	},
	{
		Action:    ActionRunReexecuted,
		Home:      HomeProject,
		Entity:    "plan",
		Trigger:   "A run replaces its own image with a newer build at a task boundary, keeping its process.",
		Payload:   []string{"project", "run_id", "pid", "from", "to", "reason", "reexecs"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Written by the new image. Together with task.dispatch it answers \"which build ran this " +
			"task\": a run's tasks before this row ran on `from`, after it on `to`.",
	},
	{
		Action:  ActionRunCredentialRefused,
		Home:    HomeControlPlane,
		Entity:  "request",
		Trigger: "A request to the dashboard's API presents a credential the hub minted for a run or an executor pool — a knowledge session, model relay, CI relay, git proxy, Kubernetes monitor or egress token, a pool controller's credential, a runner's token or credential — which no dashboard route takes: 403 (Task 20499).",
		Payload: []string{"kind", "via", "method", "path", "ip", "opens", "session_id", "project_idx",
			"user_agent", "verified", "project", "run_id", "executor_id", "suppressed", "untracked"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`kind` names the credential: knowledge_session, model_relay_session, ci_relay_session, " +
			"git_proxy_session, kube_guard_session, egress_session, pool_controller, runner_token or " +
			"runner_credential; `via` where the request carried it. " +
			"Recognised by its documented prefix, so a made-up value is refused and recorded the same way; " +
			"`verified` is true, and `project`, `run_id` and `executor_id` name its run, only for a live session " +
			"whose recorded hash the value matches — a knowledge session, a model relay session or a Kubernetes " +
			"monitor session, whose values name their session. The value itself is never written. A run " +
			"presenting its credential to the dashboard is a run asking for something its credential was never " +
			"for. Each credential gets a burst of 64 rows and one a second after it, and the hub process writes 600 " +
			"a minute for live sessions and 120 for every other value; `suppressed` counts that credential's " +
			"refusals since its previous row that were not written, `untracked` the refusals of credentials the " +
			"limiter kept no count for.",
	},
	{
		Action: ActionRunInputFetch,
		Home:   HomeControlPlane,
		Entity: "knowledge_session",
		Trigger: "A run whose project was seeded into its sandbox — on an edge device, in a Kubernetes Pod — fetches one of " +
			"its tasks' input files from the hub with its session, at the start of an attempt at the task — " +
			"POST /api/run/knowledge/inputs/file (Task 20511).",
		Payload: []string{
			"session_id", "run_id", "project", "executor_id", "workdir", "task_id", "attachment_id", "name", "size",
			"sha256", "outcome", "reason",
		},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`outcome` is `ok` for a file served, `refused` — with the `reason` — for one the session may not have: " +
			"a session minted without its tasks' input files, a task the hub numbers differently from the run, a " +
			"file that is not an input of the task, or a request over the session's rate, its two transfers at " +
			"once or its byte budget. Listing a task's input files is not recorded; every file whose bytes left " +
			"the hub is.",
	},
	{
		Action: ActionRunResultUpload,
		Home:   HomeControlPlane,
		Entity: "knowledge_session",
		Trigger: "A run whose project was seeded into its sandbox — on an edge device, in a Kubernetes Pod — sends the hub " +
			"a file it attached to a task, with its session, when the attempt that made it ends — " +
			"POST /api/run/knowledge/results (Task 20513).",
		Payload: []string{
			"session_id", "run_id", "project", "executor_id", "workdir", "task_id", "attachment_id", "name", "size",
			"sha256", "hub_task_id", "outcome", "reason",
		},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`outcome` is `attached` for a file attached to the hub's task `hub_task_id` straight away, `held` for one " +
			"the hub keeps until the run's result says which task it belongs to — a task the run created, one the hub " +
			"has under another title, or a hub process that cannot scrub it with the run's credentials — `refused` " +
			"with the `reason` for one the session may not send: a session minted without it, an id that is another " +
			"attachment's, bytes that do not match the size or SHA-256 sent with them, a file over a limit, or a " +
			"request over the session's rate, its transfers at once or its byte budget — and `error` for one the hub " +
			"failed to keep. `task_id` is the run's number for the task.",
	},
	{
		Action:  ActionRunFirewallDenied,
		Home:    HomeProject,
		Entity:  "plan",
		Trigger: "A run ends whose sandbox firewall refused connections: one row per deny path that refused any, with the totals.",
		Payload: []string{"project", "run_id", "executor_id", "rule", "why", "count", "destinations", "top",
			"first_seen", "last_seen", "fingerprint"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Aggregated per run and rule (Task 20437), never per packet: `count` is the refusals the " +
			"sandbox's packet log reported — rate-limited to ten a second per deny path, so a flood is at " +
			"least this many — `destinations` how many distinct destinations, `top` up to eight of them as " +
			"`dst:port/proto`. `rule` is the deny path's tag (`default`, `deny:<prefix>`, `meta:<prefix>`, " +
			"`block:<prefix>`, `xlat:<prefix>`), or `unitemised` for what the run's capped aggregate counted " +
			"without itemising; `why` is the hub's sentence for it. Each destination is also a " +
			"`network_blocked` row in the run's history. Absent for a run on Kubernetes, whose NetworkPolicy " +
			"has no portable log, and for one on a device whose agent predates protocol v24.",
	},

	// ── feature ────────────────────────────────────────────────────────────
	{
		Action:    ActionFeatureCreate,
		Home:      HomeProject,
		Entity:    "feature",
		Trigger:   "A feature — a git worktree of the project with its own task list — is created.",
		Payload:   []string{"slug", "branch", "base", "path", "auto_evolve", "innovate", "tasks"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Filed in the parent project's trail, not the feature's: the feature's own trail " +
			"starts with its first run, and \"which features did this project have\" is a question about the parent.",
	},
	{
		Action:    ActionFeatureRemove,
		Home:      HomeProject,
		Entity:    "feature",
		Trigger:   "A feature's worktree, and with it its task list and history, is removed.",
		Payload:   []string{"slug", "branch", "branch_deleted", "force"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionFeaturePROpen,
		Home:      HomeProject,
		Entity:    "feature",
		Trigger:   "A feature's branch is pushed and a pull request for it is opened or updated.",
		Payload:   []string{"slug", "number", "url", "base", "existing", "automatic"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "automatic is true when the hub opened it on its own because the feature completed " +
			"with auto-PR set, so a pull request nobody clicked for is still attributable.",
	},

	// ── requirement ────────────────────────────────────────────────────────
	// What a project must keep doing (Task 20458). The definitions are audited
	// because a requirement's tests are commands its checks run; the checks
	// because "was this still true, and who asked" is a compliance question.
	{
		Action:    ActionRequirementCreate,
		Home:      HomeProject,
		Entity:    "requirement",
		Trigger:   "A requirement is added to the project, from the dashboard or with `cloop requirements add`.",
		Payload:   []string{"id", "title", "priority", "status", "tests", "fingerprint", "drafted"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`tests` is each test's command, as it will run. `drafted`, present only for a requirement the model " +
			"drafted, names what from — `goal`, `text`, `file` or `stdin` — and its status is then always draft.",
	},
	{
		Action:    ActionRequirementUpdate,
		Home:      HomeProject,
		Entity:    "requirement",
		Trigger:   "A requirement's title, description, priority, tags, tests or status change.",
		Payload:   []string{"id", "title", "changed", "status", "tests", "fingerprint", "previous_fingerprint"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`changed` names the fields that differ. A new `fingerprint` means the verdicts recorded " +
			"before it are about a requirement that no longer reads that way, and the dashboard shows them stale.",
	},
	{
		Action:    ActionRequirementDelete,
		Home:      HomeProject,
		Entity:    "requirement",
		Trigger:   "A requirement, and the history of its checks and proofs, is deleted.",
		Payload:   []string{"id", "title", "checks", "proofs", "unlinked_tasks"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`unlinked_tasks` are the tasks that implemented it, from which the deletion took it in the " +
			"same transaction; each also gets a `task.upsert` row under the same actor.",
	},
	{
		Action:  ActionRequirementCheck,
		Home:    HomeProject,
		Entity:  "requirement",
		Trigger: "A check run ends — its tests ran on the project's executor, or it failed or was cancelled.",
		Payload: []string{
			"run_id", "state", "source", "requirement_ids", "assess", "executor_id",
			"commit", "dirty", "fulfilled", "unfulfilled", "unverified", "error", "reason", "task_id",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "One row per run, not per requirement: each requirement's verdict is a row of " +
			"requirement_checks. `assess` is true when the model was asked about the requirements with no tests. " +
			"A check the requirements gate ran when a task's agent reported it done has `source` `gate` and the " +
			"task in `task_id`; it is 0 for every other check.",
	},
	{
		Action:  ActionRequirementProve,
		Home:    HomeProject,
		Entity:  "requirement",
		Trigger: "A run of red-green proofs ends — the requirements' tests ran at the base and on the change, on the project's executor, or the run failed or was cancelled.",
		Payload: []string{
			"run_id", "state", "source", "requirement_ids", "executor_id", "base", "commit", "outcomes", "reason", "task_id",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "One row per run: `outcomes` maps each requirement (`R-<n>`) to proven, vacuous, broken, inconclusive " +
			"or error, and each proof is a row of requirement_proofs. `base` is the commit the tests ran at before the " +
			"change, `commit` the change's. The requirements gate's proof of a task's new or changed tests has `source` " +
			"`gate` and the task in `task_id`.",
	},
	{
		Action: ActionRequirementImport,
		Home:   HomeProject,
		Entity: "requirement",
		Trigger: "The project's requirements spec file (`.cloop/requirements.yaml`) is merged into the hub — " +
			"from the dashboard's Import, or with `cloop requirements import`.",
		Payload: []string{
			"source", "path", "sha256", "commit", "added", "restored", "updated", "deleted", "resolved",
			"in_sync", "exports_pending",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "One row per import, its entity id `spec`. `updated` lists each changed requirement with the fields " +
			"that changed and its new and previous fingerprints; `deleted` how many recorded checks went with each, " +
			"and the tasks it was taken out of (`unlinked_tasks`, each also a `task.upsert` row); " +
			"`resolved` how each conflict was settled (`file` or `hub`). An import applies nothing unless every " +
			"conflict is settled, so a row is a whole import. `sha256` is the file's; a dashboard import was read " +
			"from the project's checkout on its executor at `commit`.",
	},
	{
		Action:    ActionRequirementVerdict,
		Home:      HomeProject,
		Entity:    "requirement",
		Trigger:   "A person records a requirement's verdict by hand — fulfilled or unfulfilled, with a note.",
		Payload:   []string{"id", "verdict", "note", "fingerprint"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action: ActionRequirementDraft,
		Home:   HomeProject,
		Entity: "requirement",
		Trigger: "The model drafts requirements from the project's goal or a specification, at a person's request — " +
			"the dashboard's Draft requirements, or `cloop requirements draft`.",
		Payload:   []string{"source", "sha256", "bytes", "ids", "refused", "executor_id", "via"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "One row per draft, its entity id `draft`, its actor the person who asked. `source` is `goal`, `text` " +
			"(pasted), `file` or `stdin`; `sha256` and `bytes` describe that text, not its content. `ids` are the " +
			"requirements stored, every one with the status draft — each also a `requirement.create` row naming the " +
			"source in `drafted`. `refused` counts the proposals that broke a bound or asked for another status.",
	},
	{
		Action: ActionRequirementApprove,
		Home:   HomeProject,
		Entity: "requirement",
		Trigger: "A requirement becomes approved: a draft approved in the dashboard or with `cloop requirements " +
			"approve`, a requirement edited to approved, or a spec file import that approves it.",
		Payload:   []string{"id", "title", "previous_status", "via", "priority", "tests", "fingerprint", "approved_by"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`via` is `approve`, `edit` or `import`. `tests` is each test's command as it will now run: an " +
			"approval is what lets a check, and the requirements gate, run them. An edit that also changes the " +
			"definition writes a `requirement.update` row for that beside this one.",
	},

	// ── knowledge.source ───────────────────────────────────────────────────
	// Enterprise knowledge sources (Task 20467): a Confluence site, a Jira
	// project, connected once on the hub and made searchable from the projects
	// they are bound to. A source holds a reference to the credential the hub
	// signs in to it with, never the credential, so these rows name the
	// reference and nothing more.
	{
		Action:  ActionKnowledgeSourceCreate,
		Home:    HomeControlPlane,
		Entity:  "knowledge_source",
		Trigger: "An administrator connects an organisation knowledge source, or a person connects a personal one.",
		Payload: []string{
			"id", "kind", "name", "scope", "owner", "config", "signs_in_with", "enabled", "sync_interval_minutes",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The entity id is the source's id, which is never reused. `scope` is `org` or `personal`; a personal " +
			"source's `owner` is the person whose credential it reads with. `config` is the connector's configuration, " +
			"which is refused if it holds anything shaped like a credential; `signs_in_with` is the secret store " +
			"reference the hub signs in to the source with — a name, never the secret.",
	},
	{
		Action:  ActionKnowledgeSourceUpdate,
		Home:    HomeControlPlane,
		Entity:  "knowledge_source",
		Trigger: "A knowledge source's name, configuration, credential reference, sync interval or enabled state changes.",
		Payload: []string{"id", "kind", "name", "scope", "owner", "changed", "config", "signs_in_with", "enabled",
			"sync_interval_minutes", "resync"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`changed` lists the fields the request changed. `resync` is true when a new configuration made the " +
			"next sync start over from the beginning.",
	},
	{
		Action:    ActionKnowledgeSourceDelete,
		Home:      HomeControlPlane,
		Entity:    "knowledge_source",
		Trigger:   "A knowledge source is removed, with every document, chunk and binding it had.",
		Payload:   []string{"id", "kind", "name", "scope", "owner", "documents", "chunks", "bindings"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The counts are what goes with it. Its bindings end here too: no `knowledge.source.unbind` row is " +
			"written for each. The source stops being searchable at this row; its documents and chunks are purged " +
			"right after in bounded transactions, and what a purge cut short leaves is removed by the next one.",
	},
	{
		Action:  ActionKnowledgeSourceBind,
		Home:    HomeControlPlane,
		Entity:  "knowledge_source",
		Trigger: "A knowledge source is made searchable from a project, or an existing binding's narrowing changes.",
		Payload: []string{
			"source_id", "binding_id", "project", "spaces", "query", "created", "kind", "name", "scope", "owner",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The entity id is the source's. `project` is the project's path. `spaces` and `query` narrow what the " +
			"project can find: only documents in those space keys, and only documents the source's connector " +
			"reported as matching the query at the last sync. `created` is false when the row replaced an " +
			"existing binding's narrowing.",
	},
	{
		Action:    ActionKnowledgeSourceUnbind,
		Home:      HomeControlPlane,
		Entity:    "knowledge_source",
		Trigger:   "A project stops being able to search a knowledge source: the binding is removed, or the project is.",
		Payload:   []string{"source_id", "binding_id", "project", "kind", "name", "scope", "owner", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "A project removed from the hub takes its bindings with it — they are keyed by its path, and " +
			"would otherwise serve whatever is registered there next — one row each, `reason` saying so.",
	},
	{
		Action: ActionKnowledgeSourceSync,
		Home:   HomeControlPlane,
		Entity: "knowledge_source",
		Trigger: "A person asks the hub to sync a knowledge source now — `cloop knowledge sync`, or " +
			"POST /api/knowledge/sources/{id}/sync — and the sync starts.",
		Payload:   []string{"id", "kind", "name", "scope", "owner", "origin", "member"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Written when the sync takes the source's sync lease, so a request refused because another sync of the " +
			"source is running writes none. `origin` is `manual`; `member` is the hub process that runs it. The " +
			"syncs the hub-cluster leader schedules are its own routine work and are not audited: how each went is " +
			"on the source (status, counts, duration and the last error, scrubbed of credentials).",
	},
	{
		Action: ActionKnowledgeSourceTest,
		Home:   HomeControlPlane,
		Entity: "knowledge_source",
		Trigger: "A person tries a knowledge source's connection — the dashboard's Test connection, " +
			"POST /api/knowledge/test-connection — for a new source or an existing one: the hub lists one small " +
			"page with the source's configuration and credential, and indexes nothing.",
		Payload: []string{
			"id", "kind", "name", "scope", "owner", "config", "signs_in_with", "outcome", "documents", "withheld",
			"reason", "error",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The entity id is the source's for a test of an existing one, and empty for a source not yet saved. " +
			"`config` and `signs_in_with` are what was tried, which a form may not have saved. `outcome` is `ok` or " +
			"`failed`; a failure's `reason` is `credential` (the secret could not be opened) or `connector` (the " +
			"remote refused or could not be reached), and `error` says why, scrubbed of the credential and of anything " +
			"else shaped like one. A configuration or credential reference the hub would refuse to store is refused " +
			"before anything is tried, and writes no row.",
	},

	// ── knowledge.run ──────────────────────────────────────────────────────
	{
		Action: ActionKnowledgeRunSearch,
		Home:   HomeControlPlane,
		Entity: "knowledge_session",
		Trigger: "A run searches its project's knowledge with its knowledge session: the orchestrator assembling a " +
			"task's reference material, or the agent's knowledge_search tool or `cloop knowledge search` in its " +
			"sandbox — POST /api/run/knowledge/search.",
		Payload: []string{
			"session_id", "run_id", "project", "executor_id", "task", "purpose", "query", "k", "hits", "documents",
			"mode", "outcome", "reason", "read_project", "reader",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The entity id is the knowledge session's. `query` is what the run searched for, scrubbed of anything " +
			"shaped like a credential and cut at 512 bytes; `documents` are the ids of the documents the answer " +
			"held. `purpose` is `inject` for the orchestrator's own retrieval, whose documents the task cites as " +
			"injected; otherwise they are recorded as the agent's reads. `outcome` is `ok`, or `refused` with " +
			"`reason` for a request the session's rate limit or a malformed query refused. A token that is not a " +
			"live session's is refused before anything is read, and writes no row. A search of another project " +
			"(Task 20499) names it as `read_project`, and `reader` the directory the run was dispatched to, whose " +
			"project that project's readers list has to name: refused, with why in `reason`, when it does not.",
	},
	{
		Action: ActionKnowledgeRunGet,
		Home:   HomeControlPlane,
		Entity: "knowledge_session",
		Trigger: "A run reads one document of its project's knowledge with its knowledge session — by its id, its " +
			"URL or its issue key: the orchestrator reading a document the task names, or the agent's knowledge_get " +
			"tool — POST /api/run/knowledge/get.",
		Payload: []string{
			"session_id", "run_id", "project", "executor_id", "task", "purpose", "lookup", "documents", "outcome",
			"reason", "read_project", "reader",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`lookup` says how the document was named (`id`, `url` or `key`) with the value, scrubbed and cut at " +
			"512 bytes. `documents` are the ids returned: none when the project's knowledge holds nothing by that " +
			"name, which is also the answer for another project's document — whose row says so, `refused`, though " +
			"the run is told only that there is nothing by that name. A read from another project's " +
			"knowledge carries `read_project` and `reader`, as a search's does.",
	},
	{
		Action: ActionKnowledgeRunCitations,
		Home:   HomeControlPlane,
		Entity: "knowledge_session",
		Trigger: "A run asks for the citations of a project other than its own — POST /api/run/knowledge/citations " +
			"naming one — and is refused (Task 20499).",
		Payload:   []string{"session_id", "run_id", "project", "executor_id", "task", "read_project", "outcome", "reason"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Written only for refusals: a run taking its own task's citations is bookkeeping, recorded on the " +
			"task. Citations are taken from the run's session, so another project's would be a write, which no " +
			"readers list allows.",
	},
	{
		Action: ActionKnowledgeRunReadOnly,
		Home:   HomeControlPlane,
		Entity: "knowledge_session",
		Trigger: "A run asks at a task boundary which of the projects it was given to read it may still read — POST " +
			"/api/run/knowledge/readonly — and one of them no longer lists its project (Task 20501).",
		Payload:   []string{"session_id", "run_id", "project", "executor_id", "reader", "read_projects", "outcome", "reason"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Written only when the answer changed: `read_projects` are the projects whose readers lists no longer " +
			"name `reader`, the directory the run was dispatched to, and `reason` says why for each. The run then " +
			"stops before its next task, paused `readers_changed`, and the hub starts it again with what the lists " +
			"name now. An unchanged answer, asked at every boundary, writes no row.",
	},
	{
		Action: ActionKnowledgeRunSnapshot,
		Home:   HomeControlPlane,
		Entity: "knowledge_session",
		Trigger: "An executor that does not share the hub's filesystem — a Kubernetes Pod's workspace container, a " +
			"device's agent — fetches, with a run's session, a snapshot of a project the run was given to read — " +
			"POST /api/run/knowledge/readonly/snapshot (Task 20501).",
		Payload: []string{
			"session_id", "run_id", "project", "executor_id", "reader", "slug", "read_project", "files", "links",
			"bytes", "archive_bytes", "skipped", "outcome", "reason",
		},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`outcome` is `ok` with what the snapshot held — `files`, `links`, their `bytes`, the compressed " +
			"`archive_bytes`, and how many files over the per-file bound were `skipped` — or `refused` with " +
			"`reason`: a slug the run was not given, a project whose readers list no longer names `reader`, or a " +
			"tree over the snapshot's bounds. The run is told only that no project it may read is there.",
	},

	// ── step ───────────────────────────────────────────────────────────────
	{
		Action:    ActionStepAppend,
		Home:      HomeProject,
		Entity:    "step",
		Trigger:   "One execution step finishes and its transcript is appended to the run.",
		Payload:   []string{"step", "task", "exit_code", "duration", "time", "input_tokens", "output_tokens"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},

	// ── state / config ─────────────────────────────────────────────────────
	{
		Action:  ActionStateSave,
		Home:    HomeProject,
		Entity:  "plan",
		Trigger: "The project's plan-level state is written: goal, run status, counters, and the mode flags in force.",
		Payload: []string{
			"goal", "status", "current_step", "evolve_step", "plan_version", "task_count",
			"total_input_tokens", "total_output_tokens", "auto_evolve", "innovate_mode",
			"parallel", "max_parallel", "pause_code", "pause_detail", "pause_resumes_at",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The `pause_*` keys appear only when `status` is `paused`, and are what " +
			"make an approval gate distinguishable from a spent budget or an exhausted " +
			"usage window — before them all ~26 pause conditions recorded the same word.",
	},
	{
		Action:    ActionConfigSet,
		Home:      HomeProject,
		Entity:    "config",
		Trigger:   "A configuration write lands, from the Settings panel, the CLI, or config validation repair.",
		Payload:   []string{"yaml"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`yaml` is the post-write document with secret-shaped values redacted, not a diff.",
	},

	// ── executor ───────────────────────────────────────────────────────────
	// Seven operator verbs plus two the scheduler raises on its own. All nine
	// share entity_type `executor`; executor.failover is the exception that
	// identifies a session rather than a node, and says so.
	{
		Action:    ActionExecutorEnroll,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "A remote agent completes outbound enrolment and joins the fleet.",
		Payload:   []string{"action", "executor_id", "name", "expires_at", "workdir_root", "labels", "sandbox"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`action` repeats the verb without the family prefix — `enroll`, not `executor.enroll`. " +
			"`sandbox` is the limit the enrollment asks the device to put on where its payloads run, as the " +
			"agent's flags (`--sandbox container --sandbox-runtime runsc`), or `none`.",
	},
	{
		Action:    ActionExecutorRevoke,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "An enrolled agent's credential is revoked and it is removed from the fleet.",
		Payload:   []string{"action", "executor_id", "name", "kind", "projects_unbound"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`projects_unbound` is present when the device held working copies: each project whose binding the " +
			"removal dropped, with `work_dir`, where that project's working copy was left on the device. The hub " +
			"keeps none of a device's working copy, so this is the only record of where that work is.",
	},
	{
		Action:    ActionExecutorCordon,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "An executor is marked to refuse new work while finishing what it holds.",
		Payload:   []string{"action", "executor_id", "reason", "state"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionForwarderEnroll,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "An operator mints an enrollment token for a device forwarder.",
		Payload:   []string{"action", "forwarder_id", "name", "device", "expires_at"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "A forwarder bridges one on-prem USB or layer-2 device to the hub and runs no workload; it is not an executor.",
	},
	{
		Action:    ActionForwarderRevoke,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "A device forwarder's enrollment token or long-lived credential is revoked.",
		Payload:   []string{"action", "forwarder_id", "kind"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionForwarderExpose,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "An operator probes a forwarded device through the hub: a stream opened to the forwarder and, for USB, its device list read, handing the device to nothing.",
		Payload:   []string{"action", "forwarder_id", "device", "reachable", "member"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionForwarderBind,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "A forwarder's device is made available to a project's runs, optionally only on one virtual executor, by an operator or by approving a request.",
		Payload:   []string{"action", "forwarder_id", "binding_id", "project", "virtual_executor", "expires_at", "request_id"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "Gated on executor.manage, like enrollment. A run of the project gets the device in its sandbox while the binding is in force.",
	},
	{
		Action:    ActionForwarderUnbind,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "A forwarder binding is revoked by an operator, by the forwarder's own revocation, or by its TTL lapsing; a run holding the device has it detached.",
		Payload:   []string{"action", "forwarder_id", "binding_id", "project", "reason"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionForwarderBindRequest,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "Someone without executor.manage asks for a forwarder binding through the grant-request flow.",
		Payload:   []string{"action", "forwarder_id", "request_id", "project", "virtual_executor", "ttl_seconds"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionForwarderBindRequestApprove,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "An administrator approves a forwarder binding request, minting the binding.",
		Payload:   []string{"action", "forwarder_id", "request_id", "binding_id", "expires_at"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionForwarderBindRequestDeny,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "An administrator denies a forwarder binding request.",
		Payload:   []string{"action", "forwarder_id", "request_id", "note"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionForwarderBindRequestWithdraw,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "The requester withdraws a pending forwarder binding request.",
		Payload:   []string{"action", "forwarder_id", "request_id"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionForwarderBindRequestExpire,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "A forwarder binding request lapses undecided.",
		Payload:   []string{"action", "forwarder_id", "request_id"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionForwarderAttach,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "A run starts with a forwarded device: the hub relays the forwarder's stream to the executor that attaches it and gives it to the run's sandbox.",
		Payload:   []string{"action", "forwarder_id", "binding_id", "project", "executor_id", "handle_id", "run_id"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionForwarderDetach,
		Home:      HomeControlPlane,
		Entity:    "forwarder",
		Trigger:   "A forwarded device is taken back from a run: the run ended, its binding or forwarder was revoked, or a side disconnected.",
		Payload:   []string{"action", "forwarder_id", "binding_id", "project", "executor_id", "handle_id", "reason"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action: ActionExecutorUpgrade,
		Home:   HomeControlPlane,
		Entity: "executor",
		Trigger: "The control plane asks an enrolled device to replace its own binary with a " +
			"published release and restart.",
		Payload: []string{"action", "executor_id", "requested_version", "force", "accepted",
			"from_version", "target_version", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action: ActionExecutorAutoUpdate,
		Home:   HomeControlPlane,
		Entity: "executor",
		Trigger: "An administrator changes whether the control plane upgrades executors " +
			"unattended, which release they converge on, or how many move at once.",
		Payload:   []string{"action", "enabled", "target_version", "max_in_flight"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionExecutorUncordon,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "A cordoned executor is returned to normal scheduling.",
		Payload:   []string{"action", "executor_id", "state"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionExecutorDrain,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "An executor is set to shed in-flight work as well as refuse new work.",
		Payload:   []string{"action", "executor_id", "reason", "state"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionExecutorBind,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "A project is pinned to one executor, at creation time or from the Executors panel.",
		Payload:   []string{"action", "executor_id", "project", "project_path", "kind", "via"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "Where a project's code runs is the most consequential setting on the hub, which is why the creation-dialog path emits this too.",
	},
	{
		Action:    ActionExecutorUnbind,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "A project's executor pin is cleared and it falls back to registry placement.",
		Payload:   []string{"action", "project", "project_path"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:  ActionExecutorSandbox,
		Home:    HomeControlPlane,
		Entity:  "executor",
		Trigger: "An admin sets where an executor's payloads run: the device's host, or a container on it.",
		// `from` and `to` are rendered descriptions of the whole configuration,
		// not just the mode, because the runtime is what decides whether a
		// container is behind a hypervisor — a change from runc to kata is a
		// change of boundary with the mode untouched.
		Payload:   []string{"action", "executor_id", "from", "to", "mode", "cleared"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "One of two executor actions that record their previous value: it changes a containment " +
			"boundary, so `from` is what makes \"when did this device stop isolating its workloads\" " +
			"answerable from the trail alone. `cleared` is true when the configuration was removed " +
			"rather than replaced.",
	},
	{
		Action:    ActionExecutorLimits,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "An admin sets the most CPU, memory, disk and processes any one workload on an executor may be given.",
		Payload:   []string{"action", "executor_id", "from", "to", "cleared"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Records its previous ceiling as well as the new one. A raised cap is the change worth " +
			"reviewing, and it is invisible in the new value alone. `cleared` is true when the " +
			"ceiling was removed, which makes the executor uncapped rather than capped at zero.",
	},
	{
		Action:    ActionExecutorAudience,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "An admin admits a user or group to an executor, or withdraws one.",
		Payload:   []string{"action", "executor_id", "principal_kind", "principal_value", "restricted", "members"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`action` is \"admit\" or \"withdraw\"; `restricted` is whether the executor is " +
			"access-controlled *after* the change, and `members` how many principals remain. " +
			"Withdrawing the last entry sets restricted=false, which widens the executor to the " +
			"whole fleet — the one edit here that grants rather than revokes.",
	},
	{
		Action:    ActionExecutorLabels,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "An admin replaces an enrolled device's labels, the ones label grants are matched against.",
		Payload:   []string{"action", "executor_id", "from", "to", "leases", "sessions", "taken_back"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`from` and `to` are the device's labels before and after. `leases` and `sessions` count the " +
			"live secret leases and egress sessions — the device's and its virtual executors' — that were " +
			"re-judged by the new labels, and `taken_back` how many label grants they no longer matched; each " +
			"of those has its own lease.revoke_sent or egress.close row naming the grant.",
	},
	{
		Action:    ActionExecutorVirtual,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "An admin creates, edits or deletes a virtual executor on an enrolled device.",
		Payload:   []string{"action", "executor_id", "parent_id", "name", "from", "to", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`action` is \"create\", \"update\", \"delete\" or \"constrain\". `from` and `to` describe the " +
			"whole configuration — sandbox, firewall allow and deny lists, devices — so a widened firewall or an " +
			"added device is visible from this row alone. `reason` is set when the change was not asked for " +
			"directly: a device's virtual executors are deleted with it when it is revoked, and narrowed " +
			"(\"constrain\") when its firewall is tightened below what they allowed.",
	},
	{
		Action:    ActionExecutorFirewall,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "An admin sets or clears a device's firewall rule set, the superset every sandbox on it must fit inside.",
		Payload:   []string{"action", "executor_id", "from", "to", "fingerprint", "cleared", "constrained"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`from` and `to` describe the whole rule set — allowlist, denylist, ports, resolvers and the " +
			"public-Internet switch — so a widened device is legible from this row alone. `cleared` is true " +
			"when the rule set was removed, which leaves the device bounded only by its configuration. " +
			"`constrained` counts the virtual executors and project rule sets the save narrowed to fit; " +
			"each of those has its own row (`executor.virtual` with action \"constrain\", " +
			"`project.firewall` with action \"constrain\").",
	},
	{
		Action:    ActionExecutorStateChange,
		Home:      HomeControlPlane,
		Entity:    "executor",
		Trigger:   "Liveness tracking moves an executor between health states without an operator asking.",
		Payload:   []string{"from", "to", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action: ActionExecutorIsolationVerdict,
		Home:   HomeControlPlane,
		Entity: "executor",
		Trigger: "The isolation probe, run under an executor's runtime at reconcile, at a device's hello, " +
			"after a runtime change, daily or on request, reaches a verdict that differs from the last one " +
			"recorded for that executor and runtime.",
		Payload:   []string{"runtime", "claim", "verdict", "status", "previous_verdict", "previous_status", "point", "detail"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`claim` is what the runtime's name claims (vm, userspace-kernel, host-kernel) and `verdict` what " +
			"the probe found; `status` is contradicted when the evidence shows less isolation than the claim, " +
			"which refuses projects that require kernel isolation or virtualization. `previous_*` are empty " +
			"for an executor's first verdict. A probe that could not run is recorded on the evidence row, " +
			"not here.",
	},
	{
		Action: ActionExecutorSandboxPin,
		Home:   HomeControlPlane,
		Entity: "executor",
		Trigger: "A device reports, when it connects, a different limit on where its payloads run than it " +
			"reported last: its own operator re-installed it with another --sandbox.",
		Payload:   []string{"action", "executor_id", "from", "to", "name", "enrolled"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`from` and `to` are the limits as the agent's flags (`--sandbox container --sandbox-runtime " +
			"runsc`), or `none`; the actor is `agent:<id>`, because nobody on the hub made the change. " +
			"`enrolled` is the limit the device's enrollment asked for, absent when it asked for none.",
	},
	{
		Action:    ActionExecutorFailover,
		Home:      HomeControlPlane,
		Entity:    "executor_session",
		Trigger:   "A session is moved off an executor that stopped answering, or fails to be placed anywhere.",
		Payload:   []string{"session_id", "from", "to", "attempt", "max_attempts", "project_path", "task_id", "running_tasks", "placed", "acted_for", "error"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`placed` distinguishes a successful move from one with nowhere to go; then `to` is empty and `error` says why. " +
			"On a hub with single sign-on `acted_for` names whom the replacement acts for — the person who started the " +
			"run it continues, whose Claude account it runs on — and is absent when it acts for no one. " +
			"A session past executors.failover.max_attempts is recorded as executor.failover_exhausted instead.",
	},
	{
		Action:  ActionExecutorFailoverExhausted,
		Home:    HomeControlPlane,
		Entity:  "executor_session",
		Trigger: "An executor goes unreachable holding a session that was already re-dispatched as often as executors.failover.max_attempts allows, so nothing re-dispatches it.",
		Payload: []string{
			"session_id", "from", "attempt", "max_attempts", "project_path", "running_tasks", "nodes", "error",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`nodes` names every executor the run was lost on, oldest first, each with when it went unreachable. " +
			"A workload that takes down every node it lands on ends here instead of on the next node.",
	},
	{
		Action: ActionExecutorFailoverRefuted,
		Home:   HomeControlPlane,
		Entity: "executor_session",
		Trigger: "The hub member holding an edge agent's live session undoes a failover claim nothing replaced: the agent " +
			"beat within its deadline and says the claimed workload is still running. Or the claim is on a run that waits " +
			"for its device, which has the project's only working copy, and was made before the wait's time was up.",
		Payload: []string{
			"session_id", "executor_id", "handle_id", "claimed", "claimed_at", "attempt", "project_path", "reason",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`claimed` is the state the claim recorded (requeued or failover_exhausted) and `claimed_at` when. " +
			"The session is running again and the run continues where it was. A claim like this comes from a process " +
			"that could not see the agent: most often a hub serving the same database outside the cluster, such as an " +
			"older build left running beside a newer one. `reason` says which of the two it was. Its executor.failover " +
			"row precedes this one.",
	},

	// ── executor_pool ──────────────────────────────────────────────────────
	// Task 20482. Pool management is an administrator's; the token mints come
	// from a pool's controller, whose actor is "pool:<id>/<credential>"; the
	// runner rows from the hub itself.
	{
		Action:    ActionExecutorPoolCreate,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "An administrator creates an executor pool.",
		Payload:   []string{"pool_id", "name", "labels", "capabilities", "max_runners", "owner", "workdir_root"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionExecutorPoolUpdate,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "An administrator changes a pool's labels, capabilities, max_runners, owner or workdir root.",
		Payload:   []string{"pool_id", "name", "changed", "labels", "capabilities", "max_runners", "owner", "workdir_root"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionExecutorPoolRevoke,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "An administrator revokes a pool: its controller credentials, unredeemed runner tokens, live runners and queued runs go with it.",
		Payload:   []string{"pool_id", "name", "credentials", "tokens", "runners", "cancelled_runs"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`runners` lists the executor IDs whose credentials were revoked; each is also recorded as executor_pool.runner_retire when its hub member ends its connection.",
	},
	{
		Action:    ActionExecutorPoolAudience,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "An administrator admits a principal to a pool's access list, or withdraws one.",
		Payload:   []string{"pool_id", "action", "kind", "value", "restricted"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionExecutorPoolCredentialMint,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "An administrator mints a controller credential for a pool.",
		Payload:   []string{"pool_id", "credential_id"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "The credential itself is shown once to the administrator and never recorded; the row names its public ID.",
	},
	{
		Action:    ActionExecutorPoolCredentialRevoke,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "An administrator revokes one of a pool's controller credentials.",
		Payload:   []string{"pool_id", "credential_id"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionExecutorPoolTokenMint,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "A pool's controller is issued runner tokens: single-use, bound to the pool, valid for ten minutes at most.",
		Payload:   []string{"pool_id", "credential_id", "count", "enrollment_ids", "holding", "expires_at", "runners", "max_runners"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "A refused request — the pool at max_runners, or revoked — is counted in cloop_executor_pool_mint_refusals_total rather than recorded here.",
	},
	{
		Action:    ActionExecutorPoolRunnerEnroll,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "A runner redeems its runner token and joins its pool as an ephemeral executor.",
		Payload:   []string{"pool_id", "enrollment_id", "executor_id", "name", "member"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionExecutorPoolRunnerRetire,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "A runner is retired: its one run settled, it left before it was given a run, or its pool was revoked.",
		Payload:   []string{"pool_id", "executor_id", "reason", "queue_id", "project_path"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionExecutorPoolRunnerRetireRefused,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "A pool's controller asks to retire a runner another pool holds (Task 20499): the controller is told the runner is unknown, and nothing changes.",
		Payload:   []string{"pool_id", "enrollment_id", "runner_pool_id", "reason"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`pool_id` is the pool whose credential asked and the row's entity; `runner_pool_id` the pool that " +
			"holds the runner. A controller credential reaches its own pool's runners and nothing else, so this " +
			"row is a controller asking past its pool — a misconfigured controller watching the wrong pool, or a " +
			"leaked credential.",
	},
	{
		Action:    ActionExecutorPoolRunQueue,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "A project's run is queued for a pool, handed to a runner, or leaves the queue cancelled or failed.",
		Payload:   []string{"pool_id", "queue_id", "action", "project_path", "starter", "executor_id", "reason"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`action` is queued, assigned, dispatched, cancelled or failed.",
	},
	{
		Action:    ActionExecutorPoolControllerStatus,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "A pool's controller reports that something keeps it from starting runners — a runner volume stuck Pending, a full one — or that it no longer does.",
		Payload:   []string{"pool_id", "healthy", "reason", "message"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Recorded when the report changes, not every time the controller repeats it. The runs waiting in the " +
			"pool's queue say the same while the report is under ten minutes old.",
	},
	{
		Action:    ActionExecutorPoolCordon,
		Home:      HomeControlPlane,
		Entity:    "executor_pool",
		Trigger:   "An administrator cordons a pool — its runners are handed no queued run and its controller is minted no runner, while busy runners finish — or uncordons it.",
		Payload:   []string{"pool_id", "name", "cordoned", "reason"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "Recorded only when the pool's state changes: cordoning a cordoned pool records nothing.",
	},

	// ── workspace ──────────────────────────────────────────────────────────
	{
		Action:  ActionWorkspaceProvisionStart,
		Home:    HomeControlPlane,
		Entity:  "project",
		Trigger: "An executor begins materialising a project's source tree, before the harness starts.",
		Payload: []string{
			"phase", "project", "executor_id", "executor_kind", "handle_id", "kind",
			"repo", "ref", "depth", "grant_id", "lease_id",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`depth` is the shallow-fetch depth, or the string `full` when the spec asked for whole history.",
	},
	{
		Action:  ActionWorkspaceProvisionEnd,
		Home:    HomeControlPlane,
		Entity:  "project",
		Trigger: "Workspace provisioning finishes, successfully or not.",
		Payload: []string{
			"phase", "project", "executor_id", "executor_kind", "handle_id", "kind",
			"repo", "ref", "depth", "grant_id", "lease_id", "duration_ms", "error",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "A row with no `error` is the success case; there is no separate failure action.",
	},

	// ── sandbox ────────────────────────────────────────────────────────────
	{
		Action:    ActionSandboxImageDenied,
		Home:      HomeControlPlane,
		Entity:    "project",
		Trigger:   "Image trust policy refuses a container image a project asked to run.",
		Payload:   []string{"image", "rule", "reason", "registry", "repository", "project"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The one sandbox placement decision worth a permanent row: the others record a " +
			"project asking for less than it could have, this one records it asking to " +
			"execute code from somewhere the operator does not trust.",
	},

	// ── sandbox.attach ─────────────────────────────────────────────────────
	// Interactive access to a running task's sandbox. Three rows rather than
	// one because a refusal and a session are different facts, and the close
	// is what bounds how long a human held a shell inside a workload.
	{
		Action:    ActionSandboxAttachOpen,
		Home:      HomeControlPlane,
		Entity:    "sandbox_session",
		Trigger:   "A caller is admitted to a shell inside a running task's sandbox.",
		Payload:   []string{"session_id", "writable", "executor_id", "handle_id", "task_id", "command"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`writable` records whether the second, narrower `sandbox.attach.write` permission was exercised.",
	},
	{
		Action:    ActionSandboxAttachClose,
		Home:      HomeControlPlane,
		Entity:    "sandbox_session",
		Trigger:   "An attached session ends, by the caller leaving or the sandbox going away.",
		Payload:   []string{"session_id", "writable", "executor_id", "handle_id", "task_id", "command", "detail"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSandboxAttachDenied,
		Home:      HomeControlPlane,
		Entity:    "sandbox_session",
		Trigger:   "An attach request is refused, by permission, by scope, or because the target is not running.",
		Payload:   []string{"session_id", "writable", "executor_id", "handle_id", "task_id", "command", "detail"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},

	// ── secret ─────────────────────────────────────────────────────────────
	// Every brokered credential operation. All of these share one payload
	// shape, built in pkg/secretstore's auditor from a pkg/secretbroker Event
	// and redacted twice on the way — once at emission and once here, because
	// this is the last function before a credential-shaped string would become
	// a permanent, hash-chained row.
	{
		Action:    ActionSecretMint,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A credential is sealed and stored as a new secret.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSecretDelete,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A secret is destroyed and every grant depending on it is revoked with it.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSecretGrant,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A grant is written authorising a subject to lease a secret.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "This is the row that answers \"what authority exists\"; the request family answers \"who asked for it\".",
	},
	{
		Action:    ActionSecretRevoke,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "An operator marks a grant unusable.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSecretLease,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A lease is issued — or refused — against the grants matching a request.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`decision` is `allow` or `deny` on every action in this family; a denial is a row, not a missing one.",
	},
	{
		Action:    ActionSecretRenew,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A live lease is renewed before it expires: re-issued to the same holder, extended in place while its run is live, or taken over by the hub process that adopted its run after the one holding it stopped. Also a credential renewed in place: a GitHub App installation token re-minted, or a Kubernetes share's ServiceAccount token replaced — by the hub at half its life, or by its owner from the terminal.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "A Kubernetes share's renewal (Task 20416) is attributed to `hub` when the hub renewed it and to the owner " +
			"when they pushed a token with `cloop remote kube renew`; `reason` names the ServiceAccount and both " +
			"expiries, `expires_at` the new one. A renewal that failed is a `deny` row, written once per distinct cause.",
	},
	{
		Action:    ActionSecretRelease,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A workload finishes with a lease and it is dropped from the server-side record — or a recorded lease nobody holds any more is retired: its run ended while no hub process held it, or it lapsed after its holder stopped.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "An ordinary end of life. Compare the lease.revoke_* family, which is somebody deciding mid-run that a holder may no longer hold it.",
	},
	{
		Action:    ActionSecretAccessCheck,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A repository or cluster access decision is evaluated against a grant's constraints.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSecretRequest,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A developer files a self-service request for access they do not have.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "The gap between this row and its approval is the number that says whether the request path is used or routed around.",
	},
	{
		Action:    ActionSecretRequestApprove,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A reviewer approves a pending request and the grant it asked for is minted.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSecretRequestDeny,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A reviewer refuses a pending request.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSecretRequestWithdraw,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A requester withdraws their own pending request.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSecretRequestExpire,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A pending request lapses with nobody having decided it.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "Its own action rather than a flavour of deny: denied is an answer, expired is the absence of one, and conflating them hides a queue nobody is working.",
	},
	{
		Action:    ActionSecretUnguardedAck,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "An administrator records that a kubeconfig grant whose namespaces or verbs only the Kubernetes access monitor enforces may be delivered on a hub that runs no monitor — or the attempt is refused.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Without it such a grant is refused at every lease (Task 20420). `reason` names what goes unenforced and " +
			"the administrator's own justification; `grant_id` the grant, which carries the acknowledgement until it " +
			"is withdrawn.",
	},
	{
		Action:    ActionSecretUnguardedWithdraw,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "An unguarded acknowledgement on a kubeconfig grant is withdrawn, so the grant is refused again on a hub with no Kubernetes access monitor.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSecretShare,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "The owner of a personal secret holding a Claude credential shares it with one person, who may then grant it to the projects they manage and whose runs it counts for — or the attempt is refused.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`subject` names the person (`person:<identity>`), and `actor` the owner, who alone may share it. " +
			"`reason` says whether the share is new.",
	},
	{
		Action:    ActionSecretUnshare,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A share of a personal secret ends: its owner stops it, the person gives it back, or the person is offboarded.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Every grant the person made of the secret is revoked with it, each with its own `secret.revoke` row " +
			"(cause `unshared`); `reason` counts them. The credential is also taken back from that person's " +
			"running leases, recorded as `lease.revoke_sent` rows.",
	},
	{
		Action:    ActionSecretLeaseSweep,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "The periodic sweeper reaps leases whose TTL has passed.",
		Payload:   []string{"decision", "wiped", "vanished", "skipped", "failed", "expired"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "One row per sweep, not per lease — the counts are the point.",
	},

	// ── lease ──────────────────────────────────────────────────────────────
	// Revocation is not one event. It is sent, and then it either lands or it
	// does not, possibly minutes later when an offline device reconnects.
	// Collapsing these would make the trail claim a credential was withdrawn
	// at a moment when it demonstrably still worked.
	{
		Action:    ActionLeaseRevokeSent,
		Home:      HomeControlPlane,
		Entity:    "lease",
		Trigger:   "A revocation is queued for delivery to the executors holding a lease.",
		Payload:   []string{"decision", "lease_id", "grant_id", "executor_id", "project_id", "action", "secrets", "holders", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionLeaseRevokeAcked,
		Home:      HomeControlPlane,
		Entity:    "lease",
		Trigger:   "An executor confirms it destroyed the material for a revoked lease.",
		Payload:   []string{"decision", "lease_id", "grant_id", "executor_id", "project_id", "action", "state", "env_scrubbed", "files_removed", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionLeaseRevokeFailed,
		Home:      HomeControlPlane,
		Entity:    "lease",
		Trigger:   "A revocation fails to land on an executor that still holds the credential.",
		Payload:   []string{"decision", "lease_id", "grant_id", "executor_id", "project_id", "action", "state", "error", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "The row an incident response cares about: the credential is still out there.",
	},
	{
		Action:  ActionLeaseRefresh,
		Home:    HomeControlPlane,
		Entity:  "lease",
		Trigger: "A GitHub App token re-minted before its hour ran out is delivered to an executor holding the lease's token file, or cannot be.",
		Payload: []string{"decision", "lease_id", "grant_id", "executor_id", "project_id", "files", "handles",
			"eventual", "error", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The re-mint itself is a secret.renew row; this one says whether the workload got the new token. " +
			"A deny means it did not — an agent too old for the refresh frame, a device offline, a Role without " +
			"patch on secrets — and the run's GitHub access ends when the token it holds expires.",
	},

	// ── github_app ─────────────────────────────────────────────────────────
	{
		Action:    ActionGitHubAppTokenDestroy,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A GitHub App installation token is deleted at GitHub.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Deliberately not secret.revoke: a github_app token is destroyed on every " +
			"ordinary lease release, so folding these in would make \"how many grants did " +
			"an operator withdraw\" a number dominated by routine teardown.",
	},

	// ── egress ─────────────────────────────────────────────────────────────
	{
		Action:    ActionEgressGrant,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A subject is authorised to reach the network through the hub's egress proxy.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionEgressRevoke,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "An egress authorisation is marked unusable.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionEgressRedeem,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A proxy session is minted against a matching egress grant.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionEgressConnect,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A sandbox's connection attempt is evaluated against the session's host allowlist.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`host` and `port` name the attempted destination; `decision` says whether it was reached.",
	},
	{
		Action:    ActionEgressRequest,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "An HTTP request passes through the egress proxy.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionEgressClose,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "An egress proxy session closes, carrying the bytes it moved in each direction.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionEgressRenew,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "A hub renews a live proxy session for a run that is still going, after re-reading its grant.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Allowed rows carry the new `expires_at`. A refused renewal is a `deny` row; " +
			"the session it concerned then closes with an `egress.close` row saying why.",
	},
	{
		Action:    ActionEgressRestore,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "The hub process that adopted a run after the one serving it stopped restores the run's proxy session, after re-reading its grant.",
		Payload:   secretPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Allowed rows carry the counters the session resumes from (`bytes_up`, `bytes_down`), " +
			"which keep counting against the grant's quota, and the reason names the process that held it. " +
			"A `deny` row is a session that will not come back: its grant was revoked or expired, or it " +
			"lapsed, while no hub process held it (Task 20383).",
	},

	// ── egress_credential ──────────────────────────────────────────────────
	// Credentials the hub's egress proxy presents on a run's behalf and no
	// workload ever holds (Task 20537). A grant says what a workload may hold;
	// these say where the hub may present something for a project, so they
	// have no lease to audit — their use is the row. Every one carries the
	// secret's name and kind and never a value: `constraints` is the binding's
	// destinations, `reason` the credential's scheme and the names of what it
	// sets, never what it sets them to.
	{
		Action:    ActionEgressCredentialCreate,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "An egress_credential secret is minted — its typed document validated and sealed — or the document is refused.",
		Payload:   egressCredentialPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Instead of `secret.mint` for this kind. `constraints` is the scheme and the names of the headers, " +
			"parameters or cookies it sets; a `deny` row's `reason` says which field is invalid and never quotes it.",
	},
	{
		Action:    ActionEgressCredentialBind,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "An injection binding ties an egress_credential secret to one project and the destinations the egress proxy may present it to — or the binding is refused.",
		Payload:   egressCredentialPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`subject` is the project (`project:<path>`) and `constraints` the destinations. A refusal names why: the " +
			"secret is somebody else's, the caller may not attach credentials to the project, a destination is too " +
			"wide, unreachable from the project's runs, or overlaps another of the project's bindings.",
	},
	{
		Action:    ActionEgressCredentialUnbind,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "An injection binding ends: unbound by a person, or because its secret was deleted, its owner offboarded or its project deleted.",
		Payload:   egressCredentialPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`reason` starts with the cause (`secret_deleted`, `owner_offboarded`, `project_deleted`) when something other than a person ended it.",
	},
	{
		Action:    ActionEgressCredentialUse,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "The egress proxy opens an egress_credential secret to present on a run's behalf to a destination its project's binding names.",
		Payload:   egressCredentialPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`run_id`, `host` and `port` say whose request and where; `constraints` is the destination of the binding that matched.",
	},
	{
		Action:    ActionEgressCredentialRefuse,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "An egress_credential secret is asked for and not handed over: by the proxy, for a binding that is another project's or no longer stands, or whose secret is gone or no longer fits; or by any other path — a lease, a hub credential, a renewal — which may never have it.",
		Payload:   egressCredentialPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Always `deny`. A request that simply has no binding naming its destination writes no row; one of these is " +
			"something that asked for a credential it was not given, and worth reading.",
	},
	{
		Action:    ActionEgressCredentialHostKeys,
		Home:      HomeControlPlane,
		Entity:    "secret",
		Trigger:   "The hub connects to an SSH server to read the host keys it offers, for the pin of an SSH egress_credential a person is about to mint, or is refused the address.",
		Payload:   []string{"decision", "host", "port", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The entity id is `ssh://host:port`; `reason` names the address read from and each key's type and " +
			"SHA-256 fingerprint, or why nothing was read. Nothing is stored: the pin is what the person confirms and mints.",
	},

	// ── gitproxy ───────────────────────────────────────────────────────────
	// The git interception proxy runs outside the sandbox, so these rows are
	// written by something the workload cannot reach. gitproxy.Event has no
	// field that could hold credential material or object content, which is
	// what makes the whole payload safe to export.
	{
		Action:    ActionGitProxySessionMinted,
		Home:      HomeControlPlane,
		Entity:    "gitproxy",
		Trigger:   "A proxy session is created for a task, scoping which repository and refs it may touch.",
		Payload:   gitProxyPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionGitProxySessionClosed,
		Home:      HomeControlPlane,
		Entity:    "gitproxy",
		Trigger:   "A proxy session ends and its credential stops working.",
		Payload:   gitProxyPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Also written for a session that ended while no hub process served it — not restored with " +
			"its run, or retired by the leader's janitor once it lapsed — with the reason in `detail`.",
	},
	{
		Action:    ActionGitProxySessionRestored,
		Home:      HomeControlPlane,
		Entity:    "gitproxy",
		Trigger:   "The hub process that adopted a run restores the run's proxy session under its original id and token, with an upstream credential re-derived from the run's lease.",
		Payload:   gitProxyPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`detail` names the hub process that held the session until then. A session that could not " +
			"be restored gets a `gitproxy.session_closed` row instead (Task 20383).",
	},
	{
		Action:    ActionGitProxySessionRenewed,
		Home:      HomeControlPlane,
		Entity:    "gitproxy",
		Trigger:   "A workspace's pinned proxy session nears its end while its run is still alive, and the hub renews it for another session_minutes.",
		Payload:   gitProxyPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`detail` gives the new deadline. Renewed only while the workspace lease it stands on is kept alive " +
			"and the run's executor still holds the workload; the session is closed once the run is done with it " +
			"(Task 20422).",
	},
	{
		Action:    ActionGitProxyPushAllowed,
		Home:      HomeControlPlane,
		Entity:    "gitproxy",
		Trigger:   "A push is checked against the session's branch allowlist, scanned for the credentials its run was given (unless executors.git_proxy.push_scan is off), and forwarded.",
		Payload:   gitProxyPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionGitProxyPushDenied,
		Home:      HomeControlPlane,
		Entity:    "gitproxy",
		Trigger:   "A push is refused because it names a ref the session may not write — or because its pack could not be scanned for the run's credentials: past a push_scan limit, or unreadable.",
		Payload:   gitProxyScanPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The row that matters in this family: it is the only place a sandbox's " +
			"attempt to write outside its lane is recorded. `refs` names what it tried to push. A push the " +
			"scan could not finish carries `scan` (`limit` or `unreadable`) and `run_id`, and `detail` names " +
			"the limit and its setting (Task 20436).",
	},
	{
		Action:    ActionGitProxyPushSecretRefused,
		Home:      HomeControlPlane,
		Entity:    "gitproxy",
		Trigger:   "A push the branch policy allowed is refused because it carries a credential the session's run was given: an env value, a kubeconfig token or client key, registry auth, an egress proxy credential, a GitHub token — as delivered, base64-encoded or percent-encoded — found in a commit, tree, blob, tag, delta insert, ref name or push option.",
		Payload:   gitProxyScanPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`findings` name each object, its path and commit where the pack says, and the grant and secret " +
			"the value came from; nothing records the value. The forge got no complete pack and no ref moved. " +
			"A push refused because it could not be scanned — past a `push_scan_*` limit, or a pack the proxy " +
			"cannot read — is a `gitproxy.push_denied` row with `scan` set (Task 20436).",
	},
	{
		Action:    ActionGitProxyFetch,
		Home:      HomeControlPlane,
		Entity:    "gitproxy",
		Trigger:   "A read passes through the proxy.",
		Payload:   gitProxyPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionGitProxyRejected,
		Home:      HomeControlPlane,
		Entity:    "gitproxy",
		Trigger:   "A request is refused before any policy could be evaluated — no session, bad credential, unknown repository.",
		Payload:   gitProxyPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},

	// ── kubeguard ──────────────────────────────────────────────────────────
	{
		Action:    ActionKubeGuardSessionMinted,
		Home:      HomeControlPlane,
		Entity:    "kubeguard",
		Trigger:   "A Kubernetes proxy session is created for a task against one cluster and context.",
		Payload:   kubeGuardPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionKubeGuardSessionClosed,
		Home:      HomeControlPlane,
		Entity:    "kubeguard",
		Trigger:   "A Kubernetes proxy session ends.",
		Payload:   kubeGuardPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "Also written for a session that ended while no hub process served it, with the reason in `detail`.",
	},
	{
		Action:    ActionKubeGuardSessionRestored,
		Home:      HomeControlPlane,
		Entity:    "kubeguard",
		Trigger:   "The hub process that adopted a run restores the run's Kubernetes proxy session under its original id and token, with the cluster credential re-derived from the run's lease and its policy narrowed to what the grant and the hub allow now.",
		Payload:   kubeGuardPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`detail` names the hub process that held the session until then (Task 20383).",
	},
	{
		Action:    ActionKubeGuardRequestDenied,
		Home:      HomeControlPlane,
		Entity:    "kubeguard",
		Trigger:   "A Kubernetes request is refused by the session's verb and resource policy, or because it would hand the workload a credential of its own.",
		Payload:   kubeGuardPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "This is what enforces a read-only grant on a cluster from outside the sandbox: `verb`, `resource` and `namespace` say exactly what was attempted. `reason` classifies it; `service_account_token_secret`, `workload_service_account`, `host_access`, `rbac_binding`, `rbac_role`, `certificate_signing_request` and `unreadable_body` are a write grant's attempts to obtain a credential that would bypass the monitor (Task 20420).",
	},
	{
		Action:    ActionKubeGuardRequestAllowed,
		Home:      HomeControlPlane,
		Entity:    "kubeguard",
		Trigger:   "A Kubernetes request is admitted by policy.",
		Payload:   kubeGuardPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "Sampled rather than exhaustive — a watch against a busy cluster would otherwise be the whole table.",
	},
	{
		Action:    ActionKubeGuardRejected,
		Home:      HomeControlPlane,
		Entity:    "kubeguard",
		Trigger:   "A request is refused before its session could be identified.",
		Payload:   kubeGuardPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},

	// ── ci ─────────────────────────────────────────────────────────────────
	// The GitHub Actions relay: a pipeline authenticates to the hub with an
	// OIDC token and reaches Claude through it, so the pipeline never holds
	// the hub's credential. These rows are how an operator sees what the
	// pipelines did with that.
	{
		Action:    ActionCIRejected,
		Home:      HomeControlPlane,
		Entity:    "ci_session",
		Trigger:   "A relay request is refused before a session could be established.",
		Payload:   ciPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionCISessionMinted,
		Home:      HomeControlPlane,
		Entity:    "ci_session",
		Trigger:   "A pipeline's OIDC token matches an allowlist rule and a relay session is issued.",
		Payload:   ciPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionCISessionClosed,
		Home:      HomeControlPlane,
		Entity:    "ci_session",
		Trigger:   "A relay session ends, by expiry or by revocation.",
		Payload:   ciPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionCISessionRevoked,
		Home:      HomeControlPlane,
		Entity:    "ci_rule",
		Trigger:   "An operator revokes a live relay session from the CI panel.",
		Payload:   ciRulePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Also written for a suspended session — one no hub process serves — whose record the " +
			"revocation ends, so its job's next call is refused rather than restored (Task 20390).",
	},
	{
		Action:    ActionCISessionSuspended,
		Home:      HomeControlPlane,
		Entity:    "ci_session",
		Trigger:   "A hub process stops serving a recorded relay session without ending it here: it is stopping gracefully, and the session's spend is written and its record stays open; or the record was closed or taken over by another hub process, whose row says why.",
		Payload:   ciPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "After a graceful stop the session is restored by the hub process that receives its job's next call " +
			"(Task 20390); a session with no record is closed instead, with a `ci.session.closed` row. One whose " +
			"record another process closed or took over is ended, or served, there.",
	},
	{
		Action:    ActionCISessionRestored,
		Home:      HomeControlPlane,
		Entity:    "ci_session",
		Trigger:   "A hub process receives a call presenting the token of a recorded relay session whose holder stopped, takes the record over, holds the session to its rule as the rule stands now, and serves it under its original id and token.",
		Payload:   ciPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`detail` names the hub process that held it until then and anything its rule narrowed. A " +
			"session whose rule was deleted, disabled or no longer admits the pipeline gets a " +
			"`ci.session.closed` row instead, and its call a 401 (Task 20390).",
	},
	{
		Action:    ActionCIExchangeAccepted,
		Home:      HomeControlPlane,
		Entity:    "ci_session",
		Trigger:   "A pipeline's OIDC token is verified and exchanged for relay credentials.",
		Payload:   ciPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionCIExchangeRejected,
		Home:      HomeControlPlane,
		Entity:    "ci_session",
		Trigger:   "A token exchange fails: bad signature, wrong issuer, or no rule admits the claims.",
		Payload:   ciPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "The row to alert on. A pipeline that should be admitted and is not looks identical here to one that should never have asked.",
	},
	{
		Action:    ActionCIRelayAllowed,
		Home:      HomeControlPlane,
		Entity:    "ci_session",
		Trigger:   "A relayed API call is forwarded upstream on a live session.",
		Payload:   ciPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionCIRelayDenied,
		Home:      HomeControlPlane,
		Entity:    "ci_session",
		Trigger:   "A relayed API call is refused — expired session, unsupported path, or a quota.",
		Payload:   ciPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionCIRuleCreated,
		Home:      HomeControlPlane,
		Entity:    "ci_rule",
		Trigger:   "An allowlist rule is added, widening which pipelines may authenticate.",
		Payload:   ciRulePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`match` is the CEL expression the rule admits on. Rules are the CI surface's whole access-control policy, so these three rows are its change log.",
	},
	{
		Action:    ActionCIRuleUpdated,
		Home:      HomeControlPlane,
		Entity:    "ci_rule",
		Trigger:   "An allowlist rule is edited; live sessions it no longer admits are revoked in the same operation.",
		Payload:   ciRulePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionCIRuleDeleted,
		Home:      HomeControlPlane,
		Entity:    "ci_rule",
		Trigger:   "An allowlist rule is removed.",
		Payload:   ciRulePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionCIConfigUpdated,
		Home:      HomeControlPlane,
		Entity:    "ci_rule",
		Trigger:   "The CI relay's own settings change — whether it is enabled, its issuer, its session ceiling.",
		Payload:   ciRulePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionCIRunRequested,
		Home:      HomeControlPlane,
		Entity:    "ci_run",
		Trigger:   "A pipeline admitted by a rule with sandboxes hands the rule's project a task, to run in a sandbox that names the rule.",
		Payload:   ciRunPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`task_id` is the task added to `project`; the row names the session, so the pipeline that asked can be followed back to its token exchange.",
	},
	{
		Action:    ActionCIRunDecided,
		Home:      HomeControlPlane,
		Entity:    "ci_run",
		Trigger:   "The hub decides a pipeline's run: started on an executor, joined to a run already going, handed to the hub member holding the project's device, held behind a review gate, or refused.",
		Payload:   ciRunPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "A run acts for the pipeline and no person; `executor_id` is where it went or would have gone, `reason` why it did not.",
	},

	// ── model_relay ────────────────────────────────────────────────────────
	// The hub's model relay for sandboxed runs (Task 20435): a run's Claude
	// credential stays on the hub, and the sandbox presents a session that
	// stands on the run's lease. A relayed call that is allowed is counted in
	// the session and the relay's metrics, not written here one row per call:
	// a run makes hundreds, and what a reviewer needs is the decisions.
	{
		Action:    ActionModelRelaySessionMinted,
		Home:      HomeControlPlane,
		Entity:    "model_relay_session",
		Trigger:   "A run on an isolating executor is dispatched with a model relay session in place of its Claude credential.",
		Payload:   modelRelayPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionModelRelaySessionClosed,
		Home:      HomeControlPlane,
		Entity:    "model_relay_session",
		Trigger:   "A run's relay session ends: its run ended or did not start, its lease was released, revoked or lapsed, its grant was revoked, or it expired.",
		Payload:   modelRelayPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`input_tokens` and `output_tokens` are what the session spent in all, as the API counted it; " +
			"`input_tokens` includes cache reads and writes.",
	},
	{
		Action:    ActionModelRelaySessionSuspended,
		Home:      HomeControlPlane,
		Entity:    "model_relay_session",
		Trigger:   "A hub process stops serving a recorded relay session without ending it: it is stopping gracefully, or another process took the session's record over with the run's lease.",
		Payload:   modelRelayPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionModelRelaySessionRestored,
		Home:      HomeControlPlane,
		Entity:    "model_relay_session",
		Trigger:   "The hub process adopting a run takes its relay session over with the run's lease, re-deriving the credential from the grant and holding the session to today's model allowlist.",
		Payload:   modelRelayPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionModelRelayDenied,
		Home:      HomeControlPlane,
		Entity:    "model_relay_session",
		Trigger:   "A relayed model call is refused before it reaches the API: its model is not allowed, the identity paying for the run has spent a daily budget, or the request is not one a run may make.",
		Payload:   modelRelayPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`reason` is the relay's refusal code: `budget_exhausted`, `model_not_allowed`, `path_not_allowed`, `method_not_allowed`, `body_too_large` or `body_malformed`.",
	},
	{
		Action:    ActionModelRelayRejected,
		Home:      HomeControlPlane,
		Entity:    "model_relay_session",
		Trigger:   "A model call presents the token of a relay session that has ended, and is refused with the reason it ended.",
		Payload:   modelRelayPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "A call with no usable token at all is counted in `cloop_model_relay_requests_total` and not written here.",
	},
	{
		Action:    ActionModelRelayUsageGap,
		Home:      HomeControlPlane,
		Entity:    "project",
		Trigger:   "A relayed run ends and the usage it reported to its project's ledger differs from what the relay counted from the API's own responses.",
		Payload:   []string{"project", "run_id", "session_ids", "payer", "relay_tokens", "relay_usd", "reported_tokens", "reported_usd", "gap_tokens", "gap_usd"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "The relay's count is what the payer was charged; the run's ledger gains a row bringing its total to it. " +
			"A claudecode run reports no tokens at all, so its whole relayed spend shows as the gap.",
	},
	{
		Action:    ActionModelRelayNotRelayed,
		Home:      HomeControlPlane,
		Entity:    "project",
		Trigger:   "The model relay is on, and a run on an isolating executor is dispatched with its Claude credential delivered to the sandbox as before.",
		Payload:   []string{"project", "run_id", "executor_id", "credential_kind", "reason"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`reason` says why: the credential's kind has not been proven through the relay against the real API, " +
			"or the device's agent predates handing the hub's CA to the harness.",
	},
	{
		Action:    ActionModelRelayModelsSet,
		Home:      HomeControlPlane,
		Entity:    "project",
		Trigger:   "A project's maintainer narrows, or clears, the models its relayed runs may use.",
		Payload:   []string{"project", "models"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "An empty `models` clears the project's list, and the hub's allowlist applies to its runs again.",
	},

	// ── authz ──────────────────────────────────────────────────────────────
	{
		Action:    ActionAuthzGranted,
		Home:      HomeEither,
		Entity:    "permission",
		Trigger:   "A privileged permission is exercised successfully.",
		Payload:   authzPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Not every allow: ordinary reads would drown the table, so only privileged " +
			"permissions are recorded on this side. Home varies with scope — a check " +
			"against a project lands in that project's chain, a fleet-wide one in the " +
			"hub's — so answering \"what was this subject allowed to do\" needs both.",
	},
	{
		Action:    ActionAuthzDenied,
		Home:      HomeEither,
		Entity:    "permission",
		Trigger:   "Any permission check refuses a caller.",
		Payload:   authzPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Every denial, unlike the grant side. `scope` says whether the check was " +
			"fleet-wide or against one project; `binding` names the runtime rule when one " +
			"decided it. Neither action in this family is emitted when RBAC is not in " +
			"force for the caller — with no identity provider configured every request is " +
			"granted everything and there is no decision to record, so an absence of rows " +
			"here means \"nobody was refused\" only on a hub that has SSO or API tokens. " +
			"Project-scoped decisions land in that project's trail rather than the control " +
			"plane's.",
	},

	// ── api_token ──────────────────────────────────────────────────────────
	{
		Action:    ActionAPITokenCreated,
		Home:      HomeControlPlane,
		Entity:    "api_token",
		Trigger:   "A scoped API token or a display-glasses link is minted, from the UI or the CLI.",
		Payload:   []string{"name", "roles", "project_scope", "expires_at", "kind", "owner", "minted_under"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`kind` distinguishes a service-account token from a glasses link, which is a token with one " +
			"narrow role and a URL as its only delivery mechanism. `minted_under` is `policy` when the hub's " +
			"role policy was in force, `no_policy` when it was not, `operator` from the CLI (Task 20422).",
	},
	{
		Action:    ActionAPITokenRevoked,
		Home:      HomeControlPlane,
		Entity:    "api_token",
		Trigger:   "A token or glasses link is revoked, or rotated — a rotation revokes the old one.",
		Payload:   []string{"name", "roles", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionAPITokenAuthFailed,
		Home:      HomeControlPlane,
		Entity:    "api_token",
		Trigger:   "A request presents a token that does not authenticate: unknown, revoked, or expired.",
		Payload:   []string{"reason", "ip", "method", "path"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Filed against the token's *public* id (`cloop_pat_<id>`), never the secret " +
			"half, and against `(unparseable)` when the credential is not even shaped like " +
			"a token — so a garbage value is not echoed back into the trail. Rate of this " +
			"action by `ip` is the credential-stuffing signal. `awaiting_approval` is a token " +
			"minted with no role policy in force, refused on a hub that enforces one until an " +
			"administrator approves it.",
	},
	{
		Action:    ActionAPITokenCreateDenied,
		Home:      HomeControlPlane,
		Entity:    "api_token",
		Trigger:   "A token mint is refused because it would grant more than the caller holds.",
		Payload:   []string{"reason", "roles", "project_scope"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "The anti-escalation check. A maintainer trying to mint an admin token lands here.",
	},
	{
		Action:    ActionAPITokenApproved,
		Home:      HomeControlPlane,
		Entity:    "api_token",
		Trigger:   "An administrator approves a token minted with no role policy in force, which a hub enforcing one refuses until then (Task 20422).",
		Payload:   []string{"name", "roles", "project_scope", "minted_under", "created_by", "created_at", "via"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "From the dashboard the approver must hold every role the token carries, under the policy now in " +
			"force; `via: cli` is an operator at the control plane.",
	},
	{
		Action:    ActionAPITokenApproveDenied,
		Home:      HomeControlPlane,
		Entity:    "api_token",
		Trigger:   "An approval is refused: no role policy is in force, or the approver does not hold the token's roles.",
		Payload:   []string{"reason", "roles", "project_scope"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},

	// ── static_token ───────────────────────────────────────────────────────
	// The deprecated --token / CLOOP_UI_TOKEN: an administrator credential
	// outside RBAC with no expiry. Retiring it is the one lifecycle event it
	// has, and the only way to end it short of redeploying every member.
	{
		Action:    ActionStaticTokenRetired,
		Home:      HomeControlPlane,
		Entity:    "static_token",
		Trigger:   "The static admin token is retired, from the Settings card or `cloop hub token static retire`.",
		Payload:   []string{"fingerprint", "reason", "via", "forced", "self", "os_user"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Filed against the token's fingerprint — a SHA-256 of the value, never the value. " +
			"`self` is true when the static token retired itself; `forced` when the retirement " +
			"overrode the refusal to leave a hub without single sign-on or an admin API token " +
			"with no way in. Recorded in the same commit as the retirement, so a retirement " +
			"with no row cannot happen.",
	},

	// ── session ────────────────────────────────────────────────────────────
	// The OIDC session lifecycle. The claims_* trio exists because a session's
	// authority has to be re-asserted against the IdP rather than trusted for
	// its whole lifetime: a demotion at the IdP must not survive in a live
	// session.
	{
		Action:    ActionSessionCreated,
		Home:      HomeControlPlane,
		Entity:    "session",
		Trigger:   "A sign-in completes and a durable session is written.",
		Payload:   sessionPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSessionExpired,
		Home:      HomeControlPlane,
		Entity:    "session",
		Trigger:   "The session janitor removes a session past its absolute or idle deadline.",
		Payload:   sessionPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSessionRevoked,
		Home:      HomeControlPlane,
		Entity:    "session",
		Trigger:   "A user logs out, or an operator terminates a session from the UI or the CLI.",
		Payload:   sessionPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSessionIdPRevoked,
		Home:      HomeControlPlane,
		Entity:    "session",
		Trigger:   "The identity provider reports the authorisation behind a session is gone.",
		Payload:   sessionPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSessionRoleNarrowed,
		Home:      HomeControlPlane,
		Entity:    "session",
		Trigger:   "A re-assertion finds the session's claims now map to a lower role than it held.",
		Payload:   sessionPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`prior_role` and `role` bracket the demotion; `dropped_claims` names what the IdP stopped asserting. " +
			"`via` is `browser_renewal` when the narrowed claims arrived through a silent renewal from the " +
			"user's browser, and absent when the hub's own refresh found them.",
	},
	{
		Action:    ActionSessionClaimsUnverified,
		Home:      HomeControlPlane,
		Entity:    "session",
		Trigger:   "The hub cannot reach the IdP to re-assert a session's claims.",
		Payload:   sessionPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSessionClaimsRejected,
		Home:      HomeControlPlane,
		Entity:    "session",
		Trigger:   "The IdP answers the re-assertion by refusing the claims outright.",
		Payload:   sessionPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSessionClaimsStale,
		Home:      HomeControlPlane,
		Entity:    "session",
		Trigger:   "A privileged operation is blocked because the session's claims are older than the freshness bound allows.",
		Payload:   sessionPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "A block, not a revocation: the session stays, and ordinary reads keep working.",
	},
	{
		Action:    ActionSessionRenewalMismatch,
		Home:      HomeControlPlane,
		Entity:    "session",
		Trigger:   "A silent renewal from the user's browser is answered by the identity provider for a different subject than the session belongs to.",
		Payload:   sessionPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The session is left exactly as it was: nothing of the other identity is applied or recorded. " +
			"The benign reading is a user who switched accounts at the provider in another tab; the other is a " +
			"browser signed into somebody else's account at the provider in the hope that the renewal adopts it. " +
			"`ip` and `user_agent` are the browser that performed the renewal.",
	},
	{
		Action:    ActionSessionReauth,
		Home:      HomeControlPlane,
		Entity:    "session",
		Trigger:   "A privileged request reaches the hub on a session whose last interactive sign-in is older than `ui.oidc.sudo_max_age_minutes` (sudo mode), or the confirm-it's-you sign-in that answers one completes.",
		Payload:   reauthPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`outcome` is `stale-refused` for the refused request — `method` and `path` name it, `authenticated_at` is " +
			"the session's last interactive sign-in (absent: none on record) and `max_age_seconds` the window it missed; " +
			"at most thirty such rows a minute are written, the next one carrying `suppressed`, while " +
			"`cloop_session_reauth_total` counts every one. `granted` is a sign-in the hub started with " +
			"`prompt=login&max_age=0` that the provider answered for the same person: `session_id` is the fresh " +
			"session it created and `replaces` the one that asked. `refused` is one that did not count — `reason` " +
			"`subject_mismatch` (another account signed in), `not_reauthenticated` (the provider's `auth_time` is older " +
			"than the request, so it did not ask), or `idp_error: <code>`; nothing is created then. API tokens and the " +
			"static token are not sessions and never produce this row.",
	},

	// ── device ─────────────────────────────────────────────────────────────
	// A terminal signing in to a hub with single sign-on (Task 20412). The
	// session it becomes is an ordinary session row of kind "cli", so its
	// creation, expiry and revocation are the session.* events above; these
	// three are the grant itself — who asked, from where, and who said yes.
	{
		Action:    ActionDeviceCodeIssued,
		Home:      HomeControlPlane,
		Entity:    "device_authorization",
		Trigger:   "A terminal asks the hub for a sign-in code (`cloop login`): POST /api/device/code.",
		Payload:   devicePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Unauthenticated by design — the terminal has no credential yet — and rate-limited per address. " +
			"`device_id` is a prefix of the device code's digest, never the code; `client_hostname` is what the " +
			"terminal reported and proves nothing.",
	},
	{
		Action:    ActionDeviceApproved,
		Home:      HomeControlPlane,
		Entity:    "device_authorization",
		Trigger:   "A signed-in browser approves a terminal's code at /device and completes the identity provider round trip that writes the CLI session.",
		Payload:   devicePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`session_id` is the CLI session's id, whose own `session.created` row (kind `cli`, `via` " +
			"`device_grant`) follows; `ip` and `user_agent` are the approving browser's, the `client_*` keys the " +
			"terminal's. `reauth` is true when the browser session was older than " +
			"`ui.oidc.device_approval_max_age_minutes` and the provider was asked for a fresh sign-in.",
	},
	{
		Action:    ActionDeviceDenied,
		Home:      HomeControlPlane,
		Entity:    "device_authorization",
		Trigger:   "A terminal's code is denied at /device, or the hub refuses the approval on the approver's behalf.",
		Payload:   devicePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`reason` is `denied_at_approval_page` for a person pressing Deny; `identity_refused` when a runtime " +
			"deny binding (an offboarding) matched the approving identity; `session_error` when the session " +
			"could not be written. The actor is `hub` for the last two.",
	},

	// ── request ────────────────────────────────────────────────────────────
	{
		Action:    ActionRequestOriginRefused,
		Home:      HomeControlPlane,
		Entity:    "request",
		Trigger:   "The hub refuses a state-changing request or a WebSocket handshake because a page on another origin made it, or because its body is form data or text/plain.",
		Payload:   requestRefusalPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "The browser that sent it belongs to whoever was using it: the row records the page that asked " +
			"(`origin`, `sec_fetch_site`), not an identity, and `session` says only whether that browser carried " +
			"a sign-in cookie. `reason` is a `cloop_cross_origin_refusals_total` label. Rows are written at most " +
			"30 a minute; `suppressed` counts the refusals since the previous row that were not.",
	},
	{
		Action:    ActionRequestHostRefused,
		Home:      HomeControlPlane,
		Entity:    "request",
		Trigger:   "A hub without sign-in refuses a request addressed to a host name it does not answer to — the shape DNS rebinding takes.",
		Payload:   requestRefusalPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Only a hub with neither SSO nor a static token checks the Host: rebinding cannot carry a credential " +
			"to a hub that has one. A burst after a new DNS name was pointed at the hub is that name missing from " +
			"`ui.allowed_hosts`. Rate-limited like `request.origin_refused`.",
	},

	// ── role_binding ───────────────────────────────────────────────────────
	{
		Action:    ActionRoleBindingGranted,
		Home:      HomeControlPlane,
		Entity:    "role_binding",
		Trigger:   "A runtime binding is written mapping a claim to a role, without an IdP or config change.",
		Payload:   roleBindingPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionRoleBindingDenied,
		Home:      HomeControlPlane,
		Entity:    "role_binding",
		Trigger:   "A runtime deny binding is written, demoting an identity ahead of the IdP catching up.",
		Payload:   roleBindingPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "The incident-response verb: it takes authority away now, from a CLI, without a browser.",
	},
	{
		Action:    ActionRoleBindingDeleted,
		Home:      HomeControlPlane,
		Entity:    "role_binding",
		Trigger:   "A runtime binding is removed and the identity falls back to its configured role.",
		Payload:   roleBindingPayload,
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},

	// ── quota ──────────────────────────────────────────────────────────────
	{
		Action:    ActionQuotaDenied,
		Home:      HomeControlPlane,
		Entity:    "quota",
		Trigger:   "Admission control refuses an operation because the caller is at a resource ceiling.",
		Payload:   []string{"limit", "used", "requested", "source", "transient", "method", "path"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "The identity is the row's actor and the resource is its entity id, so neither repeats in the payload.",
	},
	{
		Action:    ActionQuotaOverrideSet,
		Home:      HomeControlPlane,
		Entity:    "quota",
		Trigger:   "A per-identity quota override is written, from the UI or the CLI.",
		Payload:   []string{"target", "identity", "limits", "unset", "reason", "via", "os_user"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Two emitters with different shapes: the UI writes `target` plus one key " +
			"per resource, the CLI writes `identity` with the limits nested under `limits`.",
	},
	{
		Action:    ActionQuotaOverrideCleared,
		Home:      HomeControlPlane,
		Entity:    "quota",
		Trigger:   "A per-identity override is removed and the identity returns to the default ceiling.",
		Payload:   []string{"target", "identity", "cleared_limits", "reason", "via", "os_user"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionResourceCeilingSet,
		Home:      HomeControlPlane,
		Entity:    "project_resource_limit",
		Trigger:   "A per-project resource ceiling is written with `cloop hub limits set`.",
		Payload:   []string{"target", "project", "cpu_millis", "memory_mb", "disk_mb", "pids", "reason", "via", "os_user"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The values are the merged ceiling that was stored, not the flags that were " +
			"passed: `set` merges onto the existing row, so the flags alone would not say " +
			"what the project ended up capped at.",
	},
	{
		Action:    ActionResourceCeilingCleared,
		Home:      HomeControlPlane,
		Entity:    "project_resource_limit",
		Trigger:   "A per-project ceiling is removed and the project returns to the fleet ceiling alone.",
		Payload:   []string{"target", "project", "reason", "via", "os_user"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionQuotaSpendRefused,
		Home:      HomeControlPlane,
		Entity:    "project",
		Trigger:   "A run is stopped between tasks because the identity paying for it is over its spend limit, or because it runs on the hub's host under the host sandbox and the host-wide daily budget it cannot read itself is spent (source host_budget).",
		Payload:   []string{"identity", "resource", "limit", "used", "source", "project", "run_id", "reason", "outcome"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "Enforced between tasks, not mid-task: a task already running is allowed to finish. A host_budget stop names the run and the budget's own message, and no identity: the host-wide budget is nobody's. A run is stopped only once the budgets shared with its identity have no room left either (`quota.budget_share_used`).",
	},
	{
		Action:    ActionQuotaBudgetShare,
		Home:      HomeControlPlane,
		Entity:    "budget_share",
		Trigger:   "A person shares their daily budget with another person on the Budget tab, or changes the daily caps of a share they made.",
		Payload:   []string{"owner", "sharee", "daily_usd_cap", "daily_token_cap", "previous_usd_cap", "previous_token_cap", "created"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`entity_id` is `<owner>→<sharee>`. A cap of 0 is no cap of the share's own: the owner's daily budget still bounds it. Sharing moves who pays for the person's runs once their own budget is spent; it gives them no credential.",
	},
	{
		Action:    ActionQuotaBudgetUnshare,
		Home:      HomeControlPlane,
		Entity:    "budget_share",
		Trigger:   "A budget share ends: its owner stops it, or the person it names gives it back.",
		Payload:   []string{"owner", "sharee", "daily_usd_cap", "daily_token_cap", "cause"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "`cause` is `stopped` (the owner) or `given_back` (the person). An offboarding removes shares under `user.offboard_budget_share` instead.",
	},
	{
		Action:    ActionQuotaBudgetShareUsed,
		Home:      HomeControlPlane,
		Entity:    "project",
		Trigger:   "A run's spend starts going to a budget a colleague shared with the person the run is for, because that person's own daily budget is spent.",
		Payload:   []string{"project", "identity", "owner", "tokens", "usd", "resource"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "Once per run and share: the run's later spend on the same share is counted, not recorded again. `resource` names the person's own budget that was spent.",
	},

	// ── sealing_key ────────────────────────────────────────────────────────
	{
		Action:    ActionSealingKeyRotated,
		Home:      HomeControlPlane,
		Entity:    "sealing_key",
		Trigger:   "The secret store's sealing key is rotated and stored payloads are re-wrapped under the new one.",
		Payload:   []string{"from_primary", "to_key", "rewrapped", "skipped", "failed", "complete", "via"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "Envelope encryption means rotation re-wraps data keys rather than re-encrypting payloads, so this row is cheap even on a large store.",
	},
	{
		Action:    ActionSealingKeyRetired,
		Home:      HomeControlPlane,
		Entity:    "sealing_key",
		Trigger:   "A superseded sealing key is retired once nothing is wrapped under it.",
		Payload:   []string{"key_id", "via"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action: ActionSealingKeyRootChanged,
		Home:   HomeControlPlane,
		Entity: "sealing_key",
		Trigger: "`cloop hub key rotate --retire-previous` finishes a change of root — of CLOOP_SECRET_KEY, onto " +
			"a KMS or off one: every hub member held the new root (and, for a passphrase root, an escrow of it " +
			"was on record), every sealed row was rewrapped onto a key of it, and every key of the previous root " +
			"was retired. Written when the run ends, finished or not.",
		Payload: []string{"root", "previous_root", "minted", "to_key", "rewrapped", "skipped", "failed",
			"retired", "remaining", "members", "escrow_id", "complete", "via"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Roots are named by fingerprint, the name every checkpoint and escrow carries, never by value, " +
			"and a KMS root by its name (Task 20433), so moving onto a KMS or off one is recorded here too. " +
			"The rotation and each retirement are recorded as sealing_key.rotated and sealing_key.retired as well.",
	},
	{
		Action: ActionSealingKeyKMSRewrapped,
		Home:   HomeControlPlane,
		Entity: "sealing_key",
		Trigger: "A key-encryption key held by a KMS is wrapped again under the key the KMS now encrypts " +
			"under — by the hub's cluster leader when the KMS reports a rotation of its key, or by " +
			"`cloop hub key rewrap`. Nothing sealed under the key changes.",
		Payload:   []string{"key_id", "kms", "from_kms_key", "to_kms_key", "via"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Carries KMS key ids, never a ciphertext. Once no live key names the KMS's old key version " +
			"in `cloop hub key list`, that version holds nothing of the hub's and can be disabled in the KMS.",
	},
	{
		Action: ActionSealingKeyEscrowed,
		Home:   HomeControlPlane,
		Entity: "sealing_key",
		Trigger: "`cloop hub key escrow export` wraps CLOOP_SECRET_KEY under an operator's passphrase, or " +
			"`cloop hub key escrow verify --record` records a verified escrow again after a restore.",
		Payload:   []string{"escrow_id", "key_fingerprint", "kdf", "created_at", "recorded", "via"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Carries the key's fingerprint, never the key or the passphrase. `cloop hub doctor` compares " +
			"the escrow on record against the key in use and fails when they differ.",
	},

	// ── hub_ca ─────────────────────────────────────────────────────────────
	// The certificate authority the hub issues its credential monitors'
	// certificates from under tls: auto (Task 20409). Certificates only: the
	// private keys are sealed in hub_tls and appear in no payload.
	{
		Action:    ActionHubCAMinted,
		Home:      HomeControlPlane,
		Entity:    "hub_ca",
		Trigger:   "A hub process mints the control plane's certificate authority, the first time any starts a credential monitor under `tls: auto`.",
		Payload:   []string{"serial", "not_after", "fingerprint"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Every sandbox is told to trust this CA for the monitors' URLs, so a second `hub_ca.minted` row " +
			"for one control plane — its `hub_tls` table lost or restored without it — means sandboxes " +
			"holding the previous CA will refuse the next certificate the monitors serve.",
	},
	{
		Action:    ActionHubCALeafIssued,
		Home:      HomeControlPlane,
		Entity:    "hub_ca",
		Trigger:   "A hub process issues a credential monitor's serving certificate from the hub CA: at its first start, when the cluster leader renews one, when a member needs a name the stored one lacks, or when a rotation activated another CA.",
		Payload:   []string{"monitor", "serial", "names", "not_after", "replaced", "issuer", "reason"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`reason` is first, renewal, names, activation or unreadable; `issuer` is the serial of the CA that " +
			"signed it.",
	},
	{
		Action:    ActionHubCARotationStaged,
		Home:      HomeControlPlane,
		Entity:    "hub_ca",
		Trigger:   "`cloop hub ca rotate --stage` (or Settings → Hub health) mints a CA to replace the hub's, sealed under the KEK registry like the first (Task 20438).",
		Payload:   []string{"rotation", "from", "to", "fingerprint", "not_after", "names", "emergency", "via"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "From this row on every dispatch trusts both CAs; leaves still come from `from`. `names` are the new " +
			"CA's X.509 name constraints, empty when it was minted without them.",
	},
	{
		Action:    ActionHubCARotationActivated,
		Home:      HomeControlPlane,
		Entity:    "hub_ca",
		Trigger:   "`cloop hub ca rotate --activate` makes the staged CA the one leaves are issued from; the cluster leader then reissues every leaf.",
		Payload:   []string{"rotation", "from", "to", "forced", "emergency", "via"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`forced` names the runs dispatched before the stage that an operator activated past with --force: " +
			"they stop verifying the credential monitors.",
	},
	{
		Action:    ActionHubCAPreviousRetired,
		Home:      HomeControlPlane,
		Entity:    "hub_ca",
		Trigger:   "`cloop hub ca rotate --retire-previous` deletes the replaced CA with secure_delete on, so its sealed key is gone from the database file, and drops it from every bundle.",
		Payload:   []string{"rotation", "retired", "active", "cut_runs", "emergency", "via"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "A backup taken before this row still holds the retired CA's sealed key.",
	},
	{
		Action:    ActionHubCARotationAbandoned,
		Home:      HomeControlPlane,
		Entity:    "hub_ca",
		Trigger:   "`cloop hub ca rotate --abort` destroys a staged CA that was never activated, or an emergency rotation abandons one.",
		Payload:   []string{"rotation", "abandoned", "active", "detail", "emergency", "via"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionHubCAEmergencyRotated,
		Home:      HomeControlPlane,
		Entity:    "hub_ca",
		Trigger:   "`cloop hub ca rotate --now` replaces every hub CA at once with a fresh one, for a key believed compromised.",
		Payload:   []string{"rotation", "replaced", "active", "names", "cut_runs", "via"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Alert on it. `cut_runs` are the runs that trusted only the replaced CAs; each hub member ends their " +
			"proxy sessions and records `hub_ca.sessions_ended`.",
	},
	{
		Action:    ActionHubCASessionsEnded,
		Home:      HomeControlPlane,
		Entity:    "hub_ca",
		Trigger:   "A hub member ends the git proxy, Kubernetes monitor and model relay sessions of the runs an emergency rotation named, within a minute of it.",
		Payload:   []string{"rotation", "member", "runs", "git_proxy", "kube_guard", "model_relay"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Counts per monitor are what this member held; a run's sessions on another member are in that " +
			"member's row.",
	},

	// ── oidc ───────────────────────────────────────────────────────────────
	{
		Action:  ActionOIDCConfigUpdated,
		Home:    HomeControlPlane,
		Entity:  "config",
		Trigger: "The hub's single sign-on configuration is changed, from the Settings panel or `cloop config set ui.oidc.*`.",
		Payload: []string{"changed", "enabled", "was_enabled", "issuer", "default_role",
			"admin_emails", "role_mappings", "require_idp", "require_rbac", "rbac_enforced",
			"was_rbac_enforced", "restart_required"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`changed` lists the field names that moved, so the row answers what was touched without storing two copies of the block. " +
			"The client secret appears in `changed` when it moves and nowhere else — not its value, not its length. " +
			"`admin_emails` and `role_mappings` are counts, not contents. " +
			"`rbac_enforced` and `was_rbac_enforced` say whether the saved block puts a role policy in force after and before the change, " +
			"so the rows where RBAC switched on or off are a filter, not a reconstruction; the Settings panel makes either switch only " +
			"when the request confirms it. " +
			"`restart_required` records whether the change was live yet, because the authenticator is built at startup: " +
			"a row with it set means the hub was still running the previous configuration when the change landed.",
	},
	{
		Action:  ActionOIDCRBACEnforced,
		Home:    HomeControlPlane,
		Entity:  "config",
		Trigger: "An admin enforces deny-by-default from Settings → Single sign-on on a hub whose single sign-on ran without a role policy: `default_role: none`, plus a hub-wide admin mapping for them unless they already hold admin.",
		Payload: []string{"issuer", "default_role", "bound", "admin_emails", "role_mappings",
			"restart_required"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "It changes ui.oidc as `oidc.config.updated` does, and is written instead of it, so a query for who last changed " +
			"single sign-on reads both. `bound` is the mapping added for the acting admin as `sub=<subject>` — the subject, " +
			"because an email can be renamed at some providers — and empty when they were already an admin. " +
			"`admin_emails` and `role_mappings` are counts. Not live until the hub restarts, which `restart_required` records.",
	},

	// ── telemetry ──────────────────────────────────────────────────────────
	{
		Action:    ActionTelemetryConfigUpdated,
		Home:      HomeControlPlane,
		Entity:    "config",
		Trigger:   "Front-end telemetry collection is switched on or off, or narrowed to particular front ends, from Settings → Telemetry.",
		Payload:   []string{"enabled", "was_enabled", "sources", "was_sources"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Collection is off unless an operator turned it on, and this row is when they did. " +
			"It exists so that \"was this hub recording its users at the time, and who decided that\" is answerable afterwards — " +
			"including by the people who were recorded. " +
			"`sources` is empty when every front end is collected. A save that changed nothing emits no row.",
	},

	// ── notifications ──────────────────────────────────────────────────────
	{
		Action:    ActionNotificationsConfigUpdated,
		Home:      HomeControlPlane,
		Entity:    "config",
		Trigger:   "The webhooks the hub tells approvers through — when a grant request or an API token waits on them — are added, changed or removed, or the dashboard link they carry is, from Settings → Notifications.",
		Payload:   []string{"webhooks", "was_webhooks", "url_changed", "dashboard_url", "was_dashboard_url"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "A webhook decides where a stream about who asked for which credential leaves the hub, so this row is when " +
			"that destination was chosen, and by whom. Each webhook is described as `name (type) scheme://host`, or " +
			"`secret:<name>` when its URL is kept in the secret store, with its events and allowed addresses — never " +
			"the URL itself, which is the channel's credential. `url_changed` names the webhooks whose URL was " +
			"replaced. A save that changed nothing emits no row.",
	},

	// ── disk ───────────────────────────────────────────────────────────────
	{
		Action:    ActionDiskFloorUpdated,
		Home:      HomeControlPlane,
		Entity:    "config",
		Trigger:   "The hub's free-space floor (orchestrator.min_free_disk_mb) is changed from Settings → Disk & Retention.",
		Payload:   []string{"min_free_disk_mb", "was_min_free_disk_mb", "file"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "0 means the check is off: runs then start on any disk, and a task's outcome written onto a full one " +
			"has no reserve to fall back on. `file` names where the value was written — the hub's per-instance " +
			"overlay or config.yaml. A save that changed nothing emits no row.",
	},

	// ── stt.credential ─────────────────────────────────────────────────────
	{
		Action:    ActionSTTCredentialSet,
		Home:      HomeControlPlane,
		Entity:    "config",
		Trigger:   "The speech-to-text API key behind the Dictate button is configured.",
		Payload:   []string{"scope"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "The key itself never reaches the payload. The row is filed against entity id `stt.groq_api_key`, so what changed is in the entity rather than the payload.",
	},
	{
		Action:    ActionSTTCredentialCleared,
		Home:      HomeControlPlane,
		Entity:    "config",
		Trigger:   "The speech-to-text API key is removed.",
		Payload:   []string{"scope"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},

	// ── user ───────────────────────────────────────────────────────────────
	// Offboarding writes one summary row plus one row per surface it touched.
	// The per-surface rows exist because offboarding is partial by nature —
	// a lease may fail to release while sessions revoke cleanly — and a
	// single row could only report the aggregate, which is the one shape that
	// cannot answer "what is still live".
	{
		Action:  ActionUserOffboard,
		Home:    HomeControlPlane,
		Entity:  "user",
		Trigger: "An identity is offboarded, summarising every surface the operation touched.",
		Payload: append([]string{"sessions", "tokens", "glasses", "denies", "leases", "tasks", "projects", "memberships", "teams",
			"personal_secrets", "personal_grants", "grant_requests", "claude_homes", "legal_hold", "warnings"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionUserOffboardSession,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding revokes the identity's live sessions.",
		Payload:   append([]string{"count", "sessions"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionUserOffboardToken,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding revokes the identity's API tokens.",
		Payload:   append([]string{"count", "tokens"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionUserOffboardGlasses,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding revokes the identity's display-glasses links.",
		Payload:   append([]string{"count", "links"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionUserOffboardDeny,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding writes deny bindings so a stale IdP mapping cannot re-admit the identity.",
		Payload:   append([]string{"count", "bindings", "claims"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionUserOffboardMembership,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding drops the identity's project memberships, and the teams it was named on.",
		Payload:   append([]string{"count", "projects", "teams"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionUserOffboardBudgetShare,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding removes the identity's budget shares: the shares of its own daily budget, and every colleague's budget shared with it.",
		Payload:   append([]string{"count", "shares"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionUserOffboardLease,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding releases secret leases held on the identity's behalf.",
		Payload:   append([]string{"count", "leases"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionUserOffboardTask,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding stops tasks the identity had running.",
		Payload:   append([]string{"count", "tasks"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionUserOffboardProject,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding reports projects that need a new owner; it does not reassign them.",
		Payload:   append([]string{"count", "projects", "action"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "Deliberately a report rather than a mutation — picking a project's next owner is not a decision an offboarding script should make.",
	},
	// The stored footprint (Task 20400): what the identity keeps on the hub
	// rather than holds open. Written after the credential transaction, one
	// row per part that changed, so a partial run says which part survived.
	{
		Action:    ActionUserOffboardGrant,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding revokes every live grant over the identity's personal secrets, under a legal hold too.",
		Payload:   append([]string{"count", "grants"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Each grant also has its own `secret.revoke` row from the broker, naming the reason. `grants` names each " +
			"one with its secret and subject, which is where a shared project that loses the credential shows up.",
	},
	{
		Action:    ActionUserOffboardSecret,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding destroys the identity's personal secrets through the broker.",
		Payload:   append([]string{"count", "secrets", "action"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Each secret also has its own `secret.delete` row. The sealed columns are overwritten before the row is " +
			"deleted, and a tombstone keeps the name so a later lease can say which credential a project lost. " +
			"Not written under a legal hold — `user.offboard_hold` says what was kept instead.",
	},
	{
		Action:    ActionUserOffboardRequest,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "Offboarding withdraws the self-service grant requests the identity left pending.",
		Payload:   append([]string{"count", "requests"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "Each request also has a `secret.request_withdraw` row whose reason says it was withdrawn at offboarding rather than by its requester.",
	},
	{
		Action:  ActionUserOffboardClaude,
		Home:    HomeControlPlane,
		Entity:  "user",
		Trigger: "Offboarding ends the identity's Claude Code logins on every hub member: cancels one in flight, logs each home out and removes it.",
		Payload: append([]string{"copies", "removed", "logged_out", "logins_cancelled", "unreached", "kept"},
			offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`copies` names each home by member and directory with what became of it. `unreached` lists hub members " +
			"that could not be asked — a copy there may still hold a refresh token.",
	},
	{
		Action: ActionUserClaudeHomeSwept,
		Home:   HomeControlPlane,
		Entity: "user",
		Trigger: "A hub member, as it starts and then hourly, removes from its own tree the Claude Code home of an " +
			"identity the control plane denies hub-wide — a copy an offboarding did not reach.",
		Payload: []string{"identity", "member", "host", "dir", "denies", "had_login", "login_cancelled",
			"logged_out", "logout", "removed", "error", "trigger"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "One row per home, `trigger` `startup` or `timer`. `logout` says why it was not logged out at Anthropic " +
			"first — strict no-host-execution, a symbolic link — and `error` why it could not be removed, which the " +
			"next sweep tries again. An identity under a legal hold, or denied only by a SCIM suspension still in " +
			"force, keeps its home; `cloop hub doctor` reports the homes left on its host (offboard.claude_homes).",
	},
	{
		Action:    ActionUserOffboardHold,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "An offboarding runs under a legal hold (`--keep-credentials`): access is severed and the stored credentials are kept.",
		Payload:   append([]string{"secrets", "claude_homes", "grants_revoked", "requests_withdrawn"}, offboardPayload...),
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "Written whether or not anything was found to keep, so whether a hold was in force does not depend on what the person had stored.",
	},

	{
		Action:    ActionUserHoldPlace,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "A legal hold is placed on an identity, or its reason restated (`cloop hub user hold`), or an offboarding run with --keep-credentials records the hold it was given.",
		Payload:   []string{"identity", "hold_reason", "placed_at", "reason", "via", "os_user", "identity_input", "subjects", "emails"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Every offboarding of the identity from then on — an operator's, the identity provider " +
			"deleting the account, or ui.oidc.scim.offboard_after_days — keeps its personal secrets and " +
			"Claude Code homes, as --keep-credentials does, and writes user.offboard_hold; so does every hub " +
			"member's sweep of denied identities' Claude homes (Task 20422). An offboarding asked to keep " +
			"credentials records its hold here before it denies anything, carrying the run's reason as " +
			"hold_reason and the identity's resolved spellings.",
	},
	{
		Action:    ActionUserHoldRelease,
		Home:      HomeControlPlane,
		Entity:    "user",
		Trigger:   "A legal hold is released.",
		Payload:   []string{"identity", "hold_reason", "placed_at", "placed_by", "reason", "via", "os_user"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},

	// ── scim ───────────────────────────────────────────────────────────────
	// SCIM 2.0 provisioning (Task 20415). Every change the identity provider
	// makes is one row, written in the transaction that applies it, with
	// actor scim:<credential name>; a deactivation's row lists everything the
	// hub severed with it.
	{
		Action:    ActionSCIMCredentialCreate,
		Home:      HomeControlPlane,
		Entity:    "scim_credential",
		Trigger:   "A SCIM bearer credential is minted for an identity provider.",
		Payload:   []string{"id", "name", "reason", "via", "os_user"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "The secret is shown once and stored only as an HMAC; no row carries it.",
	},
	{
		Action:    ActionSCIMCredentialRotate,
		Home:      HomeControlPlane,
		Entity:    "scim_credential",
		Trigger:   "A SCIM credential's secret is replaced.",
		Payload:   []string{"id", "name", "grace_seconds", "previous_valid_until", "reason", "via", "os_user"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSCIMCredentialRevoke,
		Home:      HomeControlPlane,
		Entity:    "scim_credential",
		Trigger:   "A SCIM credential is revoked, both its secrets at once.",
		Payload:   []string{"id", "name", "reason", "via", "os_user"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSCIMRequestRefused,
		Home:      HomeControlPlane,
		Entity:    "scim",
		Trigger:   "A request to /scim/v2 is refused before it reaches the directory.",
		Payload:   []string{"reason", "method", "path", "ip", "user_agent", "client", "suppressed"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "reason is unauthenticated, unknown, revoked, locked_out (a wrong credential past SCIM's own " +
			"lockout), rate_limited, unavailable (the credential store could not be read) or sso_disabled. " +
			"At most 30 rows a minute; suppressed counts the ones the limit did not write.",
	},
	{
		Action:    ActionSCIMUserCreate,
		Home:      HomeControlPlane,
		Entity:    "scim_user",
		Trigger:   "The identity provider provisions a user.",
		Payload:   []string{"id", "user_name", "external_id", "email", "active", "match_claim", "match_value"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "A user provisioned inactive is suspended at once, and gets a scim.user_suspend row too.",
	},
	{
		Action:  ActionSCIMUserUpdate,
		Home:    HomeControlPlane,
		Entity:  "scim_user",
		Trigger: "The identity provider changes a provisioned user's attributes with PUT or PATCH.",
		Payload: []string{"id", "user_name", "external_id", "email", "active", "method", "changed",
			"match_claim", "match_value"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:  ActionSCIMUserSuspend,
		Home:    HomeControlPlane,
		Entity:  "scim_user",
		Trigger: "The identity provider deactivates a user (active: false).",
		Payload: []string{"id", "user_name", "identity", "subjects", "emails", "usernames", "oids", "ambiguous",
			"denies_written", "denies_in_force", "sessions", "api_tokens", "glasses", "grants_suspended",
			"bindings_suspended", "leases", "tasks", "warnings"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Written in the transaction that writes the deny bindings, deletes the sessions, revokes the " +
			"API tokens and glasses links and suspends the grants over the person's personal secrets and the " +
			"injection bindings of their proxy-only credentials. Leases " +
			"and tasks are listed as planned; they end after the commit, and a failure there is " +
			"scim.user_suspend_incomplete. Memberships and stored credentials are kept.",
	},
	{
		Action:    ActionSCIMUserSuspendIncomplete,
		Home:      HomeControlPlane,
		Entity:    "scim_user",
		Trigger:   "A lease or task of a suspended user could not be ended after the suspension committed.",
		Payload:   []string{"id", "user_name", "failures"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:  ActionSCIMUserReactivate,
		Home:    HomeControlPlane,
		Entity:  "scim_user",
		Trigger: "The identity provider reactivates a user (active: true).",
		Payload: []string{"id", "user_name", "denies_lifted", "denies_kept", "grants_resumed", "bindings_resumed",
			"offboarded_at", "note"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Lifts only what the suspension wrote: a deny an administrator wrote for the same identity " +
			"stays (denies_kept). Sessions, tokens, leases and tasks the suspension ended are not restored, " +
			"and after an offboarding nothing is lifted.",
	},
	{
		Action:    ActionSCIMUserDelete,
		Home:      HomeControlPlane,
		Entity:    "scim_user",
		Trigger:   "The identity provider deletes a user; the full offboarding runs first.",
		Payload:   []string{"id", "user_name", "identity", "legal_hold", "failures"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "The offboarding writes its own user.offboard* rows, with via scim.",
	},
	{
		Action:    ActionSCIMUserOffboardExpired,
		Home:      HomeControlPlane,
		Entity:    "scim_user",
		Trigger:   "A user inactive for ui.oidc.scim.offboard_after_days is offboarded in full.",
		Payload:   []string{"id", "user_name", "identity", "deactivated_at", "legal_hold", "failures"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "The offboarding writes its own user.offboard* rows, with via scim-expiry.",
	},
	{
		Action:    ActionSCIMMatchAmbiguous,
		Home:      HomeControlPlane,
		Entity:    "scim_user",
		Trigger:   "A provisioned user's match value addresses more than one hub identity.",
		Payload:   []string{"id", "user_name", "match_claim", "match_value", "subjects", "emails", "operation"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "The hub does not choose among them: it acts on the matched claim alone — a deny binding on " +
			"it, and what carries it — and grants the user's provisioned groups to nobody.",
	},
	{
		Action:    ActionSCIMGroupCreate,
		Home:      HomeControlPlane,
		Entity:    "scim_group",
		Trigger:   "The identity provider provisions a group.",
		Payload:   []string{"id", "display_name", "external_id", "members", "unknown_members"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionSCIMGroupUpdate,
		Home:      HomeControlPlane,
		Entity:    "scim_group",
		Trigger:   "A provisioned group is renamed or its attributes change.",
		Payload:   []string{"id", "display_name", "previous_display_name", "external_id", "method"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note:      "A rename changes what a scim_group role binding naming the old name grants.",
	},
	{
		Action:    ActionSCIMGroupMembers,
		Home:      HomeControlPlane,
		Entity:    "scim_group",
		Trigger:   "Members are added to or removed from a provisioned group.",
		Payload:   []string{"id", "display_name", "added", "removed", "unknown_members", "method"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "A removal takes effect at the member's next authorization decision: provisioned groups " +
			"are read at every decision, not at the next claim refresh.",
	},
	{
		Action:    ActionSCIMGroupDelete,
		Home:      HomeControlPlane,
		Entity:    "scim_group",
		Trigger:   "The identity provider deletes a group.",
		Payload:   []string{"id", "display_name", "external_id", "members"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
	},

	// ── project ────────────────────────────────────────────────────────────
	// A project's directory is what the hub binds into a sandbox and what
	// ?delete_root=true removes, so where one was created, refused or deleted
	// is a question about the host as much as about the project (Task 20418).
	{
		Action:  ActionProjectCreate,
		Home:    HomeControlPlane,
		Entity:  "project",
		Trigger: "A project is created through the hub, or a creation is refused because of the directory it named.",
		Payload: []string{
			"outcome", "path", "requested", "name", "owner", "hub_made", "projects_root", "executor_id",
			"rule", "reason",
		},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`outcome` is \"created\" or \"refused\". `path` is the canonical directory and `requested` " +
			"what the caller sent. `hub_made` says this hub made the directory itself under " +
			"`projects_root` — the only directories ?delete_root=true may remove. A refusal carries the " +
			"`rule` it broke (pkg/projectconfine: control_plane, hub, project, projects_root, " +
			"outside_projects_root, relocated, unsafe, unverifiable, unresolvable, or taken for a path another " +
			"creation holds) and the full `reason`, which the caller may have been answered more " +
			"vaguely than this: what exists at a path they cannot see is not theirs to learn.",
	},
	{
		Action:  ActionProjectDelete,
		Home:    HomeControlPlane,
		Entity:  "project",
		Trigger: "A project is removed from the hub, or the hub refuses to delete its directory.",
		Payload: []string{
			"outcome", "path", "name", "owner", "delete_root", "root_deleted", "hub_made", "reason",
		},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`outcome` is \"removed\" or \"refused\". `delete_root` is what the caller asked for and " +
			"`root_deleted` what happened; a refused one names its `reason` — a directory the hub did not " +
			"make, or one that now overlaps something it must not touch — and the project stays registered.",
	},
	{
		Action:    ActionProjectFirewall,
		Home:      HomeControlPlane,
		Entity:    "project",
		Trigger:   "A project's maintainer sets or clears its firewall rule set, or a tightened executor narrows it.",
		Payload:   []string{"action", "project_path", "executor_id", "from", "to", "fingerprint", "cleared", "reason"},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "`action` is \"set\", \"clear\" or \"constrain\". A constrain row is written by the save that " +
			"tightened a device or a virtual executor, against the identity that saved it, and `reason` names " +
			"the executor and what had to be taken away. Stored in the control plane, where the rule set is.",
	},
	{
		Action:    ActionProjectExposeThinking,
		Home:      HomeControlPlane,
		Entity:    "project",
		Trigger:   "A project's *Expose Thinking* option is switched on or off through the hub.",
		Payload:   []string{"path", "enabled"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "While `enabled` is true, everyone who may see the project sees in its live output what the agent thinks, says " +
			"and does. Switching it to what it already was writes no row, and neither does `cloop run --expose-thinking`, " +
			"which is run on the project's own machine.",
	},

	// ── project.move ───────────────────────────────────────────────────────
	// A project moving from one executor to another (Task 20494). The move's
	// own journal is the project_moves row named by entity_id; these rows
	// are the trail of who started it and how it ended.
	{
		Action:    ActionProjectMoveStart,
		Home:      HomeControlPlane,
		Entity:    "project_move",
		Trigger:   "A person starts a project move — POST /api/projects/{idx}/move — and the hub records it, before its preflight runs.",
		Payload:   projectMovePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "The actor is who started the move. A move whose preflight blocks it ends at once with a " +
			"project.move.fail row naming the blockers. While a move is open no run of the project starts.",
	},
	{
		Action:    ActionProjectMoveSwitch,
		Home:      HomeControlPlane,
		Entity:    "project_move",
		Trigger:   "A move, having stopped the project's runs and captured its source, binds the project to its target.",
		Payload:   append(append([]string{}, projectMovePayload...), "previous_binding"),
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "The binding, the firewall rules a bind narrows and the move's own journal change in one transaction. " +
			"A narrowed rule set is recorded as project.firewall rows with action constrain.",
	},
	{
		Action:    ActionProjectMoveDone,
		Home:      HomeControlPlane,
		Entity:    "project_move",
		Trigger:   "A move's verification finds the target holds what was captured: each branch's commit and tree, the snapshot, the index, the working tree and every delivered file.",
		Payload:   projectMovePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "The source is never removed: the move's record names what it kept and the command that cleans it up.",
	},
	{
		Action:    ActionProjectMoveFail,
		Home:      HomeControlPlane,
		Entity:    "project_move",
		Trigger:   "A move's preflight, quiesce, capture or switch fails; the binding never changed.",
		Payload:   projectMovePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`failed_phase` is the phase that failed and `error` why.",
	},
	{
		Action:    ActionProjectMoveRollback,
		Home:      HomeControlPlane,
		Entity:    "project_move",
		Trigger:   "A move's seed or verification fails after the switch, and the move puts the previous binding back.",
		Payload:   projectMovePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "The binding and the firewall rules the switch replaced are restored in one transaction with the move's " +
			"journal. The bundle is kept.",
	},
	{
		Action:    ActionProjectMoveCleanup,
		Home:      HomeControlPlane,
		Entity:    "project_move",
		Trigger:   "A person cleans up after an ended move, having confirmed it — POST /api/projects/{idx}/move/{id}/cleanup, or `cloop executor move cleanup`.",
		Payload:   append(append([]string{}, projectMovePayload...), "refs", "source_removed", "source_kept", "outcome"),
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Removes the move's hidden refs from the project's repository and its directory in the move store, and after a " +
			"verified move from a device the working copy the device kept (source_removed names it; source_kept says the " +
			"caller asked to leave it). A row with outcome source_removed is written as soon as the device's copy is gone; " +
			"one with outcome refused records a device copy that was not removed, and why (error). The project's directory " +
			"on the hub is never removed.",
	},

	// ── project.member ─────────────────────────────────────────────────────
	// Who besides its owner may reach a project (Task 20366). Each row is
	// committed in the same transaction as the membership change it records,
	// so the roster and the trail cannot disagree. entity_id is
	// "<project path>|<identity>", so a reader filtering on either half finds it.
	{
		Action:    ActionProjectMemberGrant,
		Home:      HomeControlPlane,
		Entity:    "project_member",
		Trigger:   "An identity is added to a project's members at a role.",
		Payload:   projectMemberPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`via` is \"api\" or \"cli\". A membership only adds access: the hub unions its role with whatever the identity already holds.",
	},
	{
		Action:    ActionProjectMemberChange,
		Home:      HomeControlPlane,
		Entity:    "project_member",
		Trigger:   "A member's role on a project is changed.",
		Payload:   projectMemberPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`previous_role` is the role replaced; a change in either direction is recorded.",
	},
	{
		Action:    ActionProjectMemberRevoke,
		Home:      HomeControlPlane,
		Entity:    "project_member",
		Trigger:   "A member is removed from a project, or the project itself is removed from the hub.",
		Payload:   projectMemberPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`role` is the role the member held. A project removed from the hub drops its whole roster, one row per member, with `reason` saying so.",
	},
	{
		Action:    ActionProjectMemberLeave,
		Home:      HomeControlPlane,
		Entity:    "project_member",
		Trigger:   "A member removes themselves from a project.",
		Payload:   projectMemberPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "Separate from project.member.revoke so \"was this person removed or did they leave\" stays answerable.",
	},

	// ── project.reader ─────────────────────────────────────────────────────
	// Which other projects may read a project (Task 20498). A project's
	// administrator keeps its list, and nothing reads a project the list does
	// not name. Each row is committed in the same transaction as the change it
	// records. entity_id is "<project path>|<reader path>", so a reader
	// filtering on either project finds it.
	{
		Action:    ActionProjectReaderAdd,
		Home:      HomeControlPlane,
		Entity:    "project_reader",
		Trigger:   "A project is added to another project's readers list — PUT /api/projects/{idx}/readers, or `cloop project readers add`.",
		Payload:   projectReaderPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`project` and `project_path` name the project that may now be read, `reader` and `reader_path` the one that may " +
			"read it, `id` the row. Adding a project that is already listed changes nothing and writes no row.",
	},
	{
		Action:    ActionProjectReaderRemove,
		Home:      HomeControlPlane,
		Entity:    "project_reader",
		Trigger:   "A project is taken off another project's readers list, or either project is removed from the hub.",
		Payload:   projectReaderPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "A project removed from the hub takes every row naming it with it, on either side of a list, one row each " +
			"with `reason` saying so.",
	},

	// ── schedule ───────────────────────────────────────────────────────────
	// Cron schedules that create a project's tasks (Task 20544). A schedule
	// lives in the hub's control plane, keyed by project path, and says whom
	// it acts for: who changed that, and when each firing created its task,
	// is what these rows answer. A firing's task gets a task.upsert row in
	// the project's own chain. entity_id is the schedule's id.
	{
		Action:    ActionScheduleCreate,
		Home:      HomeControlPlane,
		Entity:    "schedule",
		Trigger:   "A schedule is added to a project, or the hub moves a recurring task's recurrence into one.",
		Payload:   schedulePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`legacy_task_id` names the recurring task a migrated schedule came from; `note` is present when cloop " +
			"left it disabled because its expression no longer passes.",
	},
	{
		Action:    ActionScheduleUpdate,
		Home:      HomeControlPlane,
		Entity:    "schedule",
		Trigger:   "A schedule's definition changes, or a person enables or disables it.",
		Payload:   schedulePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`changed` names the fields that differ. A schedule cloop disables by itself is `schedule.disabled`.",
	},
	{
		Action:    ActionScheduleDelete,
		Home:      HomeControlPlane,
		Entity:    "schedule",
		Trigger:   "A schedule is deleted. Its row is kept, marked deleted, so the tasks it created still name it.",
		Payload:   schedulePayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionScheduleFired,
		Home:      HomeControlPlane,
		Entity:    "schedule",
		Trigger:   "A schedule's firing created its task in the project, and the hub recorded it.",
		Payload:   []string{"id", "project", "name", "owner", "fire_at", "task_id"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "One row per firing that created a task, by whichever hub process recorded it — the one that claimed " +
			"the firing, or one that finished a claim whose process stopped. The run the hub then starts for the " +
			"task, acting for the schedule's owner, is recorded as every run is; what the firing did about a run " +
			"is on the schedule's ledger (schedule_firings.run).",
	},
	{
		Action:    ActionScheduleSkipped,
		Home:      HomeControlPlane,
		Entity:    "schedule",
		Trigger:   "A schedule's firing created no task: its overlap or missed-run policy skipped it, a gate every run passes refused the run it would have started, or its owner may no longer be acted for.",
		Payload:   []string{"id", "project", "name", "owner", "fire_at", "outcome", "reason", "late", "coalesced", "next_run_at"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`outcome` is `skipped_overlap`, `skipped_missed`, `skipped_refused` (a budget, a quota, the owner's " +
			"Claude or Copilot credential, a held customer, the disk floor, an executor's access list — `reason` " +
			"says which) or `skipped_owner` (the schedule is disabled too: see `schedule.disabled`). A catch-up after " +
			"downtime is one firing, `coalesced` counting the firings it stands for.",
	},
	{
		Action:    ActionScheduleDisabled,
		Home:      HomeControlPlane,
		Entity:    "schedule",
		Trigger:   "cloop disables a schedule by itself: its owner was offboarded or denied, or is no longer a maintainer of the project, or its stored definition stopped compiling.",
		Payload:   []string{"id", "project", "name", "owner", "cause", "reason", "note"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`cause` is `owner` or `cannot_fire`. A schedule disabled for its owner is also sent to the approvals " +
			"notifier's webhooks (`schedule.disabled`), and stays disabled until a maintainer takes it over or " +
			"deletes it.",
	},
	{
		Action:    ActionScheduleRun,
		Home:      HomeControlPlane,
		Entity:    "schedule",
		Trigger:   "A person fires a schedule out of turn (Run now): its task is created now, and its next scheduled firing stays where it was.",
		Payload:   []string{"id", "project", "name", "owner", "requested_by", "fire_at"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "The firing's run acts for `requested_by`, the person who asked, not for the schedule's `owner`. " +
			"Its task is recorded by the `schedule.fired` row that follows, by whichever hub process creates it.",
	},

	// ── team ───────────────────────────────────────────────────────────────
	// Named groups of people a project can be shared with (Task 20478). The
	// hub's administrators keep them, because who is on a team decides who
	// reaches every project shared with it. Each row is committed in the same
	// transaction as the change it records. entity_id is the team's slug, or
	// "<slug>|<identity>" for a member.
	{
		Action:    ActionTeamCreate,
		Home:      HomeControlPlane,
		Entity:    "team",
		Trigger:   "An administrator creates a team.",
		Payload:   teamPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`via` is \"api\" or \"cli\". `idp_group` and `scim_group` name the groups whose members are on the team without being added by name.",
	},
	{
		Action:    ActionTeamUpdate,
		Home:      HomeControlPlane,
		Entity:    "team",
		Trigger:   "An administrator renames a team, or changes the groups it follows.",
		Payload:   teamPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`previous` holds the name and links replaced. Relinking a team changes who is on it, and so who reaches every project shared with it.",
	},
	{
		Action:    ActionTeamDelete,
		Home:      HomeControlPlane,
		Entity:    "team",
		Trigger:   "An administrator deletes a team.",
		Payload:   teamPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`members` lists the people it named and `shares` counts the projects it was shared with. Each of those shares is " +
			"removed in the same commit and recorded as its own project.member.revoke, with `reason` saying the team was deleted.",
	},
	{
		Action:    ActionTeamMemberAdd,
		Home:      HomeControlPlane,
		Entity:    "team",
		Trigger:   "An administrator adds a person to a team by name.",
		Payload:   teamPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionTeamMemberRemove,
		Home:      HomeControlPlane,
		Entity:    "team",
		Trigger:   "An administrator takes a person off a team.",
		Payload:   teamPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "Removes the person's named membership only: somebody on the team through its identity-provider or SCIM group stays on it until the group changes.",
	},

	// ── customer ───────────────────────────────────────────────────────────
	// Customer accounts (Task 20522): the tenant above people, teams, projects
	// and executor pools on a hub a service provider runs for several
	// organisations. Only the hub's administrators write them. Each row is
	// committed in the same transaction as the change it records. entity_id is
	// the customer's id, "<customer>|<identity>" for a member, and
	// "<kind>|<resource>" for an assignment.
	{
		Action:    ActionCustomerCreate,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator creates a customer account.",
		Payload:   customerPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`via` is \"api\" or \"cli\". `idp_group` and `scim_group` name the groups whose members belong to the customer " +
			"without being added by name. The first customer turns the customer boundary on for the whole hub.",
	},
	{
		Action:    ActionCustomerUpdate,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator renames a customer, changes its billing contact, or changes the groups it follows.",
		Payload:   customerPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`previous` holds the fields as they were. Relinking a group changes who belongs to the customer.",
	},
	{
		Action:    ActionCustomerSuspend,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator suspends a customer.",
		Payload:   customerPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "From this row on the customer's projects start no new run, and its people's open streams and sandbox " +
			"terminals into what it owns are closed. `reason` is the administrator's.",
	},
	{
		Action:    ActionCustomerResume,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator resumes a suspended customer.",
		Payload:   customerPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionCustomerClose,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator closes a customer.",
		Payload:   customerPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "A closed customer is never reopened. What it owns stays its own, out of everybody's reach but the hub " +
			"administrators', until they assign it elsewhere.",
	},
	{
		Action:    ActionCustomerMemberAdd,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator adds a person to a customer by name, or changes their role on it.",
		Payload:   customerPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`role` is customer.admin or customer.member; `previous_role` is set when a role changed.",
	},
	{
		Action:    ActionCustomerMemberRemove,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator takes a person off a customer.",
		Payload:   customerPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Removes the named membership only: somebody in the customer through its identity-provider or SCIM group stays in it " +
			"until the group changes. Offboarding a person leaves their customer memberships in place, so that taking " +
			"their access away never also releases them from their customer's boundary. `held` is true when a customer's " +
			"administrator removed them: they stay held at the boundary, reaching nothing, until a hub administrator lets " +
			"them go (`customer.member.release`).",
	},
	{
		Action:    ActionCustomerMemberRelease,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator lets go a person a customer's administrator took off the customer.",
		Payload:   customerPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Until this row the person stood inside the customer boundary as if they still belonged to a customer, and " +
			"reached nothing; from it they hold what the role policy gives people in no customer.",
	},
	{
		Action:    ActionCustomerAssign,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A project, executor, executor pool or team is moved to a customer or off one, or a project is created for one.",
		Payload:   customerPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`kind` is project, executor, pool or team; `resource` the project's hub path, the executor's or pool's id, " +
			"or the team's slug; `customer` and `previous_customer` the owner after and before, empty for none. " +
			"An assignment that would leave a project paired with another customer's executor, pool, team or project is " +
			"refused and writes no row.",
	},
	{
		Action:    ActionCustomerInvitationCreate,
		Home:      HomeControlPlane,
		Entity:    "customer_invitation",
		Trigger:   "A customer's administrator, or a hub administrator, invites a person into the customer by email.",
		Payload:   customerInvitationPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`invitation` is the invitation's id; the token in its link is never recorded, and the hub keeps only its " +
			"SHA-256. `superseded` lists the pending invitations to the same address this one replaced. `expires_at` " +
			"is when the link stops working.",
	},
	{
		Action:    ActionCustomerInvitationRevoke,
		Home:      HomeControlPlane,
		Entity:    "customer_invitation",
		Trigger:   "An administrator withdraws a pending invitation.",
		Payload:   customerInvitationPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "An invitation that was used cannot be withdrawn: the person it let in is taken off the customer instead.",
	},
	{
		Action:    ActionCustomerInvitationAccept,
		Home:      HomeControlPlane,
		Entity:    "customer_invitation",
		Trigger:   "The invited person signs in as the invited address and joins the customer.",
		Payload:   customerInvitationPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Committed with the membership it makes. `identity` is the person's member key, `role` the role they hold " +
			"after it, and `previous_role` the one they held by name before, when they did. An invitation is used once.",
	},

	// Per-customer cost control (Task 20527): budgets, credit, billing status
	// and the hold the hub keeps on a held customer's runs. The writes are
	// committed in the transaction of the change they record; the hold's
	// starts and ends are the cluster leader's, recorded once however many
	// members evaluate the same change. entity_id is the customer's id, or a
	// project's hub path for a run held.
	{
		Action:    ActionCustomerBudgetSet,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator sets a customer's budget — its monthly caps, mode, alert thresholds and currency — or clears its caps.",
		Payload:   customerBudgetPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`caps` are the provider's caps by scope (total, model, compute, cloud) in `currency`; `previous` holds the " +
			"budget as it was, absent for a new one. `mode` is hard_stop or allow_overage. Only a hub administrator, " +
			"from a recent sign-in, or the operator's CLI writes this half.",
	},
	{
		Action:    ActionCustomerMarkupSet,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator sets the markup charged on a customer's cloud cost, from the Billing tab or `cloop customer billing markup`, or removes it.",
		Payload:   []string{"customer", "slug", "percent", "previous", "keys", "via", "reason", "os_user"},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`percent` is the markup in per cent, 0 for none, and `previous` what the customer was charged before. " +
			"The markup lives in the hub's configuration (cloud_cost.markup_percent); `keys` are the entries naming the " +
			"customer that the write set, by ID or slug. The cloud's next sync charges it on the days it bills from then.",
	},
	{
		Action:    ActionCustomerBudgetInternalSet,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A customer's administrator, or a hub administrator for them, sets the caps the customer keeps for itself.",
		Payload:   customerBudgetPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`internal_caps` are at or below the provider's caps on each scope and on the total, and always stop runs " +
			"when reached, whatever `mode` says.",
	},
	{
		Action:    ActionCustomerCreditGrant,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator grants a customer prepaid credit, or corrects an earlier grant with a negative amount.",
		Payload:   customerBudgetPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`amount` is in `currency`, the budget's. `grant` is the grant's id. Credit is drawn down by every spend from the first grant on.",
	},
	{
		Action:    ActionCustomerBillingSet,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A customer's billing status changes: active, past_due or suspended.",
		Payload:   customerBudgetPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`source` says who set it: api, cli, or the billing system. past_due and suspended hold the customer's runs " +
			"until the status is active again; `previous_status` is the status before.",
	},
	{
		Action:    ActionCustomerBudgetHold,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "The hub starts holding a customer's runs, or goes on holding them for other reasons than before.",
		Payload:   customerBudgetPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`code` is the most severe reason (billing_suspended, billing_past_due, credit_exhausted, budget_cap) and " +
			"`reasons` every one. From this row on new runs of the customer's projects are refused, runs that are going " +
			"stop at their next task boundary, and the customer's executor pools start no runner and grow no node. " +
			"`resumes_at` is set for a hold of reached caps alone: the end of the budget `period`.",
	},
	{
		Action:    ActionCustomerBudgetRelease,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hold on a customer's runs lifts: the budget period ended, a cap was raised, credit was added or the billing account was settled.",
		Payload:   customerBudgetPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`previous` is the hold that lifted. The hub resumes the customer's projects its hold paused.",
	},
	{
		Action:    ActionCustomerBudgetRunHeld,
		Home:      HomeControlPlane,
		Entity:    "project",
		Trigger:   "A run of a held customer's project is refused before it starts, or stops at a task boundary.",
		Payload:   customerBudgetPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`outcome` is refused (the dispatch was turned down and the project paused customer_budget), paused (the " +
			"run was told at a task boundary and stops there), stopped (the hub stopped a run that could not be told, " +
			"or that had not stopped within an hour of the hold) or killed (a stopped run that did not exit). `project` " +
			"is the project's directory on the hub.",
	},
	{
		Action:    ActionCustomerBudgetThreshold,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A customer's spend this period crosses one of its budget's alert thresholds.",
		Payload:   customerBudgetPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Once per threshold, cap and period, as the notice to the notifier's webhooks is recorded: `source` is " +
			"provider, internal or credit, `scope` the cap's, `threshold` the percentage and `spent` the spend that " +
			"crossed it, in `currency`.",
	},

	// ── billing ────────────────────────────────────────────────────────────
	// The hub's side of billing customers through a billing system (Task
	// 20528): what it reported, what the billing system said of an account,
	// and who configured it. No row carries a credential, a hosted page's
	// address or a card detail — the hub never holds the last.
	{
		Action:    ActionBillingConfigure,
		Home:      HomeControlPlane,
		Entity:    "billing",
		Trigger:   "A hub administrator sets or changes the billing system, its credentials, meters, checkout prices or pass-through.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`secret_key_set` and `webhook_secret_set` say whether the request stored a new credential in the " +
			"secret store; the credentials themselves are never in the row. `meters` maps the ledger's kinds to the " +
			"billing system's meters.",
	},
	{
		Action:    ActionBillingClear,
		Home:      HomeControlPlane,
		Entity:    "billing",
		Trigger:   "A hub administrator turns the billing system off and removes its credentials.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionBillingAccountLink,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A customer is linked to an account at the billing system: asked for (state pending), or done (state linked).",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`provider_customer` is the billing system's ID of the customer once linked; `existing` says the link " +
			"took an account that existed rather than creating one. `report_from` is the first hour whose usage is " +
			"reported to it.",
	},
	{
		Action:    ActionBillingAccountUnlink,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A hub administrator stops billing a customer through the billing system.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "Reports still waiting to be sent for the customer are skipped. Its billing status for cost control is left as it was.",
	},
	{
		Action:    ActionBillingStatusChange,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "The billing system's word on a customer's account changes, as the hub read it back after a notification.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`status` and `previous_status` are active, trialing, past_due, unpaid or canceled ('' for none). When " +
			"the change moves the customer's billing status for cost control, a customer.billing.set row with " +
			"`source` naming the billing system is committed with it: past_due, and unpaid or canceled " +
			"(suspended), hold the customer's runs, and active and trialing release them.",
	},
	{
		Action:    ActionBillingUsageReport,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "The cluster leader reports a customer's usage to the billing system's meters, once per customer and pass.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`lines` is how many meter events were confirmed, `kinds` the quantity reported per kind of usage in the " +
			"ledger's units, and `from`/`to` the hours they cover. Each event is in the billing_sync journal by its key.",
	},
	{
		Action:    ActionBillingPassThroughInvoice,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "Cloud cost passed through to a customer, its markup, or a correction of either, is added to the customer's next invoice.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`amount` is in `currency`; a negative amount is a credit for a figure the cloud revised down. `day`, " +
			"`pool` and `kind` (cloud_cost_actual or cloud_cost_markup) name what it invoices, `provider_ref` the " +
			"billing system's invoice item.",
	},
	{
		Action:    ActionBillingInvoiceSend,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "The cluster leader makes a customer's invoice for a billing period, and the billing system sends it to the customer's billing contact.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`number` is the invoice's number, derived from `key` alone, `from`/`to` the billing period, `amount` " +
			"its total in `currency` and `lines` how many lines it has; `credit` is what it took off for cloud cost " +
			"revised down after an earlier invoice billed it. `provider_ref` is the billing system's invoice.",
	},
	{
		Action:    ActionBillingJournalUnconfirmed,
		Home:      HomeControlPlane,
		Entity:    "billing",
		Trigger:   "A report sent without an answer is older than the billing system keeps idempotency keys, and could not be found there.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Sending it again could bill it twice, so the hub stops: a hub administrator checks the billing system " +
			"and settles it (billing.journal.resolve).",
	},
	{
		Action:    ActionBillingJournalResolve,
		Home:      HomeControlPlane,
		Entity:    "billing",
		Trigger:   "A hub administrator settles a report the hub could not: delivered, to be sent again, or skipped.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
	},
	{
		Action:    ActionBillingWebhookRefuse,
		Home:      HomeControlPlane,
		Entity:    "billing",
		Trigger:   "A notification to the billing webhook is refused: no signature, a wrong one, or one older than the tolerance.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "At most thirty rows a minute; the cloop_billing_webhook_events_total counter counts every refusal.",
	},
	{
		Action:    ActionBillingSessionOpen,
		Home:      HomeControlPlane,
		Entity:    "customer",
		Trigger:   "A customer's administrator, or a hub administrator, opens a page the billing system hosts: checkout or the customer portal.",
		Payload:   billingPayload,
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note:      "`kind` is checkout or portal. The page's address is a credential and is not recorded.",
	},

	// ── audit ──────────────────────────────────────────────────────────────
	// The trail's record of itself. A row that could not be appended leaves
	// no trace in a hash chain — the next append links to the last one that
	// succeeded — so the loss is written down instead, as a row of its own.
	{
		Action: ActionAuditGap,
		Home:   HomeEither,
		Entity: "audit",
		Trigger: "A process could not append audit events to this chain, and records what was lost: " +
			"with the next append that succeeds, at a periodic flush, at shutdown, or when a later " +
			"process adopts the losses a crashed one left behind.",
		Payload: []string{
			"lost_events", "failed_appends", "first_failed_at", "last_failed_at",
			"first_error", "last_error", "actions", "reasons", "recorded", "host", "pids",
			"adopted_from",
		},
		Stability: StabilityStable,
		Read:      authz.PermAuditRead,
		Note: "Home is whichever chain lost the events: a failed write to the hub's control-plane " +
			"database is recorded there, a failed write to a project's database in that project's " +
			"chain — the gap has to sit in the chain it is a gap in. `actions` counts the lost " +
			"events by action name and `reasons` by cause (locked, readonly, full, io, closed, " +
			"other), each a list of {name, events} so redaction cannot withhold a count. " +
			"`recorded` says what wrote the row (recovery, flush, shutdown, exit) and " +
			"`adopted_from` names processes that exited owing it. `cloop hub audit verify` " +
			"reports a chain holding gap rows as intact with gaps and exits 3.",
	},
	{
		Action: ActionAuditRestored,
		Home:   HomeEither,
		Entity: "audit",
		Trigger: "`cloop db restore` puts a backup in place of a database, recorded in the chain it restored " +
			"as that chain's next row.",
		Payload: []string{
			"backup", "backup_sha256", "backup_time", "sidecar", "restored_id", "restored_row_hash",
			"restored_time", "superseded_id", "superseded_row_hash", "superseded_time", "lost_events",
			"reason", "accepted_loss", "lost_keys", "key_fingerprint", "checkpoint_record",
		},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Home is whichever chain was restored: the control plane's, or a project's restored with the " +
			"same command — the record has to sit in the history it interrupts. The row takes the id after " +
			"the restored head, an id the superseded checkpoints saw with another hash; the restore record " +
			"`cloop db restore` seals to the checkpoint sinks pins it, and is what lets `cloop hub audit " +
			"verify --checkpoints` report the restore as acknowledged rather than as a truncation. " +
			"`accepted_loss` is true when the restore went ahead under --accept-secret-loss, and " +
			"`lost_keys` lists the sealing keys whose material it gave up, each with the rows sealed under it.",
	},

	// ── audit.forward ──────────────────────────────────────────────────────
	{
		Action: ActionAuditForwardConfigured,
		Home:   HomeControlPlane,
		Entity: "config",
		Trigger: "The cluster leader starts forwarding under an audit.forward configuration that differs from " +
			"the one it last recorded: a sink added, removed, or changed in where or how it sends.",
		Payload: []string{
			"added", "removed", "changed", "sinks", "refused", "previous_fingerprint", "fingerprint", "file",
		},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "Detected rather than reported by an editor: the leader compares a fingerprint of the sinks it " +
			"runs under — config.yaml merged with the hub's per-port overlay — against the one stored in the " +
			"control plane, so an edit made with any tool, while the hub was down or up, is recorded by the " +
			"next leader to run under it. `sinks` describes every sink in force (name, type, format, endpoint, " +
			"the secret-store references it reads — names, never values — and whether it sends plaintext to " +
			"loopback); `added`, `removed` and `changed` are sink names; `refused` names sinks the loader " +
			"switched off. The row is forwarded like any other, so the sinks that remain see what changed " +
			"about the ones that left.",
	},
	{
		Action: ActionAuditForwardDiscontinuity,
		Home:   HomeControlPlane,
		Entity: "audit",
		Trigger: "A sink's cursor no longer lines up with the chain it tails — its row was pruned past, " +
			"truncated away or rewritten — and the forwarder resumes from the last point that does.",
		Payload: []string{
			"sink", "source", "dir", "reason", "cursor_id", "cursor_row_hash", "resumed_from_id",
			"resume_prev_hash", "lost_rows",
		},
		Stability: StabilityBeta,
		Read:      authz.PermAuditRead,
		Note: "`reason` is pruned (rows were pruned before the sink acknowledged them, `lost_rows` of them — " +
			"a prune forced past the sink's cursor; they are in the prune's sealed archive, not at the sink), " +
			"truncated (the chain now ends before the cursor), rewritten (the cursor's row has another hash), or " +
			"broken (the cursor's row is intact and what follows it does not continue it: `lost_rows` rows are " +
			"missing inside the chain, or a row was relinked; the rows are forwarded as they stand). " +
			"For truncated and rewritten the forwarder resends from the newest point it acknowledged that the chain still " +
			"holds, so the sink receives the chain as it now stands beside what it already has: two rows with " +
			"one id and different hashes are the evidence, and `cloop hub audit verify --checkpoints` names " +
			"the truncation. Recorded in the control plane's chain whichever chain broke, because the cursor " +
			"is the control plane's.",
	},
}

// Shared payload shapes. These are families whose members all go through one
// emitter and therefore carry one set of keys; listing them once keeps the
// registry from claiming a difference between siblings that does not exist.
var (
	// secretPayload is built by pkg/secretstore's Auditor from a
	// pkg/secretbroker Event. Every key is conditional — the emitter omits
	// what it does not know — except `decision`, which is on every row.
	secretPayload = []string{
		"decision", "subject", "secret_id", "secret_name", "kind", "grant_id",
		"request_id", "lease_id", "executor_id", "project_id", "run_id",
		"constraints", "reason", "task_id", "host", "port", "bytes_up",
		"bytes_down", "expires_at",
	}

	// egressCredentialPayload is secretPayload with the binding a row concerns
	// (Task 20537).
	egressCredentialPayload = []string{
		"decision", "subject", "secret_id", "secret_name", "kind", "binding_id",
		"executor_id", "project_id", "run_id", "constraints", "reason", "host", "port",
	}

	gitProxyPayload = []string{"kind", "session_id", "repo", "project_id", "task_id", "refs", "detail", "reads_project"}

	// gitProxyScanPayload is a push the scan refused (Task 20436): the run it
	// came from, what the scan found and where — objects, paths, commits and
	// the grant and secret each value was delivered through, never a value.
	gitProxyScanPayload = []string{"kind", "session_id", "repo", "project_id", "task_id", "refs", "detail",
		"reads_project", "scan", "run_id", "findings"}

	kubeGuardPayload = []string{
		"kind", "session_id", "cluster", "context", "verb", "resource", "namespace",
		"object", "reason", "project_id", "task_id", "executor_id", "grant_id",
		"lease_id", "detail",
	}

	// ciPayload is a whole pkg/claudeproxy Event, marshalled as-is. That type
	// has no field capable of holding a prompt, a completion or a token, which
	// is what makes marshalling the whole thing safe.
	ciPayload = []string{
		"kind", "session_id", "rule_id", "rule_name", "project", "subject",
		"repository", "ref", "workflow", "actor", "run_id", "method", "path",
		"model", "status", "reason", "input_tokens", "output_tokens", "detail", "at",
	}

	// modelRelayPayload is a run relay session's event (Task 20435): which
	// run, lease, grant and executor it serves, who pays, what kind of
	// credential it spends — never the credential or the session token.
	modelRelayPayload = []string{
		"kind", "session_id", "project", "run_id", "lease_id", "grant_id", "executor_id",
		"payer", "upstream_kind", "method", "path", "model", "status", "reason",
		"input_tokens", "output_tokens", "detail", "at",
	}

	// ciRulePayload is what the CI panel records about a rule change. `models`
	// and `condition` are the two fields that decide who is admitted and what
	// they may call, so they are the ones a reviewer is here for.
	ciRulePayload = []string{
		"rule_id", "rule_name", "repository", "ref", "condition", "models",
		"detail", "error",
	}
	// ciRunPayload is a pipeline's run in a sandbox (Task 20548).
	ciRunPayload = []string{
		"run_id", "session_id", "rule_id", "rule_name", "project", "task_id",
		"pipeline", "run_url", "executor_id", "decision", "reason",
	}

	authzPayload = []string{
		"outcome", "permission", "role", "source", "scope", "subject",
		"method", "path", "binding",
	}

	// sessionPayload covers both emitters: the hub's own session lifecycle, and
	// `cloop hub session revoke`, which adds the selector it matched on and the
	// admin block every CLI mutation carries.
	sessionPayload = []string{
		"event", "session_id", "subject", "email", "actor", "reason", "ip",
		"user_agent", "prior_role", "role", "dropped_claims",
		"issued_at", "selector", "selected", "via", "os_user", "kind", "client",
	}

	// reauthPayload is what a session.reauth row says (Task 20448): the
	// session, the outcome, and either the request a stale sign-in was refused
	// for or the sign-in that answered it.
	reauthPayload = []string{
		"session_id", "subject", "email", "ip", "user_agent", "kind", "client",
		"outcome", "reason", "max_age_seconds", "authenticated_at", "method", "path",
		"replaces", "suppressed",
	}

	// devicePayload is what a device.* row says about a terminal's sign-in:
	// the authorization, who asked for it, and who decided it (Task 20412).
	devicePayload = []string{
		"device_id", "client_ip", "client_user_agent", "client_hostname", "expires_at",
		"session_id", "subject", "email", "ip", "user_agent", "reason", "reauth", "kind", "client",
	}

	// requestRefusalPayload is what a refused request said about where it came
	// from, plus the count of refusals the rate limit did not write.
	requestRefusalPayload = []string{
		"reason", "method", "path", "origin", "sec_fetch_site", "host", "content_type",
		"ip", "user_agent", "session", "open_hub", "own_origin", "suppressed",
	}

	// roleBindingPayload is the binding itself plus the block every hub-admin
	// CLI mutation carries: why, through what, and as which OS user.
	roleBindingPayload = []string{
		"id", "effect", "claim", "value", "role", "project", "executor",
		"binding_reason", "created_at", "created_by", "reason", "via", "os_user",
	}

	// offboardPayload is the identity block every user.offboard* row carries
	// on top of its own counts.
	offboardPayload = []string{"identity", "identity_input", "subjects", "emails", "reason", "via"}

	projectMemberPayload = []string{"project", "project_path", "identity", "team", "role", "previous_role", "reason", "via", "left", "customer"}

	// schedulePayload is what the schedule.create, update and delete rows
	// carry (Task 20544).
	schedulePayload = []string{"id", "project", "owner", "name", "cron", "tz", "enabled", "overlap", "missed", "title",
		"priority", "tags", "requirements", "human_gate", "gate_before", "max_minutes", "next_run_at", "changed",
		"legacy_task_id", "note"}

	// projectReaderPayload is what every project.reader row carries.
	projectReaderPayload = []string{"id", "project", "project_path", "reader", "reader_path", "reason", "via"}

	// projectMovePayload is what every project.move row carries.
	projectMovePayload = []string{"move", "project", "project_path", "source", "target", "phase", "abandon_source",
		"failed_phase", "error", "delivery", "captured_bytes"}
	teamPayload = []string{"team", "name", "idp_group", "scim_group", "previous", "identity", "members", "shares", "customer", "via", "reason", "os_user"}

	// customerPayload is what every customer row carries.
	customerPayload = []string{"customer", "slug", "name", "status", "billing_contact", "idp_group", "scim_group", "previous",
		"identity", "role", "previous_role", "held", "invitation", "kind", "resource", "previous_customer", "via", "reason", "os_user"}

	// customerInvitationPayload is what every invitation row carries (Task
	// 20523).
	customerInvitationPayload = []string{"customer", "invitation", "email", "role", "expires_at", "superseded",
		"identity", "previous_role", "via", "reason", "os_user"}

	// customerBudgetPayload is what the budget rows carry (Task 20527).
	customerBudgetPayload = []string{"customer", "slug", "currency", "mode", "caps", "internal_caps", "thresholds",
		"previous", "amount", "grant", "note", "status", "previous_status", "source", "code", "reasons", "detail",
		"period", "resumes_at", "project", "outcome", "scope", "threshold", "cap", "spent", "via", "reason", "os_user"}

	// billingPayload is what the billing rows carry (Task 20528).
	billingPayload = []string{"provider", "customer", "slug", "state", "provider_customer", "existing", "link_gen",
		"report_from", "previous_provider", "status", "previous_status", "subscription", "detail", "lines", "kinds",
		"from", "to", "key", "keys", "amount", "currency", "day", "pool", "kind", "revision", "provider_ref",
		"attempts", "uncertain_since", "error", "action", "reason", "secret_key_set", "webhook_secret_set", "meters",
		"checkout_prices", "pass_through", "mode", "remote", "via", "os_user", "number", "credit", "client_id_set",
		"client_secret_set", "webhook_id", "environment", "verification", "plan", "default"}
)
