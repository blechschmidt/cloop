package auditaction

// One constant per registered action.
//
// These are what emission sites reference. Writing the literal again at an
// emission site is what tests/arch/auditaction_test.go exists to catch, so a
// new action means a new constant here and a new entry in registry.go —
// adding one without the other fails the build rather than shipping a name no
// consumer can match.
//
// The constants are grouped and ordered to mirror registry.go. Keeping the two
// files in the same order is not cosmetic: it is how a reviewer reads a diff
// that adds an action and sees both halves of it at once.
const (
	// ── task ───────────────────────────────────────────────────────────────

	// ActionTaskUpsert records a task whose audited fields changed.
	ActionTaskUpsert Action = "task.upsert"
	// ActionTaskDelete records a task leaving the plan.
	ActionTaskDelete Action = "task.delete"
	// ActionTaskStatus records a hand-made status change.
	ActionTaskStatus Action = "task.status"
	// ActionTaskDispatch records a task being handed to an executor.
	ActionTaskDispatch Action = "task.dispatch"
	// ActionTaskFinish records a dispatched task reaching a terminal outcome.
	ActionTaskFinish Action = "task.finish"
	// ActionTaskQuarantine records a task marked as a suspected node killer
	// (Task 20391).
	ActionTaskQuarantine Action = "task.quarantine"
	// ActionTaskQuarantineRelease records an explicit reset releasing such a
	// task.
	ActionTaskQuarantineRelease Action = "task.quarantine_release"
	// ActionTaskAttachmentDelete records a person deleting a file attached to
	// a task (Task 20428).
	ActionTaskAttachmentDelete Action = "task.attachment_delete"
	// ActionTaskAttachmentAdd records a person attaching a file to a task: an
	// input file for its agent, or a file for the record (Task 20511).
	ActionTaskAttachmentAdd Action = "task.attachment_add"
	// ActionTaskGateApprove records a person approving a human review gate in
	// a task list, or pre-approving a task that requires approval (Task
	// 20477).
	ActionTaskGateApprove Action = "task.gate_approve"

	// ── run ────────────────────────────────────────────────────────────────

	// ActionRunCapPaused records a run parked by a Claude Code subscription
	// cap, together with when the window reopens.
	ActionRunCapPaused Action = "run.cap_paused"
	// ActionRunCapResumed records the hub restarting such a run once the
	// window rolled over, with no human involved.
	ActionRunCapResumed Action = "run.cap_resumed"
	// ActionRunAdoptRequested records somebody asking a running project's run
	// to adopt the hub's build at its next task boundary (Task 20389).
	ActionRunAdoptRequested Action = "run.adopt_requested"
	// ActionRunReexecuted records a run replacing its own image with a newer
	// build at a task boundary, keeping its process (Task 20389).
	ActionRunReexecuted Action = "run.reexecuted"
	// ActionRunCredentialRefused records a credential the hub minted for a
	// run or a pool presented to a route of the dashboard's API, which takes
	// none of them (Task 20499).
	ActionRunCredentialRefused Action = "run.credential_refused"
	// ActionRunInputFetch records a run seeded into its sandbox fetching one
	// of its tasks' input files from the hub with its session (Task 20511).
	ActionRunInputFetch Action = "run.input_fetch"
	// ActionRunResultUpload records a run seeded into its sandbox sending the
	// hub a file it attached, with its session (Task 20513).
	ActionRunResultUpload Action = "run.result_upload"
	// ActionRunFirewallDenied records, when a run ends, what one deny path of
	// its sandbox's firewall refused in all (Task 20437): one row per run and
	// rule, never one per packet.
	ActionRunFirewallDenied Action = "run.firewall_denied"

	// ── feature ────────────────────────────────────────────────────────────

	// ActionFeatureCreate records a feature worktree being created.
	ActionFeatureCreate Action = "feature.create"
	// ActionFeatureRemove records a feature worktree being removed.
	ActionFeatureRemove Action = "feature.remove"
	// ActionFeaturePROpen records a feature's pull request being opened or
	// updated.
	ActionFeaturePROpen Action = "feature.pr_open"

	// ── requirement ────────────────────────────────────────────────────────

	// ActionRequirementCreate records a requirement added to a project (Task
	// 20458).
	ActionRequirementCreate Action = "requirement.create"
	// ActionRequirementUpdate records a requirement's definition changing.
	ActionRequirementUpdate Action = "requirement.update"
	// ActionRequirementDelete records a requirement leaving the project.
	ActionRequirementDelete Action = "requirement.delete"
	// ActionRequirementCheck records a check run finishing: what it was asked
	// about, where it ran, and what it found.
	ActionRequirementCheck Action = "requirement.check"
	// ActionRequirementVerdict records a person recording a requirement's
	// verdict by hand.
	ActionRequirementVerdict Action = "requirement.verdict"
	// ActionRequirementImport records the project's requirements spec file
	// (.cloop/requirements.yaml) merged into the hub (Task 20459).
	ActionRequirementImport Action = "requirement.import"
	// ActionRequirementDraft records the model drafting requirements from
	// the project's goal or a specification, at a person's request (Task
	// 20462).
	ActionRequirementDraft Action = "requirement.draft"
	// ActionRequirementApprove records a requirement becoming approved: a
	// draft approved, or one reinstated.
	ActionRequirementApprove Action = "requirement.approve"
	// ActionRequirementProve records a run of red-green proofs of
	// requirements' tests ending (Task 20464): where it ran, against which
	// base, and what each proof found.
	ActionRequirementProve Action = "requirement.prove"

	// ── knowledge.source ───────────────────────────────────────────────────

	// ActionKnowledgeSourceCreate records an enterprise knowledge source being
	// connected to the hub (Task 20467).
	ActionKnowledgeSourceCreate Action = "knowledge.source.create"
	// ActionKnowledgeSourceUpdate records a knowledge source's name,
	// configuration, credential reference or enabled state changing.
	ActionKnowledgeSourceUpdate Action = "knowledge.source.update"
	// ActionKnowledgeSourceDelete records a knowledge source being removed,
	// together with everything it had indexed.
	ActionKnowledgeSourceDelete Action = "knowledge.source.delete"
	// ActionKnowledgeSourceBind records a knowledge source being made
	// searchable from a project, or its binding's narrowing changing.
	ActionKnowledgeSourceBind Action = "knowledge.source.bind"
	// ActionKnowledgeSourceUnbind records a project losing a knowledge source.
	ActionKnowledgeSourceUnbind Action = "knowledge.source.unbind"
	// ActionKnowledgeSourceSync records a person asking the hub to sync a
	// knowledge source now (Task 20470).
	ActionKnowledgeSourceSync Action = "knowledge.source.sync"
	// ActionKnowledgeSourceTest records a person trying a knowledge source's
	// connection from the dashboard (Task 20473).
	ActionKnowledgeSourceTest Action = "knowledge.source.test"

	// ── knowledge.run ──────────────────────────────────────────────────────

	// ActionKnowledgeRunSearch records a run searching its project's
	// knowledge with its knowledge session (Task 20472).
	ActionKnowledgeRunSearch Action = "knowledge.run.search"
	// ActionKnowledgeRunGet records a run reading one document of its
	// project's knowledge.
	ActionKnowledgeRunGet Action = "knowledge.run.get"
	// ActionKnowledgeRunCitations records a run asking for another
	// project's citations, which are refused (Task 20499).
	ActionKnowledgeRunCitations Action = "knowledge.run.citations"
	// ActionKnowledgeRunReadOnly records a run finding, at a task boundary,
	// that a project it was given to read no longer lists its project
	// (Task 20501).
	ActionKnowledgeRunReadOnly Action = "knowledge.run.readonly"
	// ActionKnowledgeRunSnapshot records an executor fetching, with a run's
	// session, a snapshot of a project the run was given to read (Task 20501).
	ActionKnowledgeRunSnapshot Action = "knowledge.run.snapshot"

	// ── step ───────────────────────────────────────────────────────────────

	// ActionStepAppend records one execution step's transcript.
	ActionStepAppend Action = "step.append"

	// ── state / config ─────────────────────────────────────────────────────

	// ActionStateSave records a plan-level state write.
	ActionStateSave Action = "state.save"
	// ActionConfigSet records a configuration write.
	ActionConfigSet Action = "config.set"

	// ── executor ───────────────────────────────────────────────────────────

	// ActionExecutorEnroll records an agent joining the fleet.
	ActionExecutorEnroll Action = "executor.enroll"
	// ActionExecutorRevoke records an agent's credential being revoked.
	ActionExecutorRevoke Action = "executor.revoke"
	// ActionExecutorCordon records an executor being closed to new work.
	ActionExecutorCordon Action = "executor.cordon"
	// ActionExecutorUncordon records a cordoned executor returning to service.
	ActionExecutorUncordon Action = "executor.uncordon"
	// ActionExecutorDrain records an executor being told to shed work.
	ActionExecutorDrain Action = "executor.drain"
	// ActionExecutorBind records a project being pinned to one executor.
	ActionExecutorBind Action = "executor.bind"
	// ActionExecutorUnbind records a project's executor pin being cleared.
	ActionExecutorUnbind Action = "executor.unbind"
	// ActionExecutorSandbox records an executor's sandbox configuration being
	// set: whether its payloads run on the device's host or in a container on
	// it, and under which engine, runtime and image (Task 20307).
	//
	// Auditable because it is a change to a containment boundary, which makes it
	// the one executor setting whose *previous* value a reviewer needs. The
	// payload carries both, so "when did this device stop isolating its
	// workloads, and who decided that" is answerable from the trail alone.
	ActionExecutorSandbox Action = "executor.sandbox"
	// ActionExecutorLimits records an executor's resource ceiling being set:
	// the most CPU, memory, disk and processes any one workload on that device
	// may be given, whatever it asks for (Task 20310).
	//
	// Auditable for the reason the sandbox action is: it bounds what code
	// running on that machine can consume, so raising it is a change an
	// incident reviewer needs attributed. The payload carries the previous
	// ceiling as well as the new one, because "who raised the memory cap on
	// the build fleet the day it fell over" is not answerable from the new
	// value alone.
	ActionExecutorLimits Action = "executor.limits"
	// ActionExecutorAudience records a change to who may run work on one
	// executor (Task 20310).
	//
	// The one executor action that is an access-control decision rather than a
	// configuration change. It is emitted for the add and the removal alike,
	// and carries whether the list became restricted or unrestricted as a
	// result — an executor's last audience entry being withdrawn widens access
	// to the whole fleet, which reads as a small edit and is not one.
	ActionExecutorAudience Action = "executor.audience"
	// ActionExecutorLabels records an admin replacing an enrolled device's
	// labels (Task 20432): what a grant issued to a label selector is matched
	// against, so an edit decides which credentials reach the machine.
	//
	// The payload carries the labels before and after, and what re-judging the
	// device's running leases and egress sessions took back — a credential
	// that stopped matching leaves the workloads holding it at the edit, not at
	// the lease's next renewal.
	ActionExecutorLabels Action = "executor.labels"
	// ActionExecutorVirtual records a virtual executor being created, changed
	// or deleted (Task 20345): a sub-executor of a device with its own engine,
	// runtime, IP firewall and host devices.
	//
	// One action for the three verbs, carried in the payload, because a
	// reviewer's question is the same for all of them — "who changed what this
	// sandbox can reach, and which hardware it holds" — and the payload keeps
	// the configuration before and after, so a widened firewall or an added
	// device is legible from the trail alone.
	ActionExecutorVirtual Action = "executor.virtual"
	// ActionExecutorFirewall records a device's firewall rule set being set or
	// cleared (Task 20363): the admin's superset of what any sandbox on that
	// device — on the device itself or on any of its virtual executors — may
	// reach.
	//
	// Auditable for the reason the sandbox action is, and one more: tightening
	// a device rewrites the rule sets saved underneath it, and each of those
	// rewrites is recorded too (executor.virtual with action "constrain",
	// project.firewall with action "constrain"), so this row carries how many
	// there were and a reviewer can find all of them from it.
	ActionExecutorFirewall Action = "executor.firewall"
	// ActionExecutorUpgrade records the control plane asking a device to
	// replace its own binary and restart (Task 20331).
	//
	// Its own name rather than a flavour of state_change, because of the three
	// things this vocabulary says about an executor — a configuration changed,
	// a health state moved, a binary was replaced — only this one is remote
	// code execution. An auditor building a detection rule for "who can make
	// our edge fleet run new code" needs a string to key on, and a name they
	// have to find inside another event's payload is one they will miss.
	ActionExecutorUpgrade Action = "executor.upgrade"
	// ActionExecutorAutoUpdate records a change to the fleet's standing
	// auto-update policy: whether the hub rolls devices forward unattended,
	// onto which release, and how many at a time.
	//
	// Separate from ActionExecutorUpgrade because enabling the policy is not an
	// upgrade — it is a grant of the authority to perform them indefinitely
	// without another human decision. That is the rarer event, and the more
	// interesting one to review.
	ActionExecutorAutoUpdate Action = "executor.autoupdate"
	// ActionExecutorStateChange records a health-state transition nobody asked for.
	ActionExecutorStateChange Action = "executor.state_change"
	// ActionExecutorIsolationVerdict records the isolation probe reaching a
	// verdict on an executor's runtime that differs from the last one recorded
	// for it — the first, or a change: a runtime named kata found to be the
	// host kernel, a contradiction cleared once the runtime was fixed (Task
	// 20439).
	ActionExecutorIsolationVerdict Action = "executor.isolation_verdict"
	// ActionExecutorSandboxPin records a device reporting, at its hello, a
	// different limit on where its payloads run than it last reported (Task
	// 20553): its own operator re-installed it with another --sandbox. The
	// device is the authority on that limit; the row is the hub's record that
	// it moved.
	ActionExecutorSandboxPin Action = "executor.sandbox_pin"
	// ActionExecutorFailover records a session moving off a failed executor.
	ActionExecutorFailover Action = "executor.failover"
	// ActionExecutorFailoverExhausted records a session lost after it had
	// already been re-dispatched as often as executors.failover.max_attempts
	// allows, so nothing re-dispatches it (Task 20391).
	ActionExecutorFailoverExhausted Action = "executor.failover_exhausted"
	// ActionExecutorFailoverRefuted records a failover claim undone by the hub
	// member holding the executor's live session, whose agent says the
	// workload is still running (Task 20512): the claim was made by a process
	// that could not see the agent, and the run continues where it was.
	ActionExecutorFailoverRefuted Action = "executor.failover_refuted"

	// ── executor_pool ──────────────────────────────────────────────────────

	// ActionExecutorPoolCreate records an executor pool being created (Task
	// 20482): a set of ephemeral runners a controller starts on demand.
	ActionExecutorPoolCreate Action = "executor_pool.create"
	// ActionExecutorPoolUpdate records a pool's definition changing: its
	// labels, capabilities, max_runners, owner or workdir root.
	ActionExecutorPoolUpdate Action = "executor_pool.update"
	// ActionExecutorPoolRevoke records a pool being revoked, together with
	// everything that went with it.
	ActionExecutorPoolRevoke Action = "executor_pool.revoke"
	// ActionExecutorPoolAudience records a change to who may run work on a
	// pool's runners.
	ActionExecutorPoolAudience Action = "executor_pool.audience"
	// ActionExecutorPoolCredentialMint records a controller credential being
	// minted for a pool.
	ActionExecutorPoolCredentialMint Action = "executor_pool.credential_mint"
	// ActionExecutorPoolCredentialRevoke records one controller credential
	// being revoked.
	ActionExecutorPoolCredentialRevoke Action = "executor_pool.credential_revoke"
	// ActionExecutorPoolTokenMint records a controller being issued runner
	// tokens.
	ActionExecutorPoolTokenMint Action = "executor_pool.token_mint"
	// ActionExecutorPoolRunnerEnroll records a runner redeeming its token and
	// joining the pool.
	ActionExecutorPoolRunnerEnroll Action = "executor_pool.runner_enroll"
	// ActionExecutorPoolRunnerRetire records a runner being retired: its run
	// settled, it left before it was given one, or its pool was revoked.
	ActionExecutorPoolRunnerRetire Action = "executor_pool.runner_retire"
	// ActionExecutorPoolRunnerRetireRefused records a pool controller naming,
	// for retirement, a runner another pool holds (Task 20499).
	ActionExecutorPoolRunnerRetireRefused Action = "executor_pool.runner_retire_refused"
	// ActionExecutorPoolRunQueue records a project's run entering, leaving or
	// being handed on from a pool's queue.
	ActionExecutorPoolRunQueue Action = "executor_pool.run_queue"
	// ActionExecutorPoolControllerStatus records a pool's controller saying
	// what keeps it from starting runners, or that nothing does any more
	// (Task 20484): a runner volume stuck Pending, a full one.
	ActionExecutorPoolControllerStatus Action = "executor_pool.controller_status"
	// ActionExecutorPoolCordon records an administrator holding a pool or
	// releasing it (Task 20486): while held, its runners are handed no run and
	// its controller is minted no runner.
	ActionExecutorPoolCordon Action = "executor_pool.cordon"

	// ── forwarder ──────────────────────────────────────────────────────────

	// ActionForwarderEnroll records a device forwarder's enrollment token being
	// minted (Task 20429). A forwarder is a minimal on-prem binary that bridges
	// one USB or layer-2 device to the hub and runs no workload; it is not an
	// executor, which is why it has its own action family.
	ActionForwarderEnroll Action = "forwarder.enroll"
	// ActionForwarderRevoke records a forwarder's enrollment token or
	// credential being revoked.
	ActionForwarderRevoke Action = "forwarder.revoke"
	// ActionForwarderExpose records an operator probing a forwarded device
	// through the hub (Task 20430): a stream opened to the forwarder and, for
	// USB, a device list read through it — proof the device is reachable,
	// which hands it to nothing. (Before Task 20430 it opened a loopback
	// import endpoint, which is gone.)
	ActionForwarderExpose Action = "forwarder.expose"
	// ActionForwarderBind records a binding that makes a forwarder's device
	// available to a project's runs, optionally only on one virtual executor
	// (Task 20430) — minted by an operator or by approving a request.
	ActionForwarderBind Action = "forwarder.bind"
	// ActionForwarderUnbind records a binding revoked: by an operator, by the
	// forwarder's own revocation, or by its TTL lapsing. A run holding the
	// device has it detached.
	ActionForwarderUnbind Action = "forwarder.unbind"
	// ActionForwarderBindRequest records a request for a binding, filed
	// through the same request flow as secret grant requests.
	ActionForwarderBindRequest Action = "forwarder.bind_request"
	// ActionForwarderBindRequestApprove, -Deny, -Withdraw and -Expire record
	// a binding request's decision.
	ActionForwarderBindRequestApprove  Action = "forwarder.bind_request_approve"
	ActionForwarderBindRequestDeny     Action = "forwarder.bind_request_deny"
	ActionForwarderBindRequestWithdraw Action = "forwarder.bind_request_withdraw"
	ActionForwarderBindRequestExpire   Action = "forwarder.bind_request_expire"
	// ActionForwarderAttach records a forwarded device attached for a run:
	// the hub relaying the forwarder's stream to the executor that gives it
	// to the run's sandbox.
	ActionForwarderAttach Action = "forwarder.attach"
	// ActionForwarderDetach records a forwarded device taken back from a run,
	// and why: the run ended, the binding or forwarder was revoked, a side
	// disconnected.
	ActionForwarderDetach Action = "forwarder.detach"

	// ── workspace ──────────────────────────────────────────────────────────

	// ActionWorkspaceProvisionStart records the beginning of source provisioning.
	ActionWorkspaceProvisionStart Action = "workspace.provision_start"
	// ActionWorkspaceProvisionEnd records provisioning finishing, with or without an error.
	ActionWorkspaceProvisionEnd Action = "workspace.provision_end"

	// ── sandbox ────────────────────────────────────────────────────────────

	// ActionSandboxImageDenied records an image refused by trust policy.
	ActionSandboxImageDenied Action = "sandbox.image_denied"

	// ── sandbox.attach ─────────────────────────────────────────────────────

	// ActionSandboxAttachOpen records a shell being opened inside a running sandbox.
	ActionSandboxAttachOpen Action = "sandbox.attach.open"
	// ActionSandboxAttachClose records an attached session ending.
	ActionSandboxAttachClose Action = "sandbox.attach.close"
	// ActionSandboxAttachDenied records an attach request being refused.
	ActionSandboxAttachDenied Action = "sandbox.attach.denied"

	// ── secret ─────────────────────────────────────────────────────────────

	// ActionSecretMint records a credential being sealed into a new secret.
	ActionSecretMint Action = "secret.mint"
	// ActionSecretDelete records a secret being destroyed.
	ActionSecretDelete Action = "secret.delete"
	// ActionSecretGrant records authority to lease a secret being written.
	ActionSecretGrant Action = "secret.grant"
	// ActionSecretRevoke records a grant being marked unusable.
	ActionSecretRevoke Action = "secret.revoke"
	// ActionSecretLease records a lease being issued or refused.
	ActionSecretLease Action = "secret.lease"
	// ActionSecretRenew records a live lease being re-issued.
	ActionSecretRenew Action = "secret.renew"
	// ActionSecretRelease records a lease ending in the ordinary way.
	ActionSecretRelease Action = "secret.release"
	// ActionSecretAccessCheck records an access decision against a grant's constraints.
	ActionSecretAccessCheck Action = "secret.access_check"
	// ActionSecretRequest records a self-service access request being filed.
	ActionSecretRequest Action = "secret.request"
	// ActionSecretRequestApprove records a request being approved.
	ActionSecretRequestApprove Action = "secret.request_approve"
	// ActionSecretRequestDeny records a request being refused.
	ActionSecretRequestDeny Action = "secret.request_deny"
	// ActionSecretRequestWithdraw records a requester withdrawing their request.
	ActionSecretRequestWithdraw Action = "secret.request_withdraw"
	// ActionSecretRequestExpire records a request lapsing undecided.
	ActionSecretRequestExpire Action = "secret.request_expire"
	// ActionSecretLeaseSweep records one run of the expired-lease sweeper.
	ActionSecretLeaseSweep Action = "secret.lease.sweep"
	// ActionSecretUnguardedAck records an administrator acknowledging that a
	// kubeconfig grant may be delivered without the Kubernetes access monitor.
	ActionSecretUnguardedAck Action = "secret.unguarded_ack"
	// ActionSecretUnguardedWithdraw records that acknowledgement being taken back.
	ActionSecretUnguardedWithdraw Action = "secret.unguarded_withdraw"
	// ActionSecretShare records a personal secret's owner sharing it with one person.
	ActionSecretShare Action = "secret.share"
	// ActionSecretUnshare records a share ending: stopped, given back, or offboarded.
	ActionSecretUnshare Action = "secret.unshare"

	// ── lease ──────────────────────────────────────────────────────────────

	// ActionLeaseRevokeSent records a revocation being queued for delivery.
	ActionLeaseRevokeSent Action = "lease.revoke_sent"
	// ActionLeaseRevokeAcked records an executor confirming it destroyed the material.
	ActionLeaseRevokeAcked Action = "lease.revoke_acked"
	// ActionLeaseRevokeFailed records a revocation that did not land.
	ActionLeaseRevokeFailed Action = "lease.revoke_failed"
	// ActionLeaseRefresh records a refreshed GitHub App token file reaching —
	// or failing to reach — an executor holding the lease (Task 20375).
	ActionLeaseRefresh Action = "lease.refresh"

	// ── github_app ─────────────────────────────────────────────────────────

	// ActionGitHubAppTokenDestroy records a GitHub App installation token deleted at GitHub.
	ActionGitHubAppTokenDestroy Action = "github_app.token_destroy"

	// ── egress ─────────────────────────────────────────────────────────────

	// ActionEgressGrant records authority to reach the network being written.
	ActionEgressGrant Action = "egress.grant"
	// ActionEgressRevoke records an egress authorisation being withdrawn.
	ActionEgressRevoke Action = "egress.revoke"
	// ActionEgressRedeem records a proxy session being minted against a grant.
	ActionEgressRedeem Action = "egress.redeem"
	// ActionEgressConnect records a connection attempt being evaluated.
	ActionEgressConnect Action = "egress.connect"
	// ActionEgressRequest records an HTTP request passing through the proxy.
	ActionEgressRequest Action = "egress.request"
	// ActionEgressClose records a proxy session closing with its byte counts.
	ActionEgressClose Action = "egress.close"
	// ActionEgressRenew records a live proxy session being renewed for its run.
	ActionEgressRenew Action = "egress.renew"
	// ActionEgressRestore records a proxy session restored with its adopted run.
	ActionEgressRestore Action = "egress.restore"

	// ── egress_credential ──────────────────────────────────────────────────

	// ActionEgressCredentialCreate records a proxy-only credential being
	// minted, or its document refused (Task 20537).
	ActionEgressCredentialCreate Action = "egress_credential.create"
	// ActionEgressCredentialBind records an injection binding tying one to a
	// project's destinations, or the attempt being refused.
	ActionEgressCredentialBind Action = "egress_credential.bind"
	// ActionEgressCredentialUnbind records an injection binding ending.
	ActionEgressCredentialUnbind Action = "egress_credential.unbind"
	// ActionEgressCredentialUse records the egress proxy opening one to
	// present on a run's behalf.
	ActionEgressCredentialUse Action = "egress_credential.use"
	// ActionEgressCredentialRefuse records one being asked for and not
	// handed over.
	ActionEgressCredentialRefuse Action = "egress_credential.refuse"
	// ActionEgressCredentialHostKeys records the hub fetching an SSH
	// server's host keys for an SSH credential's pin (Task 20542).
	ActionEgressCredentialHostKeys Action = "egress_credential.host_keys"

	// ── gitproxy ───────────────────────────────────────────────────────────

	// ActionGitProxySessionMinted records a git proxy session being created.
	ActionGitProxySessionMinted Action = "gitproxy.session_minted"
	// ActionGitProxySessionClosed records a git proxy session ending.
	ActionGitProxySessionClosed Action = "gitproxy.session_closed"
	// ActionGitProxySessionRestored records a git proxy session restored with its adopted run.
	ActionGitProxySessionRestored Action = "gitproxy.session_restored"
	// ActionGitProxySessionRenewed records a workspace's git proxy session
	// renewed while its run lives (Task 20422).
	ActionGitProxySessionRenewed Action = "gitproxy.session_renewed"
	// ActionGitProxyPushAllowed records a push admitted by branch policy.
	ActionGitProxyPushAllowed Action = "gitproxy.push_allowed"
	// ActionGitProxyPushDenied records a push refused by branch policy.
	ActionGitProxyPushDenied Action = "gitproxy.push_denied"
	// ActionGitProxyPushSecretRefused records a push refused because it
	// carries a credential the session's run was given (Task 20436).
	ActionGitProxyPushSecretRefused Action = "gitproxy.push_secret_refused"
	// ActionGitProxyFetch records a read passing through the proxy.
	ActionGitProxyFetch Action = "gitproxy.fetch"
	// ActionGitProxyRejected records a request refused before policy evaluation.
	ActionGitProxyRejected Action = "gitproxy.rejected"

	// ── kubeguard ──────────────────────────────────────────────────────────

	// ActionKubeGuardSessionMinted records a Kubernetes proxy session being created.
	ActionKubeGuardSessionMinted Action = "kubeguard.session_minted"
	// ActionKubeGuardSessionClosed records a Kubernetes proxy session ending.
	ActionKubeGuardSessionClosed Action = "kubeguard.session_closed"
	// ActionKubeGuardSessionRestored records a Kubernetes proxy session restored with its adopted run.
	ActionKubeGuardSessionRestored Action = "kubeguard.session_restored"
	// ActionKubeGuardRequestDenied records a Kubernetes request refused by policy.
	ActionKubeGuardRequestDenied Action = "kubeguard.request_denied"
	// ActionKubeGuardRequestAllowed records a Kubernetes request admitted by policy.
	ActionKubeGuardRequestAllowed Action = "kubeguard.request_allowed"
	// ActionKubeGuardRejected records a request refused before its session was identified.
	ActionKubeGuardRejected Action = "kubeguard.rejected"

	// ── ci ─────────────────────────────────────────────────────────────────

	// ActionCIRejected records a relay request refused before a session existed.
	ActionCIRejected Action = "ci.rejected"
	// ActionCISessionMinted records a relay session being issued to a pipeline.
	ActionCISessionMinted Action = "ci.session.minted"
	// ActionCISessionClosed records a relay session ending.
	ActionCISessionClosed Action = "ci.session.closed"
	// ActionCISessionRevoked records an operator revoking a live relay session.
	ActionCISessionRevoked Action = "ci.session.revoked"
	// ActionCISessionSuspended records a hub process that stops serving a recorded relay session without ending it there: it is stopping gracefully, or another process closed or took over the record.
	ActionCISessionSuspended Action = "ci.session.suspended"
	// ActionCISessionRestored records a recorded relay session restored by the hub process that received its next call.
	ActionCISessionRestored Action = "ci.session.restored"
	// ActionCIExchangeAccepted records a pipeline's OIDC token being exchanged.
	ActionCIExchangeAccepted Action = "ci.exchange.accepted"
	// ActionCIExchangeRejected records a token exchange being refused.
	ActionCIExchangeRejected Action = "ci.exchange.rejected"
	// ActionCIRelayAllowed records a relayed API call being forwarded.
	ActionCIRelayAllowed Action = "ci.relay.allowed"
	// ActionCIRelayDenied records a relayed API call being refused.
	ActionCIRelayDenied Action = "ci.relay.denied"
	// ActionCIRuleCreated records an allowlist rule being added.
	ActionCIRuleCreated Action = "ci.rule.created"
	// ActionCIRuleUpdated records an allowlist rule being edited.
	ActionCIRuleUpdated Action = "ci.rule.updated"
	// ActionCIRuleDeleted records an allowlist rule being removed.
	ActionCIRuleDeleted Action = "ci.rule.deleted"
	// ActionCIConfigUpdated records the relay's own settings changing.
	ActionCIConfigUpdated Action = "ci.config.updated"
	// ActionCIRunRequested records a pipeline handing its rule's project a task to run in a sandbox.
	ActionCIRunRequested Action = "ci.run.requested"
	// ActionCIRunDecided records what became of a pipeline's run: started, joined, handed to another member, held or refused.
	ActionCIRunDecided Action = "ci.run.decided"

	// ── model_relay ────────────────────────────────────────────────────────

	// ActionModelRelaySessionMinted records a run dispatched with a model relay session in place of its Claude credential.
	ActionModelRelaySessionMinted Action = "model_relay.session.minted"
	// ActionModelRelaySessionClosed records a run's relay session ending.
	ActionModelRelaySessionClosed Action = "model_relay.session.closed"
	// ActionModelRelaySessionSuspended records a hub process that stops serving a recorded relay session without ending it.
	ActionModelRelaySessionSuspended Action = "model_relay.session.suspended"
	// ActionModelRelaySessionRestored records the process adopting a run restoring its relay session with the lease.
	ActionModelRelaySessionRestored Action = "model_relay.session.restored"
	// ActionModelRelayDenied records a relayed model call refused before it reached the API.
	ActionModelRelayDenied Action = "model_relay.denied"
	// ActionModelRelayRejected records a call presenting the token of an ended relay session.
	ActionModelRelayRejected Action = "model_relay.rejected"
	// ActionModelRelayUsageGap records a relayed run whose reported usage differs from the relay's count.
	ActionModelRelayUsageGap Action = "model_relay.usage_gap"
	// ActionModelRelayNotRelayed records a run the relay would serve dispatched with its credential delivered as before.
	ActionModelRelayNotRelayed Action = "model_relay.not_relayed"
	// ActionModelRelayModelsSet records a project's own model allowlist for its relayed runs changing.
	ActionModelRelayModelsSet Action = "model_relay.models_set"

	// ── authz ──────────────────────────────────────────────────────────────

	// ActionAuthzGranted records a privileged permission being exercised.
	ActionAuthzGranted Action = "authz.granted"
	// ActionAuthzDenied records a permission check refusing a caller.
	ActionAuthzDenied Action = "authz.denied"

	// ── api_token ──────────────────────────────────────────────────────────

	// ActionAPITokenCreated records a token or glasses link being minted.
	ActionAPITokenCreated Action = "api_token.created"
	// ActionAPITokenRevoked records a token or glasses link being revoked.
	ActionAPITokenRevoked Action = "api_token.revoked"
	// ActionAPITokenAuthFailed records a presented token failing to authenticate.
	ActionAPITokenAuthFailed Action = "api_token.auth_failed"
	// ActionAPITokenCreateDenied records a mint refused by the anti-escalation check.
	ActionAPITokenCreateDenied Action = "api_token.create_denied"
	// ActionAPITokenApproved records an administrator approving a token minted
	// with no role policy in force (Task 20422).
	ActionAPITokenApproved Action = "api_token.approved"
	// ActionAPITokenApproveDenied records such an approval refused.
	ActionAPITokenApproveDenied Action = "api_token.approve_denied"

	// ── static_token ───────────────────────────────────────────────────────

	// ActionStaticTokenRetired records the static admin token being retired:
	// every hub member refuses it from then on, without a restart (Task 20406).
	ActionStaticTokenRetired Action = "static_token.retired"

	// ── session ────────────────────────────────────────────────────────────

	// ActionSessionCreated records a sign-in completing.
	ActionSessionCreated Action = "session.created"
	// ActionSessionExpired records the janitor removing a deadline-expired session.
	ActionSessionExpired Action = "session.expired"
	// ActionSessionRevoked records a logout or an operator termination.
	ActionSessionRevoked Action = "session.revoked"
	// ActionSessionIdPRevoked records the IdP reporting the authorisation is gone.
	ActionSessionIdPRevoked Action = "session.idp_revoked"
	// ActionSessionRoleNarrowed records a re-assertion demoting a live session.
	ActionSessionRoleNarrowed Action = "session.role_narrowed"
	// ActionSessionClaimsUnverified records the hub failing to reach the IdP.
	ActionSessionClaimsUnverified Action = "session.claims_unverified"
	// ActionSessionClaimsRejected records the IdP refusing a re-assertion.
	ActionSessionClaimsRejected Action = "session.claims_rejected"
	// ActionSessionClaimsStale records a privileged operation blocked on claim age.
	ActionSessionClaimsStale Action = "session.claims_stale"
	// ActionSessionRenewalMismatch records a silent renewal answered for a
	// different subject than the session's, which leaves the session as it was.
	ActionSessionRenewalMismatch Action = "session.renewal_mismatch"
	// ActionSessionReauth records a privileged request refused for want of a
	// recent sign-in, and the confirm-it's-you sign-in that answers it.
	ActionSessionReauth Action = "session.reauth"

	// ── device ─────────────────────────────────────────────────────────────

	// ActionDeviceCodeIssued records a terminal asking for a sign-in code
	// (`cloop login`, Task 20412).
	ActionDeviceCodeIssued Action = "device.code_issued"
	// ActionDeviceApproved records a signed-in browser approving a terminal's
	// code, and the CLI session it became.
	ActionDeviceApproved Action = "device.approved"
	// ActionDeviceDenied records a terminal's code denied — in the browser, or
	// by the hub on the approver's behalf.
	ActionDeviceDenied Action = "device.denied"

	// ── request ────────────────────────────────────────────────────────────

	// ActionRequestOriginRefused records a state-changing request or a
	// WebSocket handshake refused because a page on another origin made it
	// (Task 20394).
	ActionRequestOriginRefused Action = "request.origin_refused"
	// ActionRequestHostRefused records a hub without sign-in refusing a Host
	// it does not answer to — the shape DNS rebinding takes (Task 20394).
	ActionRequestHostRefused Action = "request.host_refused"

	// ── role_binding ───────────────────────────────────────────────────────

	// ActionRoleBindingGranted records a runtime binding granting a role.
	ActionRoleBindingGranted Action = "role_binding.granted"
	// ActionRoleBindingDenied records a runtime binding taking a role away.
	ActionRoleBindingDenied Action = "role_binding.denied"
	// ActionRoleBindingDeleted records a runtime binding being removed.
	ActionRoleBindingDeleted Action = "role_binding.deleted"

	// ── quota ──────────────────────────────────────────────────────────────

	// ActionQuotaDenied records admission control refusing an operation.
	ActionQuotaDenied Action = "quota.denied"
	// ActionQuotaOverrideSet records a per-identity quota override being written.
	ActionQuotaOverrideSet Action = "quota.override_set"
	// ActionQuotaOverrideCleared records an override being removed.
	ActionQuotaOverrideCleared Action = "quota.override_cleared"
	// ActionQuotaSpendRefused records a run stopped for exceeding a spend limit.
	ActionQuotaSpendRefused Action = "quota.spend_refused"
	// ActionQuotaBudgetShare records a person sharing their daily budget with
	// another person, or changing a share's caps (Task 20535).
	ActionQuotaBudgetShare Action = "quota.budget_share"
	// ActionQuotaBudgetUnshare records a budget share ending.
	ActionQuotaBudgetUnshare Action = "quota.budget_unshare"
	// ActionQuotaBudgetShareUsed records a run starting to spend a budget
	// shared with the person it runs for.
	ActionQuotaBudgetShareUsed Action = "quota.budget_share_used"

	// ── resource_ceiling ───────────────────────────────────────────────────

	// ActionResourceCeilingSet records a per-project resource ceiling being
	// written (Task 20301).
	//
	// Beside the quota overrides above, and for the same reason they are on the
	// trail: the authority to edit one is the authority to decide how much of
	// the machine a tenant gets. The fleet ceiling has no action of its own
	// because it is not editable at runtime — it comes from config.yaml, which
	// is reviewed and deployed rather than written through an API.
	ActionResourceCeilingSet Action = "resource_ceiling.set"
	// ActionResourceCeilingCleared records a per-project ceiling being removed,
	// after which the project is bounded by the fleet ceiling alone.
	ActionResourceCeilingCleared Action = "resource_ceiling.cleared"

	// ── sealing_key ────────────────────────────────────────────────────────

	// ActionSealingKeyRotated records the secret store's sealing key being rotated.
	ActionSealingKeyRotated Action = "sealing_key.rotated"
	// ActionSealingKeyRetired records a superseded sealing key being retired.
	ActionSealingKeyRetired Action = "sealing_key.retired"
	// ActionSealingKeyEscrowed records CLOOP_SECRET_KEY being escrowed under
	// an operator's passphrase, or an escrow being recorded again after a
	// restore (Task 20410).
	ActionSealingKeyEscrowed Action = "sealing_key.escrowed"
	// ActionSealingKeyRootChanged records a change of CLOOP_SECRET_KEY itself
	// being finished: every sealed row moved onto a key of the new root, and
	// every key of the previous root retired (Task 20425).
	ActionSealingKeyRootChanged Action = "sealing_key.root_changed"
	// ActionSealingKeyKMSRewrapped records a key-encryption key held by a KMS
	// being wrapped again under the KMS's current key, after a rotation of
	// the KMS key (Task 20433).
	ActionSealingKeyKMSRewrapped Action = "sealing_key.kms_rewrapped"

	// ── hub_ca ─────────────────────────────────────────────────────────────

	// ActionHubCAMinted records the hub minting its own certificate authority
	// (tls: auto, Task 20409).
	ActionHubCAMinted Action = "hub_ca.minted"
	// ActionHubCALeafIssued records the hub issuing a credential monitor's
	// serving certificate from its CA.
	ActionHubCALeafIssued Action = "hub_ca.leaf_issued"
	// ActionHubCARotationStaged records a CA minted to replace the hub's,
	// which every sandbox dispatched from then on trusts beside it (Task
	// 20438).
	ActionHubCARotationStaged Action = "hub_ca.rotation_staged"
	// ActionHubCARotationActivated records the staged CA becoming the one the
	// credential monitors' certificates are issued from.
	ActionHubCARotationActivated Action = "hub_ca.rotation_activated"
	// ActionHubCAPreviousRetired records the replaced CA retired: out of every
	// bundle, its sealed key destroyed.
	ActionHubCAPreviousRetired Action = "hub_ca.previous_retired"
	// ActionHubCARotationAbandoned records a staged CA destroyed without
	// being activated.
	ActionHubCARotationAbandoned Action = "hub_ca.rotation_abandoned"
	// ActionHubCAEmergencyRotated records an emergency rotation: every CA
	// replaced at once by a fresh one, and the runs that trusted only the
	// replaced ones named for their proxy sessions to be ended.
	ActionHubCAEmergencyRotated Action = "hub_ca.emergency_rotated"
	// ActionHubCASessionsEnded records a hub member ending the proxy sessions
	// of runs an emergency rotation named.
	ActionHubCASessionsEnded Action = "hub_ca.sessions_ended"

	// ── oidc ───────────────────────────────────────────────────────────────

	// ActionOIDCConfigUpdated records the hub's single sign-on configuration
	// being changed.
	ActionOIDCConfigUpdated Action = "oidc.config.updated"
	// ActionOIDCRBACEnforced records an admin enforcing deny-by-default on a
	// hub whose single sign-on ran without a role policy.
	ActionOIDCRBACEnforced Action = "oidc.rbac.enforced"

	// ── telemetry ──────────────────────────────────────────────────────────

	// ActionTelemetryConfigUpdated records front-end telemetry collection
	// being switched on or off, or narrowed to particular front ends.
	ActionTelemetryConfigUpdated Action = "telemetry.config.updated"

	// ── notifications ──────────────────────────────────────────────────────

	// ActionNotificationsConfigUpdated records the webhooks approval notices
	// are posted to (Task 20427) being changed from Settings.
	ActionNotificationsConfigUpdated Action = "notifications.config.updated"

	// ── disk ───────────────────────────────────────────────────────────────

	// ActionDiskFloorUpdated records the hub's free-space floor
	// (orchestrator.min_free_disk_mb, Task 20381) being changed from Settings.
	ActionDiskFloorUpdated Action = "disk.floor.updated"

	// ── stt.credential ─────────────────────────────────────────────────────

	// ActionSTTCredentialSet records the speech-to-text key being configured.
	ActionSTTCredentialSet Action = "stt.credential.set"
	// ActionSTTCredentialCleared records the speech-to-text key being removed.
	ActionSTTCredentialCleared Action = "stt.credential.cleared"

	// ── user ───────────────────────────────────────────────────────────────

	// ActionUserOffboard is the offboarding summary row.
	ActionUserOffboard Action = "user.offboard"
	// ActionUserOffboardSession records sessions revoked during offboarding.
	ActionUserOffboardSession Action = "user.offboard_session"
	// ActionUserOffboardToken records API tokens revoked during offboarding.
	ActionUserOffboardToken Action = "user.offboard_token"
	// ActionUserOffboardGlasses records glasses links revoked during offboarding.
	ActionUserOffboardGlasses Action = "user.offboard_glasses"
	// ActionUserOffboardDeny records deny bindings written during offboarding.
	ActionUserOffboardDeny Action = "user.offboard_deny"
	// ActionUserOffboardMembership records project memberships dropped during offboarding.
	ActionUserOffboardMembership Action = "user.offboard_membership"
	// ActionUserOffboardBudgetShare records budget shares removed during
	// offboarding (Task 20535).
	ActionUserOffboardBudgetShare Action = "user.offboard_budget_share"
	// ActionUserOffboardLease records secret leases released during offboarding.
	ActionUserOffboardLease Action = "user.offboard_lease"
	// ActionUserOffboardTask records tasks stopped during offboarding.
	ActionUserOffboardTask Action = "user.offboard_task"
	// ActionUserOffboardProject records projects reported as needing a new owner.
	ActionUserOffboardProject Action = "user.offboard_project"
	// ActionUserOffboardGrant records grants over the identity's personal
	// secrets revoked during offboarding (Task 20400).
	ActionUserOffboardGrant Action = "user.offboard_grant"
	// ActionUserOffboardSecret records the identity's personal secrets
	// destroyed during offboarding.
	ActionUserOffboardSecret Action = "user.offboard_secret"
	// ActionUserOffboardRequest records the identity's pending grant requests
	// withdrawn during offboarding.
	ActionUserOffboardRequest Action = "user.offboard_request"
	// ActionUserOffboardClaude records the identity's Claude Code logins
	// cancelled, logged out and removed — or kept — on every hub member.
	ActionUserOffboardClaude Action = "user.offboard_claude"
	// ActionUserOffboardHold records an offboarding run under a legal hold,
	// and what it kept.
	ActionUserOffboardHold Action = "user.offboard_hold"
	// ActionUserClaudeHomeSwept records a hub member removing, from its own
	// tree, the Claude Code home of an identity the control plane denies —
	// a copy no offboarding reached (Task 20422).
	ActionUserClaudeHomeSwept Action = "user.claude_home_swept"
	// ActionUserHoldPlace records a legal hold placed on an identity, which
	// every later offboarding of it honours (Task 20415).
	ActionUserHoldPlace Action = "user.hold_place"
	// ActionUserHoldRelease records a legal hold released.
	ActionUserHoldRelease Action = "user.hold_release"

	// ── scim ───────────────────────────────────────────────────────────────

	// ActionSCIMCredentialCreate records a SCIM bearer credential minted for
	// an identity provider (Task 20415).
	ActionSCIMCredentialCreate Action = "scim.credential_create"
	// ActionSCIMCredentialRotate records a SCIM credential's secret replaced.
	ActionSCIMCredentialRotate Action = "scim.credential_rotate"
	// ActionSCIMCredentialRevoke records a SCIM credential revoked.
	ActionSCIMCredentialRevoke Action = "scim.credential_revoke"
	// ActionSCIMRequestRefused records a request to /scim/v2 refused before it
	// reached the directory: no credential, a wrong or revoked one, the rate
	// limit, or a hub without single sign-on.
	ActionSCIMRequestRefused Action = "scim.request_refused"
	// ActionSCIMUserCreate records a user provisioned.
	ActionSCIMUserCreate Action = "scim.user_create"
	// ActionSCIMUserUpdate records a provisioned user's attributes changed.
	ActionSCIMUserUpdate Action = "scim.user_update"
	// ActionSCIMUserSuspend records a user deactivated at the identity
	// provider, and everything the hub severed in the same transaction.
	ActionSCIMUserSuspend Action = "scim.user_suspend"
	// ActionSCIMUserSuspendIncomplete records a part of a suspension that
	// could not join its transaction and failed: a lease, a task.
	ActionSCIMUserSuspendIncomplete Action = "scim.user_suspend_incomplete"
	// ActionSCIMUserReactivate records a user reactivated at the identity
	// provider, and what the lift restored.
	ActionSCIMUserReactivate Action = "scim.user_reactivate"
	// ActionSCIMUserDelete records a user deleted at the identity provider.
	ActionSCIMUserDelete Action = "scim.user_delete"
	// ActionSCIMUserOffboardExpired records the full offboarding of a user
	// inactive for ui.oidc.scim.offboard_after_days.
	ActionSCIMUserOffboardExpired Action = "scim.user_offboard_expired"
	// ActionSCIMMatchAmbiguous records a provisioned user who matches more
	// than one hub identity, and that the hub refused to choose.
	ActionSCIMMatchAmbiguous Action = "scim.match_ambiguous"
	// ActionSCIMGroupCreate records a group provisioned.
	ActionSCIMGroupCreate Action = "scim.group_create"
	// ActionSCIMGroupUpdate records a provisioned group renamed or otherwise
	// changed.
	ActionSCIMGroupUpdate Action = "scim.group_update"
	// ActionSCIMGroupMembers records members added to or removed from a
	// provisioned group.
	ActionSCIMGroupMembers Action = "scim.group_members"
	// ActionSCIMGroupDelete records a provisioned group deleted.
	ActionSCIMGroupDelete Action = "scim.group_delete"

	// ── project ────────────────────────────────────────────────────────────

	// ActionProjectCreate records a project created through the hub — the
	// dashboard's New Project, or `cloop remote init` — or a creation refused
	// because of where it would have put the project (Task 20418).
	ActionProjectCreate Action = "project.create"
	// ActionProjectDelete records a project removed from the hub, whether its
	// directory was deleted with it, and a ?delete_root=true the hub refused.
	ActionProjectDelete Action = "project.delete"
	// ActionProjectFirewall records a project's firewall rule set being set,
	// cleared, or narrowed to fit a tightened executor (Task 20363) — the
	// innermost level, which a project's maintainers edit and which may only
	// narrow the executor's.
	ActionProjectFirewall Action = "project.firewall"
	// ActionProjectExposeThinking records the project's "expose thinking"
	// option being switched on or off in the dashboard (Task 20559): from then
	// on whoever may see the project is, or no longer is, shown what its agent
	// thinks and does while it works.
	ActionProjectExposeThinking Action = "project.expose_thinking"

	// ── project.move ───────────────────────────────────────────────────────

	// ActionProjectMoveStart records a person starting a project move from
	// one executor to another (Task 20494).
	ActionProjectMoveStart Action = "project.move.start"
	// ActionProjectMoveSwitch records a move switching the project's binding
	// to its target, with the path-keyed rows that go with it.
	ActionProjectMoveSwitch Action = "project.move.switch"
	// ActionProjectMoveDone records a move ending verified: the target holds
	// what was captured.
	ActionProjectMoveDone Action = "project.move.done"
	// ActionProjectMoveFail records a move ending failed before its switch,
	// the binding unchanged.
	ActionProjectMoveFail Action = "project.move.fail"
	// ActionProjectMoveRollback records a move whose seed or verification
	// failed after the switch putting the binding back.
	ActionProjectMoveRollback Action = "project.move.rollback"
	// ActionProjectMoveCleanup records a person removing what a move kept:
	// its hidden refs and its bundle.
	ActionProjectMoveCleanup Action = "project.move.cleanup"

	// ── project.member ─────────────────────────────────────────────────────

	// ActionProjectMemberGrant records an identity joining a project's roster.
	ActionProjectMemberGrant Action = "project.member.grant"
	// ActionProjectMemberChange records a member's role on a project changing.
	ActionProjectMemberChange Action = "project.member.change"
	// ActionProjectMemberRevoke records a maintainer removing a member.
	ActionProjectMemberRevoke Action = "project.member.revoke"
	// ActionProjectMemberLeave records a member removing themselves.
	ActionProjectMemberLeave Action = "project.member.leave"

	// ── project.reader ─────────────────────────────────────────────────────

	// ActionProjectReaderAdd records a project added to another project's
	// readers list: from then on it may read that project (Task 20498).
	ActionProjectReaderAdd Action = "project.reader.add"
	// ActionProjectReaderRemove records a project taken off another project's
	// readers list, by a person or because one of the two left the hub.
	ActionProjectReaderRemove Action = "project.reader.remove"

	// ── schedule ───────────────────────────────────────────────────────────

	// ActionScheduleCreate records a schedule added to a project, or migrated
	// from a recurring task (Task 20544).
	ActionScheduleCreate Action = "schedule.create"
	// ActionScheduleUpdate records a schedule's definition changing, or the
	// schedule being enabled or disabled.
	ActionScheduleUpdate Action = "schedule.update"
	// ActionScheduleDelete records a schedule deleted: it fires no more.
	ActionScheduleDelete Action = "schedule.delete"
	// ActionScheduleFired records a schedule's firing creating a task.
	ActionScheduleFired Action = "schedule.fired"
	// ActionScheduleSkipped records a schedule's firing that created no task:
	// its overlap or missed-run policy skipped it, a gate refused the run it
	// would have started, or its owner may no longer be acted for (Task
	// 20545).
	ActionScheduleSkipped Action = "schedule.skipped"
	// ActionScheduleDisabled records cloop disabling a schedule by itself:
	// its owner may no longer be acted for, or its stored definition stopped
	// compiling (Task 20545).
	ActionScheduleDisabled Action = "schedule.disabled"
	// ActionScheduleRun records a person firing a schedule out of turn: "Run
	// now" (Task 20546).
	ActionScheduleRun Action = "schedule.run"

	// ── team ───────────────────────────────────────────────────────────────

	// ActionTeamCreate records an administrator creating a team (Task 20478).
	ActionTeamCreate Action = "team.create"
	// ActionTeamUpdate records a team renamed, or relinked to another group.
	ActionTeamUpdate Action = "team.update"
	// ActionTeamDelete records a team deleted, with every project share naming it.
	ActionTeamDelete Action = "team.delete"
	// ActionTeamMemberAdd records a person added to a team by name.
	ActionTeamMemberAdd Action = "team.member.add"
	// ActionTeamMemberRemove records a person taken off a team.
	ActionTeamMemberRemove Action = "team.member.remove"

	// ── customer ───────────────────────────────────────────────────────────

	// ActionCustomerCreate records a hub administrator creating a customer
	// account (Task 20522).
	ActionCustomerCreate Action = "customer.create"
	// ActionCustomerUpdate records a customer renamed, its billing contact
	// changed, or relinked to another identity-provider or SCIM group.
	ActionCustomerUpdate Action = "customer.update"
	// ActionCustomerSuspend records a customer suspended: its projects start
	// no new run and its people reach none of what it owns.
	ActionCustomerSuspend Action = "customer.suspend"
	// ActionCustomerResume records a suspended customer made active again.
	ActionCustomerResume Action = "customer.resume"
	// ActionCustomerClose records a customer closed for good.
	ActionCustomerClose Action = "customer.close"
	// ActionCustomerMemberAdd records a person added to a customer by name,
	// or their role on it changed.
	ActionCustomerMemberAdd Action = "customer.member.add"
	// ActionCustomerMemberRemove records a person taken off a customer.
	ActionCustomerMemberRemove Action = "customer.member.remove"
	// ActionCustomerAssign records a project, executor, executor pool or team
	// moved to a customer, or off one.
	ActionCustomerAssign Action = "customer.assign"
	// ActionCustomerMemberRelease records a hub administrator letting go a
	// person a customer's administrator had taken off the customer, who was
	// held at the boundary until then (Task 20523).
	ActionCustomerMemberRelease Action = "customer.member.release"
	// ActionCustomerInvitationCreate records a customer's administrator, or a
	// hub administrator, inviting a person into the customer by email (Task
	// 20523).
	ActionCustomerInvitationCreate Action = "customer.invitation.create"
	// ActionCustomerInvitationRevoke records an invitation withdrawn before it
	// was used.
	ActionCustomerInvitationRevoke Action = "customer.invitation.revoke"
	// ActionCustomerInvitationAccept records the invited person signing in
	// and joining the customer through the invitation.
	ActionCustomerInvitationAccept Action = "customer.invitation.accept"

	// ActionCustomerBudgetSet records a hub administrator setting the
	// provider's half of a customer's budget: its caps, mode, alert
	// thresholds and currency, or clearing the caps (Task 20527).
	ActionCustomerBudgetSet Action = "customer.budget.set"
	// ActionCustomerBudgetInternalSet records a customer's administrator, or
	// a hub administrator for them, setting the caps the customer keeps for
	// itself at or below the provider's.
	ActionCustomerBudgetInternalSet Action = "customer.budget.internal_set"
	// ActionCustomerCreditGrant records prepaid credit granted to a customer,
	// or an earlier grant corrected.
	ActionCustomerCreditGrant Action = "customer.credit.grant"
	// ActionCustomerBillingSet records a customer's billing status changed:
	// active, past_due or suspended.
	ActionCustomerBillingSet Action = "customer.billing.set"
	// ActionCustomerBudgetHold records the hub starting to hold a customer's
	// runs, or holding them for other reasons than before: a cap that stops
	// runs reached, credit used up, a billing account past due or suspended.
	ActionCustomerBudgetHold Action = "customer.budget.hold"
	// ActionCustomerBudgetRelease records a hold on a customer's runs lifted.
	ActionCustomerBudgetRelease Action = "customer.budget.release"
	// ActionCustomerBudgetRunHeld records one project's run a customer's hold
	// kept from starting, or stopped at a task boundary.
	ActionCustomerBudgetRunHeld Action = "customer.budget.run_held"
	// ActionCustomerBudgetThreshold records a customer's spend crossing one of
	// its budget's alert thresholds, once per threshold, cap and period.
	ActionCustomerBudgetThreshold Action = "customer.budget.threshold"
	// ActionCustomerMarkupSet records a hub administrator setting the markup
	// charged on a customer's cloud cost, or removing it (Task 20530).
	ActionCustomerMarkupSet Action = "customer.markup.set"

	// ── billing ────────────────────────────────────────────────────────────

	// ActionBillingConfigure records a hub administrator setting or changing
	// the billing system the hub reports usage to, its credentials or its
	// meters (Task 20528).
	ActionBillingConfigure Action = "billing.configure"
	// ActionBillingClear records the billing system turned off and its
	// credentials removed from the secret store.
	ActionBillingClear Action = "billing.clear"
	// ActionBillingAccountLink records a customer linked to an account at the
	// billing system: asked for, and done.
	ActionBillingAccountLink Action = "billing.account.link"
	// ActionBillingAccountUnlink records a customer no longer billed through
	// the billing system.
	ActionBillingAccountUnlink Action = "billing.account.unlink"
	// ActionBillingStatusChange records the billing system's word on a
	// customer's account changing: active, trialing, past_due, unpaid or
	// canceled.
	ActionBillingStatusChange Action = "billing.status.change"
	// ActionBillingUsageReport records a customer's usage reported to the
	// billing system's meters.
	ActionBillingUsageReport Action = "billing.usage.report"
	// ActionBillingPassThroughInvoice records cloud cost passed through to a
	// customer, or its markup, added to the customer's next invoice.
	ActionBillingPassThroughInvoice Action = "billing.pass_through.invoice"
	// ActionBillingInvoiceSend records an invoice the hub made for a
	// customer's billing period, made and sent by a billing system that bills
	// by invoice.
	ActionBillingInvoiceSend Action = "billing.invoice.send"
	// ActionBillingJournalUnconfirmed records a report the hub sent without
	// an answer longer ago than the billing system keeps idempotency keys:
	// it is not sent again until a person decides.
	ActionBillingJournalUnconfirmed Action = "billing.journal.unconfirmed"
	// ActionBillingJournalResolve records a person settling such a report:
	// delivered, to be sent again, or skipped.
	ActionBillingJournalResolve Action = "billing.journal.resolve"
	// ActionBillingWebhookRefuse records a notification to the billing
	// webhook refused for its signature.
	ActionBillingWebhookRefuse Action = "billing.webhook.refuse"
	// ActionBillingSessionOpen records a page the billing system hosts
	// opened for a customer: a checkout or the customer portal.
	ActionBillingSessionOpen Action = "billing.session.open"

	// ── audit ──────────────────────────────────────────────────────────────

	// ActionAuditGap records audit events that could not be appended to the
	// chain it is written in: how many, of which actions, when and why
	// (Task 20404).
	ActionAuditGap Action = "audit.gap"
	// ActionAuditRestored records a database restored from a backup, in the
	// chain that was restored: the history it gave up, who and why
	// (Task 20410).
	ActionAuditRestored Action = "audit.restored"

	// ── audit.forward ──────────────────────────────────────────────────────

	// ActionAuditForwardConfigured records the hub's audit forwarding
	// configuration changing — sinks added, removed or altered — as the
	// cluster leader first runs under it (Task 20426).
	ActionAuditForwardConfigured Action = "audit.forward.configured"
	// ActionAuditForwardDiscontinuity records a sink's cursor that the chain
	// it tails no longer continues: rows pruned before the sink acknowledged
	// them, a tail truncated or rewritten after it did, and where forwarding
	// resumed (Task 20426).
	ActionAuditForwardDiscontinuity Action = "audit.forward.discontinuity"
)
