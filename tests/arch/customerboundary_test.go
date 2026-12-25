package arch_test

// The customer boundary has one definition, and every lookup that could cross
// it is accounted for (Task 20522).
//
// Once a hub has customers, a person who belongs to customer A never reaches
// anything customer B owns — not a project, a pool, an executor, a team, a
// grant's subject or an event about them. The rule is authz.CustomerAllows, and
// this gate keeps it that way from three ends:
//
//   - No second copy. Outside pkg/authz, nothing reads a Tenancy's HubWide or
//     Confined to decide for itself, or builds a Tenancy, except the functions
//     listed in tenancyReaders with why: working out a caller's standing, or a
//     choice the predicate does not answer (which of a caller's customers a new
//     project belongs to).
//   - Every lookup classified. Each function in pkg/ui that looks a project, a
//     pool or an executor up — the registry, the pool store, the executor
//     registry and its tables — is listed in customerLookups with how the
//     boundary holds for what it finds: it applies the predicate itself
//     (lookupBounded, which the gate verifies by the call), it answers a
//     request whose route gate already applied it to the one resource looked
//     up (lookupGated), it is hub-internal work no caller directs
//     (lookupInternal), it is reachable only by a hub administrator
//     (lookupOperator), or it is part of deciding access itself
//     (lookupDecides). A new lookup fails until it is classified, and an entry
//     whose function no longer looks anything up fails as stale.
//   - The predicate is asked where it must be. boundaryAsks names, per
//     enforcement point, the callee it has to keep calling.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const (
	lookupBounded  = "bounded"
	lookupGated    = "gated"
	lookupInternal = "internal"
	lookupOperator = "operator"
	lookupDecides  = "decides"
)

// lookupCallees are the calls that look a project, a pool or an executor up
// without the boundary: the registry and its accessors, the pool store, and
// the executor registry and tables. A leading "." matches any receiver.
var lookupCallees = []string{
	"s.allProjectEntries", "multiui.Load", "s.registeredEntry", "registeredProjectAt",
	"s.poolStore", "s.poolStoreFor", ".GetExecutorPool", ".ListExecutorPools",
	"executor.Get", "executor.List", "executor.DefaultRegistry.Get", "executor.DefaultRegistry.List",
	"executor.Resolve", "executor.ResolveBinding", ".GetExecutor", ".ListExecutors", "s.collectExecutorViews",
}

// boundaryCalls are the calls that apply the boundary: a lookupBounded
// function makes at least one.
var boundaryCalls = []string{
	"authz.CustomerAllows", "s.customerBound", "g.server.customerBound", "s.callerReachesExecutor",
	"s.callerReachesProject", "e.s.callerReachesExecutor", "s.viewerSees", "s.identityCanSeeEntry",
	"s.filterEntriesForIdentity", "s.narrowToReadable", "s.reachableExecutorViews", "s.streamCanRead",
	"s.withdrawnFrom", "s.refuseGrantSubject", "customersApart", "s.visibleProjectEntries",
	"s.recipientProjectEntries",
}

type lookupClass struct{ class, why string }

const (
	whyDispatch    = "dispatches a workload of a project the request — or the hub's own scheduler — already resolved; the project's binding was checked against the customer boundary when it was made (statedb)"
	whyCluster     = "hub-cluster plumbing between the members, answering a peer authenticated by the cluster, not a person"
	whySupervision = "supervises the fleet for no caller: leases, revocations, health, reconciliation"
	whyOwnProject  = "resolves the executor of the project its route gate authorized, which the boundary already reached (scopeProject/scopeProjectIdx)"
	whyExecRoute   = "the executor its route names in {id}, which the route gate's customerGate checked against the caller's tenancy before the handler ran (scopeExecutor)"
	whyPoolRoute   = "the pool its route names in {id}, which customerGate checked first (scopePool)"
	whyMoveEngine  = "the project move engine's own work on a move a person started, whose target admitMoveTarget and moveEnv.Executor/Pool checked"
	whyPoolEngine  = "the executor pools' dispatcher and janitor, handing a pool's queue to its runners; a project reaches a pool only through a binding checked against the boundary"
	whyHubWide     = "hub-wide bookkeeping that names no resource to anybody: metrics, retention, backups, audit checkpoints"
	whyAdminOnly   = "a route only a hub administrator reaches: its permission is outside authz.CustomerCeiling, so nobody inside a customer holds it"
)

// customerLookups classifies every function in pkg/ui that looks a project, a
// pool or an executor up, as "file:function".
var customerLookups = map[string]lookupClass{
	"access.go:projectOwner":                                        {lookupDecides, "the project's recorded owner, which project privacy decides with"},
	"approval_notify.go:recentRegressions":                          {lookupInternal, "the leader's approval notifier, sending configured webhooks; no caller"},
	"attach_api.go:attachRecheck":                                   {lookupBounded, "re-checks an open terminal: decide and identityCanSeeEntry carry the boundary"},
	"attach_api.go:resolveAttachTarget":                             {lookupGated, "the executor a task of the gate-authorized project ran on (scopeProject)"},
	"audit_checkpoints.go:auditCheckpointChains":                    {lookupInternal, whyHubWide},
	"authz.go:projectNameForPath":                                   {lookupDecides, "the registry name a scope is built with; it grants and discloses nothing"},
	"autobackup.go:runAutoBackupSweep":                              {lookupInternal, whyHubWide},
	"autoresume.go:resumeRefusalFor":                                {lookupInternal, "the automatic resume of a paused run; checkDispatchConfinement refuses a held customer's"},
	"autoresume.go:runAutoResumeSweep":                              {lookupInternal, "the automatic resume sweep; every dispatch it makes passes checkCustomerAdmitsRun"},
	"ci_rule_sandboxes.go:ciSandboxViews":                           {lookupOperator, "GET /api/ci/rules, secret.grant hub-wide, which the customer ceiling takes from everyone inside a customer: names the executors a CI/CD pipeline rule runs in (Task 20548)"},
	"ci_runs.go:ciRunPreflight":                                     {lookupInternal, "resolves the executor of the project a CI/CD pipeline's rule names, for a pipeline acting for no person (Task 20548); the binding was checked against the boundary when it was made, and the dispatch applies checkCustomerExecutor"},
	"ci_runs.go:pipelineRunRefusal":                                 {lookupInternal, whyDispatch},
	"ci_sandbox.go:pipelineSandboxRefusal":                          {lookupBounded, "refuses an executor the caller does not reach as one that does not exist (callerReachesExecutor)"},
	"cluster_api.go:isRegisteredProject":                            {lookupInternal, whyCluster},
	"cluster_leases.go:agentForExecutor":                            {lookupInternal, whyCluster},
	"cluster_leases.go:applyAgentInvalidation":                      {lookupInternal, whyCluster},
	"cluster_leases.go:deregisterAgent":                             {lookupInternal, whyCluster},
	"cluster_leases.go:handleClusterLeases":                         {lookupInternal, whyCluster},
	"cluster_misc.go:virtualParentOf":                               {lookupInternal, whyCluster},
	"cluster_runs.go:adoptRun":                                      {lookupInternal, "adopts a run a dead member held: the run was admitted where it started"},
	"cluster_runs.go:adoptsRunNobodyReaches":                        {lookupInternal, "whether the leader adopts a dead member's run on a device connected to nobody (Task 57), which adoptRun then does"},
	"cluster_runs.go:agentForProject":                               {lookupInternal, whyCluster},
	"billing_dashboard.go:customerBillingUsage":                     {lookupGated, "names the projects in the usage of the customer its route names (scopeCustomer, customerAdminAccess); a project the customer no longer owns keeps its path's last element, unless a hub administrator asks"},
	"billing_views.go:billingPoolNames":                             {lookupGated, "names the pools in the usage of the customer its route names (scopeCustomer, customerAdminAccess): only the customer's own, unless a hub administrator asks (AllPools)"},
	"billing_views.go:billingPoolsOf":                               {lookupGated, "the pools of the customer a route names (scopeCustomer, customerAdminAccess), or every customer's for a hub administrator's overview (billingAdmin) and the push only hub administrators are sent (billingAudienceOf); a pool counts only the nodes recorded for its owner"},
	"cost_api.go:collectIdentitySpend":                              {lookupGated, "sums spend per identity: fleet-wide only for user.manage, which the ceiling takes from everyone inside a customer, else the caller's own, which names no project"},
	"customers_api.go:assignableProject":                            {lookupOperator, "POST /api/customers/assign, user.manage and customersManageable's hub administrator"},
	"customer_admin_api.go:customerProjects":                        {lookupGated, "the projects the customer its route names owns, which customerGate checked first (scopeCustomer) and customerManagement admitted the caller to manage; names and paths only"},
	"denials_api.go:executorOfTask":                                 {lookupGated, "the executor a task of the gate-authorized project ran on (scopeProject)"},
	"dispatch_intent.go:reapDispatch":                               {lookupInternal, whyDispatch},
	"executor.go:resolve":                                           {lookupInternal, whyDispatch},
	"executor.go:runWorkloadEnvFor":                                 {lookupInternal, whyDispatch},
	"executor_autoupdate.go:fleet":                                  {lookupInternal, "the agents' automatic upgrade, for no caller"},
	"executor_detail_api.go:collectExecutorWorkloadWhere":           {lookupGated, "GET /api/executors/{id}'s executor, which customerGate checked; collectExecutorWorkloadFor passes the caller's project visibility as the filter"},
	"executor_detail_api.go:handleExecutorDetail":                   {lookupGated, whyExecRoute},
	"executor_labels.go:executorLabelsViewFor":                      {lookupGated, whyExecRoute},
	"executor_labels.go:loadLabelFleet":                             {lookupGated, "every caller narrows the executors it names with callerReachesExecutor (annotateLabelMatches, handleGrantSubjectMatches)"},
	"executor_policy_api.go:executorDiskEnforcement":                {lookupGated, "asked of an executor a gate-authorized route or a dispatch named"},
	"executor_policy_api.go:executorEnforcesLimits":                 {lookupGated, "asked of an executor a gate-authorized route or a dispatch named"},
	"executor_pool_controller.go:authenticatePoolController":        {lookupInternal, "authenticates a pool controller's credential: a machine, not a person"},
	"budget_watch.go:holdQueuedPoolRuns":                            {lookupInternal, "the cluster leader's budget watch takes a held customer's own projects' queued runs out of their pools: it acts on the projects that customer owns and no caller directs it (Task 20527)"},
	"executor_pool_queue.go:cancelQueuedPoolRunAs":                  {lookupInternal, whyPoolEngine},
	"executor_pool_queue.go:queuePoolRun":                           {lookupGated, "queues a run of the gate-authorized project on the pool it is bound to; refuseHeldCustomer and checkCustomerAdmitsRun stop a held customer's"},
	"executor_pool_queue.go:queuePoolResume":                        {lookupInternal, "the hub's own resume of a run a person started, queued on the pool the project is bound to, a binding checked against the boundary when it was made; startQueuedPoolRun dispatches it through the path that refuses a held customer's run"},
	"executor_pool_queue.go:settleClosedPoolRun":                    {lookupInternal, whyPoolEngine},
	"executor_pool_queue.go:startQueuedPoolRun":                     {lookupInternal, whyPoolEngine},
	"executor_pools.go:dispatchAllPools":                            {lookupInternal, whyPoolEngine},
	"executor_pools.go:dispatchPool":                                {lookupInternal, whyPoolEngine},
	"executor_pools.go:poolJanitorPass":                             {lookupInternal, whyPoolEngine},
	"executor_pools.go:poolOfProject":                               {lookupGated, "the pool a gate-authorized project is bound to"},
	"executor_pools.go:poolRunnerConnected":                         {lookupInternal, whyPoolEngine},
	"executor_pools.go:poolRunnerStatus":                            {lookupInternal, whyPoolEngine},
	"executor_pools.go:retireLostPoolRunner":                        {lookupInternal, whyPoolEngine},
	"executor_pools.go:retirePoolRunnerBy":                          {lookupInternal, whyPoolEngine},
	"executor_pools.go:takeBackRunners":                             {lookupInternal, whyPoolEngine},
	"executor_pools_api.go:bindProjectToPool":                       {lookupBounded, "refuses a pool the caller does not reach as one that does not exist"},
	"executor_pools_api.go:handleExecutorPoolsList":                 {lookupBounded, "lists only the pools the caller reaches"},
	"executor_pools_api.go:poolFromPath":                            {lookupGated, whyPoolRoute},
	"executor_pools_api.go:poolStoreFor":                            {lookupDecides, "opens the pool store for a handler; each handler is classified on its own"},
	"executor_pools_dashboard.go:applyPoolRunners":                  {lookupGated, "decorates the executor list, which handleExecutorsList narrows with reachableExecutorViews afterwards"},
	"executor_pools_dashboard.go:handleExecutorPoolCreate":          {lookupOperator, "POST /api/executor-pools, executor.manage hub-wide"},
	"executor_revocation.go:deviceExecutors":                        {lookupInternal, whySupervision},
	"executor_revocation.go:retireRevokedAgent":                     {lookupInternal, whySupervision},
	"executor_sandbox.go:deviceSandboxPin":                          {lookupGated, whyExecRoute},
	"executor_sandbox.go:executorInventory":                         {lookupGated, whyExecRoute},
	"executor_sandbox_api.go:describeSandboxTarget":                 {lookupGated, whyExecRoute},
	"executor_sandbox_api.go:handleExecutorSandbox":                 {lookupGated, whyExecRoute},
	"executoraudience.go:admitExecutorAudienceForProject":           {lookupGated, whyOwnProject},
	"executors_api.go:collectExecutorViews":                         {lookupGated, "builds the executor list, which handleExecutorsList narrows with reachableExecutorViews"},
	"executors_api.go:handleExecutorDelete":                         {lookupGated, whyExecRoute},
	"executors_api.go:handleExecutorsList":                          {lookupBounded, "lists only the executors the caller reaches"},
	"executors_api.go:handleProjectExecutorBind":                    {lookupBounded, "refuses an executor the caller does not reach as one that is not there"},
	"executors_api.go:projectExecutorView":                          {lookupGated, whyOwnProject},
	"executors_api.go:syncRegistryToStore":                          {lookupInternal, whySupervision},
	"executors_inventory.go:makeExecutorConnectRecorder":            {lookupInternal, whySupervision},
	"executors_upgrade_api.go:handleExecutorUpgrade":                {lookupGated, whyExecRoute},
	"executor_hold.go:holdHandler":                                  {lookupInternal, "names the device a project's own run waits for, in that project's journal; the supervisor calls it, for no caller (Task 57)"},
	"failover_runs.go:startReplacement":                             {lookupInternal, "replaces a run a dead executor held; the dispatch passes checkCustomerAdmitsRun"},
	"features_isolated.go:featureOpsOnHub":                          {lookupGated, whyOwnProject},
	"features_isolated.go:hubFeatureToken":                          {lookupGated, whyOwnProject},
	"firewall_api.go:deviceFirewallTarget":                          {lookupGated, whyExecRoute},
	"firewall_api.go:projectExecutorFor":                            {lookupGated, whyOwnProject},
	"firewall_api.go:projectExecutorIn":                             {lookupGated, whyOwnProject},
	"forwarder_bindings.go:bindingViews":                            {lookupGated, "names the projects of bindings its callers narrowed with callerReachesProject"},
	"forwarder_bindings.go:resolveBindingProject":                   {lookupOperator, "a forwarder binding, executor.manage hub-wide"},
	"githubapp_api.go:handleProjectRepositories":                    {lookupGated, whyOwnProject},
	"harness_credential.go:refuseWithoutHarnessCredential":          {lookupGated, whyOwnProject},
	"harness_credential_api.go:handleProjectHarnessCredentialGrant": {lookupGated, whyOwnProject},
	"harness_credential_api.go:harnessCredentialView":               {lookupGated, whyOwnProject},
	"host_sandbox.go:checkRepoMounts":                               {lookupInternal, "the host sandbox's mount decision for a dispatch"},
	"host_sandbox.go:deviceSharedWithOtherProjects":                 {lookupInternal, "the host sandbox's decision for a dispatch"},
	"host_sandbox.go:projectExposedToSandboxedPeople":               {lookupInternal, "the host sandbox's decision for a dispatch"},
	"hubmetrics.go:collectDiskFree":                                 {lookupInternal, whyHubWide},
	"hubmetrics.go:collectExecutorFleet":                            {lookupInternal, whyHubWide},
	"hubmetrics.go:collectQuota":                                    {lookupInternal, whyHubWide},
	"install_script.go:enrollmentForInstaller":                      {lookupInternal, "the installer a device fetches with its enrollment id: a machine, not a person"},
	"isolation.go:handleExecutorIsolationProbe":                     {lookupGated, whyExecRoute},
	"isolation.go:isolationRound":                                   {lookupInternal, whySupervision},
	"isolation.go:probeAfterRuntimeChange":                          {lookupInternal, whySupervision},
	"isolation.go:probeDeviceAndVirtuals":                           {lookupInternal, whySupervision},
	"lease_revocation.go:rehydrateOrphanedHandles":                  {lookupInternal, whySupervision},
	"members.go:evictWithdrawnStreams":                              {lookupBounded, "closes the streams withdrawnFrom says lost their project, the boundary included"},
	"members.go:registeredEntry":                                    {lookupDecides, "the registry entry of a path its callers already hold"},
	"members.go:streamWithdrawn":                                    {lookupBounded, "withdrawnFrom carries the boundary"},
	"members_api.go:memberProject":                                  {lookupGated, "the parent of a feature the gate authorized"},
	"model_calls.go:denyInlineModelCall":                            {lookupGated, whyOwnProject},
	"model_calls.go:inlineHarnessEnv":                               {lookupGated, whyOwnProject},
	"model_calls.go:refuseModelCallDispatch":                        {lookupGated, whyOwnProject},
	"offboard_api.go:handleUserOffboard":                            {lookupOperator, "POST /api/users/offboard, user.manage"},
	"oidc.go:visibleProjectEntries":                                 {lookupBounded, "the caller's project list: filterEntriesForIdentity and narrowToReadable carry the boundary"},
	"project_confine.go:OperatorProjectWarnings":                    {lookupInternal, "the operator's startup report of unconfined rows"},
	"project_confine.go:deletableRoot":                              {lookupGated, "whether a gate-authorized project's root may be deleted with it"},
	"project_confine.go:placeNewProject":                            {lookupDecides, "confinement compares the new directory with every project's; refuseNewProject words a refusal without naming one the caller cannot see"},
	"project_confine.go:refuseUnconfined":                           {lookupDecides, "confinement of the gate-authorized project against every project's directory"},
	"project_confine.go:registeredProjectEntries":                   {lookupDecides, "the directories confinement compares with"},
	"projectmove_api.go:DeviceRoot":                                 {lookupGated, whyMoveEngine},
	"projectmove_api.go:Executor":                                   {lookupBounded, "a move's target: one the mover does not reach is one that does not exist"},
	"projectmove_api.go:admitPoolAudience":                          {lookupGated, "asked by admitMoveTarget only of a pool the mover reaches"},
	"projectmove_capture.go:deviceOfExecutor":                       {lookupInternal, whyMoveEngine},
	"projectmove_capture.go:sourceCapturer":                         {lookupInternal, whyMoveEngine},
	"projectmove_engine.go:Seed":                                    {lookupInternal, whyMoveEngine},
	"projectmove_engine.go:Verify":                                  {lookupInternal, whyMoveEngine},
	"projectmove_engine.go:deliveryFor":                             {lookupInternal, whyMoveEngine},
	"projectmove_engine.go:drivesHere":                              {lookupInternal, whyMoveEngine},
	"projectmove_engine.go:movedCopyOn":                             {lookupInternal, whyMoveEngine},
	"projectmove_pool.go:captureFromPool":                           {lookupInternal, whyMoveEngine},
	"projectmove_pool.go:captureOnRunner":                           {lookupInternal, whyMoveEngine},
	"projectmove_pool.go:capturesHere":                              {lookupInternal, whyMoveEngine},
	"projectmove_pool.go:poolVolumes":                               {lookupInternal, whyMoveEngine},
	"projectmove_pool.go:runnerReachableHere":                       {lookupInternal, whyMoveEngine},
	"projectmove_view.go:bindingName":                               {lookupGated, "the name of a gate-authorized project's own source or target in its move's view"},
	"projectmove_view.go:discardSourceCopy":                         {lookupInternal, whyMoveEngine},
	"projectmove_view.go:sourceCopyKeptBecause":                     {lookupGated, "the gate-authorized project's own former executor, in its move's view"},
	"provision.go:validateProjectAccess":                            {lookupGated, "handleProjectNew refuses an executor the caller does not reach before it is used"},
	"quotas_api.go:ReconcileQuotas":                                 {lookupInternal, "the leader's quota reconciliation"},
	"quotas_api.go:autorunAdmission":                                {lookupGated, whyOwnProject},
	"quotas_api.go:handleQuotasList":                                {lookupOperator, "GET /api/quotas, user.manage"},
	"readers_api.go:readerAudit":                                    {lookupInternal, "names both sides of a readers-list change in its audit row"},
	"readers_push.go:pushReaders":                                   {lookupBounded, "each recipient's sections come from recipientProjectEntries, which carries the boundary"},
	"egress_config_push.go:pushEgress":                              {lookupBounded, "each recipient's configuration is sent only for a project in recipientProjectEntries, which carries the boundary"},
	"egress_config_api.go:projectRegistered":                        {lookupGated, "whether the gate-authorized project ({idx}) is still registered after a bind; it names nothing else"},
	"readers_push.go:recipientProjectEntries":                       {lookupBounded, "filterEntriesForIdentity and narrowToReadable carry the boundary"},
	"readonly.go:resolveReadOnly":                                   {lookupInternal, "the projects a dispatch is given to read, from readableProjects, which keeps within one customer"},
	"reproduce_runner.go:resolveIsolatingExecutor":                  {lookupInternal, whyDispatch},
	"requirements_api.go:handleRequirementRunStart":                 {lookupGated, whyOwnProject},
	"requirements_draft_api.go:handleRequirementsDraft":             {lookupGated, whyOwnProject},
	"requirements_prove_api.go:handleRequirementProve":              {lookupGated, whyOwnProject},
	"requirements_spec_api.go:handleRequirementSpecRead":            {lookupGated, whyOwnProject},
	"resume_account.go:projectOwnerKey":                             {lookupInternal, "whose Claude account a resumed run acts on"},
	"retention.go:runRetentionSweep":                                {lookupInternal, whyHubWide},
	"run_reads.go:readableProjects":                                 {lookupBounded, "drops a project across the boundary (customersApart)"},
	"run_reads.go:registeredProjectAt":                              {lookupDecides, "the registry entry of a path a run named, for runMayRead"},
	"run_reads.go:runMayRead":                                       {lookupBounded, "refuses a read across the boundary (customersApart)"},
	"schedules_legacy.go:migrateLegacyRecurrence":                   {lookupInternal, "moves each project's recurring tasks into schedules its own owner owns; shows nobody anything"},
	"schedules_dispatch.go:deliverScheduleInstance":                 {lookupBounded, "tells a dashboard of a project's new task only when streamCanRead, which carries the boundary, says it may read the project"},
	"schedules_api.go:deliverSchedulesNotice":                       {lookupBounded, "tells a dashboard that a project's schedules changed only when streamCanRead, which carries the boundary, says it may read the project"},
	"schedules_dispatch.go:poolRunQueued":                           {lookupInternal, "whether a run of a project waits in its pool's queue, for the hub's own scheduler; names nothing to anybody"},
	"schedules_dispatch.go:projectLabel":                            {lookupInternal, "names a project in the notifier's message about its own schedule, sent to the hub's channels and its own customer's"},
	"schedules_dispatch.go:queueScheduledPoolRun":                   {lookupInternal, "the hub's scheduler queues a schedule's run on the pool its project is bound to, a binding checked against the boundary when it was made; startQueuedPoolRun dispatches it through the path that refuses a held customer's run"},
	"schedules_dispatch.go:schedulePool":                            {lookupInternal, "reads the pool a schedule's project is bound to, for the hub's own scheduler; the binding was checked against the boundary when it was made"},
	"schedules_dispatch.go:scheduleRunRefusal":                      {lookupInternal, whyDispatch},
	"scim_api.go:Collaborators":                                     {lookupInternal, "SCIM provisioning, answering the identity provider's credential: a machine, not a person"},
	"secrets_api.go:handleGrantHolders":                             {lookupBounded, "names only the workloads of projects the caller reaches"},
	"secrets_api.go:handleLeasesList":                               {lookupBounded, "lists only the leases of projects the caller reaches"},
	"secrets_api.go:leaseHolders":                                   {lookupInternal, whySupervision},
	"secrets_refresh.go:leaseRefreshTargets":                        {lookupInternal, whySupervision},
	"secrets_refresh.go:refreshLeaseOnHolders":                      {lookupInternal, whySupervision},
	"secrets_revoke.go:fleetRevocations":                            {lookupInternal, whySupervision},
	"secrets_revoke.go:revokeOnLocalDrivers":                        {lookupInternal, whySupervision},
	"server.go:allProjectEntries":                                   {lookupDecides, "the hub's whole project list, which every classified caller narrows"},
	"server.go:refreshProjectStatuses":                              {lookupInternal, "refreshes the status cache every push renders through viewerSees"},
	"server.go:sweepProjectsTick":                                   {lookupInternal, "the project watcher's tick"},
	"shared_tree.go:runCopyDiffers":                                 {lookupInternal, whyDispatch},
	"shared_tree.go:runStillLive":                                   {lookupInternal, whyDispatch},
	"spend.go:runIdentity":                                          {lookupInternal, "who a run is billed to"},
	"stale_recovery.go:reconcileDeadRunsOnStartup":                  {lookupInternal, "startup recovery of runs whose process died"},
	"teams_api.go:handleTeams":                                      {lookupBounded, "names only the teams and projects the caller reaches"},
	"virtual_executors.go:applyVirtualExecutors":                    {lookupGated, "decorates the executor list, which handleExecutorsList narrows with reachableExecutorViews"},
	"virtual_executors.go:registerVirtualExecutor":                  {lookupInternal, whySupervision},
	"virtual_executors.go:remoteParent":                             {lookupInternal, whySupervision},
	"virtual_executors_api.go:deleteVirtualExecutorsOf":             {lookupGated, whyExecRoute},
	"virtual_executors_api.go:handleVirtualExecutor":                {lookupGated, whyExecRoute},
	"virtual_executors_api.go:persistInventory":                     {lookupGated, whyExecRoute},
	"virtual_executors_api.go:viewVirtualExecutor":                  {lookupGated, whyExecRoute},
	"virtual_executors_api.go:virtualParent":                        {lookupGated, whyExecRoute},
	"workspace_lease.go:forgetEndedWorkspace":                       {lookupInternal, whySupervision},
}

// tenancyReaders are the functions outside pkg/authz that read a Tenancy's
// HubWide or Confined, or build one, with why that is not a second copy of
// the rule.
var tenancyReaders = map[string]string{
	"pkg/customer/customer.go:TenancyOf":                   "works out a person's standing from their memberships",
	"pkg/knowledge/access.go:canSee":                       "Principal.Confined, not a Tenancy: the organisation's sources are not shown to a caller inside a customer",
	"pkg/ui/customers.go:subjectTenancy":                   "works out a person's standing: adds HubWide for a hub administrator in no customer",
	"pkg/ui/customers.go:subjectConfined":                  "whether a person is held inside a customer, for subjectIsHubAdmin",
	"pkg/ui/customers.go:customerBound":                    "applies CustomerAllows to a decision, and CustomerCeiling to a confined caller's global one",
	"pkg/ui/customers.go:customerGate":                     "skips the lookups for a caller the boundary does not hold; CustomerAllows decides",
	"pkg/ui/customers.go:callerReachesExecutor":            "skips the lookup for a caller the boundary does not hold; CustomerAllows decides",
	"pkg/ui/customers.go:callerReachesProject":             "skips the lookup for a caller the boundary does not hold; CustomerAllows decides",
	"pkg/ui/customers.go:refuseGrantSubject":               "skips the checks for a caller the boundary does not hold; CustomerAllows decides each subject",
	"pkg/ui/customers.go:refusePersonAcrossCustomers":      "compares a person's known customers with the caller's",
	"pkg/ui/customers.go:customerMessageFor":               "which hub-wide pushes a confined dashboard hears; CustomerAllows decides the executor ones",
	"pkg/ui/customers.go:recipientTenancy":                 "a stream credential's standing",
	"pkg/ui/customers.go:reachableEntries":                 "skips the filter for a caller the boundary does not hold; CustomerAllows decides each project",
	"pkg/ui/customers.go:reachableStatuses":                "skips the filter for a caller the boundary does not hold; CustomerAllows decides each project",
	"pkg/ui/customers.go:refuseShareAcrossCustomers":       "words a refusal more fully for a hub administrator",
	"pkg/ui/executors_api.go:handleExecutorsList":          "skips the narrowing for a caller the boundary does not hold",
	"pkg/ui/customers_api.go:customerForNewProject":        "which of a caller's customers a new project is for — a choice, not access",
	"pkg/ui/invite_api.go:handleInvitationLookup":          "warns an invitee in no customer that joining one confines them — a warning, not access",
	"pkg/ui/authz.go:tenancy":                              "a grant's standing: its token's owner, its subject, or the operator",
	"pkg/ui/secrets_api.go:handleLeasesList":               "skips the filter for a caller the boundary does not hold",
	"pkg/ui/executors_api.go:reachableExecutorViews":       "skips the filter for a caller the boundary does not hold",
	"pkg/ui/device_forwarders_api.go:handleForwardersList": "the hub operator's hardware, which nobody inside a customer reaches",
	"pkg/ui/knowledge_api.go:knowledgePrincipal":           "tells pkg/knowledge the caller is inside a customer",
	"pkg/ui/knowledge_push.go:knowledgeStreamPrincipal":    "tells pkg/knowledge the recipient is inside a customer",
}

// boundaryAsks lists, per enforcement point, the call it has to keep making.
var boundaryAsks = []struct{ file, fn, callee string }{
	{"pkg/ui/authz.go", "decide", "g.server.customerBound"},
	{"pkg/ui/customers.go", "customerBound", "authz.CustomerAllows"},
	{"pkg/ui/customers.go", "customerBound", "authz.CustomerCeiling"},
	{"pkg/ui/customers.go", "customerGate", "authz.CustomerAllows"},
	{"pkg/ui/access.go", "viewerSees", "authz.CustomerAllows"},
	{"pkg/ui/access.go", "subjectIsHubAdmin", "s.subjectConfined"},
	{"pkg/ui/routes.go", "gate", "s.customerGate"},
	{"pkg/ui/project_confine.go", "checkDispatchConfinement", "checkCustomerAdmitsRun"},
	{"pkg/ui/server.go", "deliverToAll", "s.deliverToAllWithinBoundary"},
	{"pkg/ui/run_reads.go", "runMayRead", "customersApart"},
	{"pkg/ui/run_reads.go", "readableProjects", "customersApart"},
	{"pkg/ui/members_api.go", "handleProjectMemberAdd", "s.refuseShareAcrossCustomers"},
	{"pkg/ui/secret_shares.go", "handleSecretShare", "s.refusePersonAcrossCustomers"},
	{"pkg/ui/secrets_api.go", "handleGrantCreate", "s.refuseGrantSubject"},
	{"pkg/ui/requests_api.go", "handleGrantRequestCreate", "s.refuseGrantSubject"},
	{"pkg/statedb/executors.go", "BindProjectExecutor", "requireBindingWithinCustomerTx"},
	{"pkg/statedb/executor_pools.go", "BindProjectPool", "requireBindingWithinCustomerTx"},
	{"pkg/statedb/projectmembers.go", "PutProjectMember", "requireShareWithinCustomerTx"},
	{"pkg/statedb/projectreaders.go", "AddProjectReader", "requireReaderWithinCustomerTx"},
	{"pkg/statedb/customers.go", "AssignCustomer", "assignmentConflictsTx"},
	{"pkg/ui/executor.go", "startWorkloadAs", "checkCustomerExecutor"},
	{"pkg/ui/executor.go", "runWorkloadEnvFor", "checkCustomerExecutor"},
	{"pkg/ui/oidc.go", "visibleProjectEntries", "s.reachableEntries"},
	{"pkg/ui/oidc.go", "filterStatusesForRecipient", "s.reachableStatuses"},
	{"pkg/ui/executor_pools.go", "identityMayReadProject", "authz.CustomerAllows"},
	{"pkg/ui/secrets_owner.go", "visibleGrants", "s.callerReachesGrantSubject"},
	{"pkg/ui/customers_api.go", "customersManageable", "s.callerIsHubAdministrator"},
	// A customer's own administration (Task 20523): a hub administrator, or
	// the customer's own customer.admin, and a refusal for anybody joining a
	// customer whose hub-wide administration it would end.
	{"pkg/ui/customer_admin_api.go", "customerManagement", "s.callerAdministersCustomers"},
	{"pkg/ui/customer_admin_api.go", "customerTeamAt", "hubteam.ManagedBy"},
	{"pkg/ui/invite_api.go", "handleInvitationAccept", "s.refusalToJoin"},
	{"pkg/ui/members_api.go", "shareableTeams", "s.projectCustomer"},
}

// customerFuncCalls maps "file:function" to the calls each function body makes, as
// written: "pkg.Func", "recv.Method", "recv.field.Method" or "Func". Only
// non-test files.
func customerFuncCalls(t *testing.T, root, dir string) map[string]map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			key := filepath.Base(f) + ":" + fd.Name.Name
			calls := out[key]
			if calls == nil {
				calls = map[string]bool{}
				out[key] = calls
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if name := customerCalleeName(call.Fun); name != "" {
						calls[name] = true
					}
				}
				return true
			})
		}
	}
	return out
}

// customerCalleeName renders a call's function expression the way the tables above
// name it.
func customerCalleeName(fun ast.Expr) string {
	switch fn := fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		switch x := fn.X.(type) {
		case *ast.Ident:
			return x.Name + "." + fn.Sel.Name
		case *ast.SelectorExpr:
			if xx, ok := x.X.(*ast.Ident); ok {
				return xx.Name + "." + x.Sel.Name + "." + fn.Sel.Name
			}
		}
		return "?." + fn.Sel.Name
	}
	return ""
}

func matchesCallee(name, want string) bool {
	if strings.HasPrefix(want, ".") {
		return strings.HasSuffix(name, want)
	}
	return name == want
}

func TestEveryProjectPoolAndExecutorLookupIsClassified(t *testing.T) {
	root := repoRoot(t)
	calls := customerFuncCalls(t, root, "pkg/ui")
	found := map[string][]string{}
	for key, cs := range calls {
		for name := range cs {
			for _, want := range lookupCallees {
				if matchesCallee(name, want) {
					found[key] = append(found[key], name)
				}
			}
		}
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		c, ok := customerLookups[key]
		if !ok {
			sort.Strings(found[key])
			t.Errorf("pkg/ui/%s looks up %s and is not classified in customerLookups. Say how the customer "+
				"boundary holds for what it finds (tests/arch/customerboundary_test.go): apply authz.CustomerAllows "+
				"to it (lookupBounded), or say why it need not.", key, strings.Join(found[key], ", "))
			continue
		}
		switch c.class {
		case lookupBounded:
			applies := false
			for _, b := range boundaryCalls {
				if calls[key][b] {
					applies = true
				}
			}
			if !applies {
				t.Errorf("pkg/ui/%s is classified %s but calls none of %v", key, c.class, boundaryCalls)
			}
		case lookupGated, lookupInternal, lookupOperator, lookupDecides:
		default:
			t.Errorf("pkg/ui/%s has an unknown class %q", key, c.class)
		}
		if strings.TrimSpace(c.why) == "" {
			t.Errorf("pkg/ui/%s is classified without a reason", key)
		}
	}
	for key := range customerLookups {
		if _, ok := found[key]; !ok {
			t.Errorf("customerLookups lists pkg/ui/%s, which no longer looks a project, a pool or an executor up: "+
				"remove the entry", key)
		}
	}
}

func TestTheCustomerBoundaryHasOneDefinition(t *testing.T) {
	root := repoRoot(t)
	seen := map[string]bool{}
	for _, dir := range []string{"pkg/ui", "pkg/customer", "pkg/knowledge", "pkg/statedb", "pkg/hubdoctor", "cmd"} {
		fset := token.NewFileSet()
		files, _ := filepath.Glob(filepath.Join(root, dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			af, err := parser.ParseFile(fset, f, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range af.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				key := dir + "/" + filepath.Base(f) + ":" + fd.Name.Name
				reads := false
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.SelectorExpr:
						if x.Sel.Name == "HubWide" || x.Sel.Name == "Confined" {
							reads = true
						}
					case *ast.CompositeLit:
						if sel, ok := x.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Tenancy" {
							reads = true
						}
					}
					return true
				})
				if !reads {
					continue
				}
				seen[key] = true
				if _, ok := tenancyReaders[key]; !ok {
					t.Errorf("%s reads a Tenancy's HubWide or Confined, or builds one, and is not listed in "+
						"tenancyReaders. Who may reach what across customers is authz.CustomerAllows's to decide — "+
						"ask it, or list the function with why it is not a second copy of the rule.", key)
				}
			}
		}
	}
	for key := range tenancyReaders {
		if !seen[key] {
			t.Errorf("tenancyReaders lists %s, which no longer reads a Tenancy: remove the entry", key)
		}
	}
}

func TestTheCustomerBoundaryIsAskedWhereItMustBe(t *testing.T) {
	root := repoRoot(t)
	byDir := map[string]map[string]map[string]bool{}
	for _, a := range boundaryAsks {
		dir := filepath.Dir(a.file)
		if byDir[dir] == nil {
			byDir[dir] = customerFuncCalls(t, root, dir)
		}
		calls, ok := byDir[dir][filepath.Base(a.file)+":"+a.fn]
		if !ok {
			t.Errorf("%s: %s not found", a.file, a.fn)
			continue
		}
		if !calls[a.callee] {
			t.Errorf("%s: %s no longer calls %s — the customer boundary is enforced there", a.file, a.fn, a.callee)
		}
	}
	// And the predicate sits next to authz.Enforced, in one file.
	raw, err := os.ReadFile(filepath.Join(root, "pkg/authz/authz.go"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	enforced, allows := strings.Index(src, "func Enforced("), strings.Index(src, "func CustomerAllows(")
	if enforced < 0 || allows < 0 || allows < enforced || strings.Count(src[enforced:allows], "\nfunc ") > 1 {
		t.Errorf("authz.CustomerAllows must follow authz.Enforced in pkg/authz/authz.go (found at %d and %d)", enforced, allows)
	}
	_ = fmt.Sprint
}
