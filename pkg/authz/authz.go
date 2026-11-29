// Package authz implements claim-based role-based access control for the
// cloop hub.
//
// The model is deliberately small enough to audit by reading it:
//
//	Permission  a single capability ("run.start", "executor.manage", …)
//	Role        a named bundle of permissions (viewer < operator <
//	            maintainer < admin)
//	Binding     "identities carrying this claim value hold this role",
//	            optionally narrowed to one project or one executor
//	Subject     the claims cloop extracted from a validated ID token
//	Decision    the resolved role + permission set for one (subject, scope)
//
// Resolution is deny-by-default: a subject that matches no binding falls
// back to Config.DefaultRole, which is RoleNone (deny everything) unless an
// operator explicitly configures otherwise.
//
// # Precedence
//
// A binding applies to a request only if its scope is satisfied: a binding
// with Project set applies only to requests against that project, and a
// binding with Executor set only to requests against that executor. Applying
// bindings are then ranked by specificity:
//
//	tier 3  project + executor both pinned
//	tier 2  executor pinned
//	tier 1  project pinned
//	tier 0  global (neither pinned)
//
// The highest tier with any match wins outright, and within that tier the
// strongest role wins. A more specific binding therefore *overrides* a
// broader one rather than merging with it — which is what makes scoping
// useful in both directions: an operator can grant a global viewer
// maintainer rights on one project, and can equally hold a global maintainer
// down to viewer on a sensitive project.
//
// Config.AdminEmails (the pre-RBAC admin list) participates as an ordinary
// global admin binding, so it keeps working untouched and a project-scoped
// binding can still narrow it.
//
// # Runtime bindings
//
// Bindings come from two layers. The configured layer above is deployed with
// the rest of the hub's YAML. The runtime layer (Config.Runtime, Task 20248)
// is rows an operator wrote during an incident, read live rather than at
// startup. Between the layers the rule is: deny wins, and the database
// overrides config. Resolve states it in full and the tests pin it.
//
// This package has no dependencies beyond the standard library and knows
// nothing about HTTP or OIDC wire formats; pkg/oidcauth extracts claims into
// a Subject and pkg/ui enforces the Decision.
package authz

import (
	"fmt"
	"sort"
	"strings"
)

// Permission is a single capability a caller may hold. Values are stable
// wire strings: they appear in config files, in /api/me payloads the
// frontend gates on, and in audit records. Never rename one; add a new
// constant instead.
type Permission string

const (
	// PermProjectRead is the right to see a project at all: its state,
	// tasks, steps, analytics, and event history. A caller without it is
	// told the project does not exist (404), never that it is forbidden.
	PermProjectRead Permission = "project.read"

	// PermProjectWrite is the right to change a project's identity and
	// lifecycle: goal, instructions, initialization, reset, deletion.
	PermProjectWrite Permission = "project.write"

	// PermRunStart is the right to start execution — the permission that
	// actually spends tokens and money.
	PermRunStart Permission = "run.start"

	// PermRunStop is the right to halt a running plan. Deliberately
	// separate from PermRunStart: stopping a runaway plan is a safety
	// action and is granted to operators who may not be able to start one.
	PermRunStop Permission = "run.stop"

	// PermTaskMutate is the right to add, edit, reorder, retag, or delete
	// tasks, and to apply AI-proposed plan changes.
	PermTaskMutate Permission = "task.mutate"

	// PermExecutorRead is the right to list the executor fleet and see the
	// host-execution policy.
	PermExecutorRead Permission = "executor.read"

	// PermExecutorManage is the right to enroll, revoke, cordon, drain, or
	// bind executors. Enrolling a device grants it the right to run project
	// workloads, so this is an administrator-grade permission.
	PermExecutorManage Permission = "executor.manage"

	// PermSecretGrant is the right to lease a credential (GitHub PAT,
	// kubeconfig, egress allowance) to an executor.
	PermSecretGrant Permission = "secret.grant"

	// PermSecretRevoke is the right to revoke an outstanding credential
	// lease before its TTL expires.
	PermSecretRevoke Permission = "secret.revoke"

	// PermConfigWrite is the right to change provider/model selection,
	// budgets, rate limits, timeouts, and the persistent run options.
	PermConfigWrite Permission = "config.write"

	// PermAuditRead is the right to read the tamper-evident audit trail and
	// to verify its hash chain.
	//
	// Deliberately not granted to maintainer. The trail records who leased
	// which credential to which executor, who was denied what, and every
	// privileged grant across the fleet — including the actions of people
	// more privileged than the reader. Handing it to the same role that
	// brokers credentials would also let an operator watch their own
	// oversight. It is granted to admin alone, which is what makes "a plain
	// member cannot read the trail" a property of the role ladder rather
	// than of any one route's wiring.
	PermAuditRead Permission = "audit.read"

	// PermUserManage is the right to administer access itself: role
	// bindings, sessions, and the identity integration.
	PermUserManage Permission = "user.manage"

	// PermTokenAdmin is the right to mint, list, and revoke the API tokens
	// that authenticate non-interactive callers (CI, scripts, edge devices).
	//
	// Admin-only, like PermUserManage, because minting a token *is*
	// provisioning an identity: the holder acts with the roles stamped into
	// it, without a browser, an IdP session, or a human behind it. Handing
	// that to maintainer would let the role that brokers credentials also
	// manufacture the callers that consume them.
	//
	// Holding it is necessary but not sufficient: the mint path additionally
	// refuses to issue a role the caller does not already hold, so this
	// permission grants the ability to *delegate* authority, never to
	// escalate it. See pkg/ui/tokens_api.go.
	PermTokenAdmin Permission = "token.admin"

	// PermSessionAdmin is the right to list every signed-in session and to
	// terminate one (Task 20176).
	//
	// Deliberately separate from PermUserManage, which grants authority over
	// role bindings and the identity integration. Ending a session is a
	// containment action — the thing an on-call operator does at 3am when a
	// laptop goes missing — and it changes nobody's standing rights, so it
	// should not require the ability to rewrite who is an admin. The narrower
	// grant is the one that will actually be used in an incident.
	//
	// It is still an oversight-grade permission: the session list names who is
	// signed in, from where, and on what, which is reconnaissance for anyone
	// who should not have it. Admin-only in the default ladder; a deployment
	// that wants an operator-on-call role binds it explicitly.
	//
	// Ending one's *own* sessions needs nothing: POST /api/session/logout-all
	// is authenticated but ungated, because a user closing their own sessions
	// is never an escalation.
	PermSessionAdmin Permission = "session.admin"

	// PermSandboxAttach is the right to open an interactive session inside a
	// running workload's sandbox — a read-only terminal (Task 20265).
	//
	// Its own permission, and granted to nobody below admin by default. Two
	// reasons, and neither is "shells are scary":
	//
	// First, it is not a read of the project. project.read delivers the
	// transcript the harness chose to emit; attach delivers the sandbox's
	// filesystem, its process table, its environment, and whatever the
	// workload happens to be holding at that instant. The lease broker
	// deliberately never exports a bare token, and the redaction path scrubs
	// the values it knows about — but a terminal is a general-purpose reader
	// and a credential nobody declared is a credential nobody scrubs. Folding
	// this into project.read would silently promote every viewer on the hub.
	//
	// Second, it is the one action in the product that reaches *through* the
	// isolation boundary the rest of it exists to maintain. A permission that
	// says so by name is what makes "who may enter a sandbox" answerable from
	// the role binding rather than from reading route code.
	//
	// Deny-by-default in the strong sense: it appears in no role's list except
	// admin's, which holds every permission. A deployment that wants an
	// on-call engineer to debug without administering the fleet binds it
	// explicitly — the same shape as PermSessionAdmin, and for the same reason.
	PermSandboxAttach Permission = "sandbox.attach"

	// PermSandboxAttachWrite is the right to *type* into such a session.
	//
	// Separate from PermSandboxAttach because observing and intervening are
	// genuinely different acts, and the interesting grant is the narrow one: an
	// operator diagnosing a hung task needs to look, and the reason to stop
	// there is that anything they type runs as the workload, with the
	// workload's credentials, inside a run whose output is about to be
	// attributed to an AI agent. A write session makes the task's transcript a
	// record of two authors, and the audit event is the only thing that will
	// ever say so.
	//
	// Holding it is necessary but not sufficient: a writable session also
	// requires PermSandboxAttach, because there is no such thing as typing into
	// a terminal one may not open. The hub checks both.
	PermSandboxAttachWrite Permission = "sandbox.attach.write"

	// PermSecretRequest is the right to *ask* for a credential — to file an
	// access request, list one's own, and withdraw one (Task 20271).
	//
	// Granted from operator up, which makes it the only permission in the
	// secret family below maintainer, and that asymmetry is the whole point.
	// Asking confers nothing: a request is a row with a justification on it, and
	// until somebody who holds PermSecretGrant approves it there is no
	// credential, no lease, and nothing an executor can use. What it replaces is
	// a conversation in a chat window — which is where over-broad grants come
	// from, because the person minting one is reconstructing a scope from a
	// sentence and a wider guess is always the cheaper one.
	//
	// Deliberately not granted to viewer. A request names a secret, a project
	// and a repository allowlist, so the ability to file one is the ability to
	// enumerate what exists by probing — and a viewer is the role that cannot
	// start a run, which is to say the role with nothing to spend a credential
	// on.
	//
	// Approving is a different permission and stays where it was: PermSecretGrant
	// at maintainer. Holding both does not let one person do both — the broker
	// refuses an approval by the identity that filed the request, which is the
	// check that has to exist because on a small team those are frequently the
	// same person.
	PermSecretRequest Permission = "secret.request"

	// PermSecretOwn is the right to keep credentials of one's own on the hub:
	// to mint a personal secret, list the personal secrets one owns, grant one
	// to one's own work, and destroy it (Task 20275).
	//
	// Granted from operator up, alongside PermSecretRequest and for a related
	// reason: what it authorises is not reach into the organisation's
	// credentials but the ability to bring your own. The secrets it creates
	// carry an owner, and the broker refuses every attempt to list, grant or
	// delete one from any identity but that owner — so holding this permission
	// widens nobody's access to anything that already exists.
	//
	// It is emphatically not a weaker PermSecretGrant, and the distinction is
	// the one that makes the pair safe to hold together. secret.grant is
	// authority over the organisation's credentials — a maintainer deciding
	// that the fleet's deploy key may reach a repository. secret.own is
	// custody of your own, and the blast radius of misusing it is your own
	// account at GitHub. Merging them would mean either that a developer
	// cannot store a personal PAT without also being handed the fleet's, or
	// that the fleet's credentials become operator-reachable; both are worse
	// than a second permission.
	//
	// Not granted to viewer, on the same ground as secret.request: a viewer
	// cannot start a run, so a credential stored under their name is one
	// nothing they can do would ever spend.
	PermSecretOwn Permission = "secret.own"

	// PermViewPrefs is the right to change one's own dashboard presentation
	// — currently, which projects to hide from the project list.
	//
	// Granted from viewer up, making it the weakest permission in the
	// ladder, because it authorizes nothing about a project: it records a
	// preference under the caller's own viewer key, against a project they
	// can already see, and no other user can observe the result. Gating it
	// on project.write instead — the nearest existing permission a POST may
	// carry — would leave the roles that live in the dashboard all day as
	// the only ones unable to tidy it.
	//
	// It is not a weaker form of project.read. A hidden project is still
	// delivered to the caller and still reachable by index: hiding is
	// decluttering, not concealment, and must never be relied on to keep a
	// project out of someone's reach.
	PermViewPrefs Permission = "view.prefs"

	// PermProjectShare is the right to decide who else may work on a project:
	// to add an identity to its members at a role, change that role, and
	// remove it (Task 20366).
	//
	// Its own permission rather than a reuse of project.write, which sits on
	// the same rung today. Every other project permission is about the work;
	// this one is about who can reach it, and a reader of the route table or
	// the audit trail should be able to tell the two apart without knowing
	// which routes happen to share a rung. Held from maintainer up.
	//
	// Holding it is necessary but not sufficient: the hub also refuses to grant
	// a role above the granter's own on that project, so this permission
	// delegates authority and never mints it (see pkg/ui/members_api.go).
	PermProjectShare Permission = "project.share"

	// PermKnowledgeAdmin is the right to connect the organisation's enterprise
	// knowledge sources — a Confluence site, a Jira project — to the hub, and
	// to decide which projects may search them (Task 20467).
	//
	// Admin-only, and its own permission rather than a reuse of secret.grant.
	// An organisation source is read with one of the organisation's shared
	// credentials, which is secret.grant's territory, but what it publishes is
	// the content behind that credential — every page the service account can
	// read — to every member of every project it is bound to. Choosing which
	// of the company's documents a project's people and agents get to read is
	// a decision about the organisation's information, not about one
	// project's work, and an index bound into a project's prompts is also a
	// way to put words in front of its agents. Below admin there is still a
	// path: anyone holding secret.own may connect a *personal* source, read
	// with their own credential, and bind it to a project they may write.
	PermKnowledgeAdmin Permission = "knowledge.admin"

	// PermProjectReaders is the right to decide which other projects may read
	// a project: to add a project to its readers list and to take one off it
	// (Task 20498).
	//
	// Admin-only, and its own permission rather than a reuse of project.share.
	// project.share decides which people may work on a project, and the people
	// it admits are bounded by the role they are given. A readers-list entry
	// admits every run of another project — its agents, and through them
	// whatever that project's own members and credentials reach — to this
	// project's source, and none of them is bounded by a role here. Handing
	// that to maintainer would let the role that reshapes a project also copy
	// it into somebody else's sandbox. A project's owner holds admin on it, so
	// holds this too; so does a member at admin, and on a hub without sign-in,
	// the static admin.
	//
	// Reading the list is not this permission: everyone who can see a project
	// may see which other projects can read it (project.read).
	PermProjectReaders Permission = "project.readers"

	// PermPublic is not a permission. It is the explicit marker a route
	// declares when it must stay reachable before authorization can even be
	// evaluated — the login machinery, the SPA shell, static assets, and
	// /api/me. It exists so that "this route is unguarded" is a visible,
	// greppable decision in the route table rather than an omission.
	PermPublic Permission = "public"
)

// AllPermissions lists every real permission (PermPublic excluded) in a
// stable order. Used for config validation and for the permission set the
// frontend receives.
var AllPermissions = []Permission{
	PermProjectRead,
	PermProjectWrite,
	PermRunStart,
	PermRunStop,
	PermTaskMutate,
	PermExecutorRead,
	PermExecutorManage,
	PermSecretGrant,
	PermSecretRevoke,
	PermConfigWrite,
	PermAuditRead,
	PermUserManage,
	PermTokenAdmin,
	PermSessionAdmin,
	PermViewPrefs,
	// New permissions are appended rather than slotted in beside their
	// thematic neighbours. The order is part of the wire contract — it is what
	// /api/me sends and what TestPermissionAndRoleWireStability pins — so
	// appending keeps adding one from renumbering the rest.
	PermSandboxAttach,
	PermSandboxAttachWrite,
	PermSecretRequest,
	PermSecretOwn,
	PermProjectShare,
	PermKnowledgeAdmin,
	PermProjectReaders,
}

// Valid reports whether p is a known permission. PermPublic is not a
// permission and reports false.
func (p Permission) Valid() bool {
	for _, known := range AllPermissions {
		if p == known {
			return true
		}
	}
	return false
}

// Role is a named bundle of permissions.
type Role string

const (
	// RoleNone holds no permissions. It is the default default: an
	// identity that matches no binding can do nothing until an operator
	// says otherwise.
	RoleNone Role = "none"

	// RoleViewer may read projects and see the executor fleet.
	RoleViewer Role = "viewer"

	// RoleOperator may additionally drive execution: start and stop runs
	// and mutate the task plan. This is the day-to-day engineer role.
	RoleOperator Role = "operator"

	// RoleMaintainer may additionally reshape a project, decide who else may
	// work on it, and broker credentials to executors: project write, project
	// share, config write, secret grant/revoke.
	RoleMaintainer Role = "maintainer"

	// RoleAdmin holds every permission, including managing the executor
	// fleet and access control itself.
	RoleAdmin Role = "admin"
)

// AllRoles lists roles from weakest to strongest.
var AllRoles = []Role{RoleNone, RoleViewer, RoleOperator, RoleMaintainer, RoleAdmin}

// rank orders roles for "strongest wins" comparisons within a specificity
// tier. Unknown roles rank below RoleNone so they can never win a tie.
func (r Role) rank() int {
	switch r {
	case RoleNone:
		return 0
	case RoleViewer:
		return 1
	case RoleOperator:
		return 2
	case RoleMaintainer:
		return 3
	case RoleAdmin:
		return 4
	}
	return -1
}

// Valid reports whether r is a known role.
func (r Role) Valid() bool { return r.rank() >= 0 }

// AtLeast reports whether r is at least as strong as other on the ladder.
//
// The exported form of the rank comparison, so a caller outside this package
// can ask "is this role within that ceiling?" without a second copy of the
// ordering — capping a membership at the granter's own role is that question.
// An unknown role is never at least anything, itself included: a name this
// binary does not recognise has no place on the ladder, and guessing one is how
// a downgrade turns into an escalation.
func (r Role) AtLeast(other Role) bool {
	if !r.Valid() || !other.Valid() {
		return false
	}
	return r.rank() >= other.rank()
}

// rolePermissions is the single source of truth for what each role may do.
// Roles are cumulative by construction — each tier embeds the one below —
// so the table reads as a ladder and cannot drift out of order.
var rolePermissions = map[Role][]Permission{
	RoleNone:   {},
	RoleViewer: {PermProjectRead, PermExecutorRead, PermViewPrefs},
	RoleOperator: {
		PermProjectRead, PermExecutorRead, PermViewPrefs,
		PermRunStart, PermRunStop, PermTaskMutate,
		PermSecretRequest, PermSecretOwn,
	},
	RoleMaintainer: {
		PermProjectRead, PermExecutorRead, PermViewPrefs,
		PermRunStart, PermRunStop, PermTaskMutate,
		PermSecretRequest, PermSecretOwn,
		PermProjectWrite, PermConfigWrite, PermSecretGrant, PermSecretRevoke,
		PermProjectShare,
	},
	RoleAdmin: AllPermissions,
}

// Permissions returns the permission set granted by r, as a fresh sorted
// slice. An unknown role grants nothing.
func (r Role) Permissions() []Permission {
	perms := rolePermissions[r]
	out := make([]Permission, len(perms))
	copy(out, perms)
	sortPermissions(out)
	return out
}

func sortPermissions(p []Permission) {
	sort.Slice(p, func(i, j int) bool { return p[i] < p[j] })
}

// ClaimKind selects which part of an identity a binding matches against.
type ClaimKind string

const (
	// ClaimGroup matches a value from the ID token's group claim
	// (`groups`, Keycloak's `realm_access.roles` group paths, etc.).
	ClaimGroup ClaimKind = "group"

	// ClaimRole matches a value from the ID token's role claim.
	ClaimRole ClaimKind = "role"

	// ClaimEmail matches the email claim, case-insensitively.
	ClaimEmail ClaimKind = "email"

	// ClaimSub matches the issuer subject exactly (case-sensitively — it
	// is an opaque identifier, not a human-readable name). Useful when the
	// IdP does not release email.
	ClaimSub ClaimKind = "sub"

	// ClaimUsername matches the preferred_username claim, case-insensitively
	// (Task 20415). It is the login an administrator controls at Entra ID,
	// Okta, Auth0 and Keycloak, and what a SCIM directory sends as userName —
	// so a provisioning hub matching on ui.oidc.scim.match_claim:
	// preferred_username can deny exactly the account the identity provider
	// deactivated, rather than an email that may belong to somebody else.
	ClaimUsername ClaimKind = "username"

	// ClaimOID matches Microsoft Entra ID's oid claim, the directory object id
	// of the account, case-insensitively (it is a GUID). Unlike Entra's sub,
	// which is pairwise per application, oid is the same value the directory
	// provisions over SCIM as externalId when the operator maps objectId to it
	// (Task 20415).
	ClaimOID ClaimKind = "oid"

	// ClaimSCIMGroup matches a group the identity provider provisioned to this
	// hub over SCIM, by display name or external id (Task 20415). It is not a
	// token claim: the provisioning directory supplies it at every decision
	// (Config.Directory), so removing a member at the identity provider
	// demotes them on their next request rather than at the next claim refresh.
	ClaimSCIMGroup ClaimKind = "scim_group"
)

// AllClaimKinds lists the claim kinds a binding may use.
var AllClaimKinds = []ClaimKind{ClaimGroup, ClaimRole, ClaimEmail, ClaimSub, ClaimUsername, ClaimOID, ClaimSCIMGroup}

// Valid reports whether c is a known claim kind.
func (c ClaimKind) Valid() bool {
	for _, k := range AllClaimKinds {
		if c == k {
			return true
		}
	}
	return false
}

// Binding maps one claim value to one role, optionally narrowed to a single
// project and/or a single executor. See the package comment for precedence.
type Binding struct {
	// Claim selects what Value is compared against.
	Claim ClaimKind

	// Value is the claim value to match. Group and role values are
	// compared case-insensitively after trimming whitespace and any
	// leading "/" (Keycloak emits group paths as "/cloop-admins").
	Value string

	// Role is granted to identities matching Claim/Value within scope.
	Role Role

	// Project narrows the binding to one project, matched
	// case-insensitively against either the project's registry name or its
	// filesystem path. Empty means "every project".
	Project string

	// Executor narrows the binding to one executor ID. Empty means "every
	// executor".
	Executor string

	// Deny turns the binding into a withdrawal of authority rather than a
	// grant of it, and it is meaningful only on a runtime binding (Task
	// 20248). Role is ignored when it is set.
	//
	// It is a separate field rather than Role=RoleNone because the two are
	// ranked differently. Allows compete on specificity and then on strength,
	// so a tier-0 "none" loses to a tier-0 "admin" — which is exactly the
	// collision an emergency demotion would hit, since oidc.admin_emails
	// produces tier-0 admin bindings. A Deny does not compete: see Resolve.
	Deny bool
}

// tier is the binding's specificity: higher wins outright over lower.
func (b Binding) tier() int {
	t := 0
	if b.Project != "" {
		t |= 1
	}
	if b.Executor != "" {
		t |= 2
	}
	return t
}

// Scope identifies the resource a permission check is about. The zero value
// is the global scope: it satisfies only unscoped bindings, which is the
// correct conservative reading for fleet-wide actions.
type Scope struct {
	// Project is the project's registry name, if it has one.
	Project string

	// ProjectPath is the project's filesystem path. A binding's Project
	// matches either Project or ProjectPath so operators may write
	// whichever is stable for their deployment.
	ProjectPath string

	// Executor is the executor ID for executor-scoped actions.
	Executor string
}

// GlobalScope is the scope for actions that are not about one project or
// one executor.
var GlobalScope = Scope{}

// IsGlobal reports whether s names no specific resource.
func (s Scope) IsGlobal() bool {
	return s.Project == "" && s.ProjectPath == "" && s.Executor == ""
}

// String renders the scope for audit records and error details.
func (s Scope) String() string {
	switch {
	case s.Executor != "" && s.projectLabel() != "":
		return "executor=" + s.Executor + ",project=" + s.projectLabel()
	case s.Executor != "":
		return "executor=" + s.Executor
	case s.projectLabel() != "":
		return "project=" + s.projectLabel()
	}
	return "global"
}

func (s Scope) projectLabel() string {
	if s.Project != "" {
		return s.Project
	}
	return s.ProjectPath
}

// Subject is the set of claims cloop extracted from a validated ID token.
// A nil *Subject means "no authenticated identity", which resolves to a
// deny.
type Subject struct {
	// Sub is the issuer subject: stable, opaque, always present.
	Sub string

	// Email is the email claim, if released. May be empty.
	Email string

	// Groups holds the values of the group claim, already flattened from
	// whatever shape the IdP used.
	Groups []string

	// Roles holds the values of the role claim, likewise flattened.
	Roles []string

	// Username is the preferred_username claim and OID Entra ID's oid claim,
	// when released (Task 20415). Both identify the account at the provider,
	// and are what a SCIM directory is matched against.
	Username string
	OID      string

	// SCIMGroups are the groups the provisioning directory says this subject
	// belongs to. Never read off a token: the Resolver fills it from
	// Config.Directory for each decision, on a copy, and anything a caller
	// put here is replaced.
	SCIMGroups []string
}

// released reports whether the identity provider supplied anything at all
// under kind for this subject.
func (s *Subject) released(kind ClaimKind) bool {
	if s == nil {
		return false
	}
	switch kind {
	case ClaimGroup:
		return len(s.Groups) > 0
	case ClaimRole:
		return len(s.Roles) > 0
	case ClaimEmail:
		return strings.TrimSpace(s.Email) != ""
	case ClaimSub:
		return strings.TrimSpace(s.Sub) != ""
	case ClaimUsername:
		return strings.TrimSpace(s.Username) != ""
	case ClaimOID:
		return strings.TrimSpace(s.OID) != ""
	case ClaimSCIMGroup:
		return len(s.SCIMGroups) > 0
	}
	return false
}

// PresentClaims names the claim kinds the identity provider actually released
// for s, in AllClaimKinds order.
//
// It exists to be printed next to a binding that cannot match: "you bound on
// group, and this token carries only sub and email" is a diagnosis, where "no
// role mapping matched" is a symptom.
func (s *Subject) PresentClaims() []ClaimKind {
	if s == nil {
		return nil
	}
	var out []ClaimKind
	for _, kind := range AllClaimKinds {
		if s.released(kind) {
			out = append(out, kind)
		}
	}
	return out
}

// Label returns the most human-meaningful identifier for audit records:
// email when available, else the subject.
func (s *Subject) Label() string {
	if s == nil {
		return "anonymous"
	}
	if s.Email != "" {
		return strings.ToLower(s.Email)
	}
	if s.Sub != "" {
		return "sub:" + s.Sub
	}
	return "anonymous"
}

// Source records why a Decision came out the way it did. It is written to
// the audit log so a denial can be explained without re-running resolution.
type Source string

const (
	// SourceAuthzDisabled means RBAC is not in force (OIDC is off): the
	// single-tenant local behavior of granting everything.
	SourceAuthzDisabled Source = "authz_disabled"

	// SourceStaticToken means the caller presented the deployment's own
	// bearer token, which is an operator credential by definition.
	SourceStaticToken Source = "static_token"

	// SourceAPIToken means the caller presented a scoped personal access
	// token. Unlike SourceStaticToken this is *not* a bypass: the token
	// carries its own roles and the resulting decision is an ordinary
	// permission set, resolved by FromRoles rather than by binding lookup.
	SourceAPIToken Source = "api_token"

	// SourceBinding means a configured role mapping matched.
	SourceBinding Source = "binding"

	// SourceAdminEmail means the legacy oidc.admin_emails list matched.
	SourceAdminEmail Source = "admin_email"

	// SourceRuntimeBinding means a runtime binding — one written by an
	// operator rather than deployed in config — granted the role.
	SourceRuntimeBinding Source = "runtime_binding"

	// SourceRuntimeDeny means a runtime deny binding withdrew the caller's
	// authority. Distinct from SourceDefaultRole so the audit trail
	// distinguishes "nothing granted this person anything" from "somebody
	// took it away, deliberately, and there is a reason on file".
	SourceRuntimeDeny Source = "runtime_deny"

	// SourceProjectMember means a project membership is what granted the
	// caller this decision (Task 20366). Distinct from SourceBinding because
	// the two are withdrawn in different places — a binding is policy an
	// operator edits, a membership is a row the project's maintainers remove
	// from its own page — and "why could they do that?" has to name the one
	// to change.
	SourceProjectMember Source = "project_member"

	// SourceProjectOwner means the caller created the project, which makes
	// them its administrator (Task 20478). Distinct from SourceProjectMember
	// because ownership is not a row anyone added: it is recorded when the
	// project is created, and it is why a project needs no sharing at all for
	// the person who made it.
	SourceProjectOwner Source = "project_owner"

	// SourceProjectTeam means a team the project was shared with is what
	// granted the caller this decision (Task 20478). Its own source because it
	// is withdrawn in two places — removing the team from the project, or the
	// person from the team (or from the identity-provider group the team
	// follows) — and the audit row has to send an investigator to both.
	SourceProjectTeam Source = "project_team"

	// SourceProjectPrivate means the decision is about a project the caller
	// was not given (Task 20478): projects are private to their owner, the
	// people and teams they are shared with, the role mappings that name them,
	// and the hub's administrators. A role held hub-wide decides what a
	// caller may do across the hub — create a project, read the fleet — but
	// does not reach into somebody else's project, so a denial recorded under
	// this source means "not shared with you", not "your role is too low".
	SourceProjectPrivate Source = "project_private"

	// SourceDefaultRole means no binding matched and oidc.default_role
	// applied.
	SourceDefaultRole Source = "default_role"

	// SourceUnauthenticated means there was no identity to resolve.
	SourceUnauthenticated Source = "unauthenticated"

	// SourceRunSession means the caller presented a run's knowledge session
	// token (Task 20472): read access to the knowledge of the one project the
	// run belongs to, resolved by FromRoles, and nothing anywhere else.
	SourceRunSession Source = "run_session"

	// SourceCustomer means the customer boundary decided (Task 20522): the
	// resource belongs to a customer the caller does not act in — another
	// customer, one that is suspended or closed, or, for somebody inside a
	// customer, the hub operator's own. A denial under it is never about the
	// caller's role, and no share or mapping changes it.
	SourceCustomer Source = "customer"

	// SourceCustomerMember means belonging to an active customer is what
	// granted the decision (Task 20523): CustomerFloor, outside any one
	// project, so a person the role policy names nowhere — somebody an
	// invitation just let in — can use the dashboard and, as the customer's
	// administrator, keep the customer.
	SourceCustomerMember Source = "customer_member"
)

// Decision is the resolved authority of one subject over one scope.
// The zero value denies everything, which is the safe failure mode if a
// caller ever forgets to populate it.
type Decision struct {
	// Role is the effective role, RoleNone when nothing granted.
	Role Role

	// Source explains where Role came from.
	Source Source

	// Scope is the scope the decision was resolved for.
	Scope Scope

	// Binding is a copy of the winning binding, nil when Source is not
	// SourceBinding.
	Binding *Binding

	// SubjectLabel identifies the acting subject for audit records.
	SubjectLabel string

	// perms is the resolved permission set. nil means "deny everything";
	// allowAll short-circuits it for the disabled/token paths so future
	// permissions are automatically included.
	perms    map[Permission]struct{}
	allowAll bool
}

// ProjectPinned reports whether the decision came from a binding that names a
// project — a role mapping or runtime binding with Project set — rather than
// one that applies hub-wide or from the default role (Task 20478).
//
// Projects are private: a hub-wide role decides what a caller may do across the
// hub, and reaches into a project only for the hub's administrators. A binding
// pinned to a project is the operator naming that project in policy, so it is
// the one kind of policy answer that counts there for everybody else.
func (d Decision) ProjectPinned() bool {
	return d.Binding != nil && strings.TrimSpace(d.Binding.Project) != "" && !d.Binding.Deny &&
		(d.Source == SourceBinding || d.Source == SourceAdminEmail || d.Source == SourceRuntimeBinding)
}

// Allows reports whether the decision grants p. PermPublic is always
// allowed: it marks a route as needing no authorization at all.
func (d Decision) Allows(p Permission) bool {
	if p == PermPublic {
		return true
	}
	if d.allowAll {
		return true
	}
	if d.perms == nil {
		return false
	}
	_, ok := d.perms[p]
	return ok
}

// Permissions returns the granted permissions as a stable sorted slice.
// For an allow-all decision this is every known permission, so the frontend
// receives a concrete list either way.
func (d Decision) Permissions() []Permission {
	if d.allowAll {
		out := make([]Permission, len(AllPermissions))
		copy(out, AllPermissions)
		sortPermissions(out)
		return out
	}
	out := make([]Permission, 0, len(d.perms))
	for p := range d.perms {
		out = append(out, p)
	}
	sortPermissions(out)
	return out
}

// Intersect returns the decision granting only what *both* inputs grant.
//
// It exists for delegated credentials: a token minted on behalf of a user
// carries a role ceiling of its own, but must never outlive or outrank the
// authority of the person it was minted for. Resolving the owner's authority
// afresh on every request and intersecting it with the token's ceiling makes
// that a live property rather than a snapshot — a user demoted this morning
// loses the delegated access this afternoon, without anyone remembering to
// revoke anything.
//
// The intersection is over *permission sets*, not over role ranks. Today the
// ladder is cumulative, so the two agree; computing it from the sets means the
// answer stays correct if a future role ever bundles permissions that are not
// a superset of the tier below. Role is reported as the weaker of the two
// labels, which is display and audit only — Allows reads the set.
//
// An allow-all input (OIDC disabled, static token) contributes no restriction:
// intersecting with it yields the other side untouched, including any future
// permission neither side had to enumerate.
//
// The result always keeps a's Source, SubjectLabel and Binding — a is the
// *acting* credential and b is the authority bounding it. Copying b's labels
// when b happens to rank lower would file every refusal of a leaked link under
// the name of the human it was minted for, which is precisely the case the
// owner binding exists to make visible: an operator reading the audit trail
// could not tell a stolen URL from that user's own browser being denied.
func Intersect(a, b Decision) Decision {
	out := a
	if b.Role.rank() < a.Role.rank() {
		out.Role = b.Role
	}
	out.allowAll = a.allowAll && b.allowAll
	switch {
	case out.allowAll:
		out.perms = nil
	case a.allowAll:
		out.perms = b.perms
	case b.allowAll:
		out.perms = a.perms
	default:
		perms := make(map[Permission]struct{}, len(a.perms))
		for p := range a.perms {
			if _, ok := b.perms[p]; ok {
				perms[p] = struct{}{}
			}
		}
		if len(perms) == 0 {
			perms = nil
		}
		out.perms = perms
	}
	// A decision that ended up granting nothing must not keep a role label
	// claiming otherwise: /api/me and the audit trail both read Role, and
	// "admin" next to an empty permission list is the kind of contradiction
	// an operator resolves in the wrong direction.
	if !out.allowAll && len(out.perms) == 0 {
		out.Role = RoleNone
	}
	return out
}

// Union returns the decision granting everything either input grants.
//
// The mirror of Intersect, for the opposite kind of authority. Intersect bounds
// a delegated credential, which must never outrank the person it was minted
// for. Union combines an additive one: a project membership says "this person
// is also admitted here, at this role", and admitting somebody must never take
// away anything they already held. That is also why a membership is not a
// runtime binding, the obvious alternative: a project-pinned binding wins its
// tier outright even when it grants less, so sharing a project with an admin
// at viewer would demote them there. Union cannot demote anyone — the result
// allows everything a allowed.
//
// Over permission sets rather than role ranks, for Intersect's reason. The
// result keeps a's Scope; its Source, SubjectLabel and Binding are a's unless b
// is what raised the answer, so an audit row names the grant that decided the
// request — the record somebody can revoke.
func Union(a, b Decision) Decision {
	if a.allowAll {
		return a
	}
	out := a
	if b.allowAll || b.Role.rank() > a.Role.rank() {
		out = b
		out.Scope = a.Scope
	}
	if out.allowAll {
		return out
	}
	perms := make(map[Permission]struct{}, len(a.perms)+len(b.perms))
	for p := range a.perms {
		perms[p] = struct{}{}
	}
	for p := range b.perms {
		perms[p] = struct{}{}
	}
	if len(perms) == 0 {
		perms = nil
		out.Role = RoleNone
	}
	out.perms = perms
	return out
}

// AllowAll builds a decision granting every permission, used for the two
// paths that intentionally bypass RBAC: OIDC disabled (single-tenant local
// use) and static-token automation. src records which.
func AllowAll(src Source, subjectLabel string) Decision {
	return Decision{
		Role:         RoleAdmin,
		Source:       src,
		SubjectLabel: subjectLabel,
		allowAll:     true,
	}
}

// ParseRole normalizes and validates a role name from an external source —
// a config file, a CLI flag, or a persisted API token. ok is false for an
// unknown name, which callers must treat as a refusal rather than silently
// substituting RoleNone: a token row carrying a role this binary no longer
// recognises has a meaning nobody can compute, and guessing it is how a
// downgrade turns into an escalation.
func ParseRole(name string) (Role, bool) {
	r := Role(strings.ToLower(strings.TrimSpace(name)))
	if !r.Valid() {
		return RoleNone, false
	}
	return r, true
}

// FromRoles builds a Decision holding the union of the permissions granted by
// roles, for callers whose authority is carried directly rather than derived
// from claims — today, API tokens (see pkg/apitoken).
//
// The union is computed explicitly instead of taking the strongest role's set.
// Today the ladder is cumulative so the two agree, but the union is the
// definition that stays correct if a future role is ever added off the ladder,
// and it cannot be wrong in the permissive direction: a permission ends up in
// the set only if some named role already grants it.
//
// Decision.Role is reported as the strongest role present, purely so audit
// records and /api/me have a single name to show. Enforcement reads the
// permission set, never that label.
//
// An empty or all-unknown role list yields a deny, which is what makes a
// malformed token inert rather than dangerous.
func FromRoles(roles []Role, src Source, subjectLabel string, scope Scope) Decision {
	perms := make(map[Permission]struct{}, len(AllPermissions))
	strongest := RoleNone
	for _, role := range roles {
		if !role.Valid() {
			continue
		}
		if role.rank() > strongest.rank() {
			strongest = role
		}
		for _, p := range rolePermissions[role] {
			perms[p] = struct{}{}
		}
	}
	if len(perms) == 0 {
		perms = nil
	}
	return Decision{
		Role:         strongest,
		Source:       src,
		Scope:        scope,
		SubjectLabel: subjectLabel,
		perms:        perms,
	}
}

// Deny builds a decision granting nothing.
func Deny(src Source, subjectLabel string, scope Scope) Decision {
	return Decision{
		Role:         RoleNone,
		Source:       src,
		Scope:        scope,
		SubjectLabel: subjectLabel,
	}
}

// Config is the operator-supplied policy, mapped from oidc.role_mappings
// and oidc.default_role in .cloop/config.yaml.
type Config struct {
	// DefaultRole applies to authenticated identities that match no
	// binding. The zero value means RoleNone: deny by default — but only
	// once a policy is in force. Left zero with no Bindings, it writes no
	// policy at all, and Enforced reports RBAC off.
	DefaultRole Role

	// Bindings are the configured claim→role mappings.
	Bindings []Binding

	// AdminEmails is the pre-RBAC admin list (oidc.admin_emails). Each
	// entry becomes a global admin binding.
	AdminEmails []string

	// Runtime supplies bindings that are not configuration: rows an operator
	// wrote at runtime to grant or, more importantly, withdraw authority
	// during an incident (Task 20248). Nil on a hub with no such store, which
	// is every hub that has never had an incident.
	//
	// It is an interface rather than a slice because the whole point is that
	// these change while the process runs. The Resolver stays immutable — the
	// reference is fixed at New — and the source owns its own freshness.
	Runtime RuntimeSource

	// Directory supplies what the identity provider provisioned about a
	// subject over SCIM — the groups it belongs to — at every decision (Task
	// 20415). Nil on a hub that is not provisioned, which costs nothing.
	Directory DirectorySource
}

// DirectorySource answers which provisioned groups a subject belongs to.
//
// Called once per authorization decision, like RuntimeSource, so the same
// contract holds: cheap, safe for concurrent use, and serving its last good
// answer when its storage is briefly unreachable. Returning nil means "no
// provisioned groups", which is also the answer for a subject the directory
// does not know, one it has deactivated, and one it cannot match to a single
// provisioned user — a group grants nothing to an account the directory
// cannot vouch for.
type DirectorySource interface {
	DirectoryGroups(subject *Subject) []string
}

// RuntimeSource yields the runtime role bindings currently in force.
//
// Called on every authorization decision, so an implementation must be cheap
// and safe for concurrent use; pkg/rolestore satisfies it with a TTL-cached
// read of the control-plane database. Returning nil means "no runtime
// bindings", which is the ordinary case and must stay free.
//
// An implementation that cannot reach its storage must return the last good
// answer rather than an empty slice. Failing open here would make a deny
// binding — the emergency demotion — evaporate exactly when the database is
// unhealthy, which is not a moment to hand authority back.
type RuntimeSource interface {
	RuntimeBindings() []Binding
}

// Resolver evaluates Config against subjects and scopes. It is immutable
// after New and safe for concurrent use.
type Resolver struct {
	defaultRole Role
	bindings    []Binding
	runtime     RuntimeSource
	directory   DirectorySource
	configured  bool
}

// Enforced reports whether role-based access control is in force on a hub
// whose single sign-on switch is sso and whose policy is r. It is the one
// definition (Task 20395): the request gate, `cloop hub doctor`, the Settings
// panel, /api/me and the startup log all ask it, and tests/arch fails a
// second copy in pkg/ui, pkg/hubdoctor or cmd.
//
// Two conditions, both required:
//
//   - Single sign-on is on. Without an identity provider there are no claims
//     to map, and enforcing a policy would lock the operator out of their own
//     local dashboard.
//   - An operator wrote a policy: at least one role mapping, or an explicit
//     default_role — including "none".
//
// The second condition is the upgrade rule. A deployment that enabled SSO
// before RBAC existed has no role_mappings; if the empty policy were enforced,
// upgrading would lock every user out of their own dashboard. So such a hub
// keeps the pre-RBAC behavior, which is the state this predicate exists to make
// impossible to miss: every identity the issuer authenticates holds every
// permission except executor administration (admin_emails), and quotas never
// count them. Writing a single role mapping or a default_role opts the hub in,
// and from then on deny-by-default applies to everything the policy does not
// grant.
//
// Two things do not count as a policy. admin_emails predates RBAC and only ever
// meant "sees every project and manages executors". Runtime bindings are an
// operator's incident tooling: flipping enforcement on because somebody wrote
// one emergency deny would lock out every user who matches no mapping, turning
// a targeted demotion into an outage — and a deny bites without enforcement
// anyway (DeniedBy).
func Enforced(sso bool, r *Resolver) bool {
	return sso && r != nil && r.configured
}

// Tenancy is where a caller stands at the customer boundary (Task 20522): the
// line a hub draws above its people, teams, projects and executors once it
// serves more than one customer. pkg/ui works one out per caller from the
// hub's customers (pkg/customer); CustomerAllows and CustomerCeiling are what
// read it, and nothing else may decide the boundary.
type Tenancy struct {
	// Active is whether the hub has any customer at all. A hub with none has
	// no boundary, and CustomerAllows says yes to everything.
	Active bool
	// HubWide marks a caller the boundary does not hold: one of the hub's own
	// administrators who belongs to no customer, a person named in
	// oidc.admin_emails, and every caller that is no person — a hub without
	// single sign-on, its static token, a service token nobody owns.
	HubWide bool
	// Confined marks a caller who belongs to at least one customer, in any
	// status. They reach that customer's resources and nothing outside it —
	// not another customer's, and not the hub operator's own — whatever role
	// a mapping gives them, and hold no hub-wide authority beyond
	// CustomerCeiling.
	Confined bool
	// Customers are the customers a confined caller acts in: the active ones
	// among those they belong to. A suspended or closed customer's people
	// reach none of what it owns.
	Customers map[string]bool
}

// CustomerAllows reports whether a caller standing at t may reach a resource
// owned by customer owner — "" for a resource no customer owns. It is the one
// definition of the customer boundary: every project, pool, executor and team
// lookup that answers a request, every share, binding, move and readers-list
// entry, and every event push asks it (tests/arch classifies each lookup).
//
// The rule is deny by default across customers. On a hub with customers a
// resource is reached by the people of the customer that owns it and by the
// hub's administrators, and by nobody else: a person who belongs to customer A
// never reaches anything customer B owns, however it was shared with them or
// whatever role they hold, and nothing the hub's operator keeps for itself —
// the resources no customer owns. Those stay with the people who belong to no
// customer, where the role policy and project access decide as they did before
// customers existed.
func CustomerAllows(t Tenancy, owner string) bool {
	switch {
	case !t.Active, t.HubWide:
		return true
	case t.Confined:
		return owner != "" && t.Customers[owner]
	}
	return owner == ""
}

// customerCeiling is the most a confined caller holds anywhere no one
// resource is in question — the global scope. It is what working inside a
// customer takes: listing and creating its projects, starting and stopping
// their runs, reading the executors it may use and keeping personal secrets.
// Everything that administers the hub itself is outside it: the hub's
// configuration and audit trail, its people, sessions and tokens, the
// organisation's secrets and knowledge sources, and the executor fleet.
var customerCeiling = []Permission{
	PermProjectRead, PermProjectWrite, PermRunStart, PermRunStop, PermTaskMutate,
	PermExecutorRead, PermViewPrefs, PermSecretOwn,
}

// CustomerCeiling caps d, a confined caller's decision at the global scope or
// on an executor, at what working inside a customer takes (customerCeiling).
// A role mapping that makes a customer's person an admin hub-wide therefore
// administers nothing of the hub, nor of the executor fleet — not even a
// device their customer owns, whose labels and sandbox decide which of the
// operator's credentials reach it: the fleet is the hub administrators' to
// keep.
func CustomerCeiling(d Decision) Decision {
	perms := make(map[Permission]struct{}, len(customerCeiling))
	for _, p := range customerCeiling {
		perms[p] = struct{}{}
	}
	return Intersect(d, Decision{Role: RoleMaintainer, perms: perms})
}

// customerFloor is what belonging to an active customer gives a person
// outside any one project (Task 20523), whatever the role policy says: their
// own dashboard presentation, which is the permission a customer's own
// administration routes ask the policy for. Nothing that reads the hub, its
// telemetry or its fleet: what a customer's people see of projects comes from
// what is shared with them, and the rest from the role policy.
var customerFloor = []Permission{PermViewPrefs}

// CustomerFloor is what belonging to an active customer grants a person at
// scope. It carries no role, only its permissions, so a union with it never
// makes anybody a viewer or more.
func CustomerFloor(subjectLabel string, scope Scope) Decision {
	perms := make(map[Permission]struct{}, len(customerFloor))
	for _, p := range customerFloor {
		perms[p] = struct{}{}
	}
	return Decision{Role: RoleNone, Source: SourceCustomerMember, Scope: scope, SubjectLabel: subjectLabel, perms: perms}
}

// customerProjectWithheld are what a confined caller never holds on a
// project, even their own customer's: handing out the organisation's shared
// credentials. A GitHub App, the hub's Claude login and every other shared
// secret are the operator's, and a person inside a customer spends their own
// (secret.own) and nobody else's.
var customerProjectWithheld = []Permission{PermSecretGrant, PermSecretRevoke, PermSecretRequest}

// CustomerProjectCeiling caps d, a confined caller's decision on one of their
// customer's projects, at everything but customerProjectWithheld.
func CustomerProjectCeiling(d Decision) Decision {
	perms := make(map[Permission]struct{}, len(AllPermissions))
	for _, p := range AllPermissions {
		perms[p] = struct{}{}
	}
	for _, p := range customerProjectWithheld {
		delete(perms, p)
	}
	return Intersect(d, Decision{Role: RoleAdmin, perms: perms})
}

// New validates cfg and returns a Resolver.
//
// Validation is strict and fails closed: a typo in a role name or claim kind
// is an error at startup rather than a binding that silently never matches.
// Error messages name the offending entry by index so a misconfigured YAML
// file is diagnosable without reading this code.
func New(cfg Config) (*Resolver, error) {
	def := cfg.DefaultRole
	if def == "" {
		def = RoleNone
	}
	if !def.Valid() {
		return nil, fmt.Errorf("authz: default_role %q is not a known role (valid: %s)", cfg.DefaultRole, roleNames())
	}

	bindings := make([]Binding, 0, len(cfg.Bindings)+len(cfg.AdminEmails))
	for i, b := range cfg.Bindings {
		nb, err := normalizeBinding(b)
		if err != nil {
			return nil, fmt.Errorf("authz: role_mappings[%d]: %w", i, err)
		}
		bindings = append(bindings, nb)
	}
	// The legacy admin list becomes ordinary global admin bindings so there
	// is exactly one resolution path to reason about.
	for _, email := range cfg.AdminEmails {
		email = strings.TrimSpace(email)
		if email == "" {
			continue
		}
		bindings = append(bindings, Binding{
			Claim: ClaimEmail,
			Value: strings.ToLower(email),
			Role:  RoleAdmin,
		})
	}

	return &Resolver{
		defaultRole: def,
		bindings:    bindings,
		runtime:     cfg.Runtime,
		directory:   cfg.Directory,
		// Whether an operator wrote a policy, which Enforced turns into
		// whether RBAC is in force. Deliberately not influenced by Runtime or
		// AdminEmails; Enforced says why.
		configured: len(cfg.Bindings) > 0 || cfg.DefaultRole != "",
	}, nil
}

func roleNames() string {
	names := make([]string, len(AllRoles))
	for i, r := range AllRoles {
		names[i] = string(r)
	}
	return strings.Join(names, ", ")
}

func claimNames() string {
	names := make([]string, len(AllClaimKinds))
	for i, c := range AllClaimKinds {
		names[i] = string(c)
	}
	return strings.Join(names, ", ")
}

// NormalizeBinding canonicalizes and validates a binding the same way New
// does for configured ones.
//
// Exported for the runtime layer, which does not go through New but must agree
// with it exactly on what a binding's identity is. If storage lowercased an
// email and resolution did not — or either kept Keycloak's leading "/" on a
// group path — an operator would write a deny against a value that never
// matches and get a confident success message for a binding that does nothing.
//
// A Deny binding needs no role and is normalized to RoleNone; anything else
// is rejected on the same grounds as a configured binding.
func NormalizeBinding(b Binding) (Binding, error) {
	if b.Deny && strings.TrimSpace(string(b.Role)) == "" {
		b.Role = RoleNone
	}
	nb, err := normalizeBinding(b)
	if err != nil {
		return nb, err
	}
	// A binding pinned to both a project and an executor can never match.
	// appliesTo requires every narrowing to be satisfied, and no request the
	// hub serves carries both: a project-scoped scope has no Executor and an
	// executor-scoped one deliberately has no Project, so that holding
	// maintainer on one project cannot confer fleet management. The tier-3
	// bucket in tier() is reserved for a shape nothing constructs.
	//
	// Rejected here rather than stored, because this is the failure this
	// function exists to prevent: accepting it means `role revoke --project X
	// --executor Y` prints a confident DENIED for a binding that withdraws
	// nothing, and the operator stops looking. The configured path
	// (normalizeBinding, reached from New) is deliberately unchanged — a
	// deployment whose YAML has carried such a mapping for a year must not
	// fail to start over a binding that was already inert.
	if nb.Project != "" && nb.Executor != "" {
		return nb, fmt.Errorf(
			"a binding cannot be narrowed to a project and an executor at once — " +
				"no request carries both, so it would match nothing; pick one")
	}
	// Subjects are opaque and compared exactly, so a normalization that edits
	// one produces a binding that silently matches nobody. normalizeBinding
	// strips a leading "/" for every claim kind, which is right for Keycloak's
	// group paths and wrong here; put it back.
	if nb.Claim == ClaimSub {
		nb.Value = strings.TrimSpace(b.Value)
		if nb.Value == "" {
			return nb, fmt.Errorf("value is required — a binding with an empty value would match nothing")
		}
		return nb, nil
	}
	// Case-fold the values that matches() already compares case-insensitively.
	// Matching does not need it; *identity* does. A runtime binding is keyed by
	// its tuple so that writing the same one twice is idempotent, and without
	// this "Alice@corp" and "alice@corp" would be two rows that deny the same
	// person — harmless in effect, but it makes `role list` lie about how many
	// decisions are in force. ClaimSub already returned above.
	nb.Value = strings.ToLower(nb.Value)
	return nb, nil
}

func normalizeBinding(b Binding) (Binding, error) {
	b.Claim = ClaimKind(strings.ToLower(strings.TrimSpace(string(b.Claim))))
	if b.Claim == "" {
		return b, fmt.Errorf("claim is required (valid: %s)", claimNames())
	}
	if !b.Claim.Valid() {
		return b, fmt.Errorf("claim %q is not a known claim kind (valid: %s)", b.Claim, claimNames())
	}
	b.Value = normalizeClaimValue(b.Value)
	if b.Value == "" {
		return b, fmt.Errorf("value is required — a binding with an empty value would match nothing")
	}
	b.Role = Role(strings.ToLower(strings.TrimSpace(string(b.Role))))
	if b.Role == "" {
		return b, fmt.Errorf("role is required (valid: %s)", roleNames())
	}
	if !b.Role.Valid() {
		return b, fmt.Errorf("role %q is not a known role (valid: %s)", b.Role, roleNames())
	}
	b.Project = strings.TrimSpace(b.Project)
	b.Executor = strings.TrimSpace(b.Executor)
	return b, nil
}

// normalizeClaimValue trims whitespace and a single leading "/" so that
// Keycloak's group-path form ("/cloop-admins") and the bare form
// ("cloop-admins") are interchangeable in config and in tokens.
func normalizeClaimValue(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "/")
}

// Resolve computes the effective role and permission set for subject within
// scope. A nil subject denies everything.
//
// # Precedence between the runtime and configured layers
//
// Two rules, in this order, and nothing else:
//
//  1. Deny wins. An applicable runtime binding with Deny set denies outright,
//     whatever any other binding says and at whatever specificity. It is not
//     ranked against allows and cannot be outvoted by one.
//  2. The database overrides config. If any runtime binding applies, the
//     configured bindings are not consulted at all — the winner is chosen
//     among the runtime bindings alone, by the same tier-then-strength rule
//     used within a layer.
//
// "Applicable" still means scope-satisfying: a binding pinned to one project
// takes part only in decisions about that project, so `role revoke --project
// payments` withdraws authority there and nowhere else. Scoping is what keeps
// rule 1 from being blunt.
//
// Both rules exist for the same case. oidc.admin_emails becomes a global
// admin binding (see New), so demoting a compromised administrator means
// beating a tier-0 admin. Ranking a deny against it would lose; consulting
// config after a runtime match would reinstate it. Anything short of both
// rules leaves the emergency lever attached to nothing.
func (r *Resolver) Resolve(subject *Subject, scope Scope) Decision {
	if r == nil {
		return Deny(SourceUnauthenticated, "", scope)
	}
	if subject == nil {
		return Deny(SourceUnauthenticated, "", scope)
	}
	// The provisioned groups are read once per decision too, for the same
	// reason, and onto a copy: the caller's subject may be shared by a stream
	// re-checking concurrently.
	subject = r.withDirectory(subject)

	// Read the runtime layer once. It is a live source, so two reads in one
	// decision could disagree and produce a resolution that matches neither
	// the table before the write nor the table after it.
	runtime := r.runtimeBindings()
	if b := firstDeny(runtime, subject, scope); b != nil {
		bound := *b
		d := Deny(SourceRuntimeDeny, subject.Label(), scope)
		d.Binding = &bound
		return d
	}
	if best := pickBinding(runtime, subject, scope); best != nil {
		bound := *best
		return Decision{
			Role:         bound.Role,
			Source:       SourceRuntimeBinding,
			Scope:        scope,
			Binding:      &bound,
			SubjectLabel: subject.Label(),
			perms:        permSet(bound.Role),
		}
	}

	best := pickBinding(r.bindings, subject, scope)
	if best == nil {
		return Decision{
			Role:         r.defaultRole,
			Source:       SourceDefaultRole,
			Scope:        scope,
			SubjectLabel: subject.Label(),
			perms:        permSet(r.defaultRole),
		}
	}

	src := SourceBinding
	// Surface legacy admin_emails entries distinctly in audit records: an
	// operator debugging "why is this person an admin?" should not have to
	// guess whether it came from role_mappings.
	if best.Claim == ClaimEmail && best.Role == RoleAdmin && best.tier() == 0 {
		src = SourceAdminEmail
	}
	bound := *best
	return Decision{
		Role:         bound.Role,
		Source:       src,
		Scope:        scope,
		Binding:      &bound,
		SubjectLabel: subject.Label(),
		perms:        permSet(bound.Role),
	}
}

// pickBinding returns the strongest applicable binding in bindings, or nil.
//
// Extracted from Resolve so both layers are ranked by one implementation:
// runtime bindings that compete with each other must obey the same
// tier-then-strength rule as configured ones, and two copies of it would be
// two chances for them to drift.
//
// Deny bindings are skipped here. They do not rank — Resolve has already
// settled them — and letting one place as an ordinary winner would grant its
// Role, which for a deny is the meaningless zero value.
func pickBinding(bindings []Binding, subject *Subject, scope Scope) *Binding {
	bestTier := -1
	bestRole := RoleNone
	var best *Binding
	for i := range bindings {
		b := bindings[i]
		if b.Deny || !b.appliesTo(scope) || !b.matches(subject) {
			continue
		}
		t := b.tier()
		// A higher tier wins outright, even if it grants a weaker role:
		// that is what makes a project-scoped downgrade possible.
		if t > bestTier || (t == bestTier && b.Role.rank() > bestRole.rank()) {
			bestTier, bestRole, best = t, b.Role, &bindings[i]
		}
	}
	return best
}

// RuntimeBindings returns a copy of the runtime bindings currently in force, or
// nil when this hub has no runtime source.
//
// Exported so an operator surface can show the same list the resolver is
// deciding from, rather than re-reading storage and possibly showing something
// else. A copy because the source owns a live cache it swaps on refresh, and a
// caller that sorted or filtered the returned slice in place would be mutating
// the array a concurrent Resolve is scanning. Resolution itself goes through
// runtimeBindings, which does not copy — this is a display path.
func (r *Resolver) RuntimeBindings() []Binding {
	live := r.runtimeBindings()
	if len(live) == 0 {
		return nil
	}
	out := make([]Binding, len(live))
	copy(out, live)
	return out
}

// ConfiguredBindings returns a copy of the configured bindings as the
// resolver decides with them: normalized by New — claim and role lowercased,
// values trimmed, a leading "/" off a group path — and with admin_emails as
// the global admin bindings New turns them into.
//
// A diagnostic that judged the raw role_mappings instead would disagree with
// the hub it describes: "role: Admin" grants admin here, and `cloop hub
// doctor` once reported such a hub as having no administrator (Task 20387).
func (r *Resolver) ConfiguredBindings() []Binding {
	if r == nil || len(r.bindings) == 0 {
		return nil
	}
	out := make([]Binding, len(r.bindings))
	copy(out, r.bindings)
	return out
}

// GlobalAdminBindings returns the configured bindings that make an identity
// an administrator of the whole hub: the admin role, narrowed to no project
// and no executor. A project- or executor-scoped admin is admin of that one
// thing; it does not reach user management, settings or the audit trail, so a
// hub whose only admin bindings are scoped has nobody who can fix its policy.
//
// It is the one answer to "does this policy have an administrator" — the
// Settings panel refuses to save a block without one, and `cloop hub doctor`
// fails a hub without one — so the two cannot disagree about what counts.
func (r *Resolver) GlobalAdminBindings() []Binding {
	var out []Binding
	for _, b := range r.ConfiguredBindings() {
		if b.Role == RoleAdmin && !b.Deny && b.Project == "" && b.Executor == "" {
			out = append(out, b)
		}
	}
	return out
}

// HasRuntimeBindings reports whether any runtime binding is in force.
//
// Separate from RuntimeBindings because callers on the request path ask only
// this, and asking it by taking the length of a copy would allocate the whole
// slice on every request of every user for the lifetime of one deny binding.
func (r *Resolver) HasRuntimeBindings() bool {
	return len(r.runtimeBindings()) > 0
}

func (r *Resolver) runtimeBindings() []Binding {
	if r == nil || r.runtime == nil {
		return nil
	}
	return r.runtime.RuntimeBindings()
}

// withDirectory returns subject with SCIMGroups set to what the provisioning
// directory says now — a copy, never the caller's value. Whatever the caller
// put in SCIMGroups is discarded: a group only the directory can vouch for
// must not be assertable by anything else that builds a Subject.
func (r *Resolver) withDirectory(subject *Subject) *Subject {
	if subject == nil {
		return nil
	}
	if r == nil || r.directory == nil {
		if len(subject.SCIMGroups) == 0 {
			return subject
		}
		cp := *subject
		cp.SCIMGroups = nil
		return &cp
	}
	cp := *subject
	cp.SCIMGroups = r.directory.DirectoryGroups(subject)
	return &cp
}

// HasDirectory reports whether a provisioning directory takes part in this
// resolver's decisions.
func (r *Resolver) HasDirectory() bool { return r != nil && r.directory != nil }

// DirectoryGroups returns the groups the provisioning directory places subject
// in now, or nil on a hub that is not provisioned (Task 20478). It is the same
// answer a scim_group binding is matched against, exported for the other thing
// that follows a provisioned group: a team linked to one.
func (r *Resolver) DirectoryGroups(subject *Subject) []string {
	if r == nil || r.directory == nil || subject == nil {
		return nil
	}
	return r.directory.DirectoryGroups(subject)
}

// PinsProjects reports whether any binding in force — configured or runtime —
// names a project (Task 20478). Such a binding is the one kind of policy that
// can make a private project visible to somebody it was not shared with, so a
// hub where none exists skips asking.
func (r *Resolver) PinsProjects() bool {
	if r == nil {
		return false
	}
	for _, b := range r.bindings {
		if b.Project != "" && !b.Deny {
			return true
		}
	}
	for _, b := range r.runtimeBindings() {
		if b.Project != "" && !b.Deny {
			return true
		}
	}
	return false
}

// ClaimValueIn reports whether values holds want, compared the way a group or
// role binding compares them: trimmed, a leading "/" dropped (Keycloak's group
// paths), case-insensitively. Exported so that a team following an
// identity-provider group matches exactly the identities a binding on that
// group would.
func ClaimValueIn(values []string, want string) bool {
	want = normalizeClaimValue(want)
	if want == "" {
		return false
	}
	return containsFold(values, want)
}

// NormalizeClaimValue is the canonical spelling of a group or role value: the
// form ClaimValueIn and binding matching compare.
func NormalizeClaimValue(v string) string { return normalizeClaimValue(v) }

// DeniedBy returns the runtime deny binding that withdraws subject's authority
// within scope, or nil.
//
// It exists as a separate entry point because a deny must bite on hubs where
// Resolve is never consulted. RBAC is inactive unless an operator configured a
// policy (see Enforced), and a deployment running on oidc.admin_emails alone
// has not — so every request there takes an allow-all path that never reaches
// Resolve. A demotion that only worked on hubs which had already adopted RBAC
// would be missing on exactly the older deployments most likely to still have a
// long-lived admin list.
//
// Callers enforce this ahead of any authorization bypass. A nil subject or a
// hub with no runtime source yields nil at no cost.
func (r *Resolver) DeniedBy(subject *Subject, scope Scope) *Binding {
	if r == nil || subject == nil || r.runtime == nil {
		return nil
	}
	runtime := r.runtime.RuntimeBindings()
	if len(runtime) == 0 {
		return nil
	}
	// A deny may name a provisioned group (scim_group), so the directory is
	// consulted — but only when one does: this runs on every request of a hub
	// with any runtime binding.
	subj := subject
	for i := range runtime {
		if runtime[i].Deny && runtime[i].Claim == ClaimSCIMGroup {
			subj = r.withDirectory(subject)
			break
		}
	}
	b := firstDeny(runtime, subj, scope)
	if b == nil {
		return nil
	}
	bound := *b
	return &bound
}

func firstDeny(bindings []Binding, subject *Subject, scope Scope) *Binding {
	for i := range bindings {
		b := bindings[i]
		if b.Deny && b.appliesTo(scope) && b.matches(subject) {
			return &bindings[i]
		}
	}
	return nil
}

// UnsatisfiableBindings reports the configured bindings that no identity from
// this issuer can ever match, judged from the claims one authenticated subject
// actually carried.
//
// New already refuses a binding that is malformed — an unknown role, an
// unknown claim kind. What it cannot see is the other half of the contract:
// whether the identity provider releases the claim the binding reads. A hub
// whose `groups` scope was never granted on the client, or whose provider maps
// group membership under a different claim, accepts its role_mappings without
// complaint and then resolves every user to default_role. Nothing in the
// request path says why, because from resolution's point of view nothing went
// wrong: no binding matched, which is a perfectly ordinary outcome.
//
// The judgement here is deliberately narrow. A binding is reported only when
// the claim *kind* it reads was absent from the token entirely — not when its
// value simply did not match, which is the normal case for every binding that
// belongs to somebody else. That narrowness is what makes the result worth
// logging: each entry is a binding that cannot match this user, and almost
// certainly cannot match any user of the same issuer.
//
// A nil subject yields nothing: there is no evidence to reason from.
func (r *Resolver) UnsatisfiableBindings(subject *Subject) []Binding {
	if r == nil || subject == nil {
		return nil
	}
	var out []Binding
	for _, b := range r.bindings {
		// A provisioned group is not a token claim: the directory supplies
		// it, so a token that carries none says nothing about the binding.
		if b.Claim == ClaimSCIMGroup {
			continue
		}
		if !subject.released(b.Claim) {
			out = append(out, b)
		}
	}
	return out
}

// DefaultRole reports the role granted to an authenticated identity that
// matches no binding. It is what an unsatisfiable binding silently degrades
// to, so a diagnostic that names one should name this too.
func (r *Resolver) DefaultRole() Role {
	if r == nil {
		return RoleNone
	}
	return r.defaultRole
}

func permSet(role Role) map[Permission]struct{} {
	perms := rolePermissions[role]
	if len(perms) == 0 {
		return nil
	}
	set := make(map[Permission]struct{}, len(perms))
	for _, p := range perms {
		set[p] = struct{}{}
	}
	return set
}

// appliesTo reports whether the binding's scope narrowing is satisfied by
// the requested scope. A binding pinned to a project or executor never
// applies to a broader request: holding maintainer on one project must not
// confer maintainer on a fleet-wide action.
func (b Binding) appliesTo(scope Scope) bool {
	if b.Project != "" && !projectMatches(b.Project, scope) {
		return false
	}
	if b.Executor != "" && !strings.EqualFold(b.Executor, scope.Executor) {
		return false
	}
	return true
}

func projectMatches(want string, scope Scope) bool {
	if scope.Project != "" && strings.EqualFold(want, scope.Project) {
		return true
	}
	if scope.ProjectPath != "" && strings.EqualFold(want, scope.ProjectPath) {
		return true
	}
	return false
}

// matches reports whether the binding's claim/value identifies subject.
func (b Binding) matches(s *Subject) bool {
	switch b.Claim {
	case ClaimEmail:
		return s.Email != "" && strings.EqualFold(b.Value, strings.TrimSpace(s.Email))
	case ClaimSub:
		// Subjects are opaque identifiers, so compare exactly.
		return s.Sub != "" && b.Value == strings.TrimSpace(s.Sub)
	case ClaimUsername:
		return strings.TrimSpace(s.Username) != "" && strings.EqualFold(b.Value, strings.TrimSpace(s.Username))
	case ClaimOID:
		// A GUID, whose case carries nothing.
		return strings.TrimSpace(s.OID) != "" && strings.EqualFold(b.Value, strings.TrimSpace(s.OID))
	case ClaimGroup:
		return containsFold(s.Groups, b.Value)
	case ClaimRole:
		return containsFold(s.Roles, b.Value)
	case ClaimSCIMGroup:
		return containsFold(s.SCIMGroups, b.Value)
	}
	return false
}

func containsFold(values []string, want string) bool {
	for _, v := range values {
		if strings.EqualFold(normalizeClaimValue(v), want) {
			return true
		}
	}
	return false
}
