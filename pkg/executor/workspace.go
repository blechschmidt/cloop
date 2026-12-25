// workspace.go describes how a workload's source tree gets *into* the place the
// workload runs.
//
// Until this file existed, cloop had no answer to that question for any
// executor that does not share the control plane's filesystem. The container
// driver worked because it bind-mounts a host path; every other driver started
// the harness in a directory that was created and then left empty — the
// Kubernetes driver mounted an emptyDir at /workspace and its own comment
// conceded that "the workload is expected to populate it", and the remote agent
// MkdirAll'd a directory beneath its root. Nothing populated either. The result
// was a run that started cleanly, produced a plausible-looking transcript, and
// operated on no code at all.
//
// So a Spec now says which of the three possible answers applies:
//
//   - bind: the tree is already at WorkDir because the executor shares the
//     control plane's filesystem. Nothing to do, and nothing may be done —
//     cloning over a bind mount would rewrite the operator's own checkout.
//   - git: the executor must fetch the tree before the harness starts.
//   - none: the workload genuinely wants an empty directory (a smoke test, a
//     scratch build). Stated, so it cannot be confused with the bug.
//
// # Credentials
//
// A private repository needs authentication, and the whole point of the secret
// broker is that the credential is short-lived, narrowly scoped, and never
// durable on the executor. Two rules follow, and they shape every function
// here:
//
//   - the credential is never part of a Spec. A Spec is persisted (see
//     pkg/executorstore, which records the dispatched spec), logged, and
//     shipped across the remote-executor boundary. Workspace names a *grant*;
//     the driver leases the material at dispatch time and carries it out of
//     band. There is deliberately no field on this struct that could hold a
//     token, so no future caller can put one there.
//   - the credential never reaches a command line or a file. It travels in the
//     environment of the single git invocation that talks to the remote, as an
//     http.<base>.extraHeader — which is what GitHub's own actions/checkout
//     does, for the same reason: argv is world-readable through /proc and a
//     credential file outlives the process that needed it.
package executor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/blechschmidt/cloop/pkg/forgehost"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// WorkspaceKind selects how a workload's source tree is materialised.
type WorkspaceKind string

const (
	// WorkspaceUnspecified is the zero value: the Spec says nothing, and the
	// driver keeps whatever behaviour it had. It exists so a caller that has
	// no workspace concern at all (a smoke test, `cloop executor test`) is not
	// forced to make a declaration it has no basis for.
	WorkspaceUnspecified WorkspaceKind = ""
	// WorkspaceBind: WorkDir already holds the tree because the executor
	// shares the control plane's filesystem. Only valid on a driver whose
	// Capabilities report SharesHostFilesystem.
	WorkspaceBind WorkspaceKind = "bind"
	// WorkspaceGit: the executor clones Repo at Ref into WorkDir before
	// starting the harness.
	WorkspaceGit WorkspaceKind = "git"
	// WorkspaceExecutor: the working directory belongs to the executor and
	// persists there between dispatches. The hub sends no source tree at all —
	// only the project's control state, as Spec.ProjectSeed.
	//
	// This is the answer for a project that has no source of its own to fetch:
	// no git remote, and often nothing in the directory but `.cloop/`. That
	// shape is not a misconfiguration, it is the ordinary one for the flow this
	// product is built around — a project is a unit of work whose *code* is the
	// set of repositories granted to it, which the harness clones for itself
	// through the git proxy once it is running. Before this kind existed such a
	// project could not run off-host at all: applyWorkspace found no remote and
	// refused the dispatch, telling the operator to invent a git remote for a
	// project that legitimately has none.
	//
	// Three properties distinguish it from WorkspaceNone, which is otherwise
	// the closest fit:
	//
	//   - the directory is *kept*. WorkDir is derived deterministically from
	//     the hub's project path (see DeviceWorkDir), so every dispatch of the
	//     same project lands in the same place and a tree the harness cloned
	//     for task 1 is still there for task 2. "none" promises the opposite —
	//     an empty tree — and a reader who believed it would be wrong.
	//   - a seed is mandatory rather than best-effort. On the git path `.cloop/`
	//     may already be committed in the fetched repository, so a missing seed
	//     degrades. Here there is no other source for it: without the seed the
	//     directory holds no project and the harness exits on its first line.
	//   - it says the project path names a location on the *executor*. That is
	//     the whole point, and it is the thing the operator has to understand
	//     to reason about where their work lives.
	WorkspaceExecutor WorkspaceKind = "executor"
	// WorkspaceBundle: the executor builds the tree from a git bundle the
	// control plane ships beside the Spec, described by Workspace.Branch
	// (Task 20367). It is how a feature — a branch of a repository that may
	// exist only on the hub — reaches a sandbox: there is no remote to clone
	// from, and the hub's own worktree is not something to mount. See
	// branchbundle.go.
	WorkspaceBundle WorkspaceKind = "bundle"
	// WorkspaceNone: an intentionally empty working tree.
	WorkspaceNone WorkspaceKind = "none"
)

// Valid reports whether k is one of the known kinds.
func (k WorkspaceKind) Valid() bool {
	switch k {
	case WorkspaceUnspecified, WorkspaceBind, WorkspaceGit, WorkspaceExecutor, WorkspaceBundle, WorkspaceNone:
		return true
	}
	return false
}

// KeepsWorkDir reports whether the executor is expected to preserve WorkDir
// between dispatches of the same project.
//
// Only WorkspaceExecutor makes that promise. A bind workspace is the hub's own
// directory and is not the executor's to keep or discard; a git workspace is
// re-fetched; "none" is empty by definition. Callers use this to decide whether
// reusing a directory is correct or is the stale-state bug projectseed's
// package comment describes.
func (k WorkspaceKind) KeepsWorkDir() bool { return k == WorkspaceExecutor }

// OnlyOnExecutor reports whether the tree a workload works in exists on its
// executor and nowhere the control plane could give another executor it from: a
// directory of the executor's own, or a checkout a project move made the
// project's working copy there (Keep). Such a run is not moved (hold.go).
func (w Workspace) OnlyOnExecutor() bool { return w.Kind.KeepsWorkDir() || w.Keep }

// Bounds on the fields, all of which arrive from outside this process.
const (
	// MaxWorkspaceRepoLen bounds the clone URL. Real ones are under 200 bytes;
	// this is generous and still keeps an unbounded string out of an argv, a
	// label, and an audit row.
	MaxWorkspaceRepoLen = 2048
	// MaxWorkspaceRefLen matches git's own limit on a single refname component
	// budget closely enough to reject nonsense without rejecting reality.
	MaxWorkspaceRefLen = 255
	// MaxWorkspaceDepth bounds a shallow fetch. Past this the "shallow" is
	// doing nothing but the request is still a full history walk on the
	// server, so it is better read as a typo.
	MaxWorkspaceDepth = 100000
	// MaxWorkspaceGrantLen bounds the grant reference.
	MaxWorkspaceGrantLen = 128
)

// Workspace describes how to materialise the project's source tree inside the
// executor. The zero value means "unspecified"; see WorkspaceUnspecified.
type Workspace struct {
	// Kind selects the strategy.
	Kind WorkspaceKind `json:"kind,omitempty"`
	// Repo is the clone URL for Kind git. https only: a token delivered over
	// cleartext http is not a short-lived credential, it is a published one.
	Repo string `json:"repo,omitempty"`
	// Ref is the branch, tag or commit to check out. Empty means the remote's
	// default branch.
	Ref string `json:"ref,omitempty"`
	// Depth is the shallow-fetch depth; 0 fetches full history.
	Depth int `json:"depth,omitempty"`
	// CredentialGrant names the secret grant whose material authenticates the
	// fetch — never the material itself. Empty means an unauthenticated
	// fetch, which only works for a public repository.
	CredentialGrant string `json:"credential_grant,omitempty"`
	// SizeLimitMB bounds the provisioned tree, from the project's
	// .cloop/sandbox.yaml resources.disk. 0 means the executor's own default.
	SizeLimitMB int `json:"size_limit_mb,omitempty"`
	// Upstream is the repository Repo was routed away from, set by
	// WorkspaceAccess.Apply when a git proxy redirected the fetch: the forge
	// URL, where Repo is now the proxy's. Only the shipped copy of a Spec
	// carries it. A device keeps its checkout between runs and uses this to
	// recognise that checkout after the route changed — the proxy turned on
	// or off, or its advertise_url moved — rather than refusing it as some
	// other repository (Task 20349).
	Upstream string `json:"upstream,omitempty"`
	// Branch is a git branch the control plane ships with the Spec to put on
	// top of — or, for Kind bundle, in place of — the fetched tree, leaving
	// the checkout on that branch (Task 20367). Nil for every workload but a
	// feature's. Metadata only: the bundle's bytes travel beside the Spec, as
	// Spec.BranchBundleFile on the hub and as chunk frames on the wire.
	Branch *BranchBundle `json:"branch_bundle,omitempty"`
	// Keep says the checkout already on the executor is the project's own
	// working copy, which a project move placed there (Task 20497): the
	// branch it is on, the commits no remote has and its uncommitted
	// changes are the project's work, and the run starts from them. A
	// checkout found there is fetched into, so its remote-tracking branches
	// are current, and nothing is checked out over it. With no checkout
	// there, the tree is cloned as without it. Kind git only.
	Keep bool `json:"keep,omitempty"`
}

// UpstreamRepo returns the repository the workspace is a checkout of: Upstream
// when a proxy routed it, Repo otherwise.
func (w Workspace) UpstreamRepo() string {
	if u := strings.TrimSpace(w.Upstream); u != "" {
		return u
	}
	return w.Repo
}

// NeedsProvisioning reports whether the executor must do work before the
// harness can start. This is the predicate that turns into a placement
// requirement, so it is deliberately narrow: only a tree the executor has to
// build — fetched with git, or unpacked from a shipped bundle — needs anything.
func (w Workspace) NeedsProvisioning() bool {
	return w.Kind == WorkspaceGit || w.Kind == WorkspaceBundle
}

// NeedsNetwork reports whether provisioning has to reach a remote. A bundle
// workspace is built from bytes the control plane sent, so it is the one
// provisioned kind a workload with no egress can still have.
func (w Workspace) NeedsNetwork() bool { return w.Kind == WorkspaceGit }

// RequiresCredential reports whether provisioning needs a leased credential.
func (w Workspace) RequiresCredential() bool {
	return w.Kind == WorkspaceGit && strings.TrimSpace(w.CredentialGrant) != ""
}

// IsZero reports whether the workspace says nothing at all.
func (w Workspace) IsZero() bool { return w == Workspace{} }

// Validate checks the driver-independent invariants.
//
// Every rule here is about the fields becoming an argv, an environment
// variable, or a URL a moment later. A ref that starts with "-" would be read
// by git as a flag; a repo URL carrying userinfo would smuggle a credential
// into a struct that gets persisted and logged; a non-https scheme would put a
// brokered token on the wire in cleartext.
func (w Workspace) Validate() error {
	if !w.Kind.Valid() {
		return fmt.Errorf("%w: workspace kind %q is not one of bind, git, executor, bundle, none",
			ErrInvalidSpec, w.Kind)
	}
	if w.Branch != nil {
		if err := w.Branch.validate(w); err != nil {
			return err
		}
	} else if w.Kind == WorkspaceBundle {
		return fmt.Errorf("%w: a bundle workspace needs branch_bundle to say what it is built from",
			ErrInvalidSpec)
	}
	if w.SizeLimitMB < 0 {
		return fmt.Errorf("%w: workspace size_limit_mb must be >= 0, got %d",
			ErrInvalidSpec, w.SizeLimitMB)
	}
	if g := strings.TrimSpace(w.CredentialGrant); g != "" {
		if len(g) > MaxWorkspaceGrantLen {
			return fmt.Errorf("%w: workspace credential_grant is %d bytes, at most %d are allowed",
				ErrInvalidSpec, len(g), MaxWorkspaceGrantLen)
		}
		if err := validateGrantRef(g); err != nil {
			return fmt.Errorf("%w: workspace credential_grant: %w", ErrInvalidSpec, err)
		}
	}

	if w.Kind != WorkspaceGit {
		// The git-only fields must be empty rather than ignored. A spec that
		// sets Kind: bind and a Repo is not a spec with a harmless extra
		// field — it is one whose author believes a clone will happen.
		switch {
		case strings.TrimSpace(w.Repo) != "":
			return fmt.Errorf("%w: workspace repo is set but kind is %q, not git", ErrInvalidSpec, w.Kind)
		case strings.TrimSpace(w.Ref) != "":
			return fmt.Errorf("%w: workspace ref is set but kind is %q, not git", ErrInvalidSpec, w.Kind)
		case w.Depth != 0:
			return fmt.Errorf("%w: workspace depth is set but kind is %q, not git", ErrInvalidSpec, w.Kind)
		case strings.TrimSpace(w.CredentialGrant) != "":
			return fmt.Errorf("%w: workspace credential_grant is set but kind is %q, not git",
				ErrInvalidSpec, w.Kind)
		case strings.TrimSpace(w.Upstream) != "":
			return fmt.Errorf("%w: workspace upstream is set but kind is %q, not git", ErrInvalidSpec, w.Kind)
		case w.Keep:
			return fmt.Errorf("%w: workspace keep is set but kind is %q, not git", ErrInvalidSpec, w.Kind)
		}
		return nil
	}
	if w.Keep && w.Branch != nil {
		// A shipped branch is built afresh every time, over whatever the
		// directory held: there is no working copy of the project's to keep.
		return fmt.Errorf("%w: workspace keep cannot be set with a shipped branch", ErrInvalidSpec)
	}

	if _, err := w.parseRepo(); err != nil {
		return err
	}
	if strings.TrimSpace(w.Upstream) != "" {
		// Held to the same rules as Repo: it is written into the checkout's
		// config and compared against its origin, and a URL carrying userinfo
		// would put a credential somewhere nothing wipes.
		if _, err := (Workspace{Kind: WorkspaceGit, Repo: w.Upstream}).parseRepo(); err != nil {
			return fmt.Errorf("%w: workspace upstream: %w", ErrInvalidSpec, err)
		}
	}
	if err := validateGitRef(w.Ref); err != nil {
		return fmt.Errorf("%w: workspace ref: %w", ErrInvalidSpec, err)
	}
	switch {
	case w.Depth < 0:
		return fmt.Errorf("%w: workspace depth must be >= 0, got %d", ErrInvalidSpec, w.Depth)
	case w.Depth > MaxWorkspaceDepth:
		return fmt.Errorf("%w: workspace depth %d exceeds the maximum of %d",
			ErrInvalidSpec, w.Depth, MaxWorkspaceDepth)
	}
	return nil
}

// parseRepo validates and returns the clone URL.
func (w Workspace) parseRepo() (*url.URL, error) {
	raw := strings.TrimSpace(w.Repo)
	switch {
	case raw == "":
		return nil, fmt.Errorf("%w: workspace kind git requires a repo URL", ErrInvalidSpec)
	case len(raw) > MaxWorkspaceRepoLen:
		return nil, fmt.Errorf("%w: workspace repo is %d bytes, at most %d are allowed",
			ErrInvalidSpec, len(raw), MaxWorkspaceRepoLen)
	case strings.ContainsAny(raw, " \t\r\n"):
		return nil, fmt.Errorf("%w: workspace repo contains whitespace", ErrInvalidSpec)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("%w: workspace repo contains a control character", ErrInvalidSpec)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: workspace repo %q is not a URL: %v", ErrInvalidSpec, raw, err)
	}
	switch {
	case u.Scheme != "https":
		// http would put the brokered Authorization header on the wire in
		// cleartext; ssh and git:// need a key or offer no authentication at
		// all, neither of which the broker can lease.
		return nil, fmt.Errorf("%w: workspace repo must be an https:// URL, got scheme %q",
			ErrInvalidSpec, u.Scheme)
	case u.User != nil:
		// This is the rule that keeps credentials out of the persisted spec.
		return nil, fmt.Errorf("%w: workspace repo must not embed credentials in the URL; "+
			"grant a secret and set credential_grant instead", ErrInvalidSpec)
	case u.Host == "":
		return nil, fmt.Errorf("%w: workspace repo has no host", ErrInvalidSpec)
	case strings.Trim(u.Path, "/") == "":
		return nil, fmt.Errorf("%w: workspace repo has no path", ErrInvalidSpec)
	case u.RawQuery != "" || u.Fragment != "":
		return nil, fmt.Errorf("%w: workspace repo must not carry a query or fragment", ErrInvalidSpec)
	}
	return u, nil
}

// Host returns the repo's host, or "" when the workspace is not a git one.
func (w Workspace) Host() string {
	u, err := w.parseRepo()
	if err != nil {
		return ""
	}
	return u.Host
}

// ForgeHost returns the repo's host in pkg/forgehost's canonical form — the
// host half of the (host, path) a credential is chosen and bound by — or an
// error when the workspace names none a credential could be bound to.
func (w Workspace) ForgeHost() (string, error) {
	u, err := w.parseRepo()
	if err != nil {
		return "", err
	}
	return forgehost.Canonical(u.Host)
}

// BaseURL returns "https://host/", the key prefix an http.<base>.extraHeader
// setting is scoped to.
//
// Scoping matters: an unscoped http.extraHeader is sent to *every* host git
// contacts, including whatever a redirect points at. Scoping it to the origin
// means a repository that redirects elsewhere gets a fetch failure rather than
// a leaked Authorization header.
func (w Workspace) BaseURL() string {
	u, err := w.parseRepo()
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/"
}

// RepoPath returns the "owner/name" form used to match a GitHub grant's
// repository allowlist, and whether the URL had that shape at all.
//
// It is only the path half of the repository: an allowlist names owner/name
// on the grant's own forge host, so a caller choosing a credential compares
// ForgeHost against the grant's host as well (Task 20423).
func (w Workspace) RepoPath() (string, bool) {
	u, err := w.parseRepo()
	if err != nil {
		return "", false
	}
	p := strings.Trim(u.Path, "/")
	p = strings.TrimSuffix(p, ".git")
	if p == "" || strings.Count(p, "/") != 1 {
		return "", false
	}
	return p, true
}

// Describe renders the workspace for a log line or an audit row. It can never
// contain a credential — Workspace has no field that could hold one — so it is
// safe to emit anywhere.
func (w Workspace) Describe() string {
	switch w.Kind {
	case WorkspaceGit:
		s := "git " + strings.TrimSpace(w.Repo)
		if r := strings.TrimSpace(w.Ref); r != "" {
			s += "@" + r
		}
		if w.Depth > 0 {
			s += " (depth " + strconv.Itoa(w.Depth) + ")"
		}
		if g := strings.TrimSpace(w.CredentialGrant); g != "" {
			s += " using grant " + g
		}
		if w.Branch != nil {
			s += ", then " + w.Branch.Describe()
		}
		if w.Keep {
			s += ", keeping the working copy a move placed there"
		}
		return s
	case WorkspaceBind:
		return "bind (host filesystem)"
	case WorkspaceExecutor:
		return "executor (kept on the executor, seeded from the hub)"
	case WorkspaceBundle:
		return "bundle " + w.Branch.Describe()
	case WorkspaceNone:
		return "none (empty tree)"
	default:
		return "unspecified"
	}
}

// --- provisioning plan ------------------------------------------------------

// GitStep is one command in a workspace provisioning plan.
type GitStep struct {
	// Name identifies the step for logs and audit records.
	Name string
	// Argv is the command. Argv[0] is always "git" and no element is ever
	// passed through a shell.
	Argv []string
	// Authenticated marks the single step that contacts the remote and so
	// receives the credential in its environment. Exactly one step in a plan
	// has it set, which is what lets a driver deliver the token to one child
	// process instead of to the whole provisioning sequence.
	Authenticated bool
}

// GitPlan returns the ordered commands that materialise w into dir.
//
// It is init + fetch + checkout rather than `git clone`, because clone can only
// name a branch or tag with --branch while a fetch can name any ref including a
// bare commit SHA. A plan that works for "main" and silently fails for a pinned
// commit would be the sort of thing discovered in production.
//
// The plan is pure: no I/O, no clock, no environment. That is what lets both
// the Kubernetes init container and the remote agent render the *same*
// sequence, and lets a test assert on it without a git binary.
func (w Workspace) GitPlan(dir string) ([]GitStep, error) {
	if w.Kind != WorkspaceGit {
		return nil, fmt.Errorf("%w: workspace kind %q has no git plan", ErrInvalidSpec, w.Kind)
	}
	if err := w.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: workspace target directory is empty", ErrInvalidSpec)
	}

	repo := strings.TrimSpace(w.Repo)
	fetch := []string{"git", "-C", dir, "fetch", "--no-tags", "--prune"}
	if w.Depth > 0 {
		fetch = append(fetch, "--depth", strconv.Itoa(w.Depth))
	}
	// "--" before the remote and refspec so a value that somehow reached here
	// starting with a dash is an unknown remote rather than an unknown flag.
	fetch = append(fetch, "--", "origin")
	ref := strings.TrimSpace(w.Ref)
	if ref != "" {
		fetch = append(fetch, ref)
	} else {
		// No ref: fetch HEAD, which resolves to whatever the remote's default
		// branch is. This is the one case where the checkout target is not
		// something the caller named.
		fetch = append(fetch, "HEAD")
	}

	return []GitStep{
		{Name: "init", Argv: []string{"git", "init", "--quiet", "--", dir}},
		{Name: "remote", Argv: []string{"git", "-C", dir, "remote", "add", "origin", "--", repo}},
		{Name: "fetch", Argv: fetch, Authenticated: true},
		{Name: "checkout", Argv: []string{"git", "-C", dir, "checkout", "--quiet", "--detach", "FETCH_HEAD"}},
	}, nil
}

// GitCredential is the material one authenticated fetch needs.
//
// It is *not* part of Spec and must never be put there: a Spec is persisted by
// pkg/executorstore, echoed into audit rows, and marshalled across the remote
// boundary. Drivers lease this at dispatch time and carry it out of band.
type GitCredential struct {
	// Username and Password are HTTP basic credentials. For a GitHub PAT the
	// broker's convention is username "x-access-token" and the token as the
	// password.
	Username string
	Password string
	// LeaseID, GrantID and SecretName are bookkeeping for the audit trail and
	// for releasing the lease afterwards. None of them is secret.
	LeaseID    string
	GrantID    string
	SecretName string
	// ExpiresAt is the lease deadline, so a driver can refuse to start a
	// provisioning step whose credential will expire mid-fetch.
	ExpiresAt time.Time
	// Branches is the authorising grant's branch allowlist, when it has one:
	// branch-name globs every push made with this credential must match
	// (Task 20340). Not secret, and not enforceable by anything that holds
	// the credential — a git proxy between the holder and the forge is what
	// applies it (see pkg/executor/gitproxycreds).
	Branches []string
	// TokenExpiresAt is when the forge stops honouring Password, for a
	// credential the hub minted — a GitHub App installation token's hour.
	// Zero for a PAT, whose expiry the hub does not know. A git proxy that
	// keeps the credential longer than that renews it through the source that
	// leased it (Task 20375). Not secret.
	TokenExpiresAt time.Time
	// SessionID names the git proxy session this credential is, when a proxy
	// minted one in the forge credential's place (pkg/executor/gitproxycreds):
	// the session's id, which is also its Username. Not secret. Empty for a
	// forge credential handed over as is.
	SessionID string
	// Host is the host this credential may be presented to, in
	// pkg/forgehost's canonical form (Task 20423): the forge host of the
	// grant it was leased from — github.com, or a GitHub Enterprise Server
	// host — or, for a git proxy session, the proxy's own host.
	// GitCredentialConfig refuses to scope it to a workspace on any other
	// host. Not secret. Empty only on a credential built by something that
	// does not know, which is then scoped to the workspace's origin as before.
	Host string
}

// HeldWorkspaceCredential names, without its secret, a workspace credential a
// driver keeps on a handle past dispatch — for a push write-back, which
// presents it when the workload finishes (Task 20390), or for a fetch the
// workload makes after Start returned, as a Pod's init container does (Task
// 20455).
type HeldWorkspaceCredential struct {
	// LeaseID is the secret lease the credential stands on.
	LeaseID string
	// GrantID is the grant that authorised it.
	GrantID string
	// SessionID is the git proxy session it is, when one was minted.
	SessionID string
}

// WorkspaceCredentialHolder is implemented by a driver that keeps a workload's
// workspace credential on its handle past dispatch. The hub names what it
// holds in the run's owner row, so the hub process that adopts the run after
// this one stops takes the lease over and restores the session, and the
// workload's fetch or write-back push is served rather than refused (Tasks
// 20390, 20455).
type WorkspaceCredentialHolder interface {
	HeldWorkspaceCredential(handleID string) (HeldWorkspaceCredential, bool)
}

// WorkspaceCredentialAdopter is implemented by a driver whose workloads can
// still need their workspace credential after the hub process that dispatched
// them stopped — a Pod's init container fetches the workspace after Start
// returned (Task 20455).
//
// The hub process that adopts such a workload, takes over the lease its
// credential stands on and restores the git proxy session, hands the driver
// release, which ends both. The driver runs it when the dispatching process
// would have run its own: once the workload's fetch is confirmed, or — for a
// workload that presents the credential again for a push write-back — once the
// workload is over; at once when either already happened. It reports false
// when it holds handleID as no adopted workload with a workspace to provision,
// and the caller then ends the credential with the workload.
type WorkspaceCredentialAdopter interface {
	AdoptWorkspaceCredential(handleID string, held HeldWorkspaceCredential, release func()) bool
}

// Empty reports whether there is no credential to deliver.
func (c GitCredential) Empty() bool { return strings.TrimSpace(c.Password) == "" }

// AuthorizationHeader renders the credential as an HTTP basic header value.
func (c GitCredential) AuthorizationHeader() string {
	if c.Empty() {
		return ""
	}
	user := strings.TrimSpace(c.Username)
	if user == "" {
		user = "x-access-token"
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+c.Password))
}

// Secrets returns every string that must be scrubbed from output before it
// leaves the executor: the token itself and its base64 encoding, since a git
// error message may echo either.
func (c GitCredential) Secrets() []string {
	if c.Empty() {
		return nil
	}
	out := []string{c.Password}
	if h := c.AuthorizationHeader(); h != "" {
		out = append(out, strings.TrimPrefix(h, "Basic "), h)
	}
	return out
}

// GitBaseEnv returns the environment every step of a plan runs with, credential
// or not.
//
// It is a closed environment rather than an inherited one. A provisioning step
// that read the executor's own ~/.gitconfig could pick up a credential helper,
// an insteadOf rewrite pointing the fetch at another host, or a proxy — all
// decided by whoever last touched that machine rather than by the grant.
func GitBaseEnv() []string { return GitEnv() }

// GitEnv is GitBaseEnv with extra configuration folded into the same
// GIT_CONFIG_COUNT block.
//
// One block, not two appended: the count is a single variable for the whole
// environment, so a second block would silently drop every key of the first
// that it did not repeat — including the redirect guard in baseGitConfig.
func GitEnv(extra ...[2]string) []string {
	return append([]string{
		// No prompting, ever. A git that blocks on a terminal that will never
		// answer turns a missing credential into a hung task.
		"GIT_TERMINAL_PROMPT=0",
		// /nonexistent rather than empty: git treats an empty GIT_ASKPASS as
		// unset and falls back to its own prompting.
		"GIT_ASKPASS=/nonexistent",
		"SSH_ASKPASS=/nonexistent",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		// Advertise the workload, so a server-side log names cloop rather than
		// an anonymous git.
		"GIT_HTTP_USER_AGENT=cloop-workspace",
	}, gitConfigEnv(append(baseGitConfig(), extra...)...)...)
}

// MaxFilterDrivers bounds how many filter drivers HardenedGitConfig will
// neutralise. A repository configures a handful at most (git-lfs, a crypt
// filter); one configuring thousands is not one git should be run in.
const MaxFilterDrivers = 256

// HardenedGitConfig is the configuration that stops a repository's own
// settings from making git run a program, for a git command run *outside* the
// sandbox that wrote the repository (Task 20367).
//
// A sandbox that can write a repository can write its .git: hooks, and config
// keys whose values are commands. Every git command run in that repository
// afterwards by anything with more authority than the sandbox — the device's
// agent committing a write-back, the hub fast-forwarding a feature — would
// execute them with that authority. Configuration passed through the
// environment outranks the repository's own file, so these pairs close each
// path for the commands cloop runs there:
//
//   - core.hooksPath=/dev/null: no hook runs, including the ones --no-verify
//     does not cover (post-commit, post-checkout, reference-transaction);
//   - core.fsmonitor=false: `git status` and `git add` would otherwise run
//     the configured monitor program;
//   - filter.<driver>.{clean,smudge,process} emptied for every driver the
//     repository configures, which git treats as no filter at all; clean
//     filters run on `git add`, smudge filters on checkout;
//   - signing off, so a configured gpg.program is never invoked;
//   - automatic gc and maintenance off, so nothing is spawned in the
//     background of a command that is meant to finish;
//   - submodules ignored, so `git status` does not descend into a nested
//     repository and run git there under that repository's configuration.
//
// filterDrivers are the driver names the repository configures; see
// gitprovision.SandboxedRepoEnv, which reads them.
func HardenedGitConfig(filterDrivers []string) [][2]string {
	pairs := [][2]string{
		{"core.hooksPath", "/dev/null"},
		{"core.fsmonitor", "false"},
		{"commit.gpgSign", "false"},
		{"tag.gpgSign", "false"},
		{"gc.auto", "0"},
		{"maintenance.auto", "false"},
		{"submodule.recurse", "false"},
		{"diff.ignoreSubmodules", "all"},
		{"status.submoduleSummary", "false"},
		{"credential.helper", ""},
		{"protocol.ext.allow", "never"},
	}
	for _, d := range filterDrivers {
		pairs = append(pairs,
			[2]string{"filter." + d + ".clean", ""},
			[2]string{"filter." + d + ".smudge", ""},
			[2]string{"filter." + d + ".process", ""},
			[2]string{"filter." + d + ".required", "false"},
		)
	}
	return pairs
}

// baseGitConfig is the git configuration every child runs with, credential or
// not. It travels through the environment rather than a file for the same
// reason everything else here does: nothing may be written to the disk of a
// machine the workload can read.
func baseGitConfig() [][2]string {
	return [][2]string{
		// Refuse redirects outright, rather than git's default of following one
		// on the initial request.
		//
		// This is the enforcement behind the scoping claim in BaseURL, and
		// without it that claim is false. Following the initial redirect does
		// not merely move the fetch — it re-bases the remote URL to the new
		// host and then keeps sending the http.<origin>.extraHeader that was
		// resolved for the *old* one. Measured against a real git client: the
		// redirected info/refs arrives at the third party with no Authorization
		// header, and the git-upload-pack POST that follows arrives with the
		// brokered token in full. The fetch then succeeds, so the disclosure
		// leaves no trace anywhere an operator would look.
		//
		// A leased credential is scoped to exactly one origin, so a remote that
		// wants to send the fetch elsewhere is asking for authority the grant
		// did not issue. Refusing turns that into `unable to access ...: The
		// requested URL returned error: 301` — a legible failure naming the URL
		// to correct — instead of a silent hand-off. The cost is that a
		// repository which has genuinely moved must have its URL updated in the
		// spec, which is the right place for that fact to live anyway.
		//
		// pkg/gitproxy already refuses redirects on its own upstream leg, for
		// the same reason; this is the client leg of the same circuit.
		{"http.followRedirects", "false"},
		// Housekeeping in the foreground (Task 20421). gc --auto has long
		// detached, and since git 2.47 a fetch ends by starting `git
		// maintenance run --auto` detached as well: a child that outlives the
		// command, escapes BoundChild's process group and its cancellation,
		// keeps this environment — an authenticated step's credential header
		// included — and writes into .git after the step has returned (CI saw
		// it as a test's TempDir cleanup failing on a .git that was not
		// empty). With detaching off, the work, when there is any, finishes
		// inside the command that started it. An older git ignores the
		// maintenance key.
		{"gc.autoDetach", "false"},
		{"maintenance.autoDetach", "false"},
	}
}

// gitConfigEnv renders key/value pairs into git's GIT_CONFIG_COUNT protocol.
//
// The indices are computed rather than written out, because they are the one
// part of this protocol that cannot be checked by reading: a hand-numbered key
// that disagrees with the count is silently ignored by git, and the setting it
// was carrying — here, the one that keeps a credential from leaving its origin
// — simply does not apply.
func gitConfigEnv(pairs ...[2]string) []string {
	out := make([]string, 0, 1+2*len(pairs))
	out = append(out, "GIT_CONFIG_COUNT="+strconv.Itoa(len(pairs)))
	for i, kv := range pairs {
		n := strconv.Itoa(i)
		out = append(out, "GIT_CONFIG_KEY_"+n+"="+kv[0], "GIT_CONFIG_VALUE_"+n+"="+kv[1])
	}
	return out
}

// GitCredentialEnv returns the additional environment for the authenticated
// step of a plan.
//
// The credential is delivered as a URL-scoped http.extraHeader through git's
// GIT_CONFIG_COUNT protocol. That is the only delivery path here that satisfies
// all three constraints at once: nothing is written to disk, nothing appears in
// argv (which /proc publishes to every process with the same uid), and the
// header is scoped to the repository's own origin.
//
// The scoping alone is not what keeps the header at its origin — baseGitConfig's
// refusal to follow redirects is, and the two only work together. The whole
// block is re-emitted here rather than added to GitBaseEnv's, because
// GIT_CONFIG_COUNT is a single count for the whole environment: a second block
// appended after the first overrides the count, and any key the second block
// did not repeat would be dropped along with it. Emitting one complete block
// means the credential cannot arrive with the redirect guard silently switched
// off.
//
// The empty credential.helper entry is not redundant: without it, a helper
// configured in a location GIT_CONFIG_GLOBAL does not cover could still answer
// the challenge with a *different* credential, and the fetch would succeed
// using authority the grant never issued.
func GitCredentialEnv(w Workspace, c GitCredential) ([]string, error) {
	pairs, err := GitCredentialConfig(w, c)
	if err != nil || len(pairs) == 0 {
		return nil, err
	}
	return gitConfigEnv(append(baseGitConfig(), pairs...)...), nil
}

// GitCredentialConfig is the configuration GitCredentialEnv delivers, as pairs,
// for a caller that has more configuration to put in the same block — see
// GitEnv for why there can only be one. Nil for an empty credential.
func GitCredentialConfig(w Workspace, c GitCredential) ([][2]string, error) {
	if c.Empty() {
		return nil, nil
	}
	base := w.BaseURL()
	if base == "" {
		return nil, fmt.Errorf("%w: workspace has no usable repo URL to scope the credential to",
			ErrInvalidSpec)
	}
	// The header is scoped to the workspace's origin, so the origin must be
	// the host the credential is for (Task 20423). Checked here, at the last
	// step before git sends it, as well as wherever the credential was
	// chosen: an origin on another host gets no header — and no fetch
	// carrying the token — whatever chose it.
	if strings.TrimSpace(c.Host) != "" {
		if err := forgehost.Check(w.Host(), c.Host); err != nil {
			return nil, hostMismatchError(w, c.GrantID, err)
		}
	}
	header := c.AuthorizationHeader()
	if strings.ContainsAny(header, "\r\n") {
		// Unreachable via base64, but a header value that could carry a
		// newline would be a header-injection primitive against the remote.
		return nil, fmt.Errorf("%w: workspace credential encodes to a multi-line header", ErrInvalidSpec)
	}
	return [][2]string{
		{"http." + base + ".extraHeader", "Authorization: " + header},
		{"credential.helper", ""},
	}, nil
}

// WorkspaceAccess is what one git workspace gets: the material, and the
// repository URL that material is good against.
//
// The two travel together because a brokered credential only means anything
// against the URL it was brokered for. With no interception the credential is
// the forge token and Repo is empty, meaning "leave Workspace.Repo alone". When
// the hub interposes a git proxy the credential is an ephemeral session token
// and Repo is the proxy's URL for that session — the forge token stays on the
// hub, and the sandbox's git talks to the proxy instead.
//
// Returning the URL alongside the credential, rather than leaving the driver to
// discover the redirection some other way, is what makes the interception
// impossible to skip by accident: a driver that ignores Repo sends the sandbox
// at the forge holding a token the forge has never heard of, which fails
// immediately and loudly instead of quietly restoring the un-proxied path.
type WorkspaceAccess struct {
	// Credential authenticates the git commands. It may be empty, for the
	// unauthenticated fetch of a public repository.
	Credential GitCredential
	// Repo, when non-empty, replaces Workspace.Repo for every git command the
	// executor runs against this workspace — the fetch that provisions it and
	// the push that writes back. Empty means no redirection.
	Repo string
}

// Apply returns w routed according to the access.
//
// Drivers call this once and pass the result everywhere they would have passed
// the original: the spec shipped to a remote agent, the plan rendered into an
// init container, the write-back request. Rewriting Repo in one place keeps the
// fetch and the push pointed at the same host, which matters because the
// credential is scoped to exactly one origin — split them and the push
// authenticates against a URL its header does not cover.
func (a WorkspaceAccess) Apply(w Workspace) Workspace {
	if repo := strings.TrimSpace(a.Repo); repo != "" {
		// Remember where it was routed from, so the executor can still tell
		// which repository its existing checkout is of once the route differs.
		if strings.TrimSpace(w.Upstream) == "" && repo != strings.TrimSpace(w.Repo) {
			w.Upstream = w.Repo
		}
		w.Repo = repo
	}
	return w
}

// WorkspaceCredentialSource leases the access one git workspace fetch needs.
//
// It is an interface with no secret-broker types in it so that pkg/executor
// stays a leaf package — the remote agent imports it and must not drag the
// hub's secret store onto an edge device — and so a driver test can supply a
// fake credential without a database, a sealing key, or a grant.
//
// The release function returned alongside the access is always non-nil,
// including on error paths, so callers can defer it unconditionally.
type WorkspaceCredentialSource interface {
	// ForWorkspace leases material authorising a fetch of w on behalf of
	// projectID. A workspace that needs no credential yields the zero
	// WorkspaceAccess, a no-op release, and a nil error.
	//
	// When no grant authorises the fetch the error is a
	// *WorkspaceGrantError, which names the missing grant. Drivers surface it
	// unchanged rather than starting a workload against an empty tree.
	ForWorkspace(ctx context.Context, projectID string, w Workspace) (WorkspaceAccess, func(), error)
}

// requestingExecutorKey carries WithRequestingExecutor's identity on a context.
type requestingExecutorKey struct{}

// WithRequestingExecutor marks ctx as a dispatch made for executor id when that
// is not the executor whose driver runs it: a virtual executor, whose work is
// carried out by its parent device.
//
// A credential source keys the lease on the executor it was built for, which
// for a device's virtual executors is the device. The grant chosen before the
// dispatch, though, was matched against the virtual executor — so a grant
// issued to the virtual executor was chosen and then missing from the lease,
// and one issued to the device was leased but never chosen (Task 20349). A
// source that honours this makes both steps ask about the same identity.
func WithRequestingExecutor(ctx context.Context, id string) context.Context {
	id = strings.TrimSpace(id)
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, requestingExecutorKey{}, id)
}

// RequestingExecutor returns the identity WithRequestingExecutor put on ctx,
// or fallback when there is none.
func RequestingExecutor(ctx context.Context, fallback string) string {
	if ctx != nil {
		if id, ok := ctx.Value(requestingExecutorKey{}).(string); ok && id != "" {
			return id
		}
	}
	return fallback
}

// dispatchRunKey carries WithDispatchRun's run id on a context.
type dispatchRunKey struct{}

// WithDispatchRun marks ctx as a dispatch of run runID — the Spec's
// LabelRunID — so what a credential source mints for it names the run: a
// workspace's git proxy session, whose pushes are scanned for the credentials
// that run was given (Task 20436).
func WithDispatchRun(ctx context.Context, runID string) context.Context {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return ctx
	}
	return context.WithValue(ctx, dispatchRunKey{}, runID)
}

// DispatchRun returns the run id WithDispatchRun put on ctx, or "".
func DispatchRun(ctx context.Context) string {
	if ctx != nil {
		if id, ok := ctx.Value(dispatchRunKey{}).(string); ok {
			return id
		}
	}
	return ""
}

// --- audit ------------------------------------------------------------------

// WorkspaceEventPhase distinguishes the two rows one provisioning produces.
type WorkspaceEventPhase string

const (
	// WorkspaceProvisionStart is emitted before the first fetch byte moves.
	WorkspaceProvisionStart WorkspaceEventPhase = "start"
	// WorkspaceProvisionEnd is emitted once, whether it succeeded or not.
	WorkspaceProvisionEnd WorkspaceEventPhase = "end"
)

// WorkspaceEvent is one provisioning observation for the compliance trail.
//
// Provisioning is worth its own rows rather than being folded into the run's
// because it is the moment a brokered credential is used against an external
// service. "Which grant fetched which repository onto which executor, and did
// it work" is the question an operator has after an incident, and the run's own
// record cannot answer it — the run may look identical whether the tree arrived
// or not, which is the whole reason this subsystem exists.
//
// It carries no credential. GrantID and LeaseID are identifiers; the token is
// never in scope here.
type WorkspaceEvent struct {
	Phase        WorkspaceEventPhase
	ExecutorID   string
	ExecutorKind string
	HandleID     string
	ProjectPath  string
	Workspace    Workspace
	GrantID      string
	LeaseID      string
	// DurationMS is set on the end event only.
	DurationMS int64
	// Err is the failure, already redacted, or "" on success.
	Err string
}

var workspaceAuditor atomic.Pointer[func(WorkspaceEvent)]

// SetWorkspaceAuditor installs the sink provisioning events are reported to.
//
// It is a process-wide hook rather than a field on every driver because the
// drivers must not depend on the hub's database: pkg/executor is imported by
// the edge agent, which has no audit store and no business linking one. The
// control plane installs the sink at bootstrap; anywhere else the events are
// dropped, which is correct — an agent's local provisioning is audited by the
// hub that dispatched it.
//
// Passing nil disables auditing.
func SetWorkspaceAuditor(f func(WorkspaceEvent)) {
	if f == nil {
		workspaceAuditor.Store(nil)
		return
	}
	workspaceAuditor.Store(&f)
}

// AuditWorkspace reports a provisioning event to the installed sink.
//
// Best-effort and non-blocking on the caller's correctness: a sink that panics
// must not take down a workload that is otherwise fine, so the recover is here
// rather than in every sink.
func AuditWorkspace(ev WorkspaceEvent) {
	fn := workspaceAuditor.Load()
	if fn == nil {
		return
	}
	defer func() { _ = recover() }()
	(*fn)(ev)
}

// RedactSecrets replaces every occurrence of each secret in s with a fixed
// marker.
//
// Provisioning output is streamed to the run panel and persisted as an
// artifact, and git is perfectly willing to quote a URL or a header back in an
// error message. Redacting at the point output leaves the provisioning step is
// the only place that catches every such path; filtering at the display layer
// would leave the artifact on disk.
//
// The matching — including the short-value guard that keeps ordinary text from
// being mangled — lives in pkg/redact, so the harness output path and this one
// cannot drift apart in what they consider a secret.
func RedactSecrets(s string, secrets []string) string {
	return redact.New(secrets...).String(s)
}

// --- errors -----------------------------------------------------------------

// ErrWorkspaceGrantMissing: a git workspace needs a credential the project does
// not hold. Match the sentinel; read the *WorkspaceGrantError for the detail.
var ErrWorkspaceGrantMissing = errors.New("executor: no secret grant can authenticate this workspace")

// ErrWorkspaceUnavailable: the source tree could not be materialised. It is
// distinct from a harness failure because the remedy is entirely different —
// nothing about the task's code is implicated.
var ErrWorkspaceUnavailable = errors.New("executor: workspace could not be provisioned")

// ErrCredentialRefused: a workspace credential with an expiry the hub knows
// could not be renewed, and will not be on a later attempt either — its grant
// was revoked or expired, the lease behind it released, or the forge refused
// (Task 20375). Whatever presents the credential stops doing so.
var ErrCredentialRefused = errors.New("executor: workspace credential will not be renewed")

// WorkspaceGrantError names the grant a workload needed and did not have.
//
// It is typed, and it names the missing grant, because the alternative that
// this whole task exists to remove is a run that proceeds against an empty
// directory. "Missing credential" as a bare string would be indistinguishable
// from a dozen other refusals; the operator's next question is always "which
// repository, on which executor, and what do I create" — so the error answers
// all three and Remediation() prints the command.
type WorkspaceGrantError struct {
	// Repo is the clone URL that could not be authenticated.
	Repo string
	// RepoPath is the owner/name form, when the URL had one.
	RepoPath string
	// Grant is the grant the spec named, or "" when none was named and none
	// could be inferred.
	Grant string
	// ExecutorID is the executor the workload was bound to.
	ExecutorID string
	// ProjectPath is the project whose run was refused.
	ProjectPath string
	// Reason distinguishes "no grant exists" from "a grant exists but excludes
	// this repository" — different fixes, so they must not read alike.
	Reason string
	// Host is the forge host the workspace's origin names, canonical, when
	// the refusal is about hosts (Task 20423).
	Host string
	// GrantHost is the forge host the grant that matched the repository's
	// owner/name is good against, when that is not Host. A brokered
	// credential is presented to its grant's host and to no other, so the
	// refusal names both.
	GrantHost string
}

// HostMismatch reports whether the refusal is a grant that admits the
// repository's owner/name on another forge host.
func (e *WorkspaceGrantError) HostMismatch() bool { return e.GrantHost != "" }

// Error implements error.
func (e *WorkspaceGrantError) Error() string {
	var b strings.Builder
	b.WriteString("executor: cannot provision the workspace for ")
	if e.ProjectPath != "" {
		b.WriteString(e.ProjectPath)
	} else {
		b.WriteString("this project")
	}
	if e.ExecutorID != "" {
		b.WriteString(" on executor " + e.ExecutorID)
	}
	b.WriteString(": ")
	if e.Reason != "" {
		b.WriteString(e.Reason)
	} else if e.Grant != "" {
		b.WriteString("grant " + e.Grant + " is not available")
	} else {
		b.WriteString("no grant authorises " + e.Repo)
	}
	if fix := e.Remediation(); fix != "" {
		b.WriteString(" — " + fix)
	}
	return b.String()
}

// Unwrap lets callers match errors.Is(err, ErrWorkspaceGrantMissing).
func (e *WorkspaceGrantError) Unwrap() error { return ErrWorkspaceGrantMissing }

// Remediation returns the command that fixes this, or "" when there is nothing
// specific to suggest.
func (e *WorkspaceGrantError) Remediation() string {
	if e.HostMismatch() {
		// Widening the allowlist would change nothing: the host is the
		// grant's secret's to say, not the grant's.
		host := e.Host
		if host == "" {
			host = "the origin's host"
		}
		return fmt.Sprintf("point the project's origin at %s, or authorise %s with a credential issued "+
			"by it (a GitHub Enterprise Server PAT minted with --github-host %s, or a GitHub App whose "+
			"base_url is its /api/v3)", e.GrantHost, host, host)
	}
	if e.RepoPath == "" || e.ExecutorID == "" {
		return ""
	}
	name := e.Grant
	if name == "" {
		name = "<github-pat-secret>"
	}
	if h := strings.TrimSpace(e.Host); h != "" && !forgehost.IsGitHub(h) {
		// A github.com credential will never be presented here, so the
		// grant has to be of one this host issued — and a forge that is not
		// a GitHub Enterprise Server receives no brokered credential at all.
		return fmt.Sprintf(
			"if %s is a GitHub Enterprise Server, grant a credential it issued (a PAT minted with "+
				"--github-host %s, or a GitHub App whose base_url is its /api/v3) with: cloop secret grant "+
				"%s --to executor:%s --repos %s; any other forge receives no brokered credential",
			h, h, name, e.ExecutorID, e.RepoPath)
	}
	return fmt.Sprintf(
		"grant one with: cloop secret grant %s --to executor:%s --repos %s",
		name, e.ExecutorID, e.RepoPath)
}

// HostMismatchReason is the Reason of a refusal whose grant admits the
// repository on another forge host: it names the grant and both hosts.
func HostMismatchReason(grant, originHost, grantHost string) string {
	if grant == "" {
		grant = "the grant"
	} else {
		grant = "grant " + grant
	}
	return fmt.Sprintf("%s admits this repository's owner/name, but its credential is for %s and the "+
		"project's origin is on %s — a brokered credential is never presented to a host other than its "+
		"grant's", grant, grantHost, originHost)
}

// hostMismatchError is the refusal GitCredentialConfig returns for a credential
// whose host is not the workspace's.
func hostMismatchError(w Workspace, grant string, err error) error {
	var m *forgehost.Mismatch
	if !errors.As(err, &m) {
		return fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	repoPath, _ := w.RepoPath()
	return &WorkspaceGrantError{
		Repo:      w.Repo,
		RepoPath:  repoPath,
		Grant:     grant,
		Reason:    HostMismatchReason(grant, m.Origin, m.Grant),
		Host:      m.Origin,
		GrantHost: m.Grant,
	}
}

// --- validation helpers -----------------------------------------------------

// validateGrantRef bounds a grant reference to characters that are safe in a
// log line, an audit row, and a Kubernetes label value.
func validateGrantRef(s string) error {
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == ':':
		default:
			return fmt.Errorf("%q contains %q; use [A-Za-z0-9-_.:]", s, r)
		}
	}
	return nil
}

// validateGitRef applies a conservative subset of git's own check-ref-format
// rules, plus the argv rule git does not have.
//
// The subset is deliberately tighter than git's: this value becomes an argv
// element and an audit field, and a ref that git would accept but that starts
// with a dash would be parsed as a flag by the very command meant to fetch it.
func validateGitRef(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		// Empty is legal: it means the remote's default branch.
		return nil
	}
	if len(ref) > MaxWorkspaceRefLen {
		return fmt.Errorf("ref is %d bytes, at most %d are allowed", len(ref), MaxWorkspaceRefLen)
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("ref %q starts with a dash, which git would read as a flag", ref)
	}
	for _, r := range ref {
		switch {
		case r < 0x20 || r == 0x7f:
			return fmt.Errorf("ref contains a control character")
		case r == ' ', r == '~', r == '^', r == ':', r == '?', r == '*', r == '[', r == '\\':
			return fmt.Errorf("ref %q contains %q, which git forbids in a refname", ref, r)
		}
	}
	switch {
	case strings.Contains(ref, ".."):
		return fmt.Errorf("ref %q contains \"..\"", ref)
	case strings.Contains(ref, "//"):
		return fmt.Errorf("ref %q contains \"//\"", ref)
	case strings.Contains(ref, "@{"):
		return fmt.Errorf("ref %q contains \"@{\"", ref)
	case strings.HasSuffix(ref, ".lock"), strings.HasSuffix(ref, "/"), strings.HasSuffix(ref, "."):
		return fmt.Errorf("ref %q ends with a sequence git forbids", ref)
	case ref == "@":
		return fmt.Errorf("ref %q is not a refname", ref)
	}
	return nil
}

// DeviceWorkDir maps a control-plane path onto a directory name an executor
// that does not share the hub's filesystem can place beneath its own root.
//
// The two sides mean different things by a path. The hub's Spec.WorkDir is a
// real directory on the hub — /var/lib/cloop/projects/api — while a remote
// agent treats a workload's WorkDir as attacker-controlled input from a control
// plane that might be compromised: it confines every workload beneath its
// configured root and refuses an absolute path from outside it. Dispatching the
// hub's own path unchanged therefore fails every real run to a device enrolled
// with a --workdir-root, which is the enrollment operators are told to use, and
// fails with an error about escaping a root nobody asked to escape.
//
// So the caller that builds the spec sends a *relative* name and lets the
// device decide where it lands. That is the same decision applyWorkspace
// already makes from SharesHostFilesystem — "my paths mean nothing to you" —
// and it belongs on the same side of the wire, not in a driver: a driver that
// silently rewrote an absolute path would also rewrite one a compromised hub
// aimed at /etc, turning the agent's refusal into a quiet remap.
//
// The name is derived rather than random for one reason: it has to be the same
// next time. A device given a fresh directory per run re-clones the repository
// every run, which on a large project over a slow link is the difference
// between an incremental fetch and a full one. The hash covers the whole path
// because two projects can share a base name — "api" under two different roots
// must not collide on the device and pull each other's history.
//
// A relative path is returned unchanged: it is already device-relative. An
// empty one stays empty and lands on the executor's root.
func DeviceWorkDir(workDir string) string {
	workDir = strings.TrimSpace(workDir)
	if workDir == "" || !filepath.IsAbs(workDir) {
		return workDir
	}
	clean := filepath.Clean(workDir)
	sum := sha256.Sum256([]byte(clean))
	base := sanitizeWorkDirName(filepath.Base(clean))
	if base == "" {
		base = "project"
	}
	return base + "-" + hex.EncodeToString(sum[:4])
}

// sanitizeWorkDirName reduces a path element to characters that are safe as a
// single directory name on any device, and bounds its length. It cannot emit a
// separator or a dot, so the result is always exactly one component and can
// never be ".." — a traversal the agent would refuse anyway, but one that
// should not be constructible here in the first place.
func sanitizeWorkDirName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
		if b.Len() >= 48 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}
