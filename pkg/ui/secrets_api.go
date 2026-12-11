package ui

// The Secrets & Grants panel's backend (Task 20171).
//
// pkg/secretbroker, pkg/secretstore and pkg/egressbroker already implemented
// all four grantable resource kinds the project goal names — GitHub repo
// scope, PAT permission subset, kubeconfig context/namespace, and an egress
// allowlist with byte quotas — but they were reachable only from
// `cloop secret grant` and `cloop egress`. A hosted operator with a browser
// and no shell on the hub could not see what an executor was allowed to
// touch, let alone take it away. These eight endpoints close that gap:
//
//	GET    /api/secrets            stored credentials, metadata + fingerprint
//	POST   /api/secrets            mint one (payload in, never back out)
//	DELETE /api/secrets/{id}       delete, revoking its grants with it
//	GET    /api/grants             secret grants and egress grants, unified
//	POST   /api/grants             create one, per-kind constraints enforced
//	DELETE /api/grants/{id}        revoke
//	GET    /api/leases             leases outstanding on this hub right now
//	POST   /api/leases/{id}/revoke wipe one executor's credential directory
//
// # The non-disclosure invariant
//
// No response built in this file may contain secret material or a decrypted
// lease token. That is enforced structurally rather than by review: the view
// structs below have no field that could hold a payload, and nothing here
// ever calls Cipher.Open — the only decrypting path in the process is
// Broker.Lease, which materialises into a workload's tmpfs and never into an
// http.ResponseWriter. What an operator gets instead is a fingerprint over
// the *sealed* bytes, which identifies the stored record without being a
// guessing oracle for the value inside it.
//
// tests/security/uiroutes_test.go seeds known plaintext into every kind and
// asserts it never appears in any of these responses, in any encoding.
//
// # Permissions
//
// Reads and creations require authz.PermSecretGrant; deletions and
// revocations require authz.PermSecretRevoke. Both sit at maintainer and
// above, so viewers and operators are denied every route here by the route
// table's deny-by-default gate. Reads are deliberately not viewer-visible:
// the list of which credentials exist, who holds them, and which executor
// they are bound to is reconnaissance, and the role that cannot broker
// access has no reason to enumerate it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/egressbroker"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/kubeshare"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	// secretGrantTTLMinMinutes and secretGrantTTLMaxMinutes bound the TTL the
	// wizard may request.
	//
	// The lower bound exists because a grant that expires before the executor
	// it was written for next asks for a lease is indistinguishable from one
	// that was never created. The upper bound (90 days) is not a security
	// boundary — an operator can always re-grant — but it stops the panel
	// from being an easy way to create the forever-credential the whole
	// broker exists to replace.
	secretGrantTTLMinMinutes = 1
	secretGrantTTLMaxMinutes = 90 * 24 * 60

	// secretPayloadMaxBytes caps a minted payload. A kubeconfig with several
	// clusters is a few KB; anything past 256 KiB is a mistake or an attempt
	// to use the secret store as a filesystem.
	secretPayloadMaxBytes = 256 << 10

	// secretFingerprintHexLen is how much of the digest is shown. 16 hex
	// characters (64 bits) is far beyond collision range for one hub's secret
	// count and short enough to compare by eye.
	secretFingerprintHexLen = 16
)

// ---------------------------------------------------------------------------
// wire types
// ---------------------------------------------------------------------------

// secretView is one row of GET /api/secrets.
//
// There is deliberately no payload field, and no length field either: the
// size of a sealed credential is a weak oracle for the plaintext behind it,
// and nothing in the panel needs it.
type secretView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`

	// Fingerprint is a truncated SHA-256 over the *sealed* payload, prefixed
	// with the algorithm.
	//
	// It identifies the stored record, not the value: re-minting the same
	// credential produces different ciphertext and therefore a different
	// fingerprint. That is the intended trade. A digest over the plaintext
	// would let an operator compare two secrets for equality, and would also
	// hand anyone who can read this endpoint an offline oracle against which
	// to test guesses — fatal for the low-entropy payloads (a registry
	// password, an env value) that the store also holds.
	Fingerprint string `json:"fingerprint"`

	Metadata  map[string]string `json:"metadata,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	CreatedBy string            `json:"created_by,omitempty"`

	// Grants and ActiveGrants let the panel warn before a delete that would
	// pull access out from under a running project.
	Grants       int `json:"grants"`
	ActiveGrants int `json:"active_grants"`

	// Owner names the user this secret belongs to personally, empty for a
	// shared one (Task 20275). It is an identity, not a credential: the same
	// string already appears on project cards and in the audit trail, and the
	// panel needs it to separate "my secrets" from the organisation's.
	Owner string `json:"owner,omitempty"`
	// Personal is Owner != "", precomputed so the frontend does not have to
	// re-derive the distinction that decides which controls it renders.
	Personal bool `json:"personal,omitempty"`
	// Mine marks a row the *requesting* user owns. Distinct from Personal,
	// which is true for a colleague's secret an admin is looking at: only Mine
	// means the viewer may grant it — or SharedWithMe.
	Mine bool `json:"mine,omitempty"`

	// SharedWithMe marks a colleague's personal secret its owner shared with
	// the caller (Task 20533): theirs to grant to the projects they manage and
	// to give back, never to delete or share on.
	SharedWithMe bool `json:"shared_with_me,omitempty"`
	// SharedWith lists whom the owner shared it with. Sent to its owner and to
	// an admin looking at it, never to a person it is shared with: who else
	// holds a share is the owner's business.
	SharedWith []secretShareView `json:"shared_with,omitempty"`
	// Shareable says the caller may share it: theirs, personal, and a Claude
	// credential alone, on a hub with single sign-on. ShareBlocked says why
	// not, for the caller's own personal secrets.
	Shareable    bool   `json:"shareable,omitempty"`
	ShareBlocked string `json:"share_blocked,omitempty"`

	// ChangedAt is, for a proxy-only credential, when its value last changed
	// (Task 20542): its mint, or the egress proxy sealing in a refresh token
	// its token endpoint rotated. With Fingerprint it is all the dashboard
	// shows of a value, which no answer ever carries.
	ChangedAt *time.Time `json:"changed_at,omitempty"`
	// Bindings counts a proxy-only credential's standing bindings, for the
	// warning before a delete ends them.
	Bindings int `json:"bindings,omitempty"`
}

// withEgressFields fills in a proxy-only credential's last change and the
// count of its standing bindings.
func (v secretView) withEgressFields(sec secretbroker.Secret, bindings map[string]int) secretView {
	if sec.Kind != secretbroker.KindEgressCredential {
		return v
	}
	at := secretbroker.EgressCredentialChangedAt(sec)
	v.ChangedAt = &at
	v.Bindings = bindings[sec.ID]
	return v
}

// grantView is one row of GET /api/grants, covering both brokers.
//
// The two grant types are rendered through one struct because they are one
// concept to an operator — "this subject may use this resource until then" —
// and a panel that split them into two tables would make the fourth
// grantable kind look like a different feature. Source says which broker
// owns the row, which is what the delete route dispatches on.
type grantView struct {
	ID string `json:"id"`
	// Source is "secret" or "egress".
	Source string `json:"source"`
	// Kind is the secret's kind, or "egress" for an egress grant.
	Kind string `json:"kind"`

	SecretID   string `json:"secret_id,omitempty"`
	SecretName string `json:"secret_name,omitempty"`

	Scope   string `json:"scope,omitempty"`
	Subject string `json:"subject"`

	// Summary is the audit-safe one-line rendering the CLI and the audit log
	// already use, so the same grant reads identically in all three places.
	Summary string `json:"summary"`

	// Constraints is the structured form the wizard round-trips.
	Constraints grantConstraintsView `json:"constraints"`

	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	CreatedBy string     `json:"created_by,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	// Owner is the person whose credential the grant spends, for a grant
	// over a personal secret, and Delegate the person its owner shared it
	// with who made the grant (Task 20533) — empty for one the owner made.
	Owner    string `json:"owner,omitempty"`
	Delegate string `json:"delegate,omitempty"`

	// Status is active|expired|revoked, and RemainingSeconds counts down to
	// ExpiresAt for an active grant (0 otherwise).
	Status           string `json:"status"`
	Active           bool   `json:"active"`
	RemainingSeconds int64  `json:"remaining_seconds"`

	// Enforcement says where this grant's repository allowlist is actually
	// checked. Only github_pat carries it, because it is the only kind whose
	// answer can be "not really anywhere".
	//
	//	proxy   the git proxy holds the token; the allowlist is a property of
	//	        the network path and the sandbox never sees the credential
	//	unguarded  the token is delivered into the sandbox and the allowlist is
	//	        enforced by a credential helper the workload could read around
	//
	// Surfaced because the difference is invisible from everything else on
	// this row — same constraints, same summary, same expiry — and it is the
	// difference between a bounded credential and a broad one. A user who
	// stored a personal token has a right to know which hub they are on.
	Enforcement string `json:"enforcement,omitempty"`

	// BranchEnforcement is the same question for a GitHub grant's branch
	// allowlist (Task 20340), which only the git proxy can enforce: "proxy",
	// or what the broker does instead on a hub without one — "read_only",
	// "not_delivered", or "unavailable" when a configured proxy is down. See
	// branchEnforcement. Empty for a grant with no branch list.
	BranchEnforcement string `json:"branch_enforcement,omitempty"`

	// KubeDelivery is what becomes of a kubeconfig grant on this hub (Task
	// 20420): "monitor" (held by the Kubernetes access monitor),
	// "monitor_down" (one is configured and not running, so nothing is
	// delivered), "refused" (no monitor, and the grant claims namespaces or
	// verbs only a monitor enforces), "acknowledged" (delivered without one
	// on an administrator's acknowledgement), "unconstrained" (claims nothing
	// a monitor enforces, so it is delivered as the minimised file) or
	// "monitor_required" (a share the hub renews, which nothing but a monitor
	// may hold). See kubeDelivery. Empty for every other kind.
	KubeDelivery string `json:"kube_delivery,omitempty"`
	// UnguardedAck is the acknowledgement behind "acknowledged": who, when
	// and why. Recorded on a grant whatever this hub runs, so it is sent
	// whenever there is one.
	UnguardedAck *unguardedAckView `json:"unguarded_ack,omitempty"`
	// LabelMatches, for a grant to a label selector, is which executors its
	// selector reaches now — none, when no executor carries the labels (Task
	// 20432). Executor IDs and names, which the caller may list anyway.
	LabelMatches *labelMatchView `json:"label_matches,omitempty"`
}

// unguardedAckView is a grant's unguarded acknowledgement. Identity, time and
// the administrator's sentence — no credential.
type unguardedAckView struct {
	At     time.Time `json:"at"`
	By     string    `json:"by"`
	Reason string    `json:"reason"`
}

// grantConstraintsView carries every constraint dimension either broker
// understands. Fields are omitempty so a github grant does not ship a wall of
// null Kubernetes fields.
type grantConstraintsView struct {
	Repos       []string `json:"repos,omitempty"`
	Devices     []string `json:"devices,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	// Branches is a GitHub grant's branch allowlist for pushes.
	Branches   []string `json:"branches,omitempty"`
	Namespaces []string `json:"namespaces,omitempty"`
	Contexts   []string `json:"contexts,omitempty"`
	// Verbs is the kubeconfig RBAC verb allowlist, exactly as the grant
	// stores it — empty when the operator said nothing, which is a different
	// fact from "read-only" and is why ReadOnly is sent beside it.
	Verbs []string `json:"verbs,omitempty"`
	// ReadOnly is the resolved answer to "can this grant change the cluster",
	// sent only for kubeconfig. It is here rather than derived in the panel
	// because the rule it encodes — an empty verb list means get, list and
	// watch — lives in secretbroker.Constraints.KubeReadOnly, and a second
	// copy of it in JavaScript is a copy that can drift. A blank Verbs with
	// no ReadOnly beside it is exactly the shape an operator would misread as
	// "unconstrained", which for a cluster credential is the wrong way round.
	ReadOnly   bool     `json:"read_only,omitempty"`
	Hosts      []string `json:"hosts,omitempty"`
	Registries []string `json:"registries,omitempty"`
	EnvKeys    []string `json:"env_keys,omitempty"`
	// Writable is local_repo-only: true means the bind is read-write.
	Writable bool `json:"writable,omitempty"`

	// egress-only dimensions
	CIDRs             []string `json:"cidrs,omitempty"`
	Ports             []int    `json:"ports,omitempty"`
	Methods           []string `json:"methods,omitempty"`
	MaxBytesUp        int64    `json:"max_bytes_up,omitempty"`
	MaxBytesDown      int64    `json:"max_bytes_down,omitempty"`
	SessionTTLSeconds int64    `json:"session_ttl_seconds,omitempty"`
}

// leaseMaterialView describes one credential inside a lease. It names the
// secret and the constraints it was minimized against — never the material.
type leaseMaterialView struct {
	GrantID    string `json:"grant_id"`
	SecretID   string `json:"secret_id"`
	SecretName string `json:"secret_name"`
	Kind       string `json:"kind"`
	Summary    string `json:"summary,omitempty"`
	// EnvKeys names the environment variables the grant put into the
	// workload — names only, the values never leave the broker — and Files
	// counts the credential files it delivered (Task 20403). A variable is
	// the part of a grant no revocation can take out of a running process,
	// which is what the revoke confirmation has to say before an operator
	// confirms it. Unknown, and so empty, for a lease taken over from a hub
	// process that stopped: what it delivered went with that process.
	EnvKeys []string `json:"env_keys,omitempty"`
	Files   int      `json:"files,omitempty"`
	// Withdrawn: the grant was taken back from this lease, which kept its
	// other grants.
	Withdrawn bool `json:"withdrawn,omitempty"`
}

// leaseView is one row of GET /api/leases.
type leaseView struct {
	ID          string `json:"id"`
	ExecutorID  string `json:"executor_id,omitempty"`
	ProjectPath string `json:"project_path,omitempty"`
	// ProjectName is the registry name when the path is a known project, so
	// the table reads as "netgraph" rather than as a filesystem path.
	ProjectName string `json:"project_name,omitempty"`

	IssuedAt         time.Time           `json:"issued_at"`
	ExpiresAt        time.Time           `json:"expires_at"`
	RemainingSeconds int64               `json:"remaining_seconds"`
	Expired          bool                `json:"expired"`
	Materials        []leaseMaterialView `json:"materials"`

	// Revocations is what each remote agent holding this lease reported
	// when it was asked to give the credential back. Empty for a lease that
	// has never been revoked, or one held only by a hub-local executor.
	Revocations []revocationView `json:"revocations,omitempty"`
	// Revocable reports whether every executor holding this lease speaks a
	// protocol new enough to honour a revoke frame. False means a revocation
	// can wipe the hub's copy but cannot reach the device, which the panel
	// has to say out loud rather than offering a button that half works.
	Revocable bool `json:"revocable"`
	// RevocableNote says, when Revocable is false, which holder cannot give
	// the material back and why — for a device, the protocol it speaks, the
	// one revocation needs and the remedy for this hub's build (Task 20371).
	RevocableNote string `json:"revocable_note,omitempty"`
	// Holders lists the remote executors currently holding this lease.
	Holders []string `json:"holders,omitempty"`
	// Member is the hub process that issued the lease and keeps it alive, on
	// a control plane several of them serve (Task 20354). Empty otherwise.
	Member string `json:"member,omitempty"`
}

// brokerStatusView tells the panel whether the secret store is usable, and
// what to do when it is not.
//
// A hub with no CLOOP_SECRET_KEY is a legitimate, common state — it is every
// install that has not adopted the broker — so the endpoints degrade to
// "egress grants only" with an explanation rather than returning 500 and
// leaving an operator to guess.
type brokerStatusView struct {
	SecretsAvailable bool   `json:"secrets_available"`
	EgressAvailable  bool   `json:"egress_available"`
	Reason           string `json:"reason,omitempty"`
	Remediation      string `json:"remediation,omitempty"`
}

type secretsListResponse struct {
	Secrets []secretView     `json:"secrets"`
	Kinds   []string         `json:"kinds"`
	Broker  brokerStatusView `json:"broker"`
	// KubeGuard says whether this hub delivers kubeconfigs through the
	// Kubernetes access monitor — and so whether it renews a Kubernetes share
	// itself, which `cloop remote kube share` asks before it installs the
	// self-renewal Role (Task 20416).
	KubeGuard kubeGuardView `json:"kube_guard"`
	// Identity is the caller as personal secrets know them — what a share
	// they give back names — and Sharing says this hub lets an owner share a
	// Claude credential (Task 20533): single sign-on, and a store that keeps
	// shares.
	Identity string `json:"identity,omitempty"`
	Sharing  bool   `json:"sharing,omitempty"`
}

type grantsListResponse struct {
	Grants []grantView      `json:"grants"`
	Broker brokerStatusView `json:"broker"`
}

type leasesListResponse struct {
	Leases []leaseView      `json:"leases"`
	Broker brokerStatusView `json:"broker"`
}

// ---------------------------------------------------------------------------
// broker access
// ---------------------------------------------------------------------------

// brokerSet is one open control-plane database with both brokers over it.
//
// They share a handle because they share a database and a request: opening
// two would double the file handles for every panel refresh, and the audit
// rows they emit belong in one chain anyway.
type brokerSet struct {
	db     *statedb.DB
	secret *secretbroker.Broker
	egress *egressbroker.Broker
	status brokerStatusView
	close  func()
}

// openBrokers builds both brokers over the control plane's database.
//
// The secret broker may legitimately be nil while the egress broker is not:
// egress grants carry no sealed payload, so they work without
// CLOOP_SECRET_KEY. Every caller must therefore check bs.secret rather than
// assume it, which is why status carries the reason and remediation to show.
//
// Grants live in the control plane's own database rather than in a managed
// project's, for the same reason executor bindings do: a tenant must not be
// able to grant itself credentials by writing to a database it owns.
func (s *Server) openBrokers() (*brokerSet, error) { return openBrokersAt(s.WorkDir) }

// openBrokersAt is openBrokers without a Server, for the workload-start path.
//
// That path is package-level (startWorkload/runWorkload are functions, not
// methods) because a workload outlives the request that started it and must
// not capture the Server that handled it. Splitting the constructor is cheaper
// than threading a Server through, and keeps one implementation of the rule
// that grants live in the control plane's database.
func openBrokersAt(controlPlaneWorkDir string) (*brokerSet, error) {
	dbPath := state.DBPath(controlPlaneWorkDir)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("the control plane has no state database at %s yet", dbPath)
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("open control-plane database: %w", err)
	}

	bs := &brokerSet{db: db, close: func() { _ = db.Close() }}
	auditor := secretstore.NewAuditor(db)

	if store, serr := secretstore.New(db); serr == nil {
		if broker, berr := secretbroker.New(store, brokerOptions(auditor)...); berr == nil {
			bs.secret = broker
			bs.status.SecretsAvailable = true
		} else {
			bs.status.Reason, bs.status.Remediation = brokerUnavailableReason(berr)
		}
	} else {
		bs.status.Reason, bs.status.Remediation = brokerUnavailableReason(serr)
	}

	// The hub's own broker when it hosts the egress proxy (Task 20378): the
	// live sessions are in that broker and nowhere else, so a revocation made
	// through any other could stamp the grant and leave its tunnels open until
	// the next keepalive noticed. Otherwise one built here, with the same
	// configuration the hosted one would have.
	if hosted := hostedEgressBroker(controlPlaneWorkDir); hosted != nil {
		bs.egress = hosted
		bs.status.EgressAvailable = true
	} else if estore, eerr := secretstore.NewEgressStore(db); eerr == nil {
		cfg, _ := controlPlaneConfig()
		if ebroker, berr := egressbroker.New(estore, egressBrokerOptions(auditor, cfg, "")...); berr == nil {
			bs.egress = ebroker
			bs.status.EgressAvailable = true
		}
	}
	return bs, nil
}

// brokerUnavailableReason turns a construction failure into something an
// operator can act on. The unset-key case is by far the most common and is
// not a fault, so it gets a concrete instruction rather than a stack of Go
// error text.
func brokerUnavailableReason(err error) (reason, remediation string) {
	if errors.Is(err, secretbroker.ErrNoKey) {
		return "the secret store is not configured on this hub",
			"Give the hub its CLOOP_SECRET_KEY and restart it: a key file named by CLOOP_SECRET_KEY_FILE " +
				"(mode 0400, outside .cloop/), the systemd credential cloop-secret-key, or the variable itself. " +
				"It is the passphrase every stored payload is sealed with; without it cloop can neither store " +
				"nor open a credential. Egress grants need no key and keep working."
	}
	if reason, remedy, ok := kmsStoreReason(err); ok {
		return reason, remedy
	}
	return "the secret store is unavailable: " + err.Error(),
		"Check the hub's log for the underlying error."
}

// requireSecretBroker resolves the secret broker or writes the 503 that says
// why it could not, reporting whether the caller may proceed.
func (bs *brokerSet) requireSecretBroker(w http.ResponseWriter) bool {
	if bs.secret != nil {
		return true
	}
	apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, bs.status.Reason).
		WithDetails(map[string]any{"remediation": bs.status.Remediation}))
	return false
}

// openBrokersOr writes the error response itself when the database cannot be
// opened at all, which is the one failure neither broker can degrade around.
func (s *Server) openBrokersOr(w http.ResponseWriter) (*brokerSet, bool) {
	bs, err := s.openBrokers()
	if err != nil {
		s.log().Error(logger.EventAuthz, 0, "secrets: open control-plane brokers",
			map[string]interface{}{"error": err.Error()})
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return nil, false
	}
	return bs, true
}

// ---------------------------------------------------------------------------
// secrets
// ---------------------------------------------------------------------------

// secretFingerprint digests the sealed bytes. See secretView.Fingerprint for
// why it is the ciphertext and not the value.
func secretFingerprint(sealed []byte) string {
	if len(sealed) == 0 {
		return ""
	}
	sum := sha256.Sum256(sealed)
	return "sha256:" + hex.EncodeToString(sum[:])[:secretFingerprintHexLen]
}

// handleSecretsList serves GET /api/secrets.
func (s *Server) handleSecretsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apierror.WriteError(w, apierror.New(apierror.CodeMethodNotAllowed, "GET required"))
		return
	}
	bs, ok := s.openBrokersOr(w)
	if !ok {
		return
	}
	defer bs.close()

	resp := secretsListResponse{
		Secrets:   []secretView{},
		Kinds:     kindNames(),
		Broker:    bs.status,
		KubeGuard: currentKubeGuardView(),
	}
	if bs.secret == nil {
		// Not an error: an un-adopted broker has no secrets, and saying so
		// with the remediation attached beats a 503 the panel cannot explain.
		jsonOK(w, resp)
		return
	}

	// Two filters, because ownership and organisation-level authority are two
	// different questions and only the first belongs to the broker. The broker
	// drops other people's personal secrets; visibleSecrets drops the shared
	// inventory from a caller who holds secret.own but not secret.grant.
	viewer := s.secretViewer(r)
	resp.Identity = viewer.Identity
	resp.Sharing = s.oidcEnabled() && viewer.Identity != "" && bs.secret.KeepsShares()
	secrets, err := bs.secret.ListSecretsFor(viewer)
	if err != nil {
		s.log().Error(logger.EventAuthz, 0, "secrets: list",
			map[string]interface{}{"error": err.Error()})
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, "could not read the secret store"))
		return
	}
	secrets = s.visibleSecrets(r, secrets)

	// One grant listing, then a count per secret: the alternative is a
	// ListGrants call inside the loop, which is the same read N times.
	total := map[string]int{}
	active := map[string]int{}
	if grants, gerr := bs.secret.ListGrantsFor(secretbroker.GrantFilter{}, viewer); gerr == nil {
		now := time.Now()
		for _, g := range grants {
			total[g.SecretID]++
			if g.Active(now) {
				active[g.SecretID]++
			}
		}
	}

	shares := secretSharesByID(bs.secret, secrets, viewer)
	// Standing bindings per proxy-only credential, from one listing.
	bindingCount := map[string]int{}
	if bs.secret.KeepsBindings() {
		if bindings, berr := bs.secret.ListBindings(secretbroker.BindingFilter{StandingOnly: true}); berr == nil {
			for _, ib := range bindings {
				bindingCount[ib.SecretID]++
			}
		}
	}
	for _, sec := range secrets {
		v := secretView{
			ID:           sec.ID,
			Name:         sec.Name,
			Kind:         string(sec.Kind),
			Fingerprint:  secretFingerprint(sec.Sealed),
			Metadata:     sec.Metadata,
			CreatedAt:    sec.CreatedAt,
			CreatedBy:    sec.CreatedBy,
			Grants:       total[sec.ID],
			ActiveGrants: active[sec.ID],
			Owner:        sec.Owner,
			Personal:     sec.Personal(),
			Mine:         sec.OwnedBy(viewer.Identity),
			SharedWithMe: sec.SharedWithIdentity(viewer.Identity),
			SharedWith:   shares[sec.ID],
		}.withEgressFields(sec, bindingCount)
		if v.SharedWithMe && !v.Mine && !viewer.Admin {
			// Its metadata is its owner's notes — a pasted token's records the
			// owner's project it was pasted for — and not part of what a share
			// gives (Task 20533).
			v.Metadata = nil
		}
		if v.Mine && sec.Personal() {
			// Whether it could be shared is read from its variable names, for
			// the caller's own env secrets only — a handful, and names alone.
			var keys []string
			if sec.Kind == secretbroker.KindEnv {
				keys, _ = bs.secret.EnvKeyNamesFor(sec.ID, viewer)
			}
			v.Shareable, v.ShareBlocked = s.secretShareability(sec, viewer, keys)
			if !bs.secret.KeepsShares() {
				v.Shareable, v.ShareBlocked = false, "this hub's secret store keeps no shares"
			}
		}
		resp.Secrets = append(resp.Secrets, v)
	}
	jsonOK(w, resp)
}

func kindNames() []string {
	kinds := secretbroker.Kinds()
	out := make([]string, 0, len(kinds))
	for _, k := range kinds {
		out = append(out, string(k))
	}
	return out
}

// createSecretRequest is the POST /api/secrets body.
type createSecretRequest struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Payload is the credential. It travels in one direction only: it is
	// sealed on arrival and no endpoint in this file can return it.
	Payload  string            `json:"payload"`
	Metadata map[string]string `json:"metadata"`
	// Personal asks for a secret owned by the caller alone (Task 20275).
	//
	// Explicit rather than inferred from the caller's role, because the two
	// readings of an unqualified "store this credential" have opposite blast
	// radii: a maintainer who meant "mine" and got a shared secret has just
	// published their own GitHub token to every other maintainer. The frontend
	// sends it from a radio the user chooses; the default below decides for
	// callers that send neither.
	Personal *bool `json:"personal,omitempty"`
}

// handleSecretCreate serves POST /api/secrets.
func (s *Server) handleSecretCreate(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	var req createSecretRequest
	if !decodeSecretsBody(w, r, &req) {
		return
	}
	kind, err := secretbroker.ParseKind(req.Kind)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}
	if len(req.Payload) == 0 {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"payload is required — a secret with no value cannot be brokered"))
		return
	}
	if len(req.Payload) > secretPayloadMaxBytes {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			fmt.Sprintf("payload exceeds %d bytes", secretPayloadMaxBytes)))
		return
	}
	if err := secretbroker.ValidateName(req.Name); err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}
	// A local_repo payload is a path on this host, so it is the one kind whose
	// validity is knowable now. Checking it here turns a typo into a message in
	// the dialog the operator is still looking at, instead of a lease failure
	// during someone else's run an hour later.
	if kind == secretbroker.KindLocalRepo {
		if _, err := secretbroker.ParseLocalRepoRoot([]byte(req.Payload)); err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
			return
		}
	}
	// A host_device inventory is checked here for the same reason, and with one
	// more of its own: it is the only payload that can name something whose
	// exposure would waive the sandbox's isolation entirely (/dev/mem), and the
	// person who typed it is the only person who can fix that. Existence is
	// deliberately not checked — the device may belong to an executor on another
	// host, which is Preflight's question, not this handler's.
	if kind == secretbroker.KindHostDevice {
		if _, err := secretbroker.ParseDeviceInventory([]byte(req.Payload)); err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
			return
		}
	}
	// A host_interface inventory is checked here for the same reasons and one
	// that is sharper than any of them: naming the wrong interface does not
	// widen a boundary, it takes the interface away from the host. On a remote
	// executor that is the difference between a lab bench and a machine nobody
	// can reach, and the person typing it is the only one who can catch it.
	if kind == secretbroker.KindHostInterface {
		if _, err := secretbroker.ParseInterfaceInventory([]byte(req.Payload)); err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
			return
		}
	}
	// A github_app payload is structured — an app ID, an installation ID and an
	// RS256 signing key — and the hub parses it to mint installation tokens, so
	// a malformed one is a secret that can never produce a credential. Catching
	// it here means the person pasting the JSON sees the problem, rather than a
	// run failing at lease time with nobody able to trace it back.
	if kind == secretbroker.KindGitHubApp {
		if _, err := secretbroker.ParseGitHubApp([]byte(req.Payload)); err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
			return
		}
	}
	// A kubeconfig whose user signs in through an exec credential plugin
	// (kubelogin, `aws eks get-token`, the GKE plugin) can never be used: the
	// hub will not run the plugin and a sandbox cannot. Stored, it would be
	// refused at every dispatch, long after its uploader stopped looking — so
	// it is refused here, naming the plugin and the command that does work
	// (Task 20416). And a Kubernetes share has its metadata settled from its
	// token, not from whoever sent it.
	if kind == secretbroker.KindKubeconfig {
		if msg := kubeshare.UploadRefusal([]byte(req.Payload), strings.TrimSpace(req.Name), s.externalBaseURL(r)); msg != "" {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, msg))
			return
		}
		if kubeshare.IsShare(req.Metadata) {
			// Recorded as the share's owner: who uploaded it, from the
			// authenticated request, never from the metadata (Task 20420).
			meta, err := prepareKubeShare(req.Metadata, []byte(req.Payload), s.secretViewer(r).Identity, time.Now())
			if err != nil {
				apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
				return
			}
			req.Metadata = meta
		}
	}

	bs, ok := s.openBrokersOr(w)
	if !ok {
		return
	}
	defer bs.close()
	if !bs.requireSecretBroker(w) {
		return
	}

	// Mint zeroes the slice it is handed, so the plaintext is gone from this
	// buffer before the response is written. The decoded string it was copied
	// from is not zeroable in Go and lives until the collector reclaims it —
	// which is exactly why nothing here logs the request body.
	// Which of the two kinds is being minted, and may this caller mint it?
	//
	// The default when the client says nothing is personal whenever the caller
	// has an identity to own it. That is the safe direction: a secret minted
	// personal by mistake is visible to one person too few and is fixed by
	// re-minting it, while one minted shared by mistake has already been handed
	// to every maintainer and cannot be un-shared by deleting it.
	viewer := s.secretViewer(r)
	personal := viewer.Identity != ""
	if req.Personal != nil {
		personal = *req.Personal
	}
	if !personal && !s.holdsSharedSecretWrite(r) {
		denySharedSecret(w, authz.PermSecretGrant, "creating one")
		return
	}
	if personal && viewer.Identity == "" {
		// No signed-in identity to own it. Reported here rather than left to
		// the broker so the message can name the cause: this is what a
		// single-user hub with no OIDC looks like, and the answer is that it
		// does not need personal secrets rather than that something is broken.
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"a personal secret needs a signed-in user to own it; this hub has no "+
				"identity provider configured, so every secret it stores is shared"))
		return
	}

	// Only a personal mint carries an owner. Sending the signed-in identity
	// regardless read naturally and was wrong: Owner is not "who did this" —
	// that is Actor, recorded separately — but "who this belongs to", and a
	// shared secret belongs to nobody in particular. The broker now refuses the
	// contradiction outright (Task 20323); this is the half that means a hub
	// with an IdP can still connect a shared GitHub App at all.
	owner := ""
	if personal {
		owner = viewer.Identity
	}

	payload := []byte(req.Payload)
	sec, err := bs.secret.Mint(r.Context(), secretbroker.MintRequest{
		Name:     strings.TrimSpace(req.Name),
		Kind:     kind,
		Payload:  payload,
		Metadata: req.Metadata,
		Actor:    s.auditActor(r),
		Owner:    owner,
		Personal: personal,
	})
	if err != nil {
		writeBrokerError(w, err, "mint secret")
		return
	}

	// Mint already wrote the audit row through the broker's auditor; this
	// only tells open dashboards the trail grew.
	s.broadcastAuditAppend(string(secretbroker.ActionMint))
	s.broadcastSecretsUpdate("secret_created", sec.ID)
	jsonOK(w, secretView{
		ID:          sec.ID,
		Name:        sec.Name,
		Kind:        string(sec.Kind),
		Fingerprint: secretFingerprint(sec.Sealed),
		Metadata:    sec.Metadata,
		CreatedAt:   sec.CreatedAt,
		CreatedBy:   sec.CreatedBy,
		Owner:       sec.Owner,
		Personal:    sec.Personal(),
		Mine:        sec.OwnedBy(viewer.Identity),
	}.withEgressFields(sec, nil))
}

// handleSecretDelete serves DELETE /api/secrets/{id}.
//
// The broker revokes every grant pointing at the secret as part of the
// delete, so this is a revocation in the RBAC sense and is gated on
// secret.revoke rather than secret.grant.
func (s *Server) handleSecretDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "secret id is required"))
		return
	}
	bs, ok := s.openBrokersOr(w)
	if !ok {
		return
	}
	defer bs.close()
	if !bs.requireSecretBroker(w) {
		return
	}

	// Resolve before deleting so the shared-vs-personal question is answered
	// against the stored row rather than against what the caller claimed.
	viewer := s.secretViewer(r)
	target, err := bs.secret.DescribeSecretFor(id, viewer)
	if err != nil {
		writeBrokerError(w, err, "delete secret")
		return
	}
	if !target.Personal() && !s.holdsSharedSecretDelete(r) {
		denySharedSecret(w, authz.PermSecretRevoke, "deleting one")
		return
	}
	// DeleteSecretFor re-checks ownership itself: this handler decides the
	// organisation-level half, the broker decides the personal half, and
	// neither trusts the other to have done it.
	//
	// The grants the deletion revokes are taken back from the workloads
	// holding them as it returns (Task 20403); the response says from how
	// many leases, and how each holder fared.
	grants, _ := bs.secret.ListGrants(secretbroker.GrantFilter{})
	ctx, cascade := withGrantCascade(r.Context(), s)
	if err := bs.secret.DeleteSecretFor(ctx, id, viewer); err != nil {
		writeBrokerError(w, err, "delete secret")
		return
	}
	// A proxy-only credential's bindings ended with it: the egress proxy
	// drops what open connections hold on its strength now, not at its next
	// check (Task 20541).
	kickEgressBindings()
	s.broadcastAuditAppend(string(secretbroker.ActionDeleteSec))
	s.broadcastSecretsUpdate("secret_deleted", id)
	var res grantRevocationResult
	for _, g := range grants {
		if g.SecretID != target.ID {
			continue
		}
		if one, ok := cascade.result(g.ID); ok {
			res.merge(one)
		}
	}
	res.finish()
	resp := map[string]any{"ok": true, "id": id, "deleted": true, "state": string(res.State), "leases": res.Leases}
	if len(res.Leases) > 0 {
		resp["remote"], resp["local"], resp["wiped_locally"] = res.Remote, res.Local, res.WipedLocally
		resp["note"] = grantRevokeNote(res)
	}
	jsonOK(w, resp)
}

// ---------------------------------------------------------------------------
// grants
// ---------------------------------------------------------------------------

// handleGrantsList serves GET /api/grants, unioning both brokers.
//
// ?active=1 drops expired and revoked rows. The default is to include them:
// "who could reach this repository last month" is a question the panel should
// be able to answer, and it is the reason revocation is a stamp rather than a
// delete in both stores.
func (s *Server) handleGrantsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apierror.WriteError(w, apierror.New(apierror.CodeMethodNotAllowed, "GET required"))
		return
	}
	bs, ok := s.openBrokersOr(w)
	if !ok {
		return
	}
	defer bs.close()

	activeOnly := isTruthyParam(r.URL.Query().Get("active"))
	subject := strings.TrimSpace(r.URL.Query().Get("subject"))
	now := time.Now()
	resp := grantsListResponse{Grants: []grantView{}, Broker: bs.status}

	viewer := s.secretViewer(r)
	if bs.secret != nil {
		// The name map is scoped as well as the grant list. It is only used to
		// decorate a row with its secret's name and kind, but an unscoped map
		// would still be a place for a colleague's secret name to arrive from,
		// and a filter that has to be right twice is one that will eventually
		// be right once.
		names := map[string]secretbroker.Secret{}
		if secrets, serr := bs.secret.ListSecretsFor(viewer); serr == nil {
			for _, sec := range s.visibleSecrets(r, secrets) {
				names[sec.ID] = sec
			}
		}
		grants, err := bs.secret.ListGrantsFor(secretbroker.GrantFilter{
			Subject:    subject,
			ActiveOnly: activeOnly,
		}, viewer)
		if err != nil {
			s.log().Error(logger.EventAuthz, 0, "secrets: list grants",
				map[string]interface{}{"error": err.Error()})
			apierror.WriteError(w, apierror.New(apierror.CodeInternal, "could not read grants"))
			return
		}
		for _, g := range s.visibleGrants(r, grants) {
			resp.Grants = append(resp.Grants, secretGrantView(g, names[g.SecretID], now))
		}
	}

	// Egress grants have no owner dimension: an egress allowance is the hub's
	// own Internet connection, which belongs to the deployment rather than to
	// any user. They stay behind the organisation-level permission the route
	// used to require outright.
	if !s.holdsSharedSecretRead(r) {
		bs.egress = nil
	}

	if bs.egress != nil {
		grants, err := bs.egress.ListGrants(egressbroker.GrantFilter{
			Subject:    subject,
			ActiveOnly: activeOnly,
		})
		if err != nil {
			s.log().Warn(logger.EventAuthz, 0, "secrets: list egress grants",
				map[string]interface{}{"error": err.Error()})
		}
		for _, g := range grants {
			resp.Grants = append(resp.Grants, egressGrantView(g, now))
		}
	}

	// Newest first across both sources, so the union reads as one table
	// rather than as two concatenated ones.
	sort.SliceStable(resp.Grants, func(i, j int) bool {
		return resp.Grants[i].CreatedAt.After(resp.Grants[j].CreatedAt)
	})
	s.annotateLabelMatches(r, bs.db, resp.Grants)
	jsonOK(w, resp)
}

// grantStatus renders the three states a grant can be in. Expiry and
// revocation are distinct on purpose: one is the design working, the other is
// somebody having intervened.
func grantStatus(revokedAt, expiresAt time.Time, now time.Time) (status string, active bool, remaining int64) {
	switch {
	case !revokedAt.IsZero() && !now.Before(revokedAt):
		return "revoked", false, 0
	case !expiresAt.IsZero() && !now.Before(expiresAt):
		return "expired", false, 0
	}
	if !expiresAt.IsZero() {
		remaining = int64(expiresAt.Sub(now) / time.Second)
	}
	return "active", true, remaining
}

func secretGrantView(g secretbroker.Grant, sec secretbroker.Secret, now time.Time) grantView {
	status, active, remaining := grantStatus(g.RevokedAt, g.ExpiresAt, now)
	v := grantView{
		ID:         g.ID,
		Source:     "secret",
		Kind:       string(sec.Kind),
		SecretID:   g.SecretID,
		SecretName: sec.Name,
		Scope:      g.Scope,
		Subject:    g.Subject.String(),
		Summary:    g.Constraints.Summary(),
		Constraints: grantConstraintsView{
			Repos:       g.Constraints.Repos,
			Devices:     g.Constraints.Devices,
			Permissions: g.Constraints.Permissions,
			Branches:    g.Constraints.BranchNames(),
			Namespaces:  g.Constraints.Namespaces,
			Contexts:    g.Constraints.Contexts,
			Verbs:       g.Constraints.Verbs,
			Hosts:       g.Constraints.Hosts,
			Registries:  g.Constraints.Registries,
			EnvKeys:     g.Constraints.EnvKeys,
			Writable:    g.Constraints.Writable,
		},
		Enforcement:       grantEnforcement(sec.Kind),
		BranchEnforcement: branchEnforcement(sec.Kind, g.Constraints),
		CreatedAt:         g.CreatedAt,
		CreatedBy:         g.CreatedBy,
		Status:            status,
		Active:            active,
		RemainingSeconds:  remaining,
		Owner:             g.Owner,
		Delegate:          g.Delegate,
	}
	// Only for kubeconfig. KubeReadOnly answers true for every other kind too —
	// they carry no verbs, so the read-only set is trivially what they resolve
	// to — and a "read-only" flag on a github grant would be a claim about
	// something this field does not describe.
	if sec.Kind == secretbroker.KindKubeconfig {
		v.Constraints.ReadOnly = g.Constraints.KubeReadOnly()
		v.KubeDelivery = kubeDelivery(sec, g)
	}
	if ack := g.UnguardedAck; ack.Recorded() {
		v.UnguardedAck = &unguardedAckView{At: ack.At, By: ack.By, Reason: ack.Reason}
	}
	if !g.ExpiresAt.IsZero() {
		exp := g.ExpiresAt
		v.ExpiresAt = &exp
	}
	if !g.RevokedAt.IsZero() {
		rev := g.RevokedAt
		v.RevokedAt = &rev
	}
	return v
}

func egressGrantView(g egressbroker.Grant, now time.Time) grantView {
	status, active, remaining := grantStatus(g.RevokedAt, g.ExpiresAt, now)
	v := grantView{
		ID:      g.ID,
		Source:  "egress",
		Kind:    "egress",
		Scope:   g.Scope,
		Subject: g.Subject.String(),
		Summary: g.Summary(),
		Constraints: grantConstraintsView{
			Hosts:             g.Hosts,
			CIDRs:             g.CIDRs,
			Ports:             g.Ports,
			Methods:           g.Methods,
			MaxBytesUp:        g.MaxBytesUp,
			MaxBytesDown:      g.MaxBytesDown,
			SessionTTLSeconds: int64(g.SessionTTL / time.Second),
		},
		CreatedAt:        g.CreatedAt,
		CreatedBy:        g.CreatedBy,
		Status:           status,
		Active:           active,
		RemainingSeconds: remaining,
	}
	if !g.ExpiresAt.IsZero() {
		exp := g.ExpiresAt
		v.ExpiresAt = &exp
	}
	if !g.RevokedAt.IsZero() {
		rev := g.RevokedAt
		v.RevokedAt = &rev
	}
	return v
}

// createGrantRequest is the POST /api/grants body.
//
// One shape covers both brokers, discriminated by Source. The alternative —
// two endpoints — would make the wizard's kind selector switch URLs as well
// as fields, and would put the "which broker owns this kind" decision in the
// frontend where it cannot be tested.
type createGrantRequest struct {
	// Source is "secret" (default) or "egress".
	Source string `json:"source"`
	// SecretRef is a secret ID or name. Required for Source "secret".
	SecretRef string `json:"secret_ref"`
	// Subject is the CLI's --to syntax: project:/srv/app, executor:edge-01,
	// label:region=eu, or any.
	Subject string `json:"subject"`
	Scope   string `json:"scope"`
	// TTLMinutes is the grant's lifetime.
	TTLMinutes int `json:"ttl_minutes"`

	Repos       []string `json:"repos"`
	Devices     []string `json:"devices"`
	Permissions []string `json:"permissions"`
	// Branches limits where a GitHub grant may push. The broker refuses it on
	// a grant that cannot push, and on every other kind.
	Branches   []string `json:"branches"`
	Namespaces []string `json:"namespaces"`
	Contexts   []string `json:"contexts"`
	// Verbs is the kubeconfig RBAC verb allowlist. Absent means read-only —
	// get, list and watch — so a panel that omits the field grants the safe
	// reading rather than an unconstrained one. The broker rejects it on any
	// other kind.
	Verbs      []string `json:"verbs"`
	Hosts      []string `json:"hosts"`
	Registries []string `json:"registries"`
	EnvKeys    []string `json:"env_keys"`
	// Writable makes a local_repo grant read-write. Absent means read-only,
	// which is both the safe reading and the common one.
	Writable bool `json:"writable"`

	CIDRs             []string `json:"cidrs"`
	Ports             []int    `json:"ports"`
	Methods           []string `json:"methods"`
	MaxBytesUp        int64    `json:"max_bytes_up"`
	MaxBytesDown      int64    `json:"max_bytes_down"`
	SessionTTLMinutes int      `json:"session_ttl_minutes"`
}

// handleGrantCreate serves POST /api/grants.
func (s *Server) handleGrantCreate(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	var req createGrantRequest
	if !decodeSecretsBody(w, r, &req) {
		return
	}

	subject, err := secretbroker.ParseSubject(req.Subject)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}
	// Never to another customer's project or executor (Task 20522).
	if s.refuseGrantSubject(w, r, subject) {
		return
	}
	ttl, err := grantTTL(req.TTLMinutes)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}

	bs, ok := s.openBrokersOr(w)
	if !ok {
		return
	}
	defer bs.close()

	actor := s.auditActor(r)
	if strings.EqualFold(strings.TrimSpace(req.Source), "egress") {
		// Egress is organisation-owned; see handleGrantsList.
		if !s.holdsSharedSecretWrite(r) {
			denySharedSecret(w, authz.PermSecretGrant, "granting the hub's egress")
			return
		}
		s.createEgressGrant(w, r, bs, req, subject, ttl, actor)
		return
	}
	if !bs.requireSecretBroker(w) {
		return
	}

	// The organisation-level half: handing out a shared secret still needs
	// secret.grant, exactly as before this route admitted operators. The
	// personal half — that only an owner may spend their own credential — is
	// enforced inside Broker.Grant via the viewer below, so a caller cannot
	// reach somebody else's secret by any route that reaches the broker.
	viewer := s.secretViewer(r)
	target, terr := bs.secret.DescribeSecretFor(strings.TrimSpace(req.SecretRef), viewer)
	if terr != nil {
		writeBrokerError(w, terr, "create grant")
		return
	}
	if !target.Personal() && !s.holdsSharedSecretWrite(r) {
		denySharedSecret(w, authz.PermSecretGrant, "granting it")
		return
	}

	// Constraints are handed to the broker unchecked on purpose: Grant calls
	// Constraints.ValidateFor(kind), which is the single definition of "does
	// this allowlist actually gate this kind of credential". Re-implementing
	// that check here would create a second, drifting copy of the rule that
	// rejects a github grant with no repo allowlist.
	grant, err := bs.secret.Grant(r.Context(), secretbroker.GrantRequest{
		Viewer:    viewer,
		SecretRef: strings.TrimSpace(req.SecretRef),
		Subject:   subject,
		Scope:     strings.TrimSpace(req.Scope),
		TTL:       ttl,
		Actor:     actor,
		Constraints: secretbroker.Constraints{
			Repos:       cleanList(req.Repos),
			Devices:     cleanList(req.Devices),
			Permissions: cleanList(req.Permissions),
			Branches:    cleanList(req.Branches),
			Namespaces:  cleanList(req.Namespaces),
			Contexts:    cleanList(req.Contexts),
			Verbs:       cleanList(req.Verbs),
			Hosts:       cleanList(req.Hosts),
			Registries:  cleanList(req.Registries),
			EnvKeys:     cleanList(req.EnvKeys),
			Writable:    req.Writable,
		},
	})
	if err != nil {
		writeBrokerError(w, err, "create grant")
		return
	}

	var sec secretbroker.Secret
	if got, gerr := bs.secret.ListSecrets(); gerr == nil {
		for _, candidate := range got {
			if candidate.ID == grant.SecretID {
				sec = candidate
				break
			}
		}
	}
	s.broadcastAuditAppend(string(secretbroker.ActionGrant))
	s.broadcastSecretsUpdate("grant_created", grant.ID)
	jsonOK(w, secretGrantView(grant, sec, time.Now()))
}

// createEgressGrant handles the egress branch of POST /api/grants.
func (s *Server) createEgressGrant(
	w http.ResponseWriter,
	r *http.Request,
	bs *brokerSet,
	req createGrantRequest,
	subject secretbroker.Subject,
	ttl time.Duration,
	actor string,
) {
	if bs.egress == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
			"the egress broker is unavailable on this hub"))
		return
	}
	grant, err := bs.egress.Grant(r.Context(), egressbroker.GrantRequest{
		Subject:      subject,
		Scope:        strings.TrimSpace(req.Scope),
		Hosts:        cleanList(req.Hosts),
		CIDRs:        cleanList(req.CIDRs),
		Ports:        req.Ports,
		Methods:      cleanList(req.Methods),
		MaxBytesUp:   req.MaxBytesUp,
		MaxBytesDown: req.MaxBytesDown,
		SessionTTL:   time.Duration(req.SessionTTLMinutes) * time.Minute,
		TTL:          ttl,
		Actor:        actor,
	})
	if err != nil {
		writeBrokerError(w, err, "create egress grant")
		return
	}
	s.broadcastAuditAppend(string(secretbroker.ActionEgressGrant))
	s.broadcastSecretsUpdate("grant_created", grant.ID)
	jsonOK(w, egressGrantView(grant, time.Now()))
}

// handleGrantDelete serves DELETE /api/grants/{id}: revoke a grant.
//
// The ID prefix decides which broker owns it — secretbroker mints "grant_…"
// and egressbroker mints "egress_…". Routing on the ID rather than on a query
// parameter means a stale panel cannot revoke the wrong row by sending the
// wrong source, and a caller cannot use the parameter to probe one store for
// IDs it learned from the other.
func (s *Server) handleGrantDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "grant id is required"))
		return
	}
	bs, ok := s.openBrokersOr(w)
	if !ok {
		return
	}
	defer bs.close()

	actor := s.auditActor(r)
	if strings.HasPrefix(id, "egress_") {
		if bs.egress == nil {
			apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
				"the egress broker is unavailable on this hub"))
			return
		}
		// Revoking an egress grant also tears down its live proxy sessions,
		// so unlike a PAT this takes effect mid-connection.
		if err := bs.egress.Revoke(r.Context(), id, actor); err != nil {
			writeBrokerError(w, err, "revoke egress grant")
			return
		}
		s.broadcastAuditAppend(string(secretbroker.ActionEgressRevoke))
		s.broadcastSecretsUpdate("grant_revoked", id)
		jsonOK(w, map[string]any{"ok": true, "id": id, "revoked": true, "source": "egress"})
		return
	}

	if !bs.requireSecretBroker(w) {
		return
	}
	// Revocation follows the grant's secret: a personal grant is its owner's to
	// pull (and an admin's — offboarding revokes every one of a departed
	// owner's itself since Task 20400, so this is for the cases in between), a
	// shared one still needs secret.revoke. Resolved from the stored row rather
	// than from the request, so the ID is the only thing the caller gets to
	// choose.
	viewer := s.secretViewer(r)
	existing, gerr := bs.secret.ListGrantsFor(secretbroker.GrantFilter{}, viewer)
	if gerr != nil {
		writeBrokerError(w, gerr, "revoke grant")
		return
	}
	var target secretbroker.Grant
	for _, g := range existing {
		// Nor one over another customer's project or executor (Task 20522).
		if g.ID == id && g.VisibleTo(viewer) && s.callerReachesGrantSubject(r, g.Subject) {
			target = g
			break
		}
	}
	if target.ID == "" {
		// Not visible is reported as not found, so revoking by guessed ID
		// cannot be used to learn which grants exist.
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "no such grant"))
		return
	}
	if !target.Personal() && !s.holdsSharedSecretDelete(r) {
		denySharedSecret(w, authz.PermSecretRevoke, "revoking a grant over it")
		return
	}
	// The broker announces the revocation, and this hub takes the grant's
	// material back from every workload holding it before RevokeGrant returns
	// (grant_revoke.go, Task 20403). The collector is how this handler reads
	// what that did.
	ctx, cascade := withGrantCascade(r.Context(), s)
	rev, revokedNow, err := bs.secret.RevokeGrant(ctx, secretbroker.RevokeGrantRequest{GrantID: id, Actor: actor})
	if err != nil {
		writeBrokerError(w, err, "revoke grant")
		return
	}
	s.broadcastAuditAppend(string(secretbroker.ActionRevoke))
	s.broadcastSecretsUpdate("grant_revoked", id)

	resp := map[string]any{"ok": true, "id": id, "revoked": true, "source": "secret"}
	res, cascaded := cascade.result(id)
	switch {
	case !revokedNow:
		// Revoke is idempotent, and a grant already revoked has already been
		// taken back: it is not cascaded again.
		resp["already_revoked"] = true
		resp["state"] = string(remote.RevokeStateRevoked)
		resp["note"] = "This grant was already revoked at " + rev.At.UTC().Format(time.RFC3339) +
			"; its material was taken back then, and nothing was asked of the workloads again."
	case !cascaded:
		resp["state"] = string(remote.RevokeStatePending)
		resp["note"] = "Revoked. No hub process serving this control plane took it back from running " +
			"workloads, so a lease still carrying it keeps it until the lease lapses — at most " +
			secretbroker.DefaultMaxLeaseTTL.String() + "."
	default:
		resp["state"] = string(res.State)
		resp["wiped_locally"] = res.WipedLocally
		resp["remote"] = res.Remote
		resp["local"] = res.Local
		resp["leases"] = res.Leases
		resp["note"] = grantRevokeNote(res)
	}
	jsonOK(w, resp)
}

// grantRevokeNote states, in the operator's terms, what revoking a grant did
// to the workloads holding it — and what it could not do.
func grantRevokeNote(res grantRevocationResult) string {
	if len(res.Leases) == 0 {
		return "Revoked. No running workload held this grant, so there was nothing to take back; " +
			"the next lease leaves it out."
	}
	var killed, eventual, env, widened int
	for _, h := range res.holders() {
		if h.Widened != "" {
			widened++
		}
		if h.Ack == nil {
			continue
		}
		killed += len(h.Ack.Killed)
		if h.Ack.Eventual {
			eventual++
		}
		if len(h.Ack.EnvScrubbed) > 0 && len(h.Ack.Killed) == 0 {
			env++
		}
	}
	leases := fmt.Sprintf("%d lease(s)", len(res.Leases))
	var parts []string
	switch res.State {
	case remote.RevokeStateUnreachable:
		parts = append(parts, "Revoked, and taken back from every holder of "+leases+" this hub reached; at least one "+
			"holder is offline, and gets the revocation when it reconnects. Until then treat the credential as "+
			"live, and rotate it at its source if it is compromised.")
	case remote.RevokeStateFailed:
		parts = append(parts, "Revoked, but at least one holder of "+leases+" could not complete the scrub. Check "+
			"the per-holder detail; treat the credential as live until it reports revoked.")
	case remote.RevokeStatePending:
		parts = append(parts, "Revoked; waiting for a holder of "+leases+" to acknowledge.")
	default:
		parts = append(parts, "Revoked, and taken back from "+leases+": its files are gone and the git proxy and "+
			"Kubernetes sessions it fed are closed; each lease keeps the grants nobody revoked.")
	}
	if killed > 0 {
		parts = append(parts, fmt.Sprintf("%d running workload(s) were terminated, because the grant was in "+
			"their environment, which no API can take out of a running container or Pod.", killed))
	}
	if eventual > 0 {
		parts = append(parts, "In a Kubernetes Pod that kept running, the files empty at the kubelet's next sync "+
			"of its volume, about a minute.")
	}
	if env > 0 {
		parts = append(parts, "A host process or device task that already has a variable of it in its own "+
			"environment keeps that copy until it exits — revoke its lease with action=kill to stop it.")
	}
	if widened > 0 {
		parts = append(parts, fmt.Sprintf("On %d device(s) whose agent is too old to take back one grant, the "+
			"whole lease was taken back.", widened))
	}
	return strings.Join(parts, " ")
}

// grantHolderView is one workload holding a grant, for the revoke confirmation.
type grantHolderView struct {
	LeaseID     string `json:"lease_id"`
	ExecutorID  string `json:"executor_id,omitempty"`
	Kind        string `json:"executor_kind,omitempty"`
	ProjectPath string `json:"project_path,omitempty"`
	ProjectName string `json:"project_name,omitempty"`
	Member      string `json:"member,omitempty"`
	// GrantID is the grant the lease carries: the one asked about, or a
	// superseded one standing on it.
	GrantID string `json:"grant_id"`
	// EnvKeys names the variables the grant put into the workload's
	// environment; Files counts the files it delivered.
	EnvKeys []string `json:"env_keys,omitempty"`
	Files   int      `json:"files"`
	// InEnvironment: part of the grant is in the workload's environment,
	// which no revocation takes out of a running process. Unknown is false.
	InEnvironment bool `json:"in_environment"`
	// Known is false for a lease taken over from a hub process that stopped,
	// whose deliveries went with it: what it put into the environment is not
	// known here.
	Known bool `json:"known"`
	// Terminated: revoking terminates this workload — a container or a Pod,
	// whose runtime keeps a copy of the environment only removing the
	// workload destroys.
	Terminated bool `json:"terminated"`
}

// grantHoldersResponse is GET /api/grants/{id}/holders.
type grantHoldersResponse struct {
	GrantID       string            `json:"grant_id"`
	Workloads     []grantHolderView `json:"workloads"`
	InEnvironment int               `json:"in_environment"`
	Terminated    int               `json:"terminated"`
}

// handleGrantHolders serves GET /api/grants/{id}/holders: which running
// workloads hold a grant right now, and which hold it in their environment —
// what the Secrets panel's revoke confirmation says before the operator
// confirms (Task 20403). Visibility is the revocation's: a grant this caller
// may not see is not found.
func (s *Server) handleGrantHolders(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "grant id is required"))
		return
	}
	resp := grantHoldersResponse{GrantID: id, Workloads: []grantHolderView{}}
	if strings.HasPrefix(id, "egress_") {
		// An egress grant is not leased into a workload: its sessions live in
		// the egress broker and close with the revocation.
		jsonOK(w, resp)
		return
	}
	bs, ok := s.openBrokersOr(w)
	if !ok {
		return
	}
	defer bs.close()
	if !bs.requireSecretBroker(w) {
		return
	}
	viewer := s.secretViewer(r)
	grants, err := bs.secret.ListGrantsFor(secretbroker.GrantFilter{}, viewer)
	if err != nil {
		writeBrokerError(w, err, "list grants")
		return
	}
	visible := false
	for _, g := range grants {
		if g.ID == id && g.VisibleTo(viewer) && s.callerReachesGrantSubject(r, g.Subject) {
			visible = true
			break
		}
	}
	if !visible {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "no such grant"))
		return
	}

	names := map[string]string{}
	for _, entry := range s.allProjectEntries() {
		names[entry.Path] = entry.Name
	}
	// Which executor holds which credential is fleet state, read with
	// secret.grant (GET /api/leases). The owner of a personal grant may see
	// how many of their workloads hold it and how — what the confirmation
	// needs — but not the fleet's identifiers.
	fleet := s.holdsSharedSecretRead(r)
	views := append(s.localLeaseViews(names), s.peerLeaseViews(r.Context())...)
	for _, v := range views {
		// A workload of a project across the customer boundary is not named
		// (Task 20522).
		if !s.callerReachesProject(r, v.ProjectPath) {
			continue
		}
		ids := make([]string, 0, len(v.Materials))
		byGrant := map[string]leaseMaterialView{}
		for _, m := range v.Materials {
			if m.Withdrawn {
				continue
			}
			ids = append(ids, m.GrantID)
			byGrant[m.GrantID] = m
		}
		for _, held := range bs.secret.RecordHeldOn(secretbroker.LeaseRecord{GrantIDs: ids}, id) {
			m := byGrant[held]
			executorID := v.ExecutorID
			if len(v.Holders) > 0 {
				executorID = v.Holders[0]
			}
			hv := grantHolderView{
				LeaseID: v.ID, ExecutorID: executorID, ProjectPath: v.ProjectPath, ProjectName: v.ProjectName,
				Member: v.Member, GrantID: held, EnvKeys: m.EnvKeys, Files: m.Files,
				InEnvironment: len(m.EnvKeys) > 0, Known: len(m.EnvKeys) > 0 || m.Files > 0,
			}
			if ex, err := executor.Get(executorID); err == nil {
				hv.Kind = ex.Kind()
			}
			// The container and Kubernetes drivers escalate a scrub of
			// environment-borne material to removing the workload; a host
			// process and a device's agent drop their own copy and leave the
			// process running with its.
			hv.Terminated = hv.InEnvironment && (hv.Kind == executor.KindContainer || hv.Kind == executor.KindKubernetes)
			if hv.InEnvironment {
				resp.InEnvironment++
			}
			if hv.Terminated {
				resp.Terminated++
			}
			if !fleet {
				hv.LeaseID, hv.ExecutorID, hv.Member = "", "", ""
			}
			resp.Workloads = append(resp.Workloads, hv)
		}
	}
	jsonOK(w, resp)
}

// ---------------------------------------------------------------------------
// leases
// ---------------------------------------------------------------------------

// handleLeasesList serves GET /api/leases: what is outstanding right now.
func (s *Server) handleLeasesList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apierror.WriteError(w, apierror.New(apierror.CodeMethodNotAllowed, "GET required"))
		return
	}

	// Resolve project paths to registry names once, so the table can show a
	// project rather than a path without a lookup per row.
	names := map[string]string{}
	for _, entry := range s.allProjectEntries() {
		names[entry.Path] = entry.Name
	}

	resp := leasesListResponse{Leases: s.localLeaseViews(names)}
	resp.Broker.SecretsAvailable = true
	resp.Broker.EgressAvailable = true
	// Every hub member's leases, not only this one's (Task 20354): a lease
	// lives in the memory of the member that issued it, and a panel that
	// listed one member's would show an outstanding credential as absent.
	resp.Leases = append(resp.Leases, s.peerLeaseViews(r.Context())...)
	// Only the leases of projects the caller reaches across the customer
	// boundary (Task 20522).
	if t := s.requestTenancy(r); t.Active && !t.HubWide {
		kept := resp.Leases[:0:0]
		for _, l := range resp.Leases {
			if s.callerReachesProject(r, l.ProjectPath) {
				kept = append(kept, l)
			}
		}
		resp.Leases = kept
	}
	jsonOK(w, resp)
}

// localLeaseViews renders the leases this hub process issued.
func (s *Server) localLeaseViews(names map[string]string) []leaseView {
	now := time.Now()
	out := []leaseView{}

	// Indexed once for the whole table rather than per row: the fleet log is
	// a single in-memory snapshot, and asking the hub per lease would turn an
	// O(1) read into O(leases × executors).
	revocations := s.fleetRevocations()
	member := ""
	if n := s.clusterNode(); n != nil {
		member = n.ID()
	}

	for _, sl := range liveLeases.snapshot() {
		l := sl.lease
		if l == nil {
			continue
		}
		view := leaseView{
			ID:          l.ID,
			ExecutorID:  l.ExecutorID,
			ProjectPath: l.ProjectID,
			ProjectName: names[l.ProjectID],
			IssuedAt:    l.IssuedAt,
			ExpiresAt:   sl.ExpiresAt(),
			Expired:     sl.Expired(now),
			Materials:   []leaseMaterialView{},
		}
		view.RemainingSeconds = int64(sl.TTL(now) / time.Second)
		view.Revocations = revocations[l.ID]
		var gaps []string
		view.Holders, view.Revocable, gaps = s.leaseHolders(l.ID)
		view.RevocableNote = strings.Join(gaps, " ")
		bound := map[string]secretbroker.LeaseBinding{}
		for _, b := range sl.leaseBindings() {
			bound[b.GrantID] = b
		}
		for _, m := range l.Materials {
			// Material.Env and Material.Files carry the plaintext and are
			// json:"-"; only metadata is copied, so the credential has no
			// path into the response even if Material grows a new
			// serialisable field later. The variable names and the file count
			// come from the binding, which holds names and paths only.
			mv := leaseMaterialView{
				GrantID:    m.GrantID,
				SecretID:   m.SecretID,
				SecretName: m.SecretName,
				Kind:       string(m.Kind),
				Summary:    m.Summary,
				Withdrawn:  sl.isWithdrawn(m.GrantID),
			}
			if b, ok := bound[m.GrantID]; ok {
				mv.EnvKeys = append([]string(nil), b.EnvKeys...)
				mv.Files = len(b.Files)
			}
			view.Materials = append(view.Materials, mv)
		}
		view.Member = member
		out = append(out, view)
	}
	return out
}

// handleLeaseRevoke serves POST /api/leases/{id}/revoke.
//
// This is the one revocation in the system that is immediate for a secret:
// it wipes the tmpfs directory the workload's credentials live in, rather
// than waiting for the lease to lapse. A process that has already read a file
// into its own memory keeps what it read — no control plane can reach into
// another process's heap — so what this guarantees is that nothing further
// can be read, and that a renewal will not re-issue.
func (s *Server) handleLeaseRevoke(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "lease id is required"))
		return
	}

	var req leaseRevokeRequest
	// An absent body is fine here, unlike everywhere else in this file: the
	// panel's ordinary Revoke button sends none, and the default (scrub, no
	// reason) is the conservative action rather than a guess about intent.
	if r.ContentLength > 0 && !decodeSecretsBody(w, r, &req) {
		return
	}
	action, err := parseRevokeAction(req.Action)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}

	// Snapshot before the revocation: revokeLeaseEverywhere removes the lease
	// from the registry, and these fields are what the response and the audit
	// row are built from.
	executorID, projectID, secretNames := "", "", []string(nil)
	for _, sl := range liveLeases.snapshot() {
		if sl.lease != nil && sl.lease.ID == id {
			executorID, projectID = sl.lease.ExecutorID, sl.lease.ProjectID
			secretNames = sl.lease.SecretNames()
			break
		}
	}
	holders, _, _ := s.leaseHolders(id)

	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "revoked from the Secrets panel"
	}
	grantID := strings.TrimSpace(req.GrantID)
	actor := s.auditActor(r)
	// Recorded before any holder is asked (Task 20419). A lease whose holder
	// member died is held by nobody the fan-out can reach; the record is what
	// stops the member adopting its run from taking the lease over afterwards,
	// and what has it take the material back instead.
	recorded := s.recordLeaseRevocation(id, grantID, action, reason, actor)
	if executorID == "" {
		executorID, projectID = recorded.Rev.ExecutorID, recorded.Rev.ProjectID
	}
	result := s.revokeLeaseEverywhere(r.Context(), id, grantID, reason, action, actor)
	s.concludeRevocation(recorded, &result)

	if !result.WipedLocally && len(result.holders()) == 0 {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound,
			"no lease with that id is open on this hub and no connected agent is holding it — "+
				"it may have already expired, been wiped, or been revoked"))
		return
	}

	// The broker's own Release event names the executor as actor. Record a
	// second row naming the human who pressed the button: "who took this
	// credential away" is the question the trail is for, and the executor's
	// ID does not answer it.
	s.auditLeaseRevoke(r, id, executorID, projectID, secretNames)
	s.broadcastSecretsUpdate("lease_revoked", id)
	// 200 even when the revocation reached only some holders: the operation
	// ran, and its result is the payload. A 5xx would invite a retry of
	// something that already happened, and would hide the one thing the
	// operator needs to read — which device still has the credential.
	//
	// 202 when a holder could not be reached at all because the member
	// holding the lease is gone (Task 20419): the revocation is recorded and
	// takes effect when that member's run is reached, which "pending" names
	// per holder. It used to be a 404, which read as "nothing to revoke".
	status := http.StatusOK
	if len(result.Pending) > 0 {
		status = http.StatusAccepted
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = writeJSONBody(w, map[string]any{
		"ok": true, "id": id, "revoked": true,
		"recorded":      recorded.Recorded,
		"executor_id":   executorID,
		"secrets":       secretNames,
		"action":        string(action),
		"state":         string(result.State),
		"wiped_locally": result.WipedLocally,
		"holders":       holders,
		"remote":        result.Remote,
		// Local holders are reported alongside the remote fleet rather than
		// folded into it. A container sandbox or an in-cluster Pod that gave
		// the credential back is a holder the operator needs to see; omitting
		// it would make a real revocation look like it reached nobody.
		"local":   result.Local,
		"pending": result.Pending,
		"note":    revokeNote(result),
	})
}

// leaseRevokeRequest is the optional body of POST /api/leases/{id}/revoke.
type leaseRevokeRequest struct {
	// Action is "scrub" (default) or "kill".
	Action string `json:"action"`
	// GrantID narrows the revocation to one grant within the lease.
	GrantID string `json:"grant_id"`
	// Reason is carried to the device and into the audit trail.
	Reason string `json:"reason"`
}

// leaseHolders reports which remote executors hold a lease and whether every
// one of them can honour a revoke frame.
//
// The second value is what stops the panel promising more than the fleet can
// deliver: an agent too old to understand the frame will never be sent a
// revocable workload in the first place (remote.Executor.Start refuses it),
// but a device downgraded after a placement, or one enrolled before the
// binding existed, can still turn up here. The third value says, holder by
// holder, why one cannot.
func (s *Server) leaseHolders(leaseID string) (holders []string, revocable bool, gaps []string) {
	revocable = true

	if hub, err := s.remoteHub(); err == nil && hub != nil {
		holders = hub.LeaseHolders(leaseID)
		for _, id := range holders {
			ex, ok := hub.Executor(id)
			if !ok || !ex.SupportsRevocation() {
				revocable = false
				gaps = append(gaps, remoteRevocationGap(id, ex, ok))
			}
		}
	}

	// Executors on this hub hold their own copies — a container's staged lease
	// directory, a Pod's backing Secret — and are holders in exactly the sense
	// this function reports. Listing only the remote fleet would answer "who
	// has this credential" with silence for a single-machine deployment, which
	// is the topology most installs actually run.
	//
	// HoldsLease also answers true for an executor running a workload whose
	// persisted lease bindings could not be rebuilt, whatever the lease (see
	// executor.LeaseIndex.Holds). Listing it here is the consistent answer
	// rather than an over-report: that executor *is* asked by the fan-out and
	// *does* report a failure, so a panel that had called it a non-holder
	// would contradict the outcome the same operator is about to read.
	for _, ex := range executor.List() {
		if _, isRemote := ex.(*remote.Executor); isRemote {
			continue // already listed above
		}
		rv, ok := executor.AsRevoker(ex)
		if !ok || !rv.HoldsLease(leaseID) {
			continue
		}
		holders = append(holders, ex.ID())
		if !rv.SupportsRevocation() {
			revocable = false
			gaps = append(gaps, fmt.Sprintf("The %s executor %s cannot take a brokered credential back "+
				"from a running workload.", ex.Kind(), ex.ID()))
		}
	}
	return holders, revocable, gaps
}

// remoteRevocationGap says why device id cannot give a lease's material back
// on request: unknown to this hub, offline, or — the case that needs an
// upgrade — speaking a protocol older than the revoke frame.
func remoteRevocationGap(id string, ex *remote.Executor, known bool) string {
	switch {
	case !known || ex == nil:
		return "Agent " + id + " is not registered on this hub, so nothing here can ask it to give the " +
			"credential back."
	case ex.ProtocolVersion() == 0:
		return "Agent " + id + " is offline, so it cannot be asked to give the credential back until it " +
			"reconnects."
	}
	return executor.NeedsProtocol("Agent "+id, ex.ProtocolVersion(), remote.MinRevocationVersion,
		"to take a lease's material back from it on request", "")
}

// revokeNote states, in the operator's terms, what the revocation achieved —
// and what it did not.
//
// The distinction it draws is the one the whole feature turns on. Scrubbing
// removes files and allowlist entries for good, but an environment variable
// already handed to a running process cannot be taken out of that process's
// memory by anyone. Saying "revoked" without that caveat would let an operator
// close an incident believing a token is dead when the task holding it is
// still using it.
func revokeNote(result leaseRevocation) string {
	if len(result.Pending) > 0 {
		// Said first: every other sentence describes holders that answered,
		// and this one is about the holder nothing could reach yet.
		if len(result.unasked) > 0 {
			// Not known to be gone: a member that could not be asked may have
			// stopped a moment ago, or only be cut off from this one.
			return "Recorded; takes effect when the hub member that could not be asked answers, or when its run " +
				"is reached if it stopped. The revocation binds what that member holds all the same: the lease " +
				"janitor asks it again until it answers, the member that adopts its run, or reaches its workload, " +
				"takes the credential back instead of taking the lease over, and no hub process will keep the lease " +
				"alive. Until then a workload it holds keeps what it was given."
		}
		return "Recorded; takes effect when the stopped hub member's run is reached. The member holding the " +
			"lease is gone, so no hub process holds its credential to revoke: the member that adopts the run, " +
			"or reaches its workload, takes the credential back instead of taking the lease over, and no hub " +
			"process will keep it alive. Until then the workload keeps what it was given."
	}
	switch result.State {
	case remote.RevokeStateUnreachable:
		return "The hub's copy is wiped, but at least one agent holding this lease is offline. " +
			"The revocation is queued and will be delivered the moment it reconnects — until then, " +
			"treat the credential as live and revoke the grant itself if it is compromised."
	case remote.RevokeStateFailed:
		return "At least one agent could not complete the scrub. Check the per-executor detail; " +
			"treat the credential as live until it reports revoked."
	case remote.RevokeStatePending:
		return "Sent; waiting for the agent to acknowledge."
	default:
		// A workload that had to be terminated is the headline, whichever
		// backend did it: the operator asked for a scrub, and a sandbox died.
		// Reporting the gentler outcome would be a surprise discovered later
		// from a failed run rather than from this sentence.
		var killed int
		for _, res := range result.holders() {
			if res.Ack != nil {
				killed += len(res.Ack.Killed)
			}
		}
		if killed > 0 {
			return fmt.Sprintf("Credential withdrawn, and %d running workload(s) were terminated "+
				"because the material was already inside them — a container's environment or a Pod's "+
				"projected volume cannot be taken back any other way.", killed)
		}
		if len(result.holders()) == 0 {
			return "Credential files wiped. A process that already read one keeps what it read."
		}
		return "Credential files removed and egress allowlist entries dropped on every holder. " +
			"Environment variables were dropped from each agent's memory, but a running task that " +
			"already has one in its own environment keeps it — revoke with action=kill to stop those tasks."
	}
}

// auditLeaseRevoke records an operator-initiated lease revocation.
//
// Best-effort, matching every other emitter in the hub: a wedged journal must
// not stop an operator from pulling a credential.
func (s *Server) auditLeaseRevoke(r *http.Request, leaseID, executorID, projectID string, secrets []string) {
	db, err := s.controlPlaneDB()
	if err != nil {
		s.log().Warn(logger.EventAuthz, 0, "secrets: open control-plane db for lease revoke event",
			map[string]interface{}{"error": err.Error(), "lease_id": leaseID})
		return
	}
	defer db.Close()

	statedb.AuditSecretDecision(db, statedb.SecretAuditInput{
		Actor:     s.auditActor(r),
		EventType: auditaction.Action(secretbroker.ActionRelease),
		EntityID:  leaseID,
		Payload: map[string]any{
			"decision":    string(secretbroker.DecisionAllow),
			"lease_id":    leaseID,
			"executor_id": executorID,
			"project_id":  projectID,
			"secrets":     strings.Join(secrets, ","),
			"reason":      "revoked from the Secrets panel",
		},
	})
	s.broadcastAuditAppend(string(secretbroker.ActionRelease))
}

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

// decodeSecretsBody decodes a required JSON body.
//
// Unlike the executor handlers, an empty body is rejected rather than treated
// as "use the defaults": every route here creates or changes access, and
// there is no safe default for "which repositories may this token touch".
func decodeSecretsBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	return decodeJSON(w, r, dst)
}

// grantTTL validates the requested lifetime, defaulting to the broker's own.
func grantTTL(minutes int) (time.Duration, error) {
	if minutes == 0 {
		return secretbroker.DefaultGrantTTL, nil
	}
	if minutes < secretGrantTTLMinMinutes || minutes > secretGrantTTLMaxMinutes {
		return 0, fmt.Errorf("ttl_minutes must be between %d and %d (got %d)",
			secretGrantTTLMinMinutes, secretGrantTTLMaxMinutes, minutes)
	}
	return time.Duration(minutes) * time.Minute, nil
}

// cleanList trims and drops empty entries, returning nil for an empty result.
//
// Nil rather than an empty slice matters: Constraints.ValidateFor rejects an
// empty allowlist on a gating dimension, and a []string{} that arrived from
// an untouched wizard field must reach it as "not set" so that rejection
// actually fires.
func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// isTruthyParam reads the query-string booleans the panel sends.
func isTruthyParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// writeBrokerError maps a broker sentinel onto an HTTP status.
//
// Every branch returns err.Error() verbatim, which is safe because the broker
// constructs its messages from allowlist patterns, names, and IDs, and routes
// user-supplied references through SafeRef — never through the payload. The
// non-disclosure suite asserts this by seeding a credential and driving the
// error paths.
func writeBrokerError(w http.ResponseWriter, err error, action string) {
	// The request sentinels first: several of them would otherwise fall through
	// to CodeInternal, and "somebody else approved this a second ago" must not
	// reach the panel as a 500 it can only report as a bug. See
	// requestBrokerErrorCode in requests_api.go for what each code tells a
	// client to do.
	if code, ok := requestBrokerErrorCode(err); ok {
		apierror.WriteError(w, apierror.New(code, err.Error()))
		return
	}
	switch {
	case errors.Is(err, secretbroker.ErrSecretNotFound),
		errors.Is(err, secretbroker.ErrGrantNotFound),
		errors.Is(err, egressbroker.ErrGrantNotFound):
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, err.Error()))
	case errors.Is(err, secretbroker.ErrDuplicateName):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, err.Error()))
	case errors.Is(err, secretbroker.ErrInvalidKind),
		errors.Is(err, secretbroker.ErrInvalidSecret),
		errors.Is(err, secretbroker.ErrInvalidGrant),
		errors.Is(err, secretbroker.ErrInvalidSubject),
		errors.Is(err, secretbroker.ErrInvalidConstraint),
		errors.Is(err, egressbroker.ErrInvalidGrant):
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
	// The ownership sentinels (Task 20323). Each is a refusal of authority, and
	// until they were mapped every one of them reached the dashboard as a 500
	// the panel could only report as a bug — "this secret belongs to another
	// user" presented as an internal error, which tells the operator to file a
	// ticket rather than to pick a different credential.
	case errors.Is(err, secretbroker.ErrNotOwner),
		errors.Is(err, secretbroker.ErrPersonalWildcard):
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden, err.Error()))
	case errors.Is(err, secretbroker.ErrOwnerRequired),
		errors.Is(err, secretbroker.ErrInvalidShare):
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
	case errors.Is(err, secretbroker.ErrNotShareable):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, err.Error()))
	case errors.Is(err, secretbroker.ErrSharingUnsupported):
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
	case errors.Is(err, secretbroker.ErrNoKey),
		errors.Is(err, secretbroker.ErrUnguardedAckUnsupported):
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "request cancelled"))
	default:
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, action+": "+err.Error()))
	}
}

// broadcastSecretsUpdate tells connected dashboards that the credential
// surface changed, so the panel refreshes without polling.
//
// Like audit_append and executor_update, the envelope carries only the fact
// and an ID — never a grant's contents. A WebSocket fans out to every
// connected client regardless of role, so putting row data in it would hand
// the credential inventory to a viewer who cannot reach GET /api/grants.
//
// Scope: hub-global, deliberately (audited under Task 20189). The secret and
// grant tables are hub-wide, so there is no project room to send this to.
// That the fan-out is wider than the read permission is exactly why the
// envelope is an event verb plus an opaque id and nothing else.
func (s *Server) broadcastSecretsUpdate(event, id string) {
	payload, err := json.Marshal(map[string]any{"event": event, "id": id})
	if err != nil {
		return
	}
	// Every hub member's clients, not only this one's (Task 20354): the
	// change is to a hub-wide resource another member's dashboard is showing.
	s.broadcastToAll(wsMessage{Type: "secrets_update", Data: json.RawMessage(payload)})
	// A credential or an egress grant changed, which any project's Egress
	// proxy section may show (Task 20542).
	s.egressChangedAll()
	// A request filed, decided, withdrawn or lapsed — or withdrawn by an
	// offboarding — is a moment the approval notifier reports (Task 20427):
	// wake it rather than leave the channel to its poll.
	if strings.HasPrefix(event, "request_") || event == "offboarded" {
		s.nudgeApprovalNotify()
	}
}
