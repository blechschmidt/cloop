// Offboarding from the dashboard (Task 20261).
//
// The REST counterpart to `cloop hub user offboard`. Both are thin: resolution,
// planning and execution live in pkg/offboard, because two implementations of
// "who counts as this person" would eventually disagree and the one that
// under-matched would report success over a live credential.
//
// One route, two behaviours, chosen by a body field rather than by method:
// POST with dry_run:true resolves and reports, POST with dry_run:false severs.
// A GET preview was the obvious alternative and is worse — resolving a person's
// entire credential footprint is exactly the read an attacker with a stolen
// operator cookie would enumerate with, and putting it behind the same
// permission as the write keeps the two from drifting apart.

package ui

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/offboard"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// offboardRequest is the POST body for /api/users/offboard.
type offboardRequest struct {
	// Identity is an email address or IdP subject.
	Identity string `json:"identity"`
	// Reason is recorded on every audit event. Required for a real run.
	Reason string `json:"reason"`
	// DryRun resolves and reports without changing anything.
	DryRun bool `json:"dry_run"`
	// KeepCredentials is a legal hold (Task 20400): access is severed as
	// always, and the person's personal secrets and Claude homes are kept.
	KeepCredentials bool `json:"keep_credentials"`
}

// handleUserOffboard serves POST /api/users/offboard.
func (s *Server) handleUserOffboard(w http.ResponseWriter, r *http.Request) {
	var req offboardRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	identity := strings.TrimSpace(req.Identity)
	if identity == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"an email address or IdP subject is required"))
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if !req.DryRun && len(reason) < 4 {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"a reason is required and must say something: this action is recorded "+
				"in the audit trail and read back during review"))
		return
	}

	grant := s.grantFor(r)
	actor := grant.subjectLabel()

	// Refusing to offboard yourself is not paternalism, it is the difference
	// between an admin action and a footgun: the run revokes every session the
	// target holds, which would include the one issuing the request, and the
	// deny binding it writes would then lock the operator out of undoing it.
	// `cloop hub user offboard` from a shell is the escape hatch, and the
	// message says so.
	if selfOffboard(grant, identity) {
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"refusing to offboard the identity making this request: it would revoke "+
				"this session and deny the account that must undo it. Use "+
				"`cloop hub user offboard` from a shell if this is really intended"))
		return
	}

	db, closer, err := s.openControlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	defer closer()

	// The secret store holds the person's personal secrets, the grants over
	// them and the requests they filed (Task 20400). Opened without a key:
	// destroying them reads no payload, so a hub whose CLOOP_SECRET_KEY is
	// unset still offboards them. A store that cannot be opened at all is a
	// warning in the plan, not a refusal to sever everything else.
	secrets, serr := offboard.StoreSecrets(db)
	if serr != nil {
		secrets = nil
	}

	rep, err := offboard.Run(offboard.Options{
		DB:              db,
		Identity:        identity,
		Reason:          reason,
		Actor:           actor,
		Via:             "ui",
		DryRun:          req.DryRun,
		Projects:        offboard.RegistryProjects(s.allProjectEntries()),
		Tasks:           offboard.LocalTasks(),
		Leases:          hubLeases{s: s, actor: actor, reason: "offboarded: " + reason},
		Sessions:        s.offboardSessions(),
		Secrets:         secrets,
		Claude:          s.offboardClaude(),
		KeepCredentials: req.KeepCredentials,
	})
	if err != nil {
		apierror.WriteFromError(w, err)
		return
	}
	if serr != nil {
		rep.Warnings = append(rep.Warnings, "the secret store could not be opened, so personal secrets, "+
			"their grants and pending requests were not checked: "+serr.Error())
	}
	s.offboardAftermath(rep)

	// A partial run is reported with 200 and failures attached rather than as
	// an error status. The caller needs the report either way — it names what
	// *was* severed, which an error body would not carry — and the frontend
	// renders the failures prominently.
	jsonOK(w, rep)
}

// offboardAftermath tells this hub, and the other members, what an
// offboarding changed behind their caches. Shared by the dashboard's
// offboarding and the identity provider's (Task 20415), which must leave the
// hub in the same state.
func (s *Server) offboardAftermath(rep offboard.Report) {
	// The deny bindings went in the same transaction, behind the role
	// store's cache: on this hub they hold from the next request rather than
	// within its refresh interval (Task 20412). Other members still take up
	// to rolestore.DefaultTTL, as for any runtime binding.
	if len(rep.DeniesWritten) > 0 {
		s.invalidateRoleCache()
	}
	// Memberships went in the credential transaction, behind the store's
	// back: bring this hub's cache up to date now — which also closes the
	// person's open streams on those projects — and tell the other members.
	if len(rep.MembershipsRevoked) > 0 {
		if store := s.memberStore(); store != nil {
			store.Invalidate()
			_ = store.Refresh()
		}
		for _, m := range rep.MembershipsRevoked {
			s.announceMembershipChange(m.Path)
		}
	}
	// So did the named team memberships (Task 20478).
	if len(rep.TeamMembershipsRevoked) > 0 {
		if store := s.teamStore(); store != nil {
			store.Invalidate()
			_ = store.Refresh()
		}
		for _, m := range rep.TeamMembershipsRevoked {
			s.announceTeamsChange(m.Team)
		}
	}
	// Tokens and glasses links went in the same transaction, also behind the
	// token manager's back, so nothing has yet told this hub or the others to
	// close the streams they opened (Task 20398). Sessions need no such word:
	// they were ended through the authenticator, which announces each one.
	s.announceTokensRevoked(append(append([]string(nil), rep.TokensRevoked...), rep.GlassesRevoked...))
	// The personal secrets, grants and requests went through the broker,
	// behind any open Secrets panel's back: tell it to re-read. No id — the
	// update reaches every signed-in dashboard, and who was offboarded is not
	// theirs to learn from it.
	if len(rep.SecretsDeleted) > 0 || len(rep.GrantsRevoked) > 0 || len(rep.RequestsWithdrawn) > 0 ||
		len(rep.SharesRemoved) > 0 {
		s.broadcastAuditAppend(string(secretbroker.ActionDeleteSec))
		s.broadcastSecretsUpdate("offboarded", "")
	}
}

// selfOffboard reports whether the identity names the caller.
//
// Both spellings of the caller are checked: the signed-in subject, and the
// owner binding of an API token when the request carried one. A token minted on
// a user's behalf *is* that user for this purpose — offboarding through one's
// own PAT would revoke the very token authorising the request, mid-transaction.
func selfOffboard(g *grant, identity string) bool {
	identity = strings.TrimSpace(identity)
	if g == nil || identity == "" {
		return false
	}
	matches := func(sub, email string) bool {
		if email != "" && strings.EqualFold(email, identity) {
			return true
		}
		if sub != "" && (sub == identity || "sub:"+sub == identity) {
			return true
		}
		return false
	}
	if s := g.subject; s != nil && matches(s.Sub, s.Email) {
		return true
	}
	if t := g.token; t != nil && t.Owner != nil && matches(t.Owner.Sub, t.Owner.Email) {
		return true
	}
	return false
}

// openControlPlaneDB opens the hub's own database.
//
// Grants, sessions and tokens live in the control plane's database rather than
// in a managed project's, for the same reason executor bindings do: a tenant
// must not be able to change who may act by writing to a database it owns.
func (s *Server) openControlPlaneDB() (*statedb.DB, func(), error) {
	dbPath := state.DBPath(s.WorkDir)
	// Stat first. statedb.Open would *create* the file and run migrations, so
	// a misconfigured WorkDir would silently produce an empty control plane
	// and an offboarding that reports nothing to sever — the most dangerous
	// possible answer to "is this person out?".
	if _, err := os.Stat(dbPath); err != nil {
		return nil, nil, fmt.Errorf("the control plane has no state database at %s yet", dbPath)
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, nil, fmt.Errorf("open control-plane database: %w", err)
	}
	return db, func() { _ = db.Close() }, nil
}

// ---------------------------------------------------------------------------
// sessions
// ---------------------------------------------------------------------------

// offboardSessions adapts this hub's authenticator, or returns nil when OIDC is
// off — a hub with no sign-on has no sessions to sever.
func (s *Server) offboardSessions() offboard.Sessions {
	if !s.oidcEnabled() {
		return nil
	}
	return authSessions{a: s.OIDC}
}

// authSessions routes session severing through the running authenticator.
//
// Not through the control-plane table directly, for two reasons that both end
// with the person staying signed in: the authenticator serves reads from a
// 30-second cache that a row deletion underneath it does not invalidate, and a
// hub without a durable session store keeps its sessions in process memory,
// where that table is empty however many people are signed in.
type authSessions struct{ a *oidcauth.Authenticator }

func (s authSessions) List() ([]offboard.SessionRef, error) {
	recs, err := s.a.ListSessions()
	if err != nil {
		return nil, err
	}
	out := make([]offboard.SessionRef, 0, len(recs))
	for _, rec := range recs {
		out = append(out, offboard.SessionRef{
			ID:        rec.ID,
			Subject:   rec.Identity.Sub,
			Email:     rec.Identity.Email,
			IP:        rec.IP,
			IssuedAt:  rec.IssuedAt,
			ExpiresAt: rec.ExpiresAt,
			Kind:      rec.KindName(),
			Username:  rec.Identity.Username,
			OID:       rec.Identity.OID,
		})
	}
	return out, nil
}

func (s authSessions) Revoke(id, actor, reason string) (bool, error) {
	return s.a.RevokeSession(id, actor, reason)
}

// ---------------------------------------------------------------------------
// leases
// ---------------------------------------------------------------------------

// hubLeases adapts the hub's live leases: this process's registry, and those
// every other member of its cluster issued (Task 20415).
//
// The registry, not a freshly-constructed broker: a Broker's lease map is
// per-instance, and openBrokers builds a new one per request, so asking it what
// is leased would always answer "nothing". liveLeases is the set of leases this
// hub actually materialised and still holds — and on a control plane several
// processes serve (Task 20354), the lease of somebody being offboarded may
// live on another one, which is why the peers are asked too.
type hubLeases struct {
	s *Server
	// actor and reason are what the revocation records.
	actor, reason string
}

func (h hubLeases) LiveLeases() []offboard.LeaseRef {
	snap := liveLeases.snapshot()
	out := make([]offboard.LeaseRef, 0, len(snap))
	seen := map[string]bool{}
	for _, sl := range snap {
		if sl == nil || sl.lease == nil {
			continue
		}
		grants := make([]string, 0, len(sl.lease.Materials))
		for _, m := range sl.lease.Materials {
			grants = append(grants, m.GrantID)
		}
		seen[sl.lease.ID] = true
		out = append(out, offboard.LeaseRef{
			ID:         sl.lease.ID,
			ExecutorID: sl.lease.ExecutorID,
			ProjectID:  sl.lease.ProjectID,
			Kinds:      leaseKindNames(sl.lease.Kinds()),
			ExpiresAt:  sl.ExpiresAt(),
			GrantIDs:   grants,
		})
	}
	if h.s == nil {
		return out
	}
	for _, v := range h.s.peerLeaseViews(context.Background()) {
		if seen[v.ID] || v.Expired {
			continue
		}
		seen[v.ID] = true
		ref := offboard.LeaseRef{ID: v.ID, ExecutorID: v.ExecutorID, ProjectID: v.ProjectPath, ExpiresAt: v.ExpiresAt}
		for _, m := range v.Materials {
			ref.GrantIDs = append(ref.GrantIDs, m.GrantID)
			if !slices.Contains(ref.Kinds, m.Kind) {
				ref.Kinds = append(ref.Kinds, m.Kind)
			}
		}
		out = append(out, ref)
	}
	return out
}

// Release revokes the lease wherever it is held: this member's copy, the
// executors holding it — a device is told to give the credential back — and
// the other members'. The same revocation the Leases panel performs, rather
// than a second, partial one.
func (h hubLeases) Release(id string) {
	if h.s == nil {
		for _, sl := range liveLeases.snapshot() {
			if sl != nil && sl.lease != nil && sl.lease.ID == id {
				sl.Close()
				return
			}
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), revokeFanoutTimeout)
	defer cancel()
	reason := h.reason
	if reason == "" {
		reason = "the identity holding it was offboarded"
	}
	out := h.s.revokeLeaseHere(ctx, id, "", reason, remote.RevokeScrub, h.actor)
	h.s.mergePeerRevocations(ctx, &out, id, "", reason, remote.RevokeScrub, h.actor)
	if out.WipedLocally || len(out.holders()) > 0 {
		h.s.broadcastSecretsUpdate("lease_revoked", id)
	}
}

func leaseKindNames(kinds []secretbroker.Kind) []string {
	out := make([]string, 0, len(kinds))
	for _, k := range kinds {
		out = append(out, string(k))
	}
	return out
}
