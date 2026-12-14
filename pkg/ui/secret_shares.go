package ui

// Sharing a personal Claude credential with named people (Task 20533).
//
//	POST   /api/secrets/{id}/shares              {"with": "bob@example.com"}
//	DELETE /api/secrets/{id}/shares/{identity}
//
// On a hub with single sign-on a Claude credential stored as a personal secret
// counts only for the runs its owner starts (harness_credential.go): every
// other person's lease is issued without it. That is the right default — a
// token from `claude setup-token` bills its owner's plan — and it left a team
// no way for one person to let named colleagues' runs use their plan short of
// turning the token into a shared secret, which every maintainer can see and
// grant to anything.
//
// A share is that missing decision, made by the owner on the Secrets page. The
// person it is shared with:
//
//   - sees the secret in their Secrets list, marked as shared with them, and
//     never its value — no response carries one, nor the owner's metadata;
//   - may grant it to the projects and executors they manage, from the Claude
//     credential dialog or the grant form, as they would their own; the grant
//     records them as its delegate, and they may see and revoke it;
//   - has it counted for their runs through the grants they made of it, and
//     only while its owner is in good standing on the hub (countsGrant). A
//     grant the owner makes still counts for the owner alone, so a share never
//     changes what a colleague's runs authenticate with without the colleague
//     granting it. Everyone else's runs are still leased without it.
//
// They may not delete it, share it on, or use it to sign in a knowledge source.
// The owner sees whom it is shared with and stops sharing whenever they like;
// the person may give a share back. Either way the grants the person made of
// it are revoked, which takes it back from the workloads holding it through
// those grants (grant_revoke.go), and takeBackShared takes it back from that
// person's runs that hold it some other way — through a grant superseded by one
// of another secret, which no revocation of a grant of this one reaches. A
// lease records whom its run acts for for exactly this.
//
// Only a personal env secret that holds a Claude credential signing in at
// Anthropic, and nothing else, can be shared: CLAUDE_CODE_OAUTH_TOKEN or an
// Anthropic API key. A secret carrying anything beside it — cloud platform keys
// behind CLAUDE_CODE_USE_BEDROCK, a gateway's base URL its colleague cannot see
// — would hand that over too, and a Copilot token is a seat that belongs to one
// person.

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/hubteam"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/projectmember"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// secretShareView is one person a secret is shared with, as its owner sees it.
type secretShareView struct {
	Identity string    `json:"identity"`
	SharedBy string    `json:"shared_by,omitempty"`
	SharedAt time.Time `json:"shared_at"`
}

// shareableClaudeKeys are the variables a shareable secret may hold: a Claude
// credential that signs in at Anthropic, and nothing else. Not a gateway's
// token and base URL: the person it is shared with never sees the URL, and a
// shared base URL would send their runs' prompts and code wherever its owner
// pointed it.
var shareableClaudeKeys = map[string]bool{
	envClaudeOAuthToken:  true,
	envAnthropicAPIKey:   true,
	envCloopAnthropicKey: true,
}

// claudeShareable reports whether an env secret holding keys is a Claude
// credential and nothing else.
func claudeShareable(keys []string) bool {
	if len(keys) == 0 {
		return false
	}
	for _, k := range keys {
		if !shareableClaudeKeys[k] {
			return false
		}
	}
	return true
}

// secretShareability says whether sec may be shared by the viewer, and if not,
// why — the sentence the dialog shows. keys are the secret's variable names,
// read only for the viewer's own env secrets.
func (s *Server) secretShareability(sec secretbroker.Secret, viewer secretbroker.Viewer, keys []string) (bool, string) {
	switch {
	case !s.oidcEnabled():
		return false, "this hub has no single sign-on, so there is nobody to share it with: every secret here is the hub's"
	case !sec.Personal():
		return false, "a shared secret belongs to the organisation, and a grant decides who uses it"
	case !sec.OwnedBy(viewer.Identity):
		return false, "only its owner can share it"
	case sec.Kind == secretbroker.KindOpenRouterKey:
		// An OpenRouter key and nothing else, by construction (Task 20550).
		return true, ""
	case sec.Kind != secretbroker.KindEnv:
		return false, fmt.Sprintf("only a Claude credential or an OpenRouter key can be shared, and this is a %s "+
			"secret", sec.Kind)
	case !claudeShareable(keys):
		held := append([]string(nil), keys...)
		sort.Strings(held)
		return false, "only a secret holding a Claude credential and nothing else can be shared, and this one holds " +
			strings.Join(held, ", ")
	}
	return true, ""
}

// secretSharesByID lists the shares of the secrets the viewer may see the
// sharing of — their own, and everyone's for an admin — keyed by secret.
func secretSharesByID(b *secretbroker.Broker, secrets []secretbroker.Secret, viewer secretbroker.Viewer) map[string][]secretShareView {
	out := map[string][]secretShareView{}
	if b == nil || !b.KeepsShares() {
		return out
	}
	shares, err := b.SecretShares("")
	if err != nil {
		return out
	}
	mine := map[string]bool{}
	for _, sec := range secrets {
		if sec.Personal() && (sec.OwnedBy(viewer.Identity) || viewer.Admin) {
			mine[sec.ID] = true
		}
	}
	for _, sh := range shares {
		if !mine[sh.SecretID] {
			continue
		}
		out[sh.SecretID] = append(out[sh.SecretID], secretShareView{
			Identity: sh.Identity, SharedBy: sh.SharedBy, SharedAt: sh.SharedAt,
		})
	}
	return out
}

// shareRequest is the POST body.
type shareRequest struct {
	With string `json:"with"`
}

// handleSecretShare serves POST /api/secrets/{id}/shares.
//
// The route admits secret.own; the broker refuses anyone but the secret's owner,
// and this handler refuses a secret that is not a Claude credential alone.
func (s *Server) handleSecretShare(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req shareRequest
	if !decodeSecretsBody(w, r, &req) {
		return
	}
	raw := strings.TrimSpace(req.With)
	if hubteam.IsShareKey(raw) {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"share it with a person, by their email or sub:<subject>: a team's members are chosen by the hub's "+
				"administrators, and who spends your Claude plan is yours to choose"))
		return
	}
	with, err := projectmember.ParseKey(raw)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			strings.Replace(err.Error(), "projectmember: ", "", 1)))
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
	sec, err := bs.secret.DescribeSecretFor(id, viewer)
	if err != nil {
		writeBrokerError(w, err, "find the secret")
		return
	}
	var keys []string
	if sec.Kind == secretbroker.KindEnv && sec.OwnedBy(viewer.Identity) {
		if keys, err = bs.secret.EnvKeyNamesFor(sec.ID, viewer); err != nil {
			writeBrokerError(w, err, "read the secret's keys")
			return
		}
	}
	if ok, why := s.secretShareability(sec, viewer, keys); !ok {
		code := apierror.CodeConflict
		if sec.Personal() && !sec.OwnedBy(viewer.Identity) {
			code = apierror.CodeForbidden
		}
		apierror.WriteError(w, apierror.New(code, sec.Name+" cannot be shared: "+why))
		return
	}
	if with == secretbroker.NormalizeOwner(viewer.Identity) {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, sec.Name+" is already yours"))
		return
	}
	// Never with somebody on the other side of the customer boundary (Task
	// 20522): their runs would spend it outside the customer it belongs to.
	if s.refusePersonAcrossCustomers(w, r, with) {
		return
	}
	sh, added, err := bs.secret.ShareSecret(context.WithoutCancel(r.Context()), secretbroker.ShareRequest{
		SecretRef: sec.ID, With: with, Viewer: viewer, Actor: s.auditActor(r),
	})
	if err != nil {
		writeBrokerError(w, err, "share the secret")
		return
	}
	s.broadcastAuditAppend(string(secretbroker.ActionShare))
	s.broadcastSecretsUpdate("secret_shared", sec.ID)
	jsonOK(w, map[string]any{
		"ok":        true,
		"secret_id": sec.ID,
		"added":     added,
		"share":     secretShareView{Identity: sh.Identity, SharedBy: sh.SharedBy, SharedAt: sh.SharedAt},
	})
}

// handleSecretUnshare serves DELETE /api/secrets/{id}/shares/{identity}: the
// owner stopping a share, or the person it names giving it back.
func (s *Server) handleSecretUnshare(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	identity := strings.TrimSpace(r.PathValue("identity"))
	bs, ok := s.openBrokersOr(w)
	if !ok {
		return
	}
	defer bs.close()
	if !bs.requireSecretBroker(w) {
		return
	}
	viewer := s.secretViewer(r)
	actor := s.auditActor(r)
	// Detached, as a revocation is: a client that goes away must not leave the
	// share removed and the grants it authorised standing.
	ctx, cascade := withGrantCascade(context.WithoutCancel(r.Context()), s)
	un, err := bs.secret.UnshareSecret(ctx, secretbroker.UnshareRequest{
		SecretRef: id, With: identity, Viewer: viewer, Actor: actor,
	})
	if err != nil && un.Secret.ID == "" {
		writeBrokerError(w, err, "stop sharing the secret")
		return
	}
	reason := fmt.Sprintf("%s is no longer shared with %s", un.Secret.Name, un.Identity)
	if secretbroker.NormalizeOwner(viewer.Identity) == un.Identity {
		reason = fmt.Sprintf("%s gave back %s", un.Identity, un.Secret.Name)
	}
	taken := s.takeBackShared(ctx, bs, un.Secret, un.Identity, reason, actor)
	s.broadcastAuditAppend(string(secretbroker.ActionUnshare))
	s.broadcastSecretsUpdate("secret_unshared", un.Secret.ID)

	revoked := []string{}
	var leases []leaseWithdrawal
	for _, rev := range un.Revoked {
		revoked = append(revoked, rev.GrantID)
		if res, ok := cascade.result(rev.GrantID); ok {
			leases = append(leases, res.Leases...)
		}
	}
	leases = append(leases, taken...)
	resp := map[string]any{
		"ok":        err == nil,
		"secret_id": un.Secret.ID,
		"identity":  un.Identity,
		"removed":   un.Removed,
		"revoked":   revoked,
		"leases":    leases,
		"note":      unshareNote(un, leases),
	}
	if err != nil {
		resp["error"] = err.Error()
		writeJSONStatus(w, http.StatusInternalServerError, resp)
		return
	}
	jsonOK(w, resp)
}

// unshareNote says, in the owner's terms, what stopping a share did.
func unshareNote(un secretbroker.Unshared, leases []leaseWithdrawal) string {
	var b strings.Builder
	if un.Removed {
		fmt.Fprintf(&b, "%s is no longer shared with %s.", un.Secret.Name, un.Identity)
	} else {
		fmt.Fprintf(&b, "%s was not shared with %s.", un.Secret.Name, un.Identity)
	}
	if n := len(un.Revoked); n > 0 {
		fmt.Fprintf(&b, " %d grant(s) they made of it were revoked.", n)
	}
	if n := len(leases); n > 0 {
		fmt.Fprintf(&b, " It was taken back from %d running workload lease(s) of theirs: a container or Pod "+
			"holding it in its environment is stopped, and a process on a host or a device keeps its copy until "+
			"it exits.", n)
	}
	return b.String()
}

// takeBackShared takes sec back from the live leases of runs acting for
// identity that still carry it through a grant that stands — its owner's, or
// another person's it is shared with — once it is no longer shared with them.
// The grants identity made of it are revoked by the broker and taken back by
// the revocation cascade; this is the rest. Each is recorded before any holder
// is asked, as a revocation from the leases table is, so a member that adopts
// the run later takes it back too; and the lease withholds the grant from then
// on, so a renewal does not deliver it again.
func (s *Server) takeBackShared(ctx context.Context, bs *brokerSet, sec secretbroker.Secret, identity, reason, actor string) []leaseWithdrawal {
	who := secretbroker.NormalizeOwner(identity)
	if who == "" || sec.ID == "" || bs == nil || bs.secret == nil {
		return nil
	}
	if sec.SharedWithIdentity(who) || sec.OwnedBy(who) {
		// Shared again since, or theirs: it still counts for them.
		return nil
	}
	// The leases to look at: every one recorded, whichever hub member holds
	// it, and every one this process holds — which a hub started with
	// ui.cluster.exclusive records nowhere.
	type held struct {
		executorID, projectID string
		grantIDs              []string
	}
	leases := map[string]held{}
	var order []string
	add := func(id, actsFor, executorID, projectID string, grantIDs []string) {
		if secretbroker.NormalizeOwner(actsFor) != who {
			return
		}
		if _, seen := leases[id]; !seen {
			order = append(order, id)
		}
		leases[id] = held{executorID: executorID, projectID: projectID, grantIDs: grantIDs}
	}
	if recs, err := bs.secret.LeaseRecords(); err != nil {
		s.log().Warn(logger.EventAuthz, 0, "secrets: list leases to take an unshared credential back",
			map[string]interface{}{"error": err.Error(), "secret": sec.Name})
	} else {
		for _, rec := range recs {
			add(rec.ID, rec.Requester.ActsFor, rec.Requester.ExecutorID, rec.Requester.ProjectID, rec.GrantIDs)
		}
	}
	for _, sl := range s.ownLeases() {
		add(sl.lease.ID, sl.lease.ActsFor, sl.lease.ExecutorID, sl.lease.ProjectID,
			sl.broker.HeldGrantIDs(sl.lease.ID))
	}
	var out []leaseWithdrawal
	for _, id := range order {
		l := leases[id]
		for _, gid := range l.grantIDs {
			g, gerr := bs.secret.LookupGrant(gid)
			if gerr != nil || g.SecretID != sec.ID {
				continue // another credential
			}
			if !g.RevokedAt.IsZero() && !standsOnASuccessor(bs.secret, g, time.Now()) {
				continue // revoked, and taken back by the revocation cascade
			}
			recorded := s.recordLeaseRevocation(id, gid, remote.RevokeScrub, reason, actor)
			res := s.revokeLeaseEverywhere(ctx, id, gid, reason, remote.RevokeScrub, actor)
			s.concludeRevocation(recorded, &res)
			out = append(out, leaseWithdrawal{
				LeaseID: id, GrantID: gid, ExecutorID: l.executorID, ProjectPath: l.projectID,
				Member: s.hubInstanceID(), Kept: liveLeases.get(id) != nil || len(l.grantIDs) > 1,
				leaseRevocation: res,
			})
		}
	}
	return out
}

// standsOnASuccessor reports whether g, revoked, was superseded by a grant that
// still stands — directly or along a chain of supersessions. A lease holding g
// keeps its material on that successor's authority (Task 20403), and no
// revocation cascade reaches it until the successor is revoked: when the
// successor is a grant over another secret, ending a share of g's secret has to
// take g's material back itself.
func standsOnASuccessor(b *secretbroker.Broker, g secretbroker.Grant, now time.Time) bool {
	const maxHops = 16
	for hops := 0; hops < maxHops; hops++ {
		if g.RevokedAt.IsZero() {
			return g.Standing(now)
		}
		next := strings.TrimSpace(g.SupersededBy)
		if g.RevokedCause != secretbroker.RevokedSuperseded || next == "" {
			return false
		}
		succ, err := b.LookupGrant(next)
		if err != nil {
			return false
		}
		g = succ
	}
	return false
}
