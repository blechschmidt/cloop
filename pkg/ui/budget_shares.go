package ui

// Sharing a daily budget with named people (Task 20535).
//
//	GET    /api/budget/shares                  the caller's budget, whom they share it with, who shares with them
//	PUT    /api/budget/shares/{identity}       share the caller's budget with identity, or change the share's caps
//	DELETE /api/budget/shares/{identity}       stop sharing it with identity
//	DELETE /api/budget/shared-with-me/{owner}  give back the share owner made with the caller
//
// On a hub with single sign-on each person's runs spend that person's daily
// budget: daily_token_budget and daily_cost_usd under ui.quotas, counted by
// the quota enforcer. Once it is spent the hub refuses their next run and
// stops the one in flight (spend.go). A share is a person letting named
// colleagues carry on past that point on their own budget instead, from the
// Budget tab: the colleague's runs are then charged to the sharer's daily
// counters, and to the share's own count, which holds them to the caps the
// sharer set for that colleague.
//
// Which budget pays is decided at every charge, by one function here
// (chargeSpend), for the spend drain and the model relay alike: the person's
// own budget while it has room, then the shares that can pay, oldest first,
// each up to its room (quota.AllocateCharge), and the person for the rest.
// Admission asks the same question (checkSubjectSpend, checkSpendShared), so
// a run is refused for budget only when no budget that could pay has room.
//
// What a share never does:
//
//   - raise a limit. The sharer's own daily budget bounds every draw on it,
//     theirs and their colleagues' together, and a share takes no more of a
//     run's own report of its spend than its room: an inflated report lands
//     on its own person. A daily limit of 0 is never lifted;
//   - move a credential. A run that spends a shared budget authenticates with
//     whatever its own person's runs always do — sharing a Claude credential
//     is the Secrets page's share (secret_shares.go), a separate decision;
//   - outlive its owner's standing. A share of somebody denied on the hub,
//     suspended at the identity provider, or across a customer boundary pays
//     for nothing; an offboarding removes every share naming the person
//     either way (pkg/offboard).
//
// An administrator turns the whole thing off with ui.quotas.budget_sharing:
// false; the shares then stay, inert.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/cost"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/hubcluster"
	"github.com/blechschmidt/cloop/pkg/hubteam"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/projectmember"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// SetBudgetSharing installs ui.quotas.budget_sharing. Called from
// cmd/ui_cmd.go at startup; a hub that never calls it lets people share.
func (s *Server) SetBudgetSharing(on bool) { s.budgetSharingOff.Store(!on) }

// budgetSharingOn reports whether shares count on this hub: it keeps daily
// budgets per person — single sign-on and a quota enforcer — and its
// administrators have not turned sharing off.
func (s *Server) budgetSharingOn() bool {
	return !s.budgetSharingOff.Load() && s.oidcEnabled() && s.quotas() != nil
}

// budgetSharingUnavailable says why nobody on this hub can share a budget, ""
// when they can.
func (s *Server) budgetSharingUnavailable() string {
	switch {
	case !s.oidcEnabled():
		return "this hub has no single sign-on, so its runs have no daily budget per person to share"
	case s.quotas() == nil:
		return "this hub keeps no daily budgets per person"
	case s.budgetSharingOff.Load():
		return "an administrator turned budget sharing off on this hub (ui.quotas.budget_sharing)"
	}
	return ""
}

// ── whose budget pays ───────────────────────────────────────────────────────

// isPerson reports whether identity names a person whose budget can be
// shared or drawn on: not the single-user sentinel, nor nobody.
func isPerson(identity string) bool {
	identity = strings.TrimSpace(identity)
	return identity != "" && identity != cost.IdentityLocal && identity != "anonymous"
}

// personKeysOf returns every spelling a share may name the person of subject
// by: their quota identity, their email and their subject.
func personKeysOf(subj authz.Subject) []string {
	keys := []string{subj.Label()}
	if e := strings.ToLower(strings.TrimSpace(subj.Email)); e != "" {
		keys = append(keys, e)
	}
	if sub := strings.TrimSpace(subj.Sub); sub != "" {
		keys = append(keys, "sub:"+sub)
	}
	return dedupeKeys(keys)
}

// personKeys returns the spellings of identity — a quota identity — that a
// share may name them by: itself, and the email and subject the enforcer last
// saw with it.
func (s *Server) personKeys(identity string) []string {
	if subj, ok := s.quotas().KnownSubject(identity); ok {
		return dedupeKeys(append([]string{identity}, personKeysOf(subj)...))
	}
	return []string{identity}
}

func dedupeKeys(keys []string) []string {
	seen := map[string]bool{}
	out := keys[:0:0]
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" || k == "anonymous" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// mayRedirectSpend reports whether identity's spend may go to a colleague's
// budget once their own is spent: identity is a person, the hub can be sure
// their own budget is what it reads — the enforcer has seen their claims, or
// no limit depends on a claim it has not seen — and no limit of theirs is 0.
//
// The spend drain resolves limits from an identity string after a restart;
// moving a run's spend onto a colleague because the default limit says the
// person is out would bill the colleague for spend the person's real limit
// still covered — the uncertainty enforceSpendBudget refuses to stop a run on.
// And 0 is an administrator's "none allowed", which no colleague lifts.
func (s *Server) mayRedirectSpend(identity string, own quota.View) bool {
	e := s.quotas()
	return isPerson(identity) && (e.KnowsSubject(identity) || !e.HasClaimBindings()) && !own.ZeroDaily()
}

// openControlPlane opens the hub's own database for one budget-share read or
// write.
func openControlPlane() (*statedb.DB, error) {
	dir := controlPlaneDir()
	if strings.TrimSpace(dir) == "" {
		return nil, errNoControlPlane
	}
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		return nil, err
	}
	db.AsControlPlane()
	return db, nil
}

// withControlPlane calls fn with db, or with the control plane opened for the
// call when db is nil, and reports whether fn ran. The spend drain passes the
// handle it holds already, so a booking opens nothing more under spendMu.
func withControlPlane(db *statedb.DB, fn func(*statedb.DB)) bool {
	if db != nil {
		fn(db)
		return true
	}
	opened, err := openControlPlane()
	if err != nil {
		return false
	}
	defer func() { _ = opened.Close() }()
	fn(opened)
	return true
}

// signInSubject is identity's claims as their newest live sign-in session
// holds them, and whether they have one. extra are other spellings of them
// the caller knows, such as the subject recorded on a share. Read from the
// sessions table, never from the quota enforcer's memory, which an API token's
// request overwrites with a made-up subject that carries no groups.
func (s *Server) signInSubject(db *statedb.DB, identity string, extra ...string) (authz.Subject, bool) {
	var (
		c     statedb.SignInClaims
		found bool
	)
	keys := append([]string{identity}, extra...)
	withControlPlane(db, func(db *statedb.DB) {
		var err error
		if c, found, err = db.SignInClaimsFor(keys, time.Now()); err != nil {
			found = false
		}
	})
	if !found {
		return authz.Subject{}, false
	}
	return authz.Subject{Sub: c.Subject, Email: c.Email, Groups: c.Groups, Roles: c.Roles,
		Username: c.Username, OID: c.OID}, true
}

// customersOf is the customers the person subj belongs to, by every spelling
// of them, by name, by their groups and by the directory's.
func (s *Server) customersOf(subj authz.Subject, extra ...string) map[string]bool {
	store := s.customerStore()
	if !store.Any() {
		return nil
	}
	var scim []string
	if store.NeedsDirectory() {
		scim = s.Authz.DirectoryGroups(&subj)
	}
	out := map[string]bool{}
	for _, key := range dedupeKeys(append(personKeysOf(subj), extra...)) {
		for _, m := range store.MembershipsOf(customer.Facts{Key: key, Groups: subj.Groups, SCIMGroups: scim}) {
			out[m.CustomerID] = true
		}
	}
	return out
}

// shareCustomers is the customers the person identity belongs to, and
// whether that is certain. A customer that takes its members from an identity
// provider's group makes it uncertain for somebody with no live sign-in: their
// groups ride on their sign-in alone.
func (s *Server) shareCustomers(db *statedb.DB, identity string, extra ...string) (map[string]bool, bool) {
	store := s.customerStore()
	if !store.Any() {
		return nil, true
	}
	subj, signedIn := s.signInSubject(db, identity, extra...)
	if !signedIn {
		subj = *quota.SubjectForIdentity(identity)
	}
	return s.customersOf(subj, append([]string{identity}, extra...)...), signedIn || !store.FollowsIdPGroups()
}

// sameCustomerSide reports whether two people's customers allow one to pay
// for the other: both belong to none, or they share one. One in a customer
// and the other in none is a crossing too, as it is for a project share.
func sameCustomerSide(a, b map[string]bool) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

// shareCandidates lists the budgets shared with the person keys spell,
// oldest share first, with what the hub knows of each now: what they drew on
// it today, and why its owner's side cannot pay, if it cannot.
func (s *Server) shareCandidates(db *statedb.DB, keys []string) ([]quota.ShareCandidate, error) {
	e := s.quotas()
	rows, err := db.BudgetSharesWith(keys)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	uses, err := db.BudgetShareUsesOn(e.Today(), "", keys)
	if err != nil {
		return nil, err
	}
	self := map[string]bool{}
	for _, k := range keys {
		self[k] = true
	}
	var (
		shareeCustomers map[string]bool
		shareeCertain   bool
		shareeRead      bool
	)
	standing := ownerStandingsReader(db)
	theirs := func() (map[string]bool, bool) {
		if !shareeRead && len(keys) > 0 {
			shareeCustomers, shareeCertain = s.shareCustomers(db, keys[0], keys[1:]...)
			shareeRead = true
		}
		return shareeCustomers, shareeCertain
	}
	out := make([]quota.ShareCandidate, 0, len(rows))
	for _, row := range rows {
		if self[row.Owner] {
			// A share with oneself under another spelling: it would pay from
			// the very budget that is spent.
			continue
		}
		c := quota.ShareCandidate{Share: quota.BudgetShare{Owner: row.Owner, Sharee: row.Sharee,
			DailyUSDCap: row.DailyUSDCap, DailyTokenCap: row.DailyTokenCap}}
		if u, ok := uses[[2]string{row.Owner, row.Sharee}]; ok {
			c.Used = quota.ShareUse{Tokens: u.Tokens, USD: u.USD}
		}
		c.Blocked = s.shareOwnerBlocked(db, row.Owner, row.OwnerSub, standing, theirs)
		out = append(out, c)
	}
	return out, nil
}

// errShareUnavailable is the reason a share cannot pay that its sharee is
// shown when the hub must not say more: its owner's standing is an
// administrator's business, often HR's.
var errShareUnavailable = errors.New("the hub cannot spend this budget at the moment")

// The two reasons a share cannot pay across the customer boundary. Its sharee
// is not shown such a share at all (handleBudgetShares).
var (
	errShareCustomerUnknown = errors.New("the hub cannot tell whether you and its owner belong to the same " +
		"customer while one of you has no live sign-in")
	errShareAcrossCustomers = errors.New("its owner belongs to another customer")
)

// acrossBoundary reports whether err is one of the customer-boundary reasons.
func acrossBoundary(err error) bool {
	return errors.Is(err, errShareCustomerUnknown) || errors.Is(err, errShareAcrossCustomers)
}

// shareOwnerBlocked says why owner's budget cannot pay for a colleague now,
// nil when it can: the hub cannot tell what that budget is, it is spent, the
// owner is no longer in good standing on the hub, or the two people are on
// different sides of a customer boundary, or may be. ownerSub is the subject
// recorded on the share.
func (s *Server) shareOwnerBlocked(db *statedb.DB, owner, ownerSub string, standingOf func(string) (ownerStanding, error),
	shareeCustomers func() (map[string]bool, bool)) error {
	e := s.quotas()
	if e.HasClaimBindings() && !e.KnowsSubject(owner) {
		return fmt.Errorf("the hub has not seen %s sign in since it started, so it cannot tell how much of "+
			"their daily budget is left; it can spend it again once they do", owner)
	}
	if res := e.ViewForIdentity(owner).SpentDaily(); res != "" {
		return fmt.Errorf("%s's own daily budget is used up for today", owner)
	}
	if s.ownerDenied(db, owner, ownerSub, standingOf) {
		return errShareUnavailable
	}
	if s.customersExist() {
		var extra []string
		if ownerSub != "" {
			extra = []string{"sub:" + ownerSub}
		}
		ownerCustomers, ownerCertain := s.shareCustomers(db, owner, extra...)
		theirs, theirsCertain := shareeCustomers()
		if !ownerCertain || !theirsCertain {
			return errShareCustomerUnknown
		}
		if !sameCustomerSide(ownerCustomers, theirs) {
			return errShareAcrossCustomers
		}
	}
	return nil
}

// ownerDenied reports whether the hub must not spend owner's budget for
// anybody: a deny binding or a deactivation in the directory on any spelling
// of them — the share's key, the subject recorded on it, and the email and
// subject of their newest sign-in — or a runtime deny binding matching any
// claim that sign-in carried. Never the quota enforcer's memory of them, which
// an API token's request rewrites without their groups. One the hub cannot
// read counts as a denial.
func (s *Server) ownerDenied(db *statedb.DB, owner, ownerSub string, standingOf func(string) (ownerStanding, error)) bool {
	spellings := []string{owner}
	if ownerSub != "" {
		spellings = append(spellings, "sub:"+ownerSub)
	}
	subj, signedIn := s.signInSubject(db, owner, spellings[1:]...)
	if signedIn {
		spellings = append(spellings, personKeysOf(subj)...)
	} else {
		subj = *quota.SubjectForIdentity(owner)
		if ownerSub != "" {
			subj.Sub = ownerSub
		}
	}
	for _, key := range dedupeKeys(spellings) {
		standing, err := standingOf(key)
		if err != nil || standing.denied() {
			return true
		}
	}
	return s.Authz.DeniedBy(&subj, authz.GlobalScope) != nil
}

// sharesFor reads the budgets shared with identity, through db or a handle
// opened for it, logging a read that failed.
func (s *Server) sharesFor(db *statedb.DB, identity string) []quota.ShareCandidate {
	var cands []quota.ShareCandidate
	withControlPlane(db, func(db *statedb.DB) {
		var err error
		if cands, err = s.shareCandidates(db, s.personKeys(identity)); err != nil {
			s.log().Warn(logger.EventAuthz, 0, "budget shares: read the budgets shared with "+identity,
				map[string]interface{}{"error": err.Error()})
			cands = nil
		}
	})
	return cands
}

// sharedBudgetRun says which run a charge is for, so a run that starts
// spending a shared budget says so once: key names the run (its project
// directory, or a relay session), workDir is where its log goes — or
// relaySession the model relay session whose run's log it is — and project
// what the audit row names.
type sharedBudgetRun struct {
	key, workDir, relaySession, project string
}

// chargeSpend books tokens and usd that identity's run spent, to identity's
// own daily budget while it has room and otherwise to the budgets shared with
// them, oldest first, each up to its room (Task 20535). It never refuses: the
// spend happened, and what no budget has room for is charged to the person
// themselves, whose run is then stopped.
func (s *Server) chargeSpend(identity string, tokens, usd float64, run sharedBudgetRun) {
	if announce := s.chargeSpendDeferred(nil, identity, tokens, usd, run); announce != nil {
		announce()
	}
}

// chargeSpendDeferred is chargeSpend for a caller holding a lock — the spend
// drain holds spendMu, and passes the control plane handle it has open as db
// — that announces a run starting on a share only after letting go of it: the
// announcement writes the run's log and the audit trail, and pushes to every
// dashboard. It returns that announcement, or nil.
func (s *Server) chargeSpendDeferred(db *statedb.DB, identity string, tokens, usd float64, run sharedBudgetRun) func() {
	e := s.quotas()
	if e == nil || identity == "" {
		return nil
	}
	tokens, usd = boundedSpend(tokens), boundedSpend(usd)
	if tokens <= 0 && usd <= 0 {
		return nil
	}
	own := e.ViewForIdentity(identity)
	spent := own.SpentDaily()
	if spent == "" || !s.budgetSharingOn() || !s.mayRedirectSpend(identity, own) {
		e.Spend(identity, tokens, usd)
		s.budgetDraws.set(run.key, "")
		return nil
	}
	var charges []quota.ShareCharge
	restTokens, restUSD := tokens, usd
	withControlPlane(db, func(db *statedb.DB) {
		cands, err := s.shareCandidates(db, s.personKeys(identity))
		if err != nil {
			s.log().Warn(logger.EventAuthz, 0, "budget shares: read the budgets shared with "+identity,
				map[string]interface{}{"error": err.Error()})
			return
		}
		owners := map[string]quota.View{}
		for _, c := range cands {
			if _, seen := owners[c.Share.Owner]; c.Available() && !seen {
				owners[c.Share.Owner] = e.ViewForIdentity(c.Share.Owner)
			}
		}
		charges, restTokens, restUSD = quota.AllocateCharge(tokens, usd, cands, owners)
		day := e.Today()
		if len(charges) > 0 && s.budgetDraws.pruneDue(day) {
			// The counts of days that are over hold no share to anything.
			if _, err := db.PruneBudgetShareUse(day); err != nil {
				s.log().Warn(logger.EventAuthz, 0, "budget shares: prune past days",
					map[string]interface{}{"error": err.Error()})
			}
		}
		for _, ch := range charges {
			e.Spend(ch.Candidate.Share.Owner, ch.Tokens, ch.USD)
			if _, err := db.AddBudgetShareUse(ch.Candidate.Share.Owner, ch.Candidate.Share.Sharee, day,
				ch.Tokens, ch.USD); err != nil {
				// The owner's own counters were charged, which is what holds
				// their budget; what is lost is the share's count toward its
				// own caps.
				s.log().Warn(logger.EventAuthz, 0, "budget shares: count a draw",
					map[string]interface{}{"error": err.Error(), "owner": ch.Candidate.Share.Owner,
						"sharee": ch.Candidate.Share.Sharee})
			}
		}
	})
	if restTokens > 0 || restUSD > 0 {
		e.Spend(identity, restTokens, restUSD)
	}
	if len(charges) == 0 {
		s.budgetDraws.set(run.key, "")
		return nil
	}
	first := charges[0]
	if !s.budgetDraws.set(run.key, first.Candidate.Share.Owner+"\x00"+first.Candidate.Share.Sharee) {
		return nil
	}
	return func() {
		workDir := run.workDir
		if workDir == "" && run.relaySession != "" {
			workDir = relaySessionWorkDir(run.relaySession)
		}
		if workDir != "" {
			s.broadcastLog(workDir, fmt.Sprintf("cloop: %s's daily budget is spent — this run carries on, on "+
				"the budget %s shared with them\n", identity, first.Candidate.Share.Owner))
		}
		s.auditShareUsed(run.project, identity, first, spent)
	}
}

// relaySessionWorkDir is the project directory of the run a model relay
// session serves, from the session's record, or "" when it serves none.
func relaySessionWorkDir(id string) string {
	var dir string
	withControlPlane(nil, func(db *statedb.DB) {
		if b, _, _, ok := relaySessionAccount(db, nil, id); ok && b.Run {
			dir = b.WorkDir
		}
	})
	return dir
}

// auditShareUsed records a run starting to spend a shared budget.
func (s *Server) auditShareUsed(project, identity string, ch quota.ShareCharge, spent quota.Resource) {
	payload, err := json.Marshal(map[string]any{
		"project": project, "identity": identity, "owner": ch.Candidate.Share.Owner,
		"tokens": ch.Tokens, "usd": ch.USD, "resource": string(spent),
	})
	if err != nil {
		return
	}
	withControlPlane(nil, func(db *statedb.DB) {
		if err := db.AppendAuditEvent(&statedb.AuditEvent{
			Actor: "hub", EventType: string(auditaction.ActionQuotaBudgetShareUsed), EntityType: "project",
			EntityID: project, Payload: string(payload),
		}); err != nil {
			s.log().Warn(logger.EventAuthz, 0, "budget shares: audit a draw", map[string]interface{}{"error": err.Error()})
			return
		}
		s.broadcastAuditAppend(string(auditaction.ActionQuotaBudgetShareUsed))
	})
}

// anyShareHasRoom reports whether a budget shared with identity can pay now.
func (s *Server) anyShareHasRoom(db *statedb.DB, identity string) bool {
	_, ok := quota.PickShare(s.sharesFor(db, identity))
	return ok
}

// checkSpendShared is CheckSpendIdentity with shares: nil while identity's
// own daily budget, or a budget shared with them, has room; otherwise the
// refusal of their own budget. db is the control plane handle the caller
// holds, or nil.
func (s *Server) checkSpendShared(db *statedb.DB, identity string) error {
	e := s.quotas()
	if e == nil {
		return nil
	}
	if s.budgetSharingOn() {
		own := e.ViewForIdentity(identity)
		if own.SpentDaily() == "" {
			return nil
		}
		if s.mayRedirectSpend(identity, own) && s.anyShareHasRoom(db, identity) {
			return nil
		}
	}
	return e.CheckSpendIdentity(identity)
}

// checkSubjectSpend is CheckSpend with shares, for admission: nil while the
// caller's own daily budget, or a budget shared with them, has room. viaToken
// marks a caller presenting an API token, whose subject is made up from the
// token's minter and carries no groups: on a hub whose limits come from group
// claims its own limit is then not known for sure, and no colleague pays.
func (s *Server) checkSubjectSpend(subject *authz.Subject, viaToken bool) error {
	e := s.quotas()
	if e == nil || subject == nil {
		return nil
	}
	if !s.budgetSharingOn() || (viaToken && e.HasClaimBindings()) {
		return e.CheckSpend(subject)
	}
	// ViewFor remembers the caller's claims, as CheckSpend does, so the spend
	// drain resolves their real limits later.
	v := e.ViewFor(subject)
	if v.SpentDaily() == "" {
		return nil
	}
	if isPerson(v.Identity) && !v.ZeroDaily() && s.anyShareHasRoom(nil, v.Identity) {
		return nil
	}
	return e.CheckSpend(subject)
}

// sharesExplanation is what a refusal for budget adds when budgets are
// shared with the person: that none of them has room either, and why.
func (s *Server) sharesExplanation(identity string) string {
	if !s.budgetSharingOn() || !isPerson(identity) {
		return ""
	}
	cands := s.sharesFor(nil, identity)
	if len(cands) == 0 {
		return ""
	}
	whys := make([]string, 0, len(cands))
	for _, c := range cands {
		why := c.Why()
		if why == "" {
			why = "it has room, but this person's own limit is 0 or not yet known"
		}
		whys = append(whys, c.Share.Owner+": "+why)
	}
	return fmt.Sprintf(", and none of the %d budget(s) shared with them can pay (%s)", len(cands),
		strings.Join(whys, "; "))
}

// budgetDrawLog remembers, per run, the share its spend last went to — "" for
// its person's own budget — so the run says once that it started on a share.
type budgetDrawLog struct {
	mu   sync.Mutex
	last map[string]string
	// pruned is the day this process last pruned the counts of past days.
	pruned string
}

// budgetDrawLogMax bounds the runs remembered: past it the log starts over,
// which at worst has a run say a second time that it draws on a share.
const budgetDrawLogMax = 4096

// pruneDue reports whether the counts of days before day are still to be
// pruned by this process, and marks them done.
func (l *budgetDrawLog) pruneDue(day string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pruned == day {
		return false
	}
	l.pruned = day
	return true
}

// set records that run key's spend now goes to share ("" for none), and
// reports whether that is news: a share the run was not already on.
func (l *budgetDrawLog) set(key, share string) bool {
	if key == "" {
		return share != ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	prev, seen := l.last[key]
	if share == "" {
		if seen {
			delete(l.last, key)
		}
		return false
	}
	if seen && prev == share {
		return false
	}
	if l.last == nil || len(l.last) >= budgetDrawLogMax {
		l.last = map[string]string{}
	}
	l.last[key] = share
	return true
}

// forget drops what key's run last drew on: a new run starts on its own.
func (l *budgetDrawLog) forget(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.last, key)
}

// ── the Budget tab ──────────────────────────────────────────────────────────

// budgetShareView is one share as the Budget tab shows it to either of its
// two people.
type budgetShareView struct {
	Owner         string           `json:"owner"`
	Sharee        string           `json:"sharee"`
	DailyUSDCap   float64          `json:"daily_usd_cap"`
	DailyTokenCap float64          `json:"daily_token_cap"`
	UsedUSD       float64          `json:"used_usd"`
	UsedTokens    float64          `json:"used_tokens"`
	Since         time.Time        `json:"since"`
	UpdatedAt     time.Time        `json:"updated_at"`
	Room          *quota.ShareRoom `json:"room,omitempty"`
	Available     *bool            `json:"available,omitempty"`
	Why           string           `json:"why,omitempty"`
}

// budgetOwnView is the caller's own daily budget.
type budgetOwnView struct {
	Limits map[string]float64 `json:"limits"`
	Used   map[string]float64 `json:"used"`
	Spent  string             `json:"spent,omitempty"`
}

// shareCaller is the person a budget-share request acts for.
type shareCaller struct {
	identity string
	keys     []string
	// subject is the request's own: a session's claims as signed in, or the
	// subject a token stands for.
	subject *authz.Subject
}

// budgetShareCaller resolves the person a request acts for, or writes the
// refusal and reports false: sharing is between people, and a deployment
// credential is nobody.
func (s *Server) budgetShareCaller(w http.ResponseWriter, r *http.Request) (shareCaller, bool) {
	if why := s.budgetSharingUnavailable(); why != "" {
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, why))
		return shareCaller{}, false
	}
	subj := s.quotaSubject(r)
	if subj == nil || !isPerson(subj.Label()) {
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden, s.noPersonalBudget(r)))
		return shareCaller{}, false
	}
	return shareCaller{identity: subj.Label(), keys: personKeysOf(*subj), subject: subj}, true
}

// noPersonalBudget says why the request's caller has no daily budget of
// their own: a signed-in person on a hub whose single sign-on maps no roles,
// where quotas count nobody, or a credential that is nobody's.
func (s *Server) noPersonalBudget(r *http.Request) string {
	if s.sessionIdentity(r) != nil && !s.authzActive() {
		return "this hub counts no daily budget per person: quotas apply once its single sign-on maps roles " +
			"(ui.oidc.role_mappings)"
	}
	return "this credential is not a person's, so it has no daily budget to share: sign in as yourself"
}

// owns reports whether key is one of the caller's own spellings.
func (c shareCaller) owns(key string) bool {
	for _, k := range c.keys {
		if k == key {
			return true
		}
	}
	return false
}

// nextUTCMidnight is when today's daily counters reset.
func nextUTCMidnight(day string) time.Time {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		now := time.Now().UTC()
		t = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	}
	return t.Add(24 * time.Hour)
}

// handleBudgetShares serves GET /api/budget/shares: the caller's own daily
// budget, the people they share it with and what each drew today, and the
// budgets shared with them with what is left of each.
func (s *Server) handleBudgetShares(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"enabled": false, "max_shares": quota.MaxSharesPerOwner}
	if why := s.budgetSharingUnavailable(); why != "" {
		out["reason"] = why
		jsonOK(w, out)
		return
	}
	subj := s.quotaSubject(r)
	if subj == nil || !isPerson(subj.Label()) {
		out["reason"] = s.noPersonalBudget(r)
		jsonOK(w, out)
		return
	}
	e := s.quotas()
	identity := subj.Label()
	keys := personKeysOf(*subj)
	own := e.ViewFor(subj)
	day := e.Today()

	db, err := openControlPlane()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database cannot be read: "+err.Error()))
		return
	}
	defer func() { _ = db.Close() }()

	mine, err := db.BudgetSharesOf(identity)
	if err != nil {
		apierror.WriteFromError(w, err)
		return
	}
	minesUse, err := db.BudgetShareUsesOn(day, identity, nil)
	if err != nil {
		apierror.WriteFromError(w, err)
		return
	}
	myShares := make([]budgetShareView, 0, len(mine))
	for _, row := range mine {
		u := minesUse[[2]string{row.Owner, row.Sharee}]
		myShares = append(myShares, budgetShareView{Owner: row.Owner, Sharee: row.Sharee,
			DailyUSDCap: row.DailyUSDCap, DailyTokenCap: row.DailyTokenCap, UsedUSD: u.USD, UsedTokens: u.Tokens,
			Since: row.CreatedAt, UpdatedAt: row.UpdatedAt})
	}

	cands, err := s.shareCandidates(db, keys)
	if err != nil {
		apierror.WriteFromError(w, err)
		return
	}
	received := make([]budgetShareView, 0, len(cands))
	for _, c := range cands {
		if acrossBoundary(c.Blocked) {
			// Shown to nobody on the other side of the boundary, or who may
			// be: not even that the share exists.
			continue
		}
		row, _, _ := db.GetBudgetShare(c.Share.Owner, c.Share.Sharee)
		avail, why := c.Available(), c.Why()
		if own.ZeroDaily() {
			// Nothing pays for a person whose own limit is 0 (mayRedirectSpend).
			avail, why = false, "your own daily limit is 0, which a shared budget does not lift"
		}
		v := budgetShareView{Owner: c.Share.Owner, Sharee: c.Share.Sharee,
			DailyUSDCap: c.Share.DailyUSDCap, DailyTokenCap: c.Share.DailyTokenCap, UsedUSD: c.Used.USD,
			UsedTokens: c.Used.Tokens, Since: row.CreatedAt, UpdatedAt: row.UpdatedAt, Available: &avail, Why: why}
		if avail {
			// What is left of the owner's budget is theirs to know; the sharee
			// is shown it only while it is theirs to spend.
			room := quota.RoomOn(c.Share, c.Used, e.ViewForIdentity(c.Share.Owner))
			v.Room = &room
		}
		received = append(received, v)
	}

	daily := func(m map[quota.Resource]float64) map[string]float64 {
		out := map[string]float64{}
		for _, res := range []quota.Resource{quota.ResDailyTokens, quota.ResDailyCostUSD} {
			if v, ok := m[res]; ok {
				out[string(res)] = v
			}
		}
		return out
	}
	used := daily(map[quota.Resource]float64(own.Usage))
	for _, res := range []quota.Resource{quota.ResDailyTokens, quota.ResDailyCostUSD} {
		if _, ok := used[string(res)]; !ok {
			used[string(res)] = 0
		}
	}
	out["enabled"] = true
	delete(out, "reason")
	out["identity"] = identity
	out["day"] = day
	out["resets_at"] = nextUTCMidnight(day)
	out["own"] = budgetOwnView{Limits: daily(map[quota.Resource]float64(own.Limits)), Used: used,
		Spent: string(own.SpentDaily())}
	out["my_shares"] = myShares
	out["shared_with_me"] = received
	jsonOK(w, out)
}

// budgetShareRequest is the PUT body: the share's caps, 0 or absent for none.
type budgetShareRequest struct {
	DailyUSDCap   float64 `json:"daily_usd_cap"`
	DailyTokenCap float64 `json:"daily_token_cap"`
}

// handleBudgetShareSet serves PUT /api/budget/shares/{identity}: the caller
// shares their daily budget with identity, or changes the caps of the share
// they already made.
func (s *Server) handleBudgetShareSet(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.budgetShareCaller(w, r)
	if !ok {
		return
	}
	// A person's own decision, made signed in: an API token is never asked
	// for a recent sign-in, and one that leaked would otherwise hand its
	// finder the person's budget.
	if tokenFromRequest(r) != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"share your budget from a signed-in session, not with an API token"))
		return
	}
	raw := strings.TrimSpace(r.PathValue("identity"))
	if hubteam.IsShareKey(raw) {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"share your budget with a person, by their email or sub:<subject>: a team's members are chosen by "+
				"the hub's administrators, and who spends your budget is yours to choose"))
		return
	}
	with, err := projectmember.ParseKey(raw)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			strings.Replace(err.Error(), "projectmember: ", "", 1)))
		return
	}
	if caller.owns(with) {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "that is you: your runs spend your budget already"))
		return
	}
	var req budgetShareRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := quota.ValidateShareCaps(req.DailyUSDCap, req.DailyTokenCap); err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}
	// Never across the customer boundary (Task 20522): both in no customer, or
	// in one they share. Somebody whose customers the hub cannot be sure of
	// yet may be named; their runs draw on it only once it can
	// (shareOwnerBlocked).
	if s.customersExist() {
		mine := s.customersOf(*caller.subject)
		theirs, certain := s.shareCustomers(nil, with)
		switch {
		case !certain:
			writeJSONStatus(w, http.StatusConflict, map[string]any{
				"error": "the hub cannot tell yet whether " + with + " belongs to your customer: they need to be " +
					"signed in to it when you share",
				"code": "customer_boundary",
			})
			return
		case !sameCustomerSide(mine, theirs):
			writeJSONStatus(w, http.StatusConflict, map[string]any{
				"error": with + " cannot be given it: a budget is shared only within your customer",
				"code":  "customer_boundary",
			})
			return
		}
	}
	db, err := openControlPlane()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database cannot be written: "+err.Error()))
		return
	}
	defer func() { _ = db.Close() }()
	actor := s.auditActor(r)
	row, created, err := db.PutBudgetShare(statedb.BudgetShareRow{
		Owner: caller.identity, OwnerSub: caller.subject.Sub, Sharee: with, DailyUSDCap: req.DailyUSDCap,
		DailyTokenCap: req.DailyTokenCap, CreatedBy: actor,
	}, quota.MaxSharesPerOwner, func(prev, next *statedb.BudgetShareRow) ([]*statedb.AuditEvent, error) {
		payload := map[string]any{"owner": next.Owner, "sharee": next.Sharee, "daily_usd_cap": next.DailyUSDCap,
			"daily_token_cap": next.DailyTokenCap, "created": prev == nil}
		if prev != nil {
			payload["previous_usd_cap"], payload["previous_token_cap"] = prev.DailyUSDCap, prev.DailyTokenCap
		}
		return budgetShareAuditEvent(auditaction.ActionQuotaBudgetShare, actor, next.Owner, next.Sharee, payload)
	})
	var limit *statedb.BudgetShareLimitError
	switch {
	case errors.As(err, &limit):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, fmt.Sprintf(
			"you already share your budget with %d people, the most one person may: stop one of those shares first",
			limit.Max)))
		return
	case err != nil:
		apierror.WriteFromError(w, err)
		return
	}
	s.broadcastAuditAppend(string(auditaction.ActionQuotaBudgetShare))
	s.broadcastBudgetShares([]string{row.Owner, row.Sharee})
	jsonOK(w, map[string]any{"ok": true, "created": created, "share": budgetShareView{Owner: row.Owner,
		Sharee: row.Sharee, DailyUSDCap: row.DailyUSDCap, DailyTokenCap: row.DailyTokenCap, Since: row.CreatedAt,
		UpdatedAt: row.UpdatedAt}})
}

// handleBudgetShareStop serves DELETE /api/budget/shares/{identity}: the
// caller stops sharing their budget with identity. From that moment no charge
// goes to it: a run of theirs already drawing on it moves to the next budget
// with room at its next booking, or stops.
func (s *Server) handleBudgetShareStop(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.budgetShareCallerAnyState(w, r)
	if !ok {
		return
	}
	with := projectmember.NormalizeKey(r.PathValue("identity"))
	s.removeBudgetShares(w, r, caller.identity, []string{with}, "stopped")
}

// handleBudgetShareGiveBack serves DELETE /api/budget/shared-with-me/{owner}:
// the caller gives back the share owner made with them.
func (s *Server) handleBudgetShareGiveBack(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.budgetShareCallerAnyState(w, r)
	if !ok {
		return
	}
	owner := projectmember.NormalizeKey(r.PathValue("owner"))
	db, err := openControlPlane()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database cannot be read: "+err.Error()))
		return
	}
	rows, err := db.BudgetSharesWith(caller.keys)
	_ = db.Close()
	if err != nil {
		apierror.WriteFromError(w, err)
		return
	}
	// Every share the owner made with any spelling of the caller: giving one
	// back must not leave another of theirs paying.
	var sharees []string
	for _, row := range rows {
		if row.Owner == owner {
			sharees = append(sharees, row.Sharee)
		}
	}
	if len(sharees) == 0 {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, owner+" does not share their budget with you"))
		return
	}
	s.removeBudgetShares(w, r, owner, sharees, "given_back")
}

// budgetShareCallerAnyState is budgetShareCaller for ending a share, which a
// person may do even once sharing is turned off: what it ends is inert then,
// and taking it away must never need what is being taken away.
func (s *Server) budgetShareCallerAnyState(w http.ResponseWriter, r *http.Request) (shareCaller, bool) {
	if !s.oidcEnabled() || s.quotas() == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, s.budgetSharingUnavailable()))
		return shareCaller{}, false
	}
	subj := s.quotaSubject(r)
	if subj == nil || !isPerson(subj.Label()) {
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden, s.noPersonalBudget(r)))
		return shareCaller{}, false
	}
	return shareCaller{identity: subj.Label(), keys: personKeysOf(*subj), subject: subj}, true
}

// removeBudgetShares ends the shares owner made with sharees, for cause.
func (s *Server) removeBudgetShares(w http.ResponseWriter, r *http.Request, owner string, sharees []string, cause string) {
	db, err := openControlPlane()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database cannot be written: "+err.Error()))
		return
	}
	defer func() { _ = db.Close() }()
	actor := s.auditActor(r)
	var removed []string
	for _, sharee := range sharees {
		row, err := db.RemoveBudgetShare(owner, sharee, func(prev, _ *statedb.BudgetShareRow) ([]*statedb.AuditEvent, error) {
			return budgetShareAuditEvent(auditaction.ActionQuotaBudgetUnshare, actor, prev.Owner, prev.Sharee, map[string]any{
				"owner": prev.Owner, "sharee": prev.Sharee, "daily_usd_cap": prev.DailyUSDCap,
				"daily_token_cap": prev.DailyTokenCap, "cause": cause})
		})
		if err != nil {
			apierror.WriteFromError(w, err)
			return
		}
		if row != nil {
			removed = append(removed, row.Sharee)
		}
	}
	if len(removed) == 0 {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, owner+" does not share their budget with "+
			strings.Join(sharees, ", ")))
		return
	}
	s.broadcastAuditAppend(string(auditaction.ActionQuotaBudgetUnshare))
	s.broadcastBudgetShares(append([]string{owner}, removed...))
	jsonOK(w, map[string]any{"ok": true, "owner": owner, "sharee": removed[0], "sharees": removed, "cause": cause})
}

// budgetShareAuditEvent is the audit row of a change to the share owner →
// sharee.
func budgetShareAuditEvent(action auditaction.Action, actor, owner, sharee string, payload map[string]any) ([]*statedb.AuditEvent, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(actor) == "" {
		actor = owner
	}
	return []*statedb.AuditEvent{{
		Timestamp: time.Now().UTC(), Actor: actor, EventType: string(action), EntityType: "budget_share",
		EntityID: owner + "→" + sharee, Payload: string(body),
	}}, nil
}

// busTopicBudgetShares carries a share change to the other hub members, for
// their dashboards of the people it names.
const busTopicBudgetShares = "budget_shares"

// budgetSharesNotice is what a dashboard is told when a share naming its
// person changed: only that, so it reloads its own view through the route,
// which answers for the person asking alone.
var budgetSharesNotice = wsMessage{Type: "budget_shares", Data: json.RawMessage(`{"event":"changed"}`)}

// busBudgetShares is a share change another hub member tells its dashboards
// of: the people it names, whose dashboards are owed the notice.
type busBudgetShares struct {
	People []string `json:"people"`
}

// broadcastBudgetShares sends the notice to every dashboard, on every hub
// member, signed in as one of people: the share's owner and the people it
// names. Nobody else hears that it changed.
func (s *Server) broadcastBudgetShares(people []string) {
	s.deliverToPeople(people, budgetSharesNotice)
	if n := s.clusterNode(); n != nil {
		n.Publish(busTopicBudgetShares, "", busBudgetShares{People: people})
	}
}

// onBusBudgetShares delivers another member's share change to this member's
// dashboards of the people it names.
func (s *Server) onBusBudgetShares(ev hubcluster.Event) {
	var p busBudgetShares
	if err := ev.Decode(&p); err != nil || len(p.People) == 0 {
		return
	}
	s.deliverToPeople(p.People, budgetSharesNotice)
}

// deliverToPeople sends msg to this member's WebSocket clients whose person —
// the session's, or the minter of the token they hold — is spelled by one of
// people.
func (s *Server) deliverToPeople(people []string, msg wsMessage) {
	want := map[string]bool{}
	for _, p := range people {
		if k := projectmember.NormalizeKey(p); k != "" {
			want[k] = true
		}
	}
	if len(want) == 0 {
		return
	}
	s.hubMu.Lock()
	defer s.hubMu.Unlock()
	for _, room := range s.hubClients {
		for hc := range room {
			id := hc.user
			if id == nil && hc.token != nil {
				id = identityFromOwner(hc.token.OwnerBinding())
			}
			if id == nil {
				continue
			}
			for _, k := range personKeysOf(*subjectFromIdentity(id)) {
				if want[k] {
					s.sendOrLag(hc, msg)
					break
				}
			}
		}
	}
}
