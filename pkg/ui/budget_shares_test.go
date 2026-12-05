package ui

// Sharing a daily budget (Task 20535): a person's run carries on, on a
// colleague's budget once its person's own is spent, up to the share's caps
// and never past the colleague's own budget; nothing changes when sharing is
// off, when the colleague is denied on the hub, or when the hub cannot tell
// the person's real limit; and the Budget tab's routes let a person share,
// change, stop and give back — and nothing else.

import (
	"encoding/json"
	"math"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/apitoken"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	shareAlice = "alice@example.com"
	shareBob   = "bob@example.com"
)

// newShareSpendFixture is newSpendFixture on a hub with single sign-on — a
// daily budget per person — and these per-person dollar limits, set by email
// so the drain knows them from the identity alone.
func newShareSpendFixture(t *testing.T, usdLimits map[string]float64) *spendFixture {
	t.Helper()
	control := t.TempDir()
	statedbtest.SeedDir(t, control)
	useControlPlaneDir(t, control)
	if _, err := state.Init(control, "control plane", 1); err != nil {
		t.Fatalf("init control plane: %v", err)
	}
	project := t.TempDir()
	statedbtest.SeedDir(t, project)
	if _, err := state.Init(project, "billed project", 1); err != nil {
		t.Fatalf("init project: %v", err)
	}
	srv := &Server{WorkDir: control}
	enableOIDC(t, srv, "http://127.0.0.1:1")
	var cfg quota.Config
	for email, usd := range usdLimits {
		cfg.Bindings = append(cfg.Bindings, quota.Binding{Claim: authz.ClaimEmail, Value: email,
			Limits: quota.Limits{quota.ResDailyCostUSD: usd}})
	}
	e := installQuotas(t, srv, cfg)
	return &spendFixture{srv: srv, enforcer: e, project: project}
}

// share writes owner's share with sharee straight into the control plane.
func (f *spendFixture) share(t *testing.T, owner, sharee string, usdCap float64) {
	t.Helper()
	f.shareAs(t, owner, "", sharee, usdCap)
}

// shareAs is share with the owner's subject recorded, as a share made signed
// in records it.
func (f *spendFixture) shareAs(t *testing.T, owner, ownerSub, sharee string, usdCap float64) {
	t.Helper()
	db := f.controlDB(t)
	if _, _, err := db.PutBudgetShare(statedb.BudgetShareRow{Owner: owner, OwnerSub: ownerSub, Sharee: sharee,
		DailyUSDCap: usdCap, CreatedBy: owner}, 0, nil); err != nil {
		t.Fatalf("share %s → %s: %v", owner, sharee, err)
	}
}

// signIn records a live sign-in session for a person, with the groups their
// identity provider asserted.
func (f *spendFixture) signIn(t *testing.T, email, sub string, groups ...string) {
	t.Helper()
	now := time.Now().UTC()
	if err := f.controlDB(t).PutSession(statedb.SessionRow{ID: "sess-" + sub, Subject: sub, Email: email,
		OwnerKey: strings.ToLower(email), Groups: groups, IssuedAt: now, LastSeen: now,
		ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("sign %s in: %v", email, err)
	}
}

func (f *spendFixture) controlDB(t *testing.T) *statedb.DB {
	t.Helper()
	db, err := statedb.Open(filepath.Join(f.srv.WorkDir, ".cloop", "state.db"))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// usd is identity's dollar spend today, as the quota counters hold it.
func (f *spendFixture) usd(identity string) float64 {
	return f.enforcer.Usage(identity)[quota.ResDailyCostUSD]
}

func (f *spendFixture) shareUse(t *testing.T, owner, sharee string) statedb.BudgetShareUse {
	t.Helper()
	u, err := f.controlDB(t).BudgetShareUseOn(owner, sharee, f.enforcer.Today())
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (f *spendFixture) auditCount(t *testing.T, action auditaction.Action) int {
	t.Helper()
	evs, _, err := f.controlDB(t).ListAuditEvents(statedb.AuditFilter{EventType: string(action)})
	if err != nil {
		t.Fatal(err)
	}
	return len(evs)
}

// TestABudgetShareCarriesARunPastItsPersonsOwnBudget is the feature: bob's
// run spends his own $1 first, then alice's budget up to the $3 a day she let
// him have, booked to her counters and the share's count — and only once both
// are gone is his run refused.
func TestABudgetShareCarriesARunPastItsPersonsOwnBudget(t *testing.T) {
	f := newShareSpendFixture(t, map[string]float64{shareAlice: 10, shareBob: 1})
	f.share(t, shareAlice, shareBob, 3)
	f.srv.openSpendCursor(f.project, shareBob)

	f.finishTask(t, shareBob, 100, 1)
	if _, denial := f.srv.drainSpend(f.project); denial != nil {
		t.Fatalf("bob's own budget is spent but alice's share has room, yet the drain refused: %v", denial)
	}
	if f.usd(shareBob) != 1 || f.usd(shareAlice) != 0 {
		t.Fatalf("the first task went to bob $%v / alice $%v, want bob's own budget", f.usd(shareBob), f.usd(shareAlice))
	}

	f.finishTask(t, shareBob, 100, 2)
	if _, denial := f.srv.drainSpend(f.project); denial != nil {
		t.Fatalf("$1 of the share is left, yet the drain refused: %v", denial)
	}
	if f.usd(shareBob) != 1 || f.usd(shareAlice) != 2 {
		t.Fatalf("the second task went to bob $%v / alice $%v, want alice's budget", f.usd(shareBob), f.usd(shareAlice))
	}
	if u := f.shareUse(t, shareAlice, shareBob); u.USD != 2 || u.Tokens != 100 {
		t.Errorf("the share counted %+v, want $2 and 100 tokens", u)
	}

	f.finishTask(t, shareBob, 100, 1)
	_, denial := f.srv.drainSpend(f.project)
	if denial == nil {
		t.Fatal("bob's budget and the $3 alice let him have are both spent, and the drain still admits")
	}
	if d, ok := denial.(*quota.Denial); !ok || d.Identity != shareBob {
		t.Fatalf("the refusal is %#v, want bob's own *quota.Denial so the run is stopped as before", denial)
	}
	if f.usd(shareAlice) != 3 {
		t.Errorf("alice's counters hold $%v, want the $3 bob drew", f.usd(shareAlice))
	}
	if n := f.auditCount(t, auditaction.ActionQuotaBudgetShareUsed); n != 1 {
		t.Errorf("%d quota.budget_share_used rows, want one for the run starting on the share", n)
	}
	// And the next start is refused too.
	if err := f.srv.checkSubjectSpend(subjectFor(shareBob), false); err == nil {
		t.Error("admission still lets bob start a run")
	}
	if !strings.Contains(f.srv.sharesExplanation(shareBob), "a day "+shareAlice+" lets "+shareBob) {
		t.Errorf("the stop message does not say why alice's share cannot pay: %q", f.srv.sharesExplanation(shareBob))
	}
}

// TestABudgetShareNeverPaysPastItsOwnersBudget: a share with no cap of its
// own is still bounded by its owner's budget, which the owner's own runs
// spend too.
func TestABudgetShareNeverPaysPastItsOwnersBudget(t *testing.T) {
	f := newShareSpendFixture(t, map[string]float64{shareAlice: 2, shareBob: 1})
	f.share(t, shareAlice, shareBob, 0)
	f.enforcer.Spend(shareBob, 0, 1) // bob's own budget is gone
	if err := f.srv.checkSubjectSpend(subjectFor(shareBob), false); err != nil {
		t.Fatalf("alice's uncapped share has $2 of room, yet bob is refused: %v", err)
	}
	f.enforcer.Spend(shareAlice, 0, 2) // alice spends hers herself
	if err := f.srv.checkSubjectSpend(subjectFor(shareBob), false); err == nil {
		t.Fatal("bob is admitted on a share whose owner's own budget is spent")
	}
	f.srv.openSpendCursor(f.project, shareBob)
	f.finishTask(t, shareBob, 10, 0.5)
	if _, denial := f.srv.drainSpend(f.project); denial == nil {
		t.Fatal("the drain admits bob on a spent owner's share")
	}
	if f.usd(shareAlice) != 2 || f.usd(shareBob) != 1.5 {
		t.Errorf("the spend went to alice $%v / bob $%v, want bob, with no budget left to pay it", f.usd(shareAlice), f.usd(shareBob))
	}
}

// TestNoBudgetShareCountsWhenSharingIsOff: ui.quotas.budget_sharing: false
// leaves every share inert.
func TestNoBudgetShareCountsWhenSharingIsOff(t *testing.T) {
	f := newShareSpendFixture(t, map[string]float64{shareAlice: 10, shareBob: 1})
	f.share(t, shareAlice, shareBob, 0)
	f.srv.SetBudgetSharing(false)
	f.enforcer.Spend(shareBob, 0, 1)
	if err := f.srv.checkSubjectSpend(subjectFor(shareBob), false); err == nil {
		t.Fatal("a share counted on a hub with sharing off")
	}
	f.srv.RecordQuotaSpend(shareBob, 0, 0.5)
	if f.usd(shareAlice) != 0 || f.usd(shareBob) != 1.5 {
		t.Errorf("with sharing off the spend went to alice $%v / bob $%v", f.usd(shareAlice), f.usd(shareBob))
	}
}

// TestABudgetShareOfADeniedOwnerPaysNothing: once an administrator denies
// the owner on the hub — as an offboarding or a suspension does — their
// shares pay for nobody, and the sharee is told so without the reason.
func TestABudgetShareOfADeniedOwnerPaysNothing(t *testing.T) {
	f := newShareSpendFixture(t, map[string]float64{shareAlice: 10, shareBob: 1})
	f.share(t, shareAlice, shareBob, 0)
	f.enforcer.Spend(shareBob, 0, 1)
	if _, err := f.controlDB(t).PutRoleBinding(statedb.RoleBindingRow{Effect: statedb.RoleEffectDeny,
		Claim: "email", Value: shareAlice, Reason: "left the company"}); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.checkSubjectSpend(subjectFor(shareBob), false); err == nil {
		t.Fatal("a denied owner's share admitted bob")
	}
	f.srv.RecordQuotaSpend(shareBob, 0, 0.5)
	if f.usd(shareAlice) != 0 {
		t.Errorf("a denied owner was charged $%v", f.usd(shareAlice))
	}
	if why := f.srv.sharesExplanation(shareBob); strings.Contains(why, "left the company") ||
		!strings.Contains(why, errShareUnavailable.Error()) {
		t.Errorf("the sharee is told %q", why)
	}
}

// TestNoBudgetShareIsDrawnOnAnUnknownLimit: when limits come from group
// claims and the hub has not seen the person since it started, the drain
// cannot tell their own budget is really spent, so it bills them as before
// rather than a colleague.
func TestNoBudgetShareIsDrawnOnAnUnknownLimit(t *testing.T) {
	f := newShareSpendFixture(t, map[string]float64{shareAlice: 10})
	resolver, err := quota.New(quota.Config{
		Defaults: quota.Limits{quota.ResDailyCostUSD: 1},
		Bindings: []quota.Binding{
			{Claim: authz.ClaimEmail, Value: shareAlice, Limits: quota.Limits{quota.ResDailyCostUSD: 10}},
			{Claim: authz.ClaimGroup, Value: "engineers", Limits: quota.Limits{quota.ResDailyCostUSD: 50}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	e := quota.NewEnforcer(resolver, nil)
	f.srv.quotaMu.Lock()
	f.srv.quotaEnforcer = e
	f.srv.quotaMu.Unlock()
	f.enforcer = e
	f.share(t, shareAlice, shareBob, 0)
	e.CheckSpend(&authz.Subject{Email: shareAlice}) // alice signed in since the start

	e.Spend(shareBob, 0, 1) // over the default, which may not be bob's limit
	f.srv.RecordQuotaSpend(shareBob, 0, 2)
	if f.usd(shareAlice) != 0 || f.usd(shareBob) != 3 {
		t.Errorf("an unknown limit moved the spend: alice $%v, bob $%v", f.usd(shareAlice), f.usd(shareBob))
	}
}

// TestTheModelRelayChargesThroughBudgetShares: the relay's per-call charge
// goes through the same choice — alice pays once bob's budget is gone — and
// its admission says yes while her share has room.
func TestTheModelRelayChargesThroughBudgetShares(t *testing.T) {
	f := newShareSpendFixture(t, map[string]float64{shareAlice: 10, shareBob: 1})
	f.share(t, shareAlice, shareBob, 0)
	f.enforcer.Spend(shareBob, 0, 1)
	if err := f.srv.checkSpendShared(nil, shareBob); err != nil {
		t.Fatalf("the relay's check refuses bob with alice's share open: %v", err)
	}
	run := sharedBudgetRun{key: "relay:sess-1", project: f.project}
	f.srv.chargeSpend(shareBob, 1000, 0.75, run)
	f.srv.chargeSpend(shareBob, 1000, 0.25, run)
	if f.usd(shareAlice) != 1 || f.usd(shareBob) != 1 {
		t.Errorf("relayed calls went to alice $%v / bob $%v, want alice", f.usd(shareAlice), f.usd(shareBob))
	}
	if n := f.auditCount(t, auditaction.ActionQuotaBudgetShareUsed); n != 1 {
		t.Errorf("%d quota.budget_share_used rows for one relay session, want 1", n)
	}
}

// ── the routes ──────────────────────────────────────────────────────────────

// newShareRouteFixture is the members hub with daily budgets: alice holds a
// global maintainer binding, bob is an operator through the engineers group,
// carol holds no global role.
func newShareRouteFixture(t *testing.T) *memberFixture {
	t.Helper()
	f := newMemberFixture(t, true, authz.Binding{Claim: authz.ClaimGroup, Value: "engineers", Role: authz.RoleOperator})
	installQuotas(t, f.srv, quota.Config{Bindings: []quota.Binding{
		{Claim: authz.ClaimEmail, Value: aliceEmail, Limits: quota.Limits{quota.ResDailyCostUSD: 20}},
		{Claim: authz.ClaimEmail, Value: bobEmail, Limits: quota.Limits{quota.ResDailyCostUSD: 1}},
	}})
	return f
}

func shareList(body map[string]any, key string) []map[string]any {
	var out []map[string]any
	if list, ok := body[key].([]any); ok {
		for _, x := range list {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// TestBudgetShareRoutes walks the Budget tab's routes end to end.
func TestBudgetShareRoutes(t *testing.T) {
	f := newShareRouteFixture(t)

	code, body := f.call(t, f.alice, http.MethodGet, "/api/budget/shares", nil)
	if code != http.StatusOK || body["enabled"] != true || body["identity"] != aliceEmail {
		t.Fatalf("alice's view: %d %v", code, body)
	}
	if own, _ := body["own"].(map[string]any); own == nil || own["limits"].(map[string]any)["daily_cost_usd"] != 20.0 {
		t.Errorf("alice's own budget: %v", body["own"])
	}

	// Refusals.
	for _, c := range []struct {
		path string
		body any
		want int
	}{
		{"/api/budget/shares/" + aliceEmail, map[string]any{}, http.StatusBadRequest},
		{"/api/budget/shares/sub:sub-alice", map[string]any{}, http.StatusBadRequest},
		{"/api/budget/shares/team:engineers", map[string]any{}, http.StatusBadRequest},
		{"/api/budget/shares/not-an-address", map[string]any{}, http.StatusBadRequest},
		{"/api/budget/shares/" + bobEmail, map[string]any{"daily_usd_cap": -1}, http.StatusBadRequest},
		{"/api/budget/shares/" + bobEmail, map[string]any{"daily_token_cap": 1e13}, http.StatusBadRequest},
	} {
		if code, body := f.call(t, f.alice, http.MethodPut, c.path, c.body); code != c.want {
			t.Errorf("PUT %s %v: %d %v, want %d", c.path, c.body, code, body, c.want)
		}
	}
	// carol holds no role that starts a run, so she has no budget to share.
	if code, _ := f.call(t, f.carol, http.MethodPut, "/api/budget/shares/"+bobEmail, map[string]any{}); code != http.StatusForbidden {
		t.Errorf("carol, with no run.start, shared her budget: %d", code)
	}

	// Share, then change the caps.
	code, body = f.call(t, f.alice, http.MethodPut, "/api/budget/shares/"+bobEmail, map[string]any{"daily_usd_cap": 3})
	if code != http.StatusOK || body["created"] != true {
		t.Fatalf("alice shares with bob: %d %v", code, body)
	}
	code, body = f.call(t, f.alice, http.MethodPut, "/api/budget/shares/"+strings.ToUpper(bobEmail),
		map[string]any{"daily_usd_cap": 4, "daily_token_cap": 50000})
	if code != http.StatusOK || body["created"] != false {
		t.Fatalf("alice changes the caps: %d %v", code, body)
	}

	code, body = f.call(t, f.alice, http.MethodGet, "/api/budget/shares", nil)
	mine := shareList(body, "my_shares")
	if code != http.StatusOK || len(mine) != 1 || mine[0]["sharee"] != bobEmail || mine[0]["daily_usd_cap"] != 4.0 {
		t.Fatalf("alice's shares: %d %v", code, body["my_shares"])
	}
	code, body = f.call(t, f.bob, http.MethodGet, "/api/budget/shares", nil)
	got := shareList(body, "shared_with_me")
	if code != http.StatusOK || len(got) != 1 || got[0]["owner"] != aliceEmail || got[0]["available"] != true {
		t.Fatalf("bob's shares: %d %v", code, body["shared_with_me"])
	}
	if room, _ := got[0]["room"].(map[string]any); room == nil || room["usd"] != 4.0 || room["tokens"] != 50000.0 {
		t.Errorf("room bob has on alice's share: %v", got[0]["room"])
	}
	if len(shareList(body, "my_shares")) != 0 {
		t.Errorf("bob sees shares of his own: %v", body["my_shares"])
	}
	// carol sees neither side of it.
	_, body = f.call(t, f.carol, http.MethodGet, "/api/budget/shares", nil)
	if len(shareList(body, "my_shares")) != 0 || len(shareList(body, "shared_with_me")) != 0 {
		t.Errorf("carol sees %v / %v", body["my_shares"], body["shared_with_me"])
	}
	// Nobody but alice can stop it: bob's "stop" names his own shares.
	if code, _ := f.call(t, f.bob, http.MethodDelete, "/api/budget/shares/"+bobEmail, nil); code != http.StatusNotFound {
		t.Errorf("bob stopping a share of his own he never made: %d", code)
	}
	if code, _ := f.call(t, f.carol, http.MethodDelete, "/api/budget/shared-with-me/"+aliceEmail, nil); code != http.StatusNotFound {
		t.Errorf("carol giving back a share that does not name her: %d", code)
	}

	// Bob gives it back; alice shares again and stops it.
	if code, body := f.call(t, f.bob, http.MethodDelete, "/api/budget/shared-with-me/"+aliceEmail, nil); code != http.StatusOK || body["cause"] != "given_back" {
		t.Fatalf("bob gives it back: %d %v", code, body)
	}
	_, body = f.call(t, f.alice, http.MethodGet, "/api/budget/shares", nil)
	if len(shareList(body, "my_shares")) != 0 {
		t.Fatalf("the share survived bob giving it back: %v", body["my_shares"])
	}
	if code, _ := f.call(t, f.alice, http.MethodPut, "/api/budget/shares/"+bobEmail, map[string]any{}); code != http.StatusOK {
		t.Fatalf("alice shares again: %d", code)
	}
	if code, body := f.call(t, f.alice, http.MethodDelete, "/api/budget/shares/"+bobEmail, nil); code != http.StatusOK || body["cause"] != "stopped" {
		t.Fatalf("alice stops it: %d %v", code, body)
	}
	if code, _ := f.call(t, f.alice, http.MethodDelete, "/api/budget/shares/"+bobEmail, nil); code != http.StatusNotFound {
		t.Errorf("stopping it twice: %d", code)
	}

	// Every change is on the trail, with its cause.
	db, err := statedb.Open(state.DBPath(controlPlaneDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	shared, _, _ := db.ListAuditEvents(statedb.AuditFilter{EventType: string(auditaction.ActionQuotaBudgetShare)})
	unshared, _, _ := db.ListAuditEvents(statedb.AuditFilter{EventType: string(auditaction.ActionQuotaBudgetUnshare)})
	if len(shared) != 3 || len(unshared) != 2 {
		t.Fatalf("audit rows: %d shares, %d unshares, want 3 and 2", len(shared), len(unshared))
	}
	causes := []string{}
	for _, ev := range unshared {
		var p map[string]any
		_ = json.Unmarshal([]byte(ev.Payload), &p)
		causes = append(causes, p["cause"].(string))
		if ev.EntityID != aliceEmail+"→"+bobEmail {
			t.Errorf("an unshare row names %q", ev.EntityID)
		}
	}
	if strings.Join(causes, ",") != "given_back,stopped" && strings.Join(causes, ",") != "stopped,given_back" {
		t.Errorf("unshare causes: %v", causes)
	}
}

// TestBudgetShareRoutesWhenSharingIsOff: with sharing off nobody makes or
// changes a share, the view says why, and a share can still be ended.
func TestBudgetShareRoutesWhenSharingIsOff(t *testing.T) {
	f := newShareRouteFixture(t)
	if code, _ := f.call(t, f.alice, http.MethodPut, "/api/budget/shares/"+bobEmail, map[string]any{}); code != http.StatusOK {
		t.Fatalf("alice shares with bob: %d", code)
	}
	f.srv.SetBudgetSharing(false)
	code, body := f.call(t, f.bob, http.MethodGet, "/api/budget/shares", nil)
	if code != http.StatusOK || body["enabled"] != false || !strings.Contains(body["reason"].(string), "budget_sharing") {
		t.Fatalf("bob's view with sharing off: %d %v", code, body)
	}
	if code, _ := f.call(t, f.alice, http.MethodPut, "/api/budget/shares/"+bobEmail, map[string]any{"daily_usd_cap": 9}); code != http.StatusConflict {
		t.Errorf("a share changed with sharing off: %d", code)
	}
	if code, _ := f.call(t, f.bob, http.MethodDelete, "/api/budget/shared-with-me/"+aliceEmail, nil); code != http.StatusOK {
		t.Errorf("bob could not give back a share with sharing off: %d", code)
	}
}

// TestBudgetSharesAdmitARunOverHTTP: bob, his own budget spent, is admitted
// to start a run once alice shares hers, and refused once she stops — the
// admission gate every run start passes.
func TestBudgetSharesAdmitARunOverHTTP(t *testing.T) {
	f := newShareRouteFixture(t)
	e := f.srv.quotas()
	// Bob's claims, as his request carries them, and his own budget spent.
	bob := &authz.Subject{Email: bobEmail, Sub: "sub-bob", Groups: []string{"engineers"}}
	e.Spend(bobEmail, 0, 1)
	if err := f.srv.checkSubjectSpend(bob, false); err == nil {
		t.Fatal("bob is admitted with his budget spent and nothing shared")
	}
	// Shared under his subject rather than his email: still him.
	if code, body := f.call(t, f.alice, http.MethodPut, "/api/budget/shares/sub:sub-bob", map[string]any{"daily_usd_cap": 2}); code != http.StatusOK {
		t.Fatalf("alice shares with bob's subject: %d %v", code, body)
	}
	if err := f.srv.checkSubjectSpend(bob, false); err != nil {
		t.Fatalf("bob is refused with alice's share open: %v", err)
	}
	if code, _ := f.call(t, f.alice, http.MethodDelete, "/api/budget/shares/sub:sub-bob", nil); code != http.StatusOK {
		t.Fatal("alice could not stop the share")
	}
	if err := f.srv.checkSubjectSpend(bob, false); err == nil {
		t.Error("bob is still admitted after alice stopped sharing")
	}
}

// TestBudgetDrawLogSaysOncePerRunAndShare: the run says it started on a share
// once, again on a different share, and again after it was back on its own
// budget.
func TestBudgetDrawLogSaysOncePerRunAndShare(t *testing.T) {
	var l budgetDrawLog
	steps := []struct {
		share string
		news  bool
	}{
		{"", false}, {"a", true}, {"a", false}, {"b", true}, {"", false}, {"b", true},
	}
	for i, s := range steps {
		if got := l.set("run", s.share); got != s.news {
			t.Errorf("step %d (%q): news=%v, want %v", i, s.share, got, s.news)
		}
	}
	l.forget("run")
	if !l.set("run", "b") {
		t.Error("a forgotten run did not say it started on a share")
	}
	if !l.set("", "b") || l.set("", "") {
		t.Error("a charge with no run is news exactly when it is on a share")
	}
	if !l.pruneDue("2026-12-04") || l.pruneDue("2026-12-04") || !l.pruneDue("2026-12-05") {
		t.Error("the daily prune is not due exactly once a day")
	}
	for i := 0; i < budgetDrawLogMax+10; i++ {
		l.set("run-"+time.Duration(i).String(), "x")
	}
	if len(l.last) > budgetDrawLogMax {
		t.Errorf("the log holds %d runs, more than its bound", len(l.last))
	}
}

// ── what the review found ───────────────────────────────────────────────────

// TestAnInflatedReportTakesNoMoreThanTheShareAllows: a run's cost rows are
// its own report. Once bob's budget is spent, a row claiming $1,000,000 takes
// from alice only the $5 she let him have; the rest stays bob's. A row of
// infinity is booked as nothing.
func TestAnInflatedReportTakesNoMoreThanTheShareAllows(t *testing.T) {
	f := newShareSpendFixture(t, map[string]float64{shareAlice: 10, shareBob: 1})
	f.share(t, shareAlice, shareBob, 5)
	f.srv.openSpendCursor(f.project, shareBob)
	f.finishTask(t, shareBob, 10, 1)
	_, _ = f.srv.drainSpend(f.project)

	f.finishTask(t, shareBob, 10, 1e6)
	_, denial := f.srv.drainSpend(f.project)
	if denial == nil {
		t.Fatal("bob's budget and his share are spent, and the drain admits")
	}
	if f.usd(shareAlice) != 5 {
		t.Fatalf("alice was charged $%v, want the $5 cap", f.usd(shareAlice))
	}
	if f.usd(shareBob) != 1+1e6-5 {
		t.Errorf("bob was charged $%v, want his own $1 and what the share could not take", f.usd(shareBob))
	}
	if u := f.shareUse(t, shareAlice, shareBob); u.USD != 5 {
		t.Errorf("the share counted $%v, want $5", u.USD)
	}
	if err := f.srv.checkSpendShared(nil, shareAlice); err != nil {
		t.Errorf("alice's own runs are refused after bob's report: %v", err)
	}
	if boundedSpend(math.Inf(1)) != spendCeiling || boundedSpend(math.NaN()) != 0 || boundedSpend(math.Inf(-1)) != 0 ||
		boundedSpend(-1) != 0 || boundedSpend(2) != 2 || boundedSpend(1.7e308) != spendCeiling {
		t.Error("boundedSpend books an amount outside [0, spendCeiling]")
	}
	// Two huge rows add up to the ceiling, not to an infinity that would zero
	// the honest row beside them.
	f.finishTask(t, shareBob, 1, 1.7e308)
	f.finishTask(t, shareBob, 1, 1.7e308)
	f.finishTask(t, shareBob, 1, 0.5)
	before := f.usd(shareBob)
	_, _ = f.srv.drainSpend(f.project)
	if got := f.usd(shareBob) - before; got != spendCeiling {
		t.Errorf("three rows, two of them 1.7e308, booked $%v, want the ceiling", got)
	}
}

// TestASpendSpillsFromOneShareToTheNext: a batch bigger than the oldest
// share's room goes on to the next share.
func TestASpendSpillsFromOneShareToTheNext(t *testing.T) {
	const carol = "carol@example.com"
	f := newShareSpendFixture(t, map[string]float64{shareAlice: 10, shareBob: 1, carol: 10})
	f.share(t, shareAlice, shareBob, 2)
	time.Sleep(2 * time.Millisecond) // carol's share is the newer one
	f.share(t, carol, shareBob, 0)
	f.enforcer.Spend(shareBob, 0, 1)
	f.srv.RecordQuotaSpend(shareBob, 500, 5)
	if f.usd(shareAlice) != 2 || f.usd(carol) != 3 || f.usd(shareBob) != 1 {
		t.Errorf("$5 went to alice $%v, carol $%v, bob $%v; want 2, 3 and none", f.usd(shareAlice), f.usd(carol), f.usd(shareBob))
	}
	if u := f.shareUse(t, carol, shareBob); u.USD != 3 || u.Tokens != 300 {
		t.Errorf("carol's share counted %+v, want $3 and 300 tokens", u)
	}
}

// TestAZeroLimitIsNotLiftedByAShare: an administrator's 0 means the person
// may spend nothing, from any budget.
func TestAZeroLimitIsNotLiftedByAShare(t *testing.T) {
	f := newShareSpendFixture(t, map[string]float64{shareAlice: 10, shareBob: 0})
	f.share(t, shareAlice, shareBob, 0)
	if err := f.srv.checkSubjectSpend(subjectFor(shareBob), false); err == nil {
		t.Fatal("a share admitted a person whose limit is 0")
	}
	if err := f.srv.checkSpendShared(nil, shareBob); err == nil {
		t.Fatal("the drain's check admits a person whose limit is 0")
	}
	f.srv.RecordQuotaSpend(shareBob, 10, 0.5)
	if f.usd(shareAlice) != 0 {
		t.Errorf("alice paid $%v for a person whose limit is 0", f.usd(shareAlice))
	}
	if why := f.srv.sharesExplanation(shareBob); !strings.Contains(why, "own limit is 0") {
		t.Errorf("the stop message does not say why the share cannot pay: %q", why)
	}
}

// TestADenyOnAnySpellingOfTheOwnerStopsTheShare: a deny binding on alice's
// subject stops the share keyed by her email, and so does a runtime deny on
// a group her sign-in carried.
func TestADenyOnAnySpellingOfTheOwnerStopsTheShare(t *testing.T) {
	f := newShareSpendFixture(t, map[string]float64{shareAlice: 10, shareBob: 1})
	f.shareAs(t, shareAlice, "sub-alice", shareBob, 0)
	f.enforcer.Spend(shareBob, 0, 1)
	// An API token's request leaves the enforcer remembering alice with no
	// groups; the hub reads them from her sign-in instead.
	f.enforcer.CheckSpend(quota.SubjectForIdentity(shareAlice))
	f.signIn(t, shareAlice, "sub-alice", "contractors")
	if err := f.srv.checkSubjectSpend(subjectFor(shareBob), false); err != nil {
		t.Fatalf("before any deny, bob is refused: %v", err)
	}

	resolver, err := authz.New(authz.Config{Runtime: fixedRuntime{
		{Claim: authz.ClaimGroup, Value: "contractors", Role: authz.RoleNone, Deny: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Authz = resolver
	if err := f.srv.checkSubjectSpend(subjectFor(shareBob), false); err == nil {
		t.Error("a runtime deny on a group alice's sign-in carries left her share paying")
	}
	f.srv.Authz = nil

	// Signed out, a deny on her subject still stops the share keyed by her
	// email: the share recorded the subject.
	if _, err := f.controlDB(t).DeleteSessionsBySubject("sub-alice", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.controlDB(t).PutRoleBinding(statedb.RoleBindingRow{Effect: statedb.RoleEffectDeny,
		Claim: "sub", Value: "sub-alice", Reason: "suspended"}); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.checkSubjectSpend(subjectFor(shareBob), false); err == nil {
		t.Error("a deny on alice's subject left her email's share paying")
	}
}

// TestGivingBackEndsEveryShareFromThatOwner: alice shared with both of bob's
// spellings; giving it back ends both.
func TestGivingBackEndsEveryShareFromThatOwner(t *testing.T) {
	f := newShareRouteFixture(t)
	for _, who := range []string{bobEmail, "sub:sub-bob"} {
		if code, body := f.call(t, f.alice, http.MethodPut, "/api/budget/shares/"+who, map[string]any{}); code != http.StatusOK {
			t.Fatalf("alice shares with %s: %d %v", who, code, body)
		}
	}
	code, body := f.call(t, f.bob, http.MethodDelete, "/api/budget/shared-with-me/"+aliceEmail, nil)
	if code != http.StatusOK {
		t.Fatalf("bob gives it back: %d %v", code, body)
	}
	if got, _ := body["sharees"].([]any); len(got) != 2 {
		t.Errorf("gave back %v, want both of bob's spellings", body["sharees"])
	}
	_, body = f.call(t, f.alice, http.MethodGet, "/api/budget/shares", nil)
	if left := shareList(body, "my_shares"); len(left) != 0 {
		t.Errorf("shares left after bob gave them back: %v", left)
	}
}

// TestAnAPITokenCannotShareABudget: making a share is a person's decision,
// signed in; a token may still end one.
func TestAnAPITokenCannotShareABudget(t *testing.T) {
	f := newShareRouteFixture(t)
	mgr, err := f.srv.tokenManager()
	if err != nil {
		t.Fatal(err)
	}
	m, err := mgr.Mint(apitoken.MintOptions{Name: "ci", Roles: []string{"maintainer"}, CreatedBy: aliceEmail,
		MintedUnder: apitoken.MintedUnderPolicy})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string) int {
		req, _ := http.NewRequest(method, f.ts.URL+path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+m.Plaintext)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := do(http.MethodPut, "/api/budget/shares/"+bobEmail); code != http.StatusForbidden {
		t.Fatalf("an API token shared its minter's budget: %d", code)
	}
	if code, _ := f.call(t, f.alice, http.MethodPut, "/api/budget/shares/"+bobEmail, map[string]any{}); code != http.StatusOK {
		t.Fatal("alice could not share signed in")
	}
	if code := do(http.MethodDelete, "/api/budget/shares/"+bobEmail); code != http.StatusOK {
		t.Errorf("an API token could not stop its minter's share: %d", code)
	}
}

// TestBudgetSharesStayInsideTheCustomer: a share is made, and pays, only
// between two people of one customer, or two of none.
func TestBudgetSharesStayInsideTheCustomer(t *testing.T) {
	f := newCustomerFixture(t, true)
	installQuotas(t, f.srv, quota.Config{Defaults: quota.Limits{quota.ResDailyCostUSD: 1}})
	put := func(who, with string) int {
		code, _ := f.call(t, who, http.MethodPut, "/api/budget/shares/"+with, map[string]any{})
		return code
	}
	for _, c := range [][2]string{
		{acmeAdminEmail, boltEmail},  // two customers
		{acmeAdminEmail, staffEmail}, // a customer's person and somebody in none
		{staffEmail, boltEmail},      // and the other way round
	} {
		if code := put(c[0], c[1]); code != http.StatusConflict {
			t.Errorf("%s shared with %s across the boundary: %d", c[0], c[1], code)
		}
	}
	if code := put(staffEmail, rootEmail); code != http.StatusOK {
		t.Errorf("two people of no customer could not share: %d", code)
	}

	// A share written past the API still pays nothing across the boundary.
	db, err := f.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, _, err := db.PutBudgetShare(statedb.BudgetShareRow{Owner: acmeAdminEmail, Sharee: boltEmail}, 0, nil); err != nil {
		t.Fatal(err)
	}
	e := f.srv.quotas()
	e.ViewFor(&authz.Subject{Email: acmeAdminEmail, Sub: "sub-ada"})
	bolt := &authz.Subject{Email: boltEmail, Sub: "sub-bo"}
	e.Spend(boltEmail, 0, 1)
	if err := f.srv.checkSubjectSpend(bolt, false); err == nil {
		t.Error("acme's person paid for bolt's")
	}
}

// TestBudgetShareNoticeReachesOnlyItsPeople: the notice a share change sends
// goes to the dashboards of its two people, by either spelling, and to
// nobody else's.
func TestBudgetShareNoticeReachesOnlyItsPeople(t *testing.T) {
	srv := &Server{hubClients: map[string]map[*hubClient]struct{}{}}
	client := func(email, sub string) *hubClient {
		hc := &hubClient{ch: make(chan wsMessage, 4), resync: make(chan struct{}, 1),
			user: &oidcauth.Identity{Email: email, Sub: sub}}
		room := srv.hubClients["/srv/p"]
		if room == nil {
			room = map[*hubClient]struct{}{}
			srv.hubClients["/srv/p"] = room
		}
		room[hc] = struct{}{}
		return hc
	}
	alice, bob, carol := client(shareAlice, "sub-alice"), client("", "sub-bob"), client("carol@example.com", "sub-carol")
	srv.deliverToPeople([]string{shareAlice, "sub:sub-bob"}, budgetSharesNotice)
	if len(alice.ch) != 1 || len(bob.ch) != 1 {
		t.Errorf("the share's people got %d and %d notices, want one each", len(alice.ch), len(bob.ch))
	}
	if len(carol.ch) != 0 {
		t.Error("somebody else heard of the share")
	}
}

// TestAnIdPGroupCustomerIsReadFromTheSignIn: a person in a customer that
// takes its members from an identity-provider group stays in it for budget
// sharing after an API token's request makes the quota enforcer forget their
// groups. Their customer is read from their sign-in.
func TestAnIdPGroupCustomerIsReadFromTheSignIn(t *testing.T) {
	const ivy = "ivy@corp.example"
	f := newCustomerFixture(t, true, authz.Binding{Claim: authz.ClaimEmail, Value: ivy, Role: authz.RoleMaintainer})
	installQuotas(t, f.srv, quota.Config{Defaults: quota.Limits{quota.ResDailyCostUSD: 1}})
	if _, err := f.srv.customerStore().Create(customer.Customer{Slug: "corp", Name: "Corp", IdPGroup: "corp-staff"}, nil); err != nil {
		t.Fatal(err)
	}
	f.idp.email, f.idp.sub, f.idp.name, f.idp.groups = ivy, "sub-ivy", "ivy", []string{"corp-staff"}
	c := jarClient(t)
	login(t, c, f.ts)
	f.clients[ivy] = c
	e := f.srv.quotas()
	// What a CI token of ivy's leaves the enforcer remembering: no groups.
	e.CheckSpend(quota.SubjectForIdentity(ivy))

	if code, body := f.call(t, ivy, http.MethodPut, "/api/budget/shares/"+staffEmail, map[string]any{}); code != http.StatusConflict {
		t.Fatalf("ivy, in corp by her sign-in's group, shared with somebody in no customer: %d %v", code, body)
	}

	db, err := f.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, _, err := db.PutBudgetShare(statedb.BudgetShareRow{Owner: ivy, OwnerSub: "sub-ivy", Sharee: staffEmail}, 0, nil); err != nil {
		t.Fatal(err)
	}
	staff := &authz.Subject{Email: staffEmail, Sub: "sub-sam"}
	e.Spend(staffEmail, 0, 1)
	if err := f.srv.checkSubjectSpend(staff, false); err == nil {
		t.Error("ivy's budget paid for somebody outside her customer")
	}
	code, body := f.call(t, staffEmail, http.MethodGet, "/api/budget/shares", nil)
	if code != http.StatusOK || len(shareList(body, "shared_with_me")) != 0 {
		t.Errorf("the share across the boundary is shown to its sharee: %d %v", code, body["shared_with_me"])
	}
}
