package quota

// Budget sharing's rules (Task 20535): a share has room until its own caps or
// its owner's budget are used up, the first candidate with room pays, caps are
// bounded numbers, and what is left for the sharee is the smaller of the two.

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/authz"
)

func TestBudgetShareCapReached(t *testing.T) {
	s := BudgetShare{Owner: "a@x", Sharee: "b@x", DailyUSDCap: 5, DailyTokenCap: 1000}
	for _, c := range []struct {
		use  ShareUse
		want Resource
	}{
		{ShareUse{}, ""},
		{ShareUse{USD: 4.99, Tokens: 999}, ""},
		{ShareUse{USD: 5}, ResDailyCostUSD},
		{ShareUse{Tokens: 1000}, ResDailyTokens},
		{ShareUse{USD: 6, Tokens: 2000}, ResDailyCostUSD},
	} {
		if got := s.CapReached(c.use); got != c.want {
			t.Errorf("CapReached(%+v) = %q, want %q", c.use, got, c.want)
		}
	}
	// No caps of its own: only its owner's budget bounds it.
	if got := (BudgetShare{Owner: "a@x", Sharee: "b@x"}).CapReached(ShareUse{USD: 1e9, Tokens: 1e12}); got != "" {
		t.Errorf("an uncapped share reached %q", got)
	}
}

func TestPickShareTakesTheFirstThatCanPay(t *testing.T) {
	spent := errors.New("a@x's own daily budget is used up for today")
	cands := []ShareCandidate{
		{Share: BudgetShare{Owner: "a@x", Sharee: "b@x"}, Blocked: spent},
		{Share: BudgetShare{Owner: "c@x", Sharee: "b@x", DailyUSDCap: 2}, Used: ShareUse{USD: 2}},
		{Share: BudgetShare{Owner: "d@x", Sharee: "b@x", DailyUSDCap: 2}, Used: ShareUse{USD: 1}},
		{Share: BudgetShare{Owner: "e@x", Sharee: "b@x"}},
	}
	got, ok := PickShare(cands)
	if !ok || got.Share.Owner != "d@x" {
		t.Fatalf("picked %+v (ok=%v), want d@x's: a's owner is spent and c's cap is used up", got, ok)
	}
	if why := cands[0].Why(); why != spent.Error() {
		t.Errorf("why a cannot pay: %q", why)
	}
	if why := cands[1].Why(); !strings.Contains(why, "$2.00 a day") {
		t.Errorf("why c cannot pay: %q", why)
	}
	if why := cands[2].Why(); why != "" {
		t.Errorf("d can pay, yet: %q", why)
	}
	if _, ok := PickShare(cands[:2]); ok {
		t.Error("picked a share from candidates none of which can pay")
	}
	if _, ok := PickShare(nil); ok {
		t.Error("picked a share from none")
	}
}

func TestValidateShareCaps(t *testing.T) {
	for _, c := range []struct {
		usd, tokens float64
		ok          bool
	}{
		{0, 0, true},
		{5, 200000, true},
		{MaxShareDailyUSD, MaxShareDailyTokens, true},
		{-1, 0, false},
		{0, -1, false},
		{math.NaN(), 0, false},
		{0, math.Inf(1), false},
		{MaxShareDailyUSD + 1, 0, false},
		{0, MaxShareDailyTokens * 2, false},
	} {
		if err := ValidateShareCaps(c.usd, c.tokens); (err == nil) != c.ok {
			t.Errorf("ValidateShareCaps(%v, %v) = %v, want ok=%v", c.usd, c.tokens, err, c.ok)
		}
	}
}

func TestRoomOnIsTheSmallerOfCapAndOwnerBudget(t *testing.T) {
	owner := View{
		Limits: Limits{ResDailyCostUSD: 20},
		Usage:  Usage{ResDailyCostUSD: 17, ResDailyTokens: 5000},
	}
	room := RoomOn(BudgetShare{DailyUSDCap: 10, DailyTokenCap: 3000}, ShareUse{USD: 1, Tokens: 1000}, owner)
	if room.USD == nil || *room.USD != 3 {
		t.Errorf("dollars left: %v, want 3 (the owner's 20 - 17 is less than the cap's 10 - 1)", room.USD)
	}
	if room.Tokens == nil || *room.Tokens != 2000 {
		t.Errorf("tokens left: %v, want 2000 (the owner has no token limit)", room.Tokens)
	}
	open := RoomOn(BudgetShare{}, ShareUse{}, View{})
	if open.USD != nil || open.Tokens != nil {
		t.Errorf("a share with no cap of an owner with no limit has room %+v, want none to state", open)
	}
	over := RoomOn(BudgetShare{DailyUSDCap: 1}, ShareUse{USD: 3}, View{})
	if over.USD == nil || *over.USD != 0 {
		t.Errorf("an overdrawn share's room: %v, want 0", over.USD)
	}
}

func TestViewSpentDaily(t *testing.T) {
	for _, c := range []struct {
		v    View
		want Resource
	}{
		{View{}, ""},
		{View{Limits: Limits{ResDailyCostUSD: 5}, Usage: Usage{ResDailyCostUSD: 4}}, ""},
		{View{Limits: Limits{ResDailyCostUSD: 5}, Usage: Usage{ResDailyCostUSD: 5}}, ResDailyCostUSD},
		{View{Limits: Limits{ResDailyTokens: 10}, Usage: Usage{ResDailyTokens: 11}}, ResDailyTokens},
		{View{Limits: Limits{ResDailyTokens: 0}}, ResDailyTokens},
		// A gauge at its limit is no daily budget.
		{View{Limits: Limits{ResConcurrentTasks: 1}, Usage: Usage{ResConcurrentTasks: 1}}, ""},
	} {
		if got := c.v.SpentDaily(); got != c.want {
			t.Errorf("SpentDaily(%+v) = %q, want %q", c.v, got, c.want)
		}
	}
}

// TestViewForIdentityAndTodayFollowTheEnforcer: the read a share's caller
// makes resolves the identity's limits as CheckSpendIdentity does, counts
// nothing as a refusal, and the day it keys on is the enforcer's own bucket.
func TestViewForIdentityAndTodayFollowTheEnforcer(t *testing.T) {
	now := time.Date(2026, 12, 4, 23, 59, 0, 0, time.UTC)
	e := NewEnforcer(mustResolver(t, Config{
		Defaults: Limits{ResDailyCostUSD: 5},
		Bindings: []Binding{{Claim: authz.ClaimEmail, Value: "alice@example.com", Limits: Limits{ResDailyCostUSD: 9}}},
	}), nil, WithClock(func() time.Time { return now }))
	if got := e.Today(); got != "2026-12-04" {
		t.Errorf("Today() = %q", got)
	}
	e.Spend("alice@example.com", 0, 9)
	v := e.ViewForIdentity("alice@example.com")
	if limit, _ := v.Limits.Get(ResDailyCostUSD); limit != 9 || v.SpentDaily() != ResDailyCostUSD {
		t.Errorf("alice's view: %+v", v)
	}
	if n := e.Denials()[ResDailyCostUSD]; n != 0 {
		t.Errorf("reading a view counted %d refusals", n)
	}
	if _, known := e.KnownSubject("alice@example.com"); known {
		t.Error("an identity the enforcer never saw a request of is known")
	}
	e.ViewFor(alice())
	subj, known := e.KnownSubject("alice@example.com")
	if !known || subj.Sub != "u-1" {
		t.Errorf("after a request: %+v known=%v", subj, known)
	}
	var nilEnforcer *Enforcer
	if nilEnforcer.Today() == "" || nilEnforcer.ViewForIdentity("x").Identity != "x" {
		t.Error("a nil enforcer has no day or view")
	}
}

// TestAllocateChargeTakesNoMoreThanEachShareLeaves: a charge is split across
// the shares that can pay, each taking at most its room, tokens and dollars
// in proportion, and what none can take is returned for the person.
func TestAllocateChargeTakesNoMoreThanEachShareLeaves(t *testing.T) {
	cands := []ShareCandidate{
		{Share: BudgetShare{Owner: "a@x", Sharee: "b@x"}, Blocked: errors.New("spent")},
		{Share: BudgetShare{Owner: "c@x", Sharee: "b@x", DailyUSDCap: 2}},
		{Share: BudgetShare{Owner: "d@x", Sharee: "b@x"}},
	}
	owners := map[string]View{
		"c@x": {Limits: Limits{ResDailyCostUSD: 50}},
		"d@x": {Limits: Limits{ResDailyCostUSD: 10}, Usage: Usage{ResDailyCostUSD: 7}},
	}

	charges, restTokens, restUSD := AllocateCharge(1000, 10, cands, owners)
	if len(charges) != 2 || charges[0].Candidate.Share.Owner != "c@x" || charges[1].Candidate.Share.Owner != "d@x" {
		t.Fatalf("charges %+v, want c then d (a cannot pay)", charges)
	}
	if charges[0].USD != 2 || charges[0].Tokens != 200 {
		t.Errorf("c paid $%v and %v tokens, want its $2 cap and the same fifth of the tokens", charges[0].USD, charges[0].Tokens)
	}
	if math.Abs(charges[1].USD-3) > 1e-9 || math.Abs(charges[1].Tokens-300) > 1e-6 {
		t.Errorf("d paid $%v and %v tokens, want the $3 its budget has left and 300", charges[1].USD, charges[1].Tokens)
	}
	if math.Abs(restUSD-5) > 1e-9 || math.Abs(restTokens-500) > 1e-6 {
		t.Errorf("left for the person: $%v and %v tokens, want $5 and 500", restUSD, restTokens)
	}

	// An owner with no limit and a share with no cap take all of it.
	charges, restTokens, restUSD = AllocateCharge(50, 1.5, cands[2:], map[string]View{})
	if len(charges) != 1 || charges[0].USD != 1.5 || charges[0].Tokens != 50 || restTokens != 0 || restUSD != 0 {
		t.Errorf("an unbounded share: %+v rest %v/%v", charges, restTokens, restUSD)
	}
	// Nothing to charge, nothing charged.
	if charges, _, _ := AllocateCharge(0, 0, cands, owners); len(charges) != 0 {
		t.Errorf("an empty charge was split: %+v", charges)
	}
	// Two shares of one owner, to two spellings of one person, share the
	// owner's room rather than each having it.
	twice := []ShareCandidate{
		{Share: BudgetShare{Owner: "a@x", Sharee: "b@x"}},
		{Share: BudgetShare{Owner: "a@x", Sharee: "sub:b"}},
	}
	charges, _, restUSD = AllocateCharge(0, 1e6, twice, map[string]View{
		"a@x": {Limits: Limits{ResDailyCostUSD: 10}, Usage: Usage{ResDailyCostUSD: 6}},
	})
	paid := 0.0
	for _, ch := range charges {
		paid += ch.USD
	}
	if paid != 4 || restUSD != 1e6-4 {
		t.Errorf("one owner's two shares paid $%v (rest %v), want the $4 their budget has left", paid, restUSD)
	}
}

func TestViewZeroDaily(t *testing.T) {
	for _, c := range []struct {
		v    View
		want bool
	}{
		{View{}, false},
		{View{Limits: Limits{ResDailyCostUSD: 5}}, false},
		{View{Limits: Limits{ResDailyCostUSD: 0}}, true},
		{View{Limits: Limits{ResDailyTokens: 0, ResDailyCostUSD: 5}}, true},
		// A gauge's 0 says nothing about spend.
		{View{Limits: Limits{ResProjects: 0}}, false},
	} {
		if got := c.v.ZeroDaily(); got != c.want {
			t.Errorf("ZeroDaily(%+v) = %v, want %v", c.v.Limits, got, c.want)
		}
	}
}
