package quota

// Sharing a daily budget with named people (Task 20535).
//
// A person's daily budget — ResDailyTokens and ResDailyCostUSD — bounds what
// the runs they start may spend in a UTC day. A share is one person (the
// owner) letting another (the sharee) draw on the owner's budget once the
// sharee's own is spent: from then on the hub charges what the sharee's runs
// spend to the owner's counters, and counts it against the share's own caps.
//
// A share never raises anybody's limit. The owner's budget still bounds every
// draw on it — the owner's own runs and every share of it together — and a
// share's caps only narrow what one sharee may take of it in a day. Nor does
// it move a credential: a run that spends a shared budget authenticates with
// whatever its own person's runs always do.
//
// The rules live here, free of the database and of HTTP, so that the hub's
// admission, its spend drain and its model relay cannot come to disagree
// about which budget pays.

import (
	"errors"
	"fmt"
	"math"
)

// Bounds on a share's caps. Far above any real day's spend; they exist so a
// typed cap is a number the counters can hold, not to ration anything.
const (
	MaxShareDailyUSD    = 1_000_000.0
	MaxShareDailyTokens = 1e12
)

// MaxSharesPerOwner is the most people one person may share their budget
// with. Generous for a team; it bounds what one account can write into the
// control plane, and the list a sharee's spend walks.
const MaxSharesPerOwner = 100

// BudgetShare is one share: Owner lets Sharee's runs draw on Owner's daily
// budget. A cap of 0 is no cap of the share's own.
type BudgetShare struct {
	Owner         string
	Sharee        string
	DailyUSDCap   float64
	DailyTokenCap float64
}

// ShareUse is what the sharee drew on a share in the current UTC day.
type ShareUse struct {
	Tokens float64
	USD    float64
}

// CapReached returns the resource whose cap the use has reached, or "" when
// the share has room under its own caps.
func (s BudgetShare) CapReached(u ShareUse) Resource {
	switch {
	case s.DailyUSDCap > 0 && u.USD >= s.DailyUSDCap:
		return ResDailyCostUSD
	case s.DailyTokenCap > 0 && u.Tokens >= s.DailyTokenCap:
		return ResDailyTokens
	}
	return ""
}

// ShareCandidate is one share a person's run might draw on, with what the hub
// knows of it now.
type ShareCandidate struct {
	Share BudgetShare
	// Used is what the sharee drew on it today.
	Used ShareUse
	// Blocked is why the owner's side cannot pay now, nil when it can: the
	// owner's own daily budget is spent (a *Denial), the owner is no longer
	// allowed on the hub, or the two people are on different sides of a
	// customer boundary.
	Blocked error
}

// Available reports whether the candidate can pay: its owner can, and the
// share has room under its own caps.
func (c ShareCandidate) Available() bool {
	return c.Blocked == nil && c.Share.CapReached(c.Used) == ""
}

// Why says why the candidate cannot pay, "" when it can.
func (c ShareCandidate) Why() string {
	if c.Blocked != nil {
		return c.Blocked.Error()
	}
	switch c.Share.CapReached(c.Used) {
	case ResDailyCostUSD:
		return fmt.Sprintf("the $%.2f a day %s lets %s spend of their budget is used up", c.Share.DailyUSDCap,
			c.Share.Owner, c.Share.Sharee)
	case ResDailyTokens:
		return fmt.Sprintf("the %.0f tokens a day %s lets %s spend of their budget are used up", c.Share.DailyTokenCap,
			c.Share.Owner, c.Share.Sharee)
	}
	return ""
}

// PickShare returns the first candidate that can pay. The caller orders them:
// the hub offers the oldest share first, so a person's spend moves from one
// colleague's budget to the next in the order they were shared, not at
// random.
func PickShare(cands []ShareCandidate) (ShareCandidate, bool) {
	for _, c := range cands {
		if c.Available() {
			return c, true
		}
	}
	return ShareCandidate{}, false
}

// ValidateShareCaps refuses caps no budget can be held to: not finite,
// negative, or beyond the bounds above.
func ValidateShareCaps(usd, tokens float64) error {
	for _, c := range []struct {
		name  string
		v     float64
		limit float64
	}{
		{"daily_usd_cap", usd, MaxShareDailyUSD},
		{"daily_token_cap", tokens, MaxShareDailyTokens},
	} {
		switch {
		case math.IsNaN(c.v) || math.IsInf(c.v, 0):
			return fmt.Errorf("%s must be a finite number", c.name)
		case c.v < 0:
			return fmt.Errorf("%s must be zero (no cap) or more", c.name)
		case c.v > c.limit:
			return fmt.Errorf("%s may be at most %.0f", c.name, c.limit)
		}
	}
	return nil
}

// ShareRoom is what a sharee may still draw on a share today, per resource:
// the less of what the share's cap leaves and what the owner's own budget
// leaves. A nil amount means neither bounds it.
type ShareRoom struct {
	USD    *float64 `json:"usd"`
	Tokens *float64 `json:"tokens"`
}

// RoomOn works out a share's room from its use today and the owner's view
// (their limits and today's usage).
func RoomOn(s BudgetShare, u ShareUse, owner View) ShareRoom {
	least := func(capped float64, used float64, res Resource) *float64 {
		var out *float64
		if capped > 0 {
			v := math.Max(0, capped-used)
			out = &v
		}
		if limit, ok := owner.Limits.Get(res); ok {
			v := math.Max(0, limit-owner.Usage[res])
			if out == nil || v < *out {
				out = &v
			}
		}
		return out
	}
	return ShareRoom{
		USD:    least(s.DailyUSDCap, u.USD, ResDailyCostUSD),
		Tokens: least(s.DailyTokenCap, u.Tokens, ResDailyTokens),
	}
}

// ShareCharge is the part of one charge a share pays.
type ShareCharge struct {
	Candidate ShareCandidate
	Tokens    float64
	USD       float64
}

// AllocateCharge splits a charge of tokens and usd across the candidates that
// can pay, in their order. Each pays at most its room, as RoomOn works it out
// from the share's caps and its owner's view in owners — less what this same
// charge already took from that owner through an earlier candidate, so two
// shares of one owner never pay more than the owner's budget has left. A
// candidate takes the same fraction of the tokens as of the dollars, so the
// two stay in proportion, and passes the rest to the next. What none of them
// can take is returned, for the person whose run spent it.
//
// The amounts come from a run's own report of its spend. Bounding each share
// by its room is what keeps an inflated report charged to its own person: the
// most it can take from a colleague is what the colleague let it have.
func AllocateCharge(tokens, usd float64, cands []ShareCandidate, owners map[string]View) ([]ShareCharge, float64, float64) {
	const tiny = 1e-9
	taken := map[string]ShareUse{}
	var out []ShareCharge
	for _, c := range cands {
		if tokens <= tiny && usd <= tiny {
			break
		}
		if !c.Available() {
			continue
		}
		owner := owners[c.Share.Owner]
		if t, ok := taken[c.Share.Owner]; ok {
			usage := make(Usage, len(owner.Usage)+2)
			for k, v := range owner.Usage {
				usage[k] = v
			}
			usage[ResDailyTokens] += t.Tokens
			usage[ResDailyCostUSD] += t.USD
			owner.Usage = usage
		}
		room := RoomOn(c.Share, c.Used, owner)
		f := 1.0
		for _, part := range []struct {
			want float64
			room *float64
		}{{tokens, room.Tokens}, {usd, room.USD}} {
			if part.want > tiny && part.room != nil {
				f = math.Min(f, math.Max(0, *part.room)/part.want)
			}
		}
		if f <= 0 {
			continue
		}
		ch := ShareCharge{Candidate: c, Tokens: tokens * f, USD: usd * f}
		if f >= 1 {
			ch.Tokens, ch.USD = tokens, usd
		}
		tokens, usd = tokens-ch.Tokens, usd-ch.USD
		t := taken[c.Share.Owner]
		t.Tokens += ch.Tokens
		t.USD += ch.USD
		taken[c.Share.Owner] = t
		out = append(out, ch)
	}
	if tokens <= tiny {
		tokens = 0
	}
	if usd <= tiny {
		usd = 0
	}
	return out, tokens, usd
}

// ZeroDaily reports whether v sets a daily limit of 0: an administrator's
// "none allowed", which no budget shared with the identity lifts.
func (v View) ZeroDaily() bool {
	for _, res := range []Resource{ResDailyTokens, ResDailyCostUSD} {
		if limit, ok := v.Limits.Get(res); ok && limit <= 0 {
			return true
		}
	}
	return false
}

// SpentDaily returns the first daily resource whose usage has reached its
// limit in v, or "" while both have room: whether the identity's own daily
// budget can still pay, read without counting a refusal.
func (v View) SpentDaily() Resource {
	for _, res := range []Resource{ResDailyTokens, ResDailyCostUSD} {
		if limit, ok := v.Limits.Get(res); ok && v.Usage[res] >= limit {
			return res
		}
	}
	return ""
}

// ErrSharingOff refuses a share on a hub whose administrators turned budget
// sharing off.
var ErrSharingOff = errors.New("budget sharing is turned off on this hub (ui.quotas.budget_sharing)")
