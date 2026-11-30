package ui

// The Billing tab's figures pushed to the dashboards that may see them (Task
// 20530).
//
// Nothing the tab shows is polled. When something it shows changes — usage
// rolled up into the ledger, a budget, credit or billing status, a billing
// account linked or its standing read, the cloud's bill synced, a node a
// controller reported, a pool made or revoked, a markup, a customer — the
// customers it concerns are owed a push, here and, through the cluster bus,
// on every other member, each of which tells its own dashboards.
//
// What a dashboard is sent depends on who is behind it, asked afresh every
// round of the credential its stream was opened with: a hub administrator is
// sent the overview of every customer; an administrator of a customer, from a
// signed-in session, the summary of that customer and of no other; anybody
// else nothing. A stream that was sent figures and may no longer see them is
// told once that they are withdrawn, and the page puts them away.
//
// One drain delivers what is owed, a round at a time: every summary a round
// sends is read once for all its recipients, and what is owed while a round
// runs is the next round's, after a short gap that gathers a burst of changes
// into one push.

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blechschmidt/cloop/pkg/apitoken"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/hubcluster"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// invalidateBilling: something the Billing tab shows changed on a member, or
// by `cloop customer billing`; every member pushes its dashboards the
// customers the notice names, or every customer for none.
const invalidateBilling = "billing"

// billingNotice names the customers whose figures changed; none is every
// customer.
type billingNotice struct {
	Customers []string `json:"customers,omitempty"`
}

// billingPushGapDefault is the pause between two rounds: a burst of changes
// — a sync that posts a month of days, a budget pass over every customer —
// reaches a dashboard as one push.
const billingPushGapDefault = 2 * time.Second

// billingPushState is what this member owes its dashboards.
type billingPushState struct {
	mu       sync.Mutex
	owed     map[string]bool
	all      bool
	draining bool
	// rounds counts finished rounds, so a test can wait for one; gap is the
	// pause between rounds in nanoseconds, 0 for the default.
	rounds atomic.Uint64
	gap    atomic.Int64
	// stopped is set when the server shuts down: no round starts after it,
	// so none opens the control plane once Run has returned.
	stopped atomic.Bool
}

// billingWithdrawn is the billing message of a stream that was sent figures
// and may no longer see them.
var billingWithdrawn = json.RawMessage(`{"withdrawn":true}`)

// billingPush is what a billing message carries.
type billingPush struct {
	// Scope is "hub" for a hub administrator's overview, "customer" for a
	// customer administrator's own summaries.
	Scope string `json:"scope"`
	// Overview is the hub administrator's: every customer's month so far.
	Overview *BillingOverview `json:"overview,omitempty"`
	// Customers are a customer administrator's: the summaries of the
	// customers they administer that changed. Allowed lists every customer
	// they may see now: a page drops what it shows of any other.
	Customers []BillingCustomerSummary `json:"customers,omitempty"`
	Allowed   []string                 `json:"allowed,omitempty"`
	Period    string                   `json:"period"`
	At        time.Time                `json:"at"`
}

// billingChanged owes the dashboards the figures of the customers ids name —
// every customer's for none — on this member and, through the bus, on every
// other. Called once the change has committed.
func (s *Server) billingChanged(ids ...string) {
	ids = uniqueStrings(ids)
	s.publishInvalidate(invalidateBilling, billingNotice{Customers: ids})
	s.oweBilling(ids)
}

// onBusBilling is another member's notice, or the CLI's. One that names no
// customer, or cannot be read, is every customer's: a push is rendered for
// each recipient's own view, so one too many costs a read, and one too few
// leaves a dashboard showing figures that moved.
func (s *Server) onBusBilling(ev hubcluster.Event) {
	var n billingNotice
	_ = ev.Decode(&n)
	s.oweBilling(uniqueStrings(n.Customers))
}

// AnnounceBillingChange tells running hub processes that a customer's
// billing figures changed, for a writer with no hub in its process (`cloop
// customer billing`).
func AnnounceBillingChange(db *statedb.DB, origin string, customerIDs ...string) error {
	if db == nil {
		return fmt.Errorf("no database")
	}
	payload, err := json.Marshal(billingNotice{Customers: uniqueStrings(customerIDs)})
	if err != nil {
		return err
	}
	_, err = db.AppendHubEvents([]statedb.HubEventRow{{
		Origin: origin, Topic: busTopicInvalidate, Key: invalidateBilling,
		Payload: string(payload), CreatedAt: time.Now(),
	}})
	return err
}

// oweBilling records what is owed and starts the drain unless it runs. No
// ids — or none that names a customer, as a notice without one carries — is
// every customer.
func (s *Server) oweBilling(ids []string) {
	st := &s.billingPush
	if st.stopped.Load() {
		return
	}
	st.mu.Lock()
	if st.owed == nil {
		st.owed = map[string]bool{}
	}
	named := false
	for _, id := range ids {
		if id != "" {
			st.owed[id] = true
			named = true
		}
	}
	if !named {
		st.all = true
	}
	start := !st.draining
	st.draining = true
	st.mu.Unlock()
	if start {
		go s.drainBillingPushes()
	}
}

// drainBillingPushes delivers what is owed, a round at a time, until nothing
// is.
func (s *Server) drainBillingPushes() {
	st := &s.billingPush
	defer func() {
		if v := recover(); v != nil {
			s.log().Error(logger.EventAuthz, 0, "billing: push to dashboards panicked",
				map[string]interface{}{"panic": fmt.Sprint(v)})
			st.mu.Lock()
			st.draining = false
			st.mu.Unlock()
		}
	}()
	for {
		st.mu.Lock()
		owed, all := st.owed, st.all
		st.owed, st.all = nil, false
		if (len(owed) == 0 && !all) || st.stopped.Load() {
			st.draining = false
			st.mu.Unlock()
			return
		}
		st.mu.Unlock()
		s.pushBilling(owed, all)
		st.rounds.Add(1)
		gap := time.Duration(st.gap.Load())
		if gap <= 0 {
			gap = billingPushGapDefault
		}
		time.Sleep(gap)
	}
}

// stopBillingPushes ends the drain at its next turn, for Shutdown.
func (s *Server) stopBillingPushes() { s.billingPush.stopped.Store(true) }

// billingToldAtOpen is what a stream opened with c starts as: told, when its
// identity may see billing figures now — the page may read them with a GET,
// and must be told when they are withdrawn although no push sent them.
func (s *Server) billingToldAtOpen(c streamCredential) bool {
	return !s.billingAudienceOf(c).empty()
}

// billingAudience is what a stream's credential may see of billing: every
// customer for a hub administrator, else the customers it administers.
type billingAudience struct {
	hub       bool
	customers []string
}

func (a billingAudience) empty() bool { return !a.hub && len(a.customers) == 0 }

// billingAudienceOf asks what the identity behind a stream opened with c may
// see of billing now: the rule the routes apply to a request carrying the
// same credential (billingViewFor, customerAdminAccess), asked of the
// credential as it stands. A credential that has ended sees nothing.
func (s *Server) billingAudienceOf(c streamCredential) billingAudience {
	var user *oidcauth.Identity
	var tok *apitoken.Token
	hubAdmin := false
	switch {
	case c.tokenID != "":
		t, err := s.recheckToken(c.tokenID)
		if err != nil {
			return billingAudience{}
		}
		tok = t
		hubAdmin = !s.oidcEnabled() || (t.Owner != nil && s.subjectIsHubAdmin(subjectFromOwner(t.Owner)))
	case c.sessionHash != "":
		rec, st := s.OIDC.CheckSession(c.sessionHash)
		if st != oidcauth.SessionLive {
			return billingAudience{}
		}
		id := rec.Identity
		user = &id
		hubAdmin = s.identityIsHubAdmin(user)
	case c.static:
		if _, retired := s.ownStaticTokenRetirement(); retired {
			return billingAudience{}
		}
		hubAdmin = true
	default:
		if s.oidcEnabled() {
			return billingAudience{}
		}
		hubAdmin = true
	}
	store := s.customerStore()
	if hubAdmin && s.recipientGrant(user, tok).decide(authz.GlobalScope).Allows(authz.PermUserManage) {
		if s.oidcEnabled() || (store != nil && len(store.All()) > 0) {
			return billingAudience{hub: true}
		}
		return billingAudience{}
	}
	if user == nil || tok != nil {
		// A customer's administrators see its billing from a signed-in
		// session; a token carries roles, and being one is not a role.
		return billingAudience{}
	}
	// The permission the routes ask (view.prefs, through the customer's
	// floor), asked of the session as it stands: a runtime deny binding
	// stops the pushes as it stops the reads.
	if !s.recipientGrant(user, nil).decide(authz.GlobalScope).Allows(authz.PermViewPrefs) {
		return billingAudience{}
	}
	return billingAudience{customers: s.customerAdminOf(user, store)}
}

// billingStream is one stream a round may send to.
type billingStream struct {
	hc   *hubClient
	sse  *sseClient
	cred streamCredential
	told bool
}

// pushBilling sends this member's dashboards what owed — every customer's
// figures, with all — changed, rendered for each one's credential.
func (s *Server) pushBilling(owed map[string]bool, all bool) {
	var streams []billingStream
	s.hubMu.Lock()
	for _, clients := range s.hubClients {
		for hc := range clients {
			streams = append(streams, billingStream{hc: hc, cred: hc.cred, told: hc.billingTold.Load()})
		}
	}
	s.hubMu.Unlock()
	s.mu.Lock()
	for c := range s.clients {
		streams = append(streams, billingStream{sse: c, cred: c.cred, told: c.billingTold.Load()})
	}
	s.mu.Unlock()
	if len(streams) == 0 {
		return
	}
	audiences := map[streamCredential]billingAudience{}
	anyHub := false
	customers := map[string]bool{}
	for _, st := range streams {
		if _, seen := audiences[st.cred]; seen {
			continue
		}
		a := s.billingAudienceOf(st.cred)
		audiences[st.cred] = a
		anyHub = anyHub || a.hub
		for _, id := range a.customers {
			if all || owed[id] {
				customers[id] = true
			}
		}
	}

	// Read once for every recipient: the overview when a hub
	// administrator is listening, which holds every customer's summary;
	// otherwise each owed customer some administrator of theirs listens to.
	var overview *BillingOverview
	summaries := map[string]BillingCustomerSummary{}
	period := ""
	if anyHub || len(customers) > 0 {
		db, err := s.controlPlaneDB()
		if err != nil {
			s.log().Warn(logger.EventAuthz, 0, "billing: open the control plane to push",
				map[string]interface{}{"error": err.Error()})
			return
		}
		if anyHub {
			if ov, err := BillingSummaries(db, s.billingSummaryQuery("")); err == nil {
				overview = &ov
				period = ov.Period
				for _, c := range ov.Customers {
					summaries[c.Customer.ID] = c
				}
			} else {
				s.log().Warn(logger.EventAuthz, 0, "billing: read the overview to push",
					map[string]interface{}{"error": err.Error()})
			}
		} else {
			ids := make([]string, 0, len(customers))
			for id := range customers {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				ov, err := BillingSummaries(db, s.billingSummaryQuery(id))
				if err != nil || len(ov.Customers) != 1 {
					continue
				}
				summaries[id] = ov.Customers[0]
				period = ov.Period
			}
		}
		_ = db.Close()
	}

	now := time.Now().UTC()
	rendered := map[streamCredential]json.RawMessage{}
	render := func(c streamCredential) json.RawMessage {
		if raw, seen := rendered[c]; seen {
			return raw
		}
		a := audiences[c]
		var p *billingPush
		switch {
		case a.hub && overview != nil:
			p = &billingPush{Scope: "hub", Overview: overview, Period: period, At: now}
		case len(a.customers) > 0:
			var list []BillingCustomerSummary
			for _, id := range a.customers {
				if sum, ok := summaries[id]; ok && (all || owed[id]) {
					list = append(list, sum)
				}
			}
			// Sent with nothing owed too, when all is: a customer the reader
			// no longer administers is then missing from Allowed.
			if len(list) > 0 || all {
				p = &billingPush{Scope: "customer", Customers: list, Allowed: a.customers, Period: period, At: now}
			}
		}
		var raw json.RawMessage
		if p != nil {
			if b, err := json.Marshal(p); err == nil {
				raw = b
			}
		}
		rendered[c] = raw
		return raw
	}

	type send struct {
		st   billingStream
		data json.RawMessage
		told bool
	}
	var sends []send
	for _, st := range streams {
		a := audiences[st.cred]
		switch {
		case !a.empty():
			if data := render(st.cred); data != nil {
				sends = append(sends, send{st, data, true})
			}
		case st.told:
			sends = append(sends, send{st, billingWithdrawn, false})
		}
	}
	if len(sends) == 0 {
		return
	}
	s.hubMu.Lock()
	present := map[*hubClient]bool{}
	for _, clients := range s.hubClients {
		for hc := range clients {
			present[hc] = true
		}
	}
	for _, x := range sends {
		if x.st.hc != nil && present[x.st.hc] {
			x.st.hc.billingTold.Store(x.told)
			s.sendOrLag(x.st.hc, wsMessage{Type: "billing", Data: x.data})
		}
	}
	s.hubMu.Unlock()
	s.mu.Lock()
	for _, x := range sends {
		if x.st.sse == nil {
			continue
		}
		if _, still := s.clients[x.st.sse]; still {
			x.st.sse.billingTold.Store(x.told)
			s.sendSSEOrLag(x.st.sse, sseEvent{Event: "billing", Data: string(x.data)})
		}
	}
	s.mu.Unlock()
}
