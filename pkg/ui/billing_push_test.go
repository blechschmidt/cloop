package ui

// The Billing tab's pushes (Task 20530): each dashboard is sent the figures
// its own identity may see — every customer's to a hub administrator, a
// customer's own to its administrators, nothing to anybody else — and a
// dashboard that was sent figures it may no longer see is told they are
// withdrawn.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/hubcluster"
)

// billingFeed is one dashboard socket's billing messages.
type billingFeed struct {
	what string
	msgs chan json.RawMessage
}

// next is the next billing message, within a bound.
func (f *billingFeed) next(t *testing.T) billingPush {
	t.Helper()
	select {
	case raw := <-f.msgs:
		var p billingPush
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatalf("%s: %v: %s", f.what, err, raw)
		}
		return p
	case <-time.After(20 * time.Second):
		t.Fatalf("%s was sent no billing message", f.what)
	}
	return billingPush{}
}

// nextRaw is the next billing message as sent.
func (f *billingFeed) nextRaw(t *testing.T) string {
	t.Helper()
	select {
	case raw := <-f.msgs:
		return string(raw)
	case <-time.After(20 * time.Second):
		t.Fatalf("%s was sent no billing message", f.what)
	}
	return ""
}

// collect gathers what the socket is sent within d.
func (f *billingFeed) collect(d time.Duration) []json.RawMessage {
	var out []json.RawMessage
	deadline := time.After(d)
	for {
		select {
		case raw := <-f.msgs:
			out = append(out, raw)
		case <-deadline:
			return out
		}
	}
}

// quiet fails if the socket is sent a billing message within d.
func (f *billingFeed) quiet(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case raw := <-f.msgs:
		t.Fatalf("%s was sent %s, and should have been sent nothing", f.what, raw)
	case <-time.After(d):
	}
}

// openBillingWS dials the dashboard's hub-wide socket as c — what the page
// opens with no project selected, as on the Billing tab — and collects the
// billing messages it is sent, once the hub has put it in the room.
func openBillingWS(t *testing.T, srv *Server, base string, c *http.Client, what string) *billingFeed {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	before := srv.roomSize(hubRoomGlobal)
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(base, "http")+"/api/ws?scope=global",
		&websocket.DialOptions{HTTPClient: c})
	if err != nil {
		t.Fatalf("%s: dial: %v", what, err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	feed := &billingFeed{what: what, msgs: make(chan json.RawMessage, 16)}
	go func() {
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var msg wsMessage
			if json.Unmarshal(raw, &msg) != nil || msg.Type != "billing" {
				continue
			}
			feed.msgs <- msg.Data
		}
	}()
	waitCluster(t, what+" to join the hub-wide room", func() bool { return srv.roomSize(hubRoomGlobal) > before })
	return feed
}

func TestBillingPushesEachDashboardWhatItsIdentityMaySee(t *testing.T) {
	f := newMonthFixture(t)
	f.srv.billingPush.gap.Store(int64(20 * time.Millisecond))
	feeds := map[string]*billingFeed{}
	for _, who := range []string{rootEmail, acmeAdminEmail, acmeMemberEmail, boltEmail, strangerEmail} {
		feeds[who] = openBillingWS(t, f.srv, f.ts.URL, f.clients[who], who)
	}

	f.srv.billingChanged(f.acme.ID)
	root := feeds[rootEmail].next(t)
	if root.Scope != "hub" || root.Overview == nil || len(root.Overview.Customers) != 2 || root.Overview.Unattributed == nil {
		t.Fatalf("the hub administrator's push: %+v", root)
	}
	if got := root.Overview.Customers[0].Spend.TotalUSD; got < 17.59 || got > 17.61 {
		t.Errorf("acme's month in the hub administrator's push: %v", got)
	}
	acme := feeds[acmeAdminEmail].next(t)
	if acme.Scope != "customer" || acme.Overview != nil || len(acme.Customers) != 1 || acme.Customers[0].Customer.ID != f.acme.ID ||
		strings.Join(acme.Allowed, ",") != f.acme.ID {
		t.Fatalf("acme's administrator's push: %+v", acme)
	}
	raw, _ := json.Marshal(acme)
	for _, other := range []string{f.bolt.ID, f.boltPool, billingOrphanDisk} {
		if strings.Contains(string(raw), other) {
			t.Errorf("acme's administrator was pushed %q, which is not acme's", other)
		}
	}
	// Whatever bolt's administrator is sent — the fixture's own customer
	// changes owe every customer's dashboards a push, at a moment of the
	// store's choosing — names bolt alone; acme's plain member and somebody
	// in no customer are sent nothing, ever.
	for _, raw := range feeds[boltEmail].collect(500 * time.Millisecond) {
		if strings.Contains(string(raw), f.acme.ID) || !strings.Contains(string(raw), f.bolt.ID) {
			t.Errorf("bolt's administrator was sent %s", raw)
		}
	}
	feeds[acmeMemberEmail].quiet(t, 100*time.Millisecond)
	feeds[strangerEmail].quiet(t, 100*time.Millisecond)

	// acme's administrator becomes a plain member: their dashboard is told
	// the figures are withdrawn; bolt's is sent bolt's, as every customer
	// moved for all it knows.
	if _, _, err := f.srv.customerStore().PutMember("acme", acmeAdminEmail, customer.RoleMember, "test", nil); err != nil {
		t.Fatal(err)
	}
	for {
		got := feeds[acmeAdminEmail].nextRaw(t)
		if got == `{"withdrawn":true}` {
			break
		}
		// A push rendered before the demotion landed may come first.
		if strings.Contains(got, `"withdrawn"`) || strings.Contains(got, f.bolt.ID) {
			t.Fatalf("the demoted administrator was sent %s", got)
		}
	}
	bolt := feeds[boltEmail].next(t)
	if bolt.Scope != "customer" || len(bolt.Customers) != 1 || bolt.Customers[0].Customer.ID != f.bolt.ID {
		t.Fatalf("bolt's administrator's push: %+v", bolt)
	}
	feeds[acmeMemberEmail].quiet(t, 300*time.Millisecond)
	// Told once: a later change sends them nothing more.
	f.srv.billingChanged(f.acme.ID)
	feeds[rootEmail].next(t)
	feeds[acmeAdminEmail].quiet(t, 300*time.Millisecond)
}

// TestBillingChangeIsAnnouncedToTheOtherMembers: a change on one member is
// published on the cluster bus, and a notice from another member — or from
// `cloop customer billing` — owes this member's dashboards a push.
func TestBillingChangeIsAnnouncedToTheOtherMembers(t *testing.T) {
	f := newMonthFixture(t)
	f.srv.billingPush.gap.Store(int64(20 * time.Millisecond))
	feed := openBillingWS(t, f.srv, f.ts.URL, f.clients[acmeAdminEmail], "acme's administrator")
	payload, err := json.Marshal(billingNotice{Customers: []string{f.acme.ID}})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.onBusInvalidate(hubcluster.Event{Topic: busTopicInvalidate, Key: invalidateBilling, Payload: payload})
	if p := feed.next(t); p.Scope != "customer" || len(p.Customers) != 1 {
		t.Fatalf("after another member's notice: %+v", p)
	}
	// A notice that names no customer is every customer's: a budget notice
	// with no payload, a billing notice naming none, or one that cannot be
	// read.
	for _, ev := range []hubcluster.Event{
		{Topic: busTopicInvalidate, Key: invalidateBudgets},
		{Topic: busTopicInvalidate, Key: invalidateBilling, Payload: json.RawMessage(`{"customers":[""]}`)},
		{Topic: busTopicInvalidate, Key: invalidateBilling, Payload: json.RawMessage(`{`)},
	} {
		feed.collect(300 * time.Millisecond) // what the fixture's own changes owed
		f.srv.onBusInvalidate(ev)
		if p := feed.next(t); p.Scope != "customer" || len(p.Customers) != 1 || p.Customers[0].Customer.ID != f.acme.ID {
			t.Fatalf("after a %s notice %s: %+v", ev.Key, ev.Payload, p)
		}
	}
}
