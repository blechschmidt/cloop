package serviceprovider_test

// phases_test.go: the seven phases, in the order the test runs them.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
)

// ── 1. placement ───────────────────────────────────────────────────────────

// placement is phase 1: each customer's first run lands on a node of its own
// customer's pool — Acme's on the node its pool keeps warm, Globex's on one
// the controller asks the cloud for when the run is queued — and the cloud
// was asked for each node by the controller, signed in as itself, with the
// tags that attribute the node's cost.
func (w *world) placement() {
	t := w.t
	acme, globex := w.acme, w.globex
	if n := live(w.az.allNodes(), globex.agentPool); n != 0 {
		t.Fatalf("Globex's pool has %d node(s) before any run of Globex's; it keeps none warm", n)
	}
	ids := map[*tenant]int{}
	for _, tn := range w.tenantList() {
		ids[tn] = w.addTask(tn, "First run for "+tn.name, "")
		w.startRun(tn)
	}
	for _, tn := range w.tenantList() {
		task := w.awaitTask(tn, ids[tn], "done", 8*time.Minute)
		if task.ExecutorPool != tn.poolName {
			t.Errorf("%s's task ran on pool %q (executor %s), want its own %s", tn.slug, task.ExecutorPool,
				task.ExecutorID, tn.poolName)
		}
		if !strings.Contains(task.Result, "SP-RAN") && !strings.Contains(w.livelog(tn), "SP-RAN") {
			t.Errorf("%s's run did not run the stand-in harness: %s", tn.slug, tail(task.Result, 5))
		}
		if w.watch.count(tn) == 0 {
			t.Errorf("the watcher saw no runner Pod of %s's pool", tn.slug)
		}
	}
	// Globex's node came for its run and goes once it held no runner for the
	// node scale-down delay; Acme's stays, its pool's minimum.
	w.az.waitNodes(t, "Globex's node removed once idle", 4*time.Minute, func(ns []azNode) (bool, string) {
		return live(ns, globex.agentPool) == 0 && removed(ns, globex.agentPool) >= 1,
			fmt.Sprintf("%d live", live(ns, globex.agentPool))
	})
	if n := liveReady(w.az.allNodes(), acme.agentPool); n != 1 {
		t.Errorf("Acme's pool has %d live nodes after its run, want its minimum of 1", n)
	}

	// The controller asked the cloud for every node, as its own identity:
	// the federated ServiceAccount token, verified against the cluster's
	// keys. Every write tagged the agent pool with the customer and the pool
	// the hub names, which is what Cost Management attributes its cost by.
	w.az.mu.Lock()
	exchanges, denied := append([]federatedExchange(nil), w.az.exchanges...), append([]string(nil), w.az.denied...)
	w.az.mu.Unlock()
	verified := 0
	for _, ex := range exchanges {
		if !ex.Verified {
			t.Errorf("Entra refused a token the controller presented: %+v", ex)
			continue
		}
		verified++
		if ex.Subject != "system:serviceaccount:"+w.ns+":"+w.controllerSA {
			t.Errorf("the controller signed in as %q", ex.Subject)
		}
	}
	if verified == 0 {
		t.Error("the controller never signed in to Azure with its federated token")
	}
	if len(denied) > 0 {
		t.Errorf("Azure refused calls for want of a role: %v", denied)
	}
	for _, tn := range w.tenantList() {
		writes := w.az.writes(tn.agentPool, time.Time{})
		puts := 0
		for _, c := range writes {
			if c.Who != "controller" {
				t.Errorf("agent pool %s was written by %q", tn.agentPool, c.Who)
			}
			if c.Method != http.MethodPut {
				continue
			}
			puts++
			props, _ := c.Body["properties"].(map[string]any)
			tags, _ := props["tags"].(map[string]any)
			if tags["cloop-customer"] != tn.id || tags["cloop-pool"] != tn.poolID {
				t.Errorf("a write to %s's agent pool tagged it %v", tn.slug, tags)
			}
			if hub, _ := tags["cloop-hub"].(string); !strings.HasPrefix(hub, "hub-") {
				t.Errorf("a write to %s's agent pool tagged it with hub %q", tn.slug, hub)
			}
		}
		if puts == 0 {
			t.Errorf("the controller never asked the cloud for %s's nodes", tn.slug)
		}
	}
}

// removed counts agent pool name's nodes the cloud removed.
func removed(ns []azNode, name string) int {
	n := 0
	for _, x := range ns {
		if x.Pool == name && !x.Removed.IsZero() {
			n++
		}
	}
	return n
}

// ── 2. budget-hold ─────────────────────────────────────────────────────────

// budgetHold is phase 2: a hard budget with a cap of nothing holds Acme. Its
// new run is refused, its warm node is removed and no node is asked for in
// its place — its pool's minimum notwithstanding — while Globex's run scales
// Globex's pool up and runs on, untouched by Acme's hold, until the hold has
// lifted. Lifting the cap brings Acme's node back, and Acme's run starts once
// its Start is pressed again; the hub never started it on its own.
func (w *world) budgetHold() {
	t := w.t
	acme, globex := w.acme, w.globex
	w.cli("customer", "budget", "set", acme.slug, "--mode", "hard_stop", "--total", "0",
		"--reason", "service-provider e2e: a hard cap Acme has reached")
	waitFor(t, "Acme held by its budget", 2*time.Minute, func() (bool, string) {
		code := w.heldFor(acme)
		return code == "budget_cap", code
	})
	if code := w.heldFor(globex); code != "" {
		t.Fatalf("Globex is held (%s) by Acme's budget", code)
	}
	since := time.Now()
	refused := w.addTask(acme, "A run Acme's budget refuses", "")
	code, body := w.tryRun(acme)
	if code != http.StatusConflict || !strings.Contains(body, "customer_budget") {
		t.Fatalf("Acme's Start while held: %d %s; want 409 customer_budget", code, tail(body, 5))
	}
	if st := w.state(acme); st.Status != "paused" || st.PauseReason == nil || st.PauseReason.Code != "customer_budget" {
		t.Errorf("Acme's project after the refused start: %s %s, want paused for customer_budget", st.Status,
			jsonOf(st.PauseReason))
	}
	// The held customer's pool is fed no demand and no room: its warm node is
	// removed though the pool's minimum is one.
	w.az.waitNodes(t, "Acme's warm node removed while held", 3*time.Minute, func(ns []azNode) (bool, string) {
		return live(ns, acme.agentPool) == 0, fmt.Sprintf("%d live", live(ns, acme.agentPool))
	})

	// Globex goes on: its run scales its own pool up, and runs through
	// Acme's hold and its lifting.
	const beside = "Globex's run beside Acme's hold"
	globexTask := w.addTask(globex, beside, "globex-beside")
	w.startRun(globex)
	w.awaitHeld(globex, beside)
	if heldFor := w.heldFor(acme); heldFor != "budget_cap" {
		t.Fatalf("Acme's hold went (%q) before the cap was lifted", heldFor)
	}
	// Nothing ever asked the cloud to grow Acme's pool while it was held, and
	// no runner of Acme's started.
	for _, c := range w.az.writes(acme.agentPool, since) {
		if c.Method == http.MethodPut {
			props, _ := c.Body["properties"].(map[string]any)
			if jsonInt(props["count"]) > 0 {
				t.Errorf("the controller asked for %v of Acme's nodes while Acme was held", props["count"])
			}
		}
	}
	for _, p := range w.runnerPods(acme) {
		if !p.Deleting {
			t.Errorf("runner Pod %s of Acme's pool exists while Acme is held", p.Name)
		}
	}

	// Lifting the cap releases Acme: its pool gets its warm node back, and
	// the refused run starts when its Start is pressed again — not before.
	w.cli("customer", "budget", "set", acme.slug, "--clear", "total", "--reason", "service-provider e2e: cap lifted")
	waitFor(t, "Acme released", 2*time.Minute, func() (bool, string) {
		code := w.heldFor(acme)
		return code == "", code
	})
	w.az.waitNodes(t, "Acme's warm node back", 5*time.Minute, func(ns []azNode) (bool, string) {
		return liveReady(ns, acme.agentPool) == 1, fmt.Sprintf("%d ready", liveReady(ns, acme.agentPool))
	})
	if w.running(acme) || w.task(acme, refused).Status != "pending" {
		t.Errorf("the hub started Acme's refused run on its own once the hold lifted")
	}
	// Globex's run is still on its task, on its runner: release finds the
	// one runner Pod holding it, or fails.
	w.release(globex, "globex-beside")
	w.awaitTask(globex, globexTask, "done", 4*time.Minute)
	w.startRun(acme)
	w.awaitTask(acme, refused, "done", 6*time.Minute)
	waitFor(t, "Globex's node removed once idle", 4*time.Minute, func() (bool, string) {
		return live(w.az.allNodes(), globex.agentPool) == 0, ""
	})
}

// ── 3. past-due-and-paid ───────────────────────────────────────────────────

// pastDueAndPaid is phase 3: while Acme's run is on its first task, Stripe
// says Acme's subscription is past due. The hub reads it back and holds Acme:
// the run stops at its next task boundary, with the second task not started,
// and Acme's node goes. Stripe then says the invoice is paid: the hub
// releases Acme and resumes the stopped run itself, on a node it asks for
// again, and the second task runs.
func (w *world) pastDueAndPaid() {
	t := w.t
	acme := w.acme
	first := w.addTask(acme, "Acme's first step while its invoice falls due", "acme-past-due")
	second := w.addTask(acme, "Acme's second step after it pays", "")
	w.startRun(acme)
	w.awaitHeld(acme, "Acme's first step while its invoice falls due")

	sub := w.bill.stripe.SetSubscription(acme.stripeCustomer, "past_due")
	d := w.bill.signedStripe(w.bill.stripe.SubscriptionEvent("customer.subscription.updated", sub), w.clock.now())
	if code, body := w.api.post("/api/billing/stripe/webhook", d.Body, d.header()); code != http.StatusOK ||
		!strings.Contains(body, `"applied"`) {
		t.Fatalf("Stripe's past_due notification: %d %s; want it applied", code, tail(body, 3))
	}
	waitFor(t, "Acme held for its past-due account", time.Minute, func() (bool, string) {
		b := w.budget(acme)
		code := ""
		if b.Status.Hold != nil {
			code = b.Status.Hold.Code
		}
		return b.Status.Billing.Status == "past_due" && code == "billing_past_due",
			b.Status.Billing.Status + " " + code
	})
	if code, body := w.tryRun(w.acme); code != http.StatusConflict {
		t.Errorf("Acme's Start while past due and running: %d %s", code, tail(body, 3))
	}

	// The run finishes the task it is on, asks the hub before the next one,
	// and stops there.
	w.release(acme, "acme-past-due")
	waitFor(t, "Acme's run stopped at the task boundary", 4*time.Minute, func() (bool, string) {
		st := w.state(acme)
		f, s := w.task(acme, first), w.task(acme, second)
		return !w.running(acme) && f.Status == "done" && s.Status == "pending" && st.Status == "paused" &&
				st.PauseReason != nil && st.PauseReason.Code == "customer_budget",
			fmt.Sprintf("running %v, tasks %s/%s, project %s %s", w.running(acme), f.Status, s.Status, st.Status,
				jsonOf(st.PauseReason))
	})
	w.az.waitNodes(t, "Acme's node removed while held", 3*time.Minute, func(ns []azNode) (bool, string) {
		return live(ns, acme.agentPool) == 0, fmt.Sprintf("%d live", live(ns, acme.agentPool))
	})

	// Paid: the hub releases Acme, and resumes the run it stopped.
	w.bill.stripe.SetSubscription(acme.stripeCustomer, "active")
	inv := w.bill.stripe.AddInvoice(acme.stripeCustomer, "paid", 4200)
	paid := w.bill.signedStripe(w.bill.stripe.Event("invoice.paid", map[string]any{"id": inv, "object": "invoice",
		"customer": acme.stripeCustomer, "status": "paid"}), w.clock.now())
	if code, body := w.api.post("/api/billing/stripe/webhook", paid.Body, paid.header()); code != http.StatusOK ||
		!strings.Contains(body, `"applied"`) {
		t.Fatalf("Stripe's invoice.paid notification: %d %s; want it applied", code, tail(body, 3))
	}
	waitFor(t, "Acme released once paid", time.Minute, func() (bool, string) {
		b := w.budget(acme)
		return b.Status.Billing.Status == "active" && b.Status.Hold == nil, b.Status.Billing.Status
	})
	w.awaitTask(acme, second, "done", 8*time.Minute)
	if w.auditCount("billing.status.change", acme.id, "past_due") == 0 {
		t.Error("no billing.status.change row records Acme going past due")
	}
}

// ── 4. forged-and-replayed-webhooks ───────────────────────────────────────

// stripeSign is a Stripe-Signature header for body at, under secret: how a
// forger signs with a secret that is not the endpoint's.
func stripeSign(secret, body []byte, at time.Time) string {
	ts := strconv.FormatInt(at.Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts + "." + string(body)))
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// forgedAndReplayedWebhooks is phase 4. Stripe's account for Acme says past
// due, so any notification the hub acted on would hold Acme: a forged one
// (another secret's signature), a tampered one (a genuine signature over
// another body) and a stale one (a genuine signature older than the
// tolerance) are refused, and Acme is not held. A genuine one is acted on, and
// the same delivery again is answered as a replay without Stripe being asked
// a second time. PayPal's forged delivery (its body changed after PayPal
// signed it) is refused by PayPal's verification API, a stale one before the
// API is asked, and a genuine one delivered twice is acted on once.
func (w *world) forgedAndReplayedWebhooks() {
	t := w.t
	acme, globex := w.acme, w.globex
	st := w.bill.stripe
	refusalsBefore := len(w.auditEvents("billing.webhook.refuse"))
	sub := st.SetSubscription(acme.stripeCustomer, "past_due")
	subscriptionReads := func() int {
		n := 0
		for _, r := range st.Requests() {
			if r.Method == http.MethodGet && strings.HasPrefix(r.Path, "/v1/subscriptions") &&
				r.Params.Get("customer") == acme.stripeCustomer {
				n++
			}
		}
		return n
	}
	readsBefore := subscriptionReads()
	now := w.clock.now()
	ev := st.SubscriptionEvent("customer.subscription.updated", sub)
	body := ev.Body()
	other := st.SubscriptionEvent("customer.subscription.deleted", sub).Body()
	forger := []byte("whsec_" + randomHex(t, 32))
	for _, c := range []struct {
		name      string
		body      []byte
		signature string
	}{
		{"signed with another secret", body, stripeSign(forger, body, now)},
		{"a genuine signature over another body", other, st.Signature(body, now)},
		{"signed eleven minutes ago, past the tolerance", body, st.Signature(body, now.Add(-11*time.Minute))},
		{"signed for later, past the tolerance", body, st.Signature(body, now.Add(11*time.Minute))},
		{"no signature", body, ""},
	} {
		h := http.Header{}
		if c.signature != "" {
			h.Set("Stripe-Signature", c.signature)
		}
		if code, resp := w.api.post("/api/billing/stripe/webhook", c.body, h); code != http.StatusUnauthorized {
			t.Errorf("a Stripe notification %s: %d %s; want 401", c.name, code, tail(resp, 3))
		}
	}
	if n := subscriptionReads(); n != readsBefore {
		t.Errorf("refused notifications made the hub read Acme's subscriptions %d time(s)", n-readsBefore)
	}
	if code := w.heldFor(acme); code != "" {
		t.Errorf("a refused notification held Acme (%s)", code)
	}
	if got := len(w.auditEvents("billing.webhook.refuse")) - refusalsBefore; got < 5 {
		t.Errorf("%d billing.webhook.refuse rows for five refused notifications", got)
	}

	// The genuine notification is acted on once; the same delivery again is
	// a replay.
	genuine := stripeDelivery{Body: body, Signature: st.Signature(body, w.clock.now())}
	if code, resp := w.api.post("/api/billing/stripe/webhook", genuine.Body, genuine.header()); code != http.StatusOK ||
		!strings.Contains(resp, `"applied"`) {
		t.Fatalf("the genuine notification: %d %s", code, tail(resp, 3))
	}
	reads := subscriptionReads()
	if code, resp := w.api.post("/api/billing/stripe/webhook", genuine.Body, genuine.header()); code != http.StatusOK ||
		!strings.Contains(resp, `"replay"`) {
		t.Errorf("the same delivery again: %d %s; want it answered as a replay", code, tail(resp, 3))
	}
	if n := subscriptionReads(); n != reads {
		t.Errorf("a replayed notification made the hub read Acme's subscriptions again")
	}
	waitFor(t, "Acme held by the genuine notification", time.Minute, func() (bool, string) {
		code := w.heldFor(acme)
		return code == "billing_past_due", code
	})
	st.SetSubscription(acme.stripeCustomer, "active")
	paid := w.bill.signedStripe(st.SubscriptionEvent("customer.subscription.updated", sub), w.clock.now())
	if code, resp := w.api.post("/api/billing/stripe/webhook", paid.Body, paid.header()); code != http.StatusOK {
		t.Fatalf("Acme's subscription active again: %d %s", code, tail(resp, 3))
	}
	waitFor(t, "Acme released", time.Minute, func() (bool, string) {
		code := w.heldFor(acme)
		return code == "", code
	})

	// PayPal: an invoice of Globex's, paid.
	pp := w.bill.paypal
	billed := w.clock.now()
	inv := pp.AddInvoice("SPE2E-MANUAL-1", "cloop-"+globex.id, "USD", "PAID", 1250, billed.Add(-48*time.Hour),
		billed.Add(-24*time.Hour))
	pbody, pheader := pp.Delivery(pp.InvoiceEvent("INVOICING.INVOICE.PAID", inv, false))
	verifies := pp.VerifyCalls()
	tampered := []byte(strings.Replace(string(pbody), `"PAID"`, `"UNPAID"`, 1))
	if string(tampered) == string(pbody) {
		tampered = append([]byte(nil), pbody...)
		tampered[len(tampered)-2] ^= 1
	}
	if code, resp := w.api.post("/api/billing/paypal/webhook", tampered, pheader); code != http.StatusUnauthorized {
		t.Errorf("a PayPal notification changed after PayPal signed it: %d %s; want 401", code, tail(resp, 3))
	}
	if pp.VerifyCalls() != verifies+1 {
		t.Errorf("the tampered PayPal notification was refused without PayPal's verification (%d calls)",
			pp.VerifyCalls()-verifies)
	}
	staleBody, staleHeader := pp.Delivery(pp.InvoiceEvent("INVOICING.INVOICE.PAID", inv, false))
	staleHeader = staleHeader.Clone()
	old := w.clock.now().Add(-5 * 24 * time.Hour).UTC().Format(time.RFC3339)
	staleHeader.Set("PAYPAL-TRANSMISSION-TIME", old)
	verifies = pp.VerifyCalls()
	if code, resp := w.api.post("/api/billing/paypal/webhook", staleBody, staleHeader); code != http.StatusUnauthorized {
		t.Errorf("a PayPal notification transmitted five days ago: %d %s; want 401", code, tail(resp, 3))
	}
	if pp.VerifyCalls() != verifies {
		t.Error("a PayPal notification too old to take cost a call to PayPal's verification API")
	}
	code, resp := w.api.post("/api/billing/paypal/webhook", pbody, pheader)
	if code != http.StatusOK || strings.Contains(resp, `"replay"`) {
		t.Fatalf("Globex's genuine PayPal notification: %d %s", code, tail(resp, 3))
	}
	if code, resp := w.api.post("/api/billing/paypal/webhook", pbody, pheader); code != http.StatusOK ||
		!strings.Contains(resp, `"replay"`) {
		t.Errorf("the same PayPal delivery again: %d %s; want it answered as a replay", code, tail(resp, 3))
	}
	if b := w.budget(globex); b.Status.Hold != nil || b.Status.Billing.Status == "past_due" {
		t.Errorf("Globex's standing after its notifications: %s, hold %v", b.Status.Billing.Status, b.Status.Hold)
	}
}

// ── 5. node-lifetimes ──────────────────────────────────────────────────────

// nodeLifetimes is phase 5: once Acme stops keeping a node warm, every node
// the cloud made is gone. Each is in the hub's record under its own
// customer's pool, with the cloud's name, scale set instance, VM size and
// region; the record's life of each is the life the cloud gave it, give or
// take the seconds the controller takes to see a node come and go. The hub's
// estimate of each customer's node-hours is the sum of its nodes' lives, at
// the price the cloud's price list gives the size.
func (w *world) nodeLifetimes() {
	t := w.t
	acme := w.acme
	w.x.run(w.ctx, nil, false, "kubectl", "-n", w.ns, "patch", "executorpool", acme.object, "--type", "merge", "-p",
		`{"spec":{"dedicatedNodes":{"minNodes":0}}}`)
	w.az.waitNodes(t, "every node gone", 4*time.Minute, func(ns []azNode) (bool, string) {
		n := 0
		for _, x := range ns {
			if x.Removed.IsZero() {
				n++
			}
		}
		return n == 0, fmt.Sprintf("%d live", n)
	})
	made := w.az.allNodes()
	for _, tn := range w.tenantList() {
		var mine []azNode
		for _, n := range made {
			if n.Pool == tn.agentPool {
				mine = append(mine, n)
			}
		}
		if len(mine) < 2 {
			t.Fatalf("the cloud made %d node(s) for %s; the phases before ask for at least two", len(mine), tn.slug)
		}
		var record []billingNode
		waitFor(t, "the hub to record "+tn.slug+"'s nodes as gone", 3*time.Minute, func() (bool, string) {
			record = w.hubNodes(tn)
			gone := 0
			for _, r := range record {
				if !r.Live && !r.DeletedAt.IsZero() {
					gone++
				}
			}
			return gone == len(mine) && len(record) == len(mine), fmt.Sprintf("%d of %d recorded gone", gone, len(mine))
		})
		byName := map[string]billingNode{}
		for _, r := range record {
			byName[r.NodeName] = r
		}
		for _, n := range mine {
			r, ok := byName[n.Name]
			if !ok {
				t.Errorf("the hub has no record of %s's node %s", tn.slug, n.Name)
				continue
			}
			if r.PoolID != tn.poolID || r.Provisioner != "aks" || r.NodePool != tn.agentPool ||
				!strings.EqualFold(r.ResourceID, n.ResourceID) || r.VMSize != azVMSize || r.Region != azRegion {
				t.Errorf("the hub's record of %s: %s", n.Name, jsonOf(r))
			}
			// The cloud's life of the node: from the write that asked for it
			// to its removal. The hub's: from the Node's creation to when the
			// controller saw it go, both inside the cloud's.
			if r.CreatedAt.Before(n.Asked.Add(-2*time.Second)) || r.CreatedAt.After(n.Ready.Add(2*time.Second)) {
				t.Errorf("%s: the hub has it created at %s, the cloud asked for it at %s and had it up at %s",
					n.Name, r.CreatedAt.Format(time.RFC3339), n.Asked.Format(time.RFC3339), n.Ready.Format(time.RFC3339))
			}
			if r.DeletedAt.Before(n.Removed.Add(-5*time.Second)) || r.DeletedAt.After(n.Removed.Add(90*time.Second)) {
				t.Errorf("%s: the hub has it gone at %s, the cloud removed it at %s", n.Name,
					r.DeletedAt.Format(time.RFC3339), n.Removed.Format(time.RFC3339))
			}
		}
	}

	// Estimate: the CLI does what the leader does every quarter hour. Cost
	// Management has nothing for today yet, as it has nothing for hours after
	// they pass, so the estimates stand.
	w.cli("cost", "cloud", "sync", "--port", strconv.Itoa(w.hubPort))
	today := dayOf(time.Now())
	rep := w.cloudReport(today.Add(-24*time.Hour), today.Add(24*time.Hour))
	for _, tn := range w.tenantList() {
		var hours float64
		for _, r := range w.hubNodes(tn) {
			if dayOf(r.CreatedAt).Equal(today) {
				hours += r.DeletedAt.Sub(r.CreatedAt).Hours()
			} else if r.DeletedAt.After(today) {
				hours += r.DeletedAt.Sub(today).Hours()
			}
		}
		c := rep.of(tn)
		est := estimatedOn(c, today)
		if !near(est.NodeHours, hours, 1e-6) {
			t.Errorf("the hub estimated %.6f of %s's node-hours today; its nodes lived %.6f", est.NodeHours, tn.slug, hours)
		}
		if !near(est.USD, hours*azPricePerHour, 1e-6) {
			t.Errorf("the hub estimated %s's node-hours today at %.6f USD; at the price list's %.3f an hour that is %.6f",
				tn.slug, est.USD, azPricePerHour, hours*azPricePerHour)
		}
		if est.NodeHours <= 0 {
			t.Errorf("no estimate of %s's node-hours", tn.slug)
		}
		u := w.usage(tn, today, today.Add(24*time.Hour))
		if q := u["cloud_compute_estimate"].Quantity; !near(q, hours, 1e-6) {
			t.Errorf("%s's ledger holds %.6f estimated node-hours today, its nodes lived %.6f", tn.slug, q, hours)
		}
		tn.estimated = c.Estimated
	}
}

// estimatedOn is a customer's estimate on day, from the report's days.
func estimatedOn(c cloudCustomer, day time.Time) cloudEstimate {
	for _, d := range c.Days {
		if d.Day.UTC().Equal(day) {
			return d.Estimated
		}
	}
	return cloudEstimate{}
}

// ── 6. actuals-replace-estimates ───────────────────────────────────────────

// billedFor is what the fake cloud bills for agent pool name's scale set per
// day: the hours its nodes ran that day, at the price list's price and 7%
// more — a real bill is not the estimate — to the ten-thousandth of a dollar.
func billedFor(ns []azNode, name string) map[time.Time]float64 {
	hours := map[time.Time]float64{}
	for _, n := range ns {
		if n.Pool != name || n.Ready.IsZero() {
			continue
		}
		end := n.Removed
		if end.IsZero() {
			end = time.Now()
		}
		for from := n.Asked; from.Before(end); {
			next := dayOf(from).Add(24 * time.Hour)
			if next.After(end) {
				next = end
			}
			hours[dayOf(from)] += next.Sub(from).Hours()
			from = next
		}
	}
	out := map[time.Time]float64{}
	for d, h := range hours {
		out[d] = math.Round(h*azPricePerHour*1.07*1e4) / 1e4
	}
	return out
}

// actualsReplaceEstimates is phase 6. Cost Management bills each customer's
// scale set for the hours its nodes ran, a disk tagged with Globex's pool
// today and yesterday, a public IP tagged with Acme alone yesterday, and an
// untagged load balancer in the cluster's node resource group. Azure reports
// a day once it is over, so the sync runs as if a day later. It replaces each
// customer's estimates of the day with what the cloud billed for its own
// resources, one for one — every estimate reversed, none left standing and
// none taken twice — adds Acme's markup as a line of its own, gives the disk
// to Globex because the hub's record says the pool its tag names is Globex's
// and the public IP to Acme by its tag, leaves the load balancer to the
// provider as overhead, and marks both days final.
func (w *world) actualsReplaceEstimates() {
	t := w.t
	acme, globex := w.acme, w.globex
	today := dayOf(time.Now())
	nodes := w.az.allNodes()
	want := map[*tenant]map[time.Time]float64{}
	for _, tn := range w.tenantList() {
		want[tn] = billedFor(nodes, tn.agentPool)
		for d, amount := range want[tn] {
			w.az.bill(billedLine{ResourceID: scaleSetID(tn.agentPool), Day: d, Currency: "usd", Cost: amount,
				USD: amount, Tags: map[string]string{"cloop-customer": tn.id, "cloop-pool": tn.poolID}})
		}
	}
	group := "/subscriptions/" + azSubscription + "/resourceGroups/" + azNodeGroup + "/providers/"
	disk := group + "Microsoft.Compute/disks/pvc-sp-e2e"
	lb := group + "Microsoft.Network/loadBalancers/kubernetes"
	ip := group + "Microsoft.Network/publicIPAddresses/pip-acme-egress"
	yesterday := today.Add(-24 * time.Hour)
	w.az.bill(
		billedLine{ResourceID: disk, Day: today, Currency: "usd", Cost: 0.12, USD: 0.12,
			Tags: map[string]string{"cloop-pool": globex.poolID}},
		billedLine{ResourceID: lb, Day: today, Currency: "usd", Cost: 0.055, USD: 0.055},
		// What outlives any node is billed every day: Globex's disk, and a
		// public IP tagged with Acme alone, yesterday as today.
		billedLine{ResourceID: disk, Day: yesterday, Currency: "usd", Cost: 0.12, USD: 0.12,
			Tags: map[string]string{"cloop-pool": globex.poolID}},
		billedLine{ResourceID: ip, Day: yesterday, Currency: "usd", Cost: 0.12, USD: 0.12,
			Tags: map[string]string{"cloop-customer": acme.id}},
	)
	want[globex][today] += 0.12
	want[globex][yesterday] += 0.12
	want[acme][yesterday] += 0.12
	w.cliWith([]string{"CLOOP_SP_CLOUD_CLOCK_OFFSET=24h"}, "cost", "cloud", "sync", "--days", "2",
		"--port", strconv.Itoa(w.hubPort))

	rep := w.cloudReport(today.Add(-24*time.Hour), today.Add(24*time.Hour))
	for _, tn := range w.tenantList() {
		c := rep.of(tn)
		seen := map[time.Time]bool{}
		for _, d := range c.Days {
			day := d.Day.UTC()
			amount, billed := want[tn][day]
			if !billed {
				continue
			}
			seen[day] = true
			if d.Status != "billed" {
				t.Errorf("%s's cloud cost of %s is %s after the cloud's figures for it arrived, want billed (final)",
					tn.slug, day.Format("2006-01-02"), d.Status)
			}
			if cents(usd(d.Billed)) != cents(amount) {
				t.Errorf("%s billed %s: %.4f USD, the cloud billed it %.4f", tn.slug, day.Format("2006-01-02"),
					usd(d.Billed), amount)
			}
			if cents(usd(d.Markup)) != cents(amount*tn.markup/100) {
				t.Errorf("%s's markup on %s: %.4f USD, want %.0f%% of %.4f", tn.slug, day.Format("2006-01-02"),
					usd(d.Markup), tn.markup, amount)
			}
			if d.Estimated.NodeHours != 0 || d.Estimated.USD != 0 {
				t.Errorf("%s still has %.6f node-hours (%.6f USD) estimated on %s after the cloud billed the day",
					tn.slug, d.Estimated.NodeHours, d.Estimated.USD, day.Format("2006-01-02"))
			}
		}
		for day := range want[tn] {
			if !seen[day] {
				t.Errorf("the report has no day %s for %s: %s", day.Format("2006-01-02"), tn.slug, jsonOf(c))
			}
		}
		if !near(c.Replaced.NodeHours, tn.estimated.NodeHours, 1e-6) || !near(c.Replaced.USD, tn.estimated.USD, 1e-6) {
			t.Errorf("%s: the report replaced %.6f node-hours (%.6f USD) of estimates; %.6f (%.6f USD) were estimated",
				tn.slug, c.Replaced.NodeHours, c.Replaced.USD, tn.estimated.NodeHours, tn.estimated.USD)
		}
		// In the ledger the estimates and their reversals net to nothing, and
		// the actual cost is what the cloud billed: one for one.
		u := w.usage(tn, today, today.Add(24*time.Hour))
		if q := u["cloud_compute_estimate"].Quantity; math.Abs(q) > 1e-9 {
			t.Errorf("%s's estimates today net to %.9f node-hours in the ledger after the cloud billed the day", tn.slug, q)
		}
		if a := u["cloud_cost_actual"].AmountUSD; cents(a) != cents(want[tn][today]) {
			t.Errorf("%s's ledger holds %.4f USD of actual cloud cost today, the cloud billed %.4f", tn.slug, a,
				want[tn][today])
		}
	}
	if rep.Overhead == nil || cents(usd(rep.Overhead.Billed)) != cents(0.055) {
		t.Errorf("the provider's overhead: %s; want the untagged load balancer's 0.055 USD", jsonOf(rep.Overhead))
	}
	// The two identities kept to their roles throughout: the hub queried
	// Cost Management and never touched the cluster's agent pools, the
	// controller the other way round.
	w.az.mu.Lock()
	queries, denied := w.az.queries, append([]string(nil), w.az.denied...)
	w.az.mu.Unlock()
	if queries == 0 {
		t.Error("the hub never queried Cost Management")
	}
	if len(denied) > 0 {
		t.Errorf("Azure refused calls for want of a role: %v", denied)
	}
	acme.billedToday, globex.billedToday = want[acme][today], want[globex][today]
}

// ── 7. exactly-once-across-restarts ───────────────────────────────────────

// exactlyOnceAcrossRestarts is phase 7. The hub is killed after Stripe applied
// a meter event of Acme's and before the hub recorded it, and started again
// with its billing clock past the claim the dead process held. Every usage
// hour and every final day of cloud cost then reaches Stripe once: one meter
// event per report, the held one answered from Stripe's idempotency memory,
// their sums the ledger's, every one for Acme's Stripe customer; and one
// invoice item per day, pool and kind of Acme's cloud cost. Then Globex
// leaves PayPal. The closing invoice the hub makes is held the same way,
// after PayPal made it; restarted, the hub finds it by its number and sends
// that one, and makes no other. It bills Globex's usage and the cloud cost
// of the final days before the one it is made on, and nothing of Acme's.
func (w *world) exactlyOnceAcrossRestarts() {
	t := w.t
	acme, globex := w.acme, w.globex
	st, pp := w.bill.stripe, w.bill.paypal

	// A run of Acme's that holds its task, so its executor time is metered,
	// a slice a minute, while the hub dies. The next meter event Stripe
	// applies — that run's time — Stripe answers to nobody: the hub that sent
	// it is killed while it waits, with the run still going on its runner.
	title := "Acme's run across a hub restart"
	held := w.addTask(acme, title, "acme-restart")
	w.bill.stripeGate.arm(http.MethodPost, "/v1/billing/meter_events")
	w.startRun(acme)
	w.awaitHeld(acme, title)
	select {
	case <-w.bill.stripeGate.held():
	case <-time.After(6 * time.Minute):
		t.Fatalf("no meter event reached Stripe in six minutes; journal: %s", jsonOf(w.journal(acme)))
	}
	heldKey, heldStatus, _ := w.bill.stripeGate.heldRequest()
	if heldStatus != http.StatusOK || heldKey == "" {
		t.Fatalf("the held meter event was answered %d (key %q)", heldStatus, heldKey)
	}
	w.killHub()
	t.Logf("killed the hub after Stripe applied the meter event %s, with Acme's run still going", heldKey)
	w.startHub(w.clock.get() + claimLease + 5*time.Minute)
	// The runner reconnects to the restarted hub, which adopts its run; the
	// run finishes there, and its time is metered to the end.
	w.release(acme, "acme-restart")
	w.awaitTask(acme, held, "done", 6*time.Minute)

	var rows []journalRow
	waitFor(t, "Acme's journal sent in full, the held report among it", 6*time.Minute, func() (bool, string) {
		rows = w.journal(acme)
		pending, sentHeld := 0, false
		for _, r := range rows {
			if r.State != "sent" {
				pending++
			}
			if billing.IdempotencyKey(r.Key) == heldKey && r.State == "sent" {
				sentHeld = true
			}
		}
		return pending == 0 && sentHeld && len(rows) > 0, fmt.Sprintf("%d rows, %d not sent, held sent %v",
			len(rows), pending, sentHeld)
	})
	w.awaitUsageReported(acme)
	rows = w.journal(acme)
	w.checkStripe(acme, rows, heldKey)
	for _, r := range st.MeterEvents() {
		if r.Payload["stripe_customer_id"] != acme.stripeCustomer {
			t.Errorf("a meter event for %q reached Stripe; the hub bills only Acme there", r.Payload["stripe_customer_id"])
		}
	}

	// Globex leaves PayPal: its closing invoice, held after PayPal made it.
	// PayPal holds an invoice of Globex's already, the one paid in phase 4;
	// what counts is what is made from here on.
	before := map[string]bool{}
	for _, inv := range pp.Invoices() {
		before[inv.ID] = true
	}
	w.bill.paypalGate.arm(http.MethodPost, "/v2/invoicing/invoices")
	w.api.must("DELETE", "/api/customers/"+globex.id+"/billing/account", nil, nil)
	select {
	case <-w.bill.paypalGate.held():
	case <-time.After(5 * time.Minute):
		t.Fatalf("Globex's closing invoice never reached PayPal; journal: %s", jsonOf(w.journal(globex)))
	}
	if _, status, _ := w.bill.paypalGate.heldRequest(); status/100 != 2 {
		t.Fatalf("PayPal answered the held invoice %d", status)
	}
	w.killHub()
	t.Log("killed the hub after PayPal made Globex's closing invoice")
	w.startHub(w.clock.get() + claimLease + 5*time.Minute)
	// One invoice made, drafts included, and that one sent: a second made
	// by the restarted hub would be a closing invoice billed twice.
	waitFor(t, "Globex's closing invoice sent", 6*time.Minute, func() (bool, string) {
		var made []string
		sent := 0
		for _, inv := range pp.Invoices() {
			if before[inv.ID] {
				continue
			}
			made = append(made, inv.ID+" "+inv.Status)
			if inv.Status != "DRAFT" {
				sent++
			}
		}
		for _, r := range w.journal(globex) {
			if r.Kind == "invoice" && r.State != "sent" && r.State != "skipped" {
				return false, fmt.Sprintf("invoice row %s %s: %s", r.Key, r.State, r.LastError)
			}
		}
		return len(made) == 1 && sent == 1, fmt.Sprintf("invoices made: %v", made)
	})
	w.checkPayPal(globex, before)
	for _, inv := range pp.Invoices() {
		if inv.Detail.Reference != "cloop-"+globex.id {
			t.Errorf("PayPal has invoice %s for %q; the hub billed only Globex there", inv.ID, inv.Detail.Reference)
		}
	}
	if n := len(w.journal(acme)); n == 0 || len(st.InvoiceItems()) == 0 {
		t.Errorf("nothing of Acme's reached Stripe's invoice items")
	}
}
