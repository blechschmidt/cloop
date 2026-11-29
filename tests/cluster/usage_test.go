package cluster_test

// usage_test.go: the usage ledger on a hub cluster (Task 20524).
//
// Two members record the same run: the member holding the device's socket
// dispatches it and keeps its runtime meter alive, then dies; the other
// adopts the run, carries the meter on from where it stopped, and settles it.
// What only real processes show is that the two processes, each recording
// what it saw, leave the run's time on the ledger exactly once — every second
// between the dispatch and the end in one event, none in two — under the
// customer that owns the project, and that `cloop usage report` reads it back.
//
// The members slice run time by the second (metering.runtime_slice_seconds:
// 1 in their instance overlay), so a run of a few seconds is many events, some
// written by each member.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// usageRow is one executor_seconds event of the run.
type usageRow struct {
	occurred   int64 // unix microseconds
	quantity   float64
	recordedBy string
	customer   string
	project    string
	price      float64
}

// usageRows reads the run's executor time from the shared database, in the
// order it happened.
func (w *world) usageRows(runID string) []usageRow {
	w.t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(w.hubDir, ".cloop", "state.db")+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		w.t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT occurred_at, quantity, recorded_by, customer_id, project, unit_price FROM usage_events
		WHERE run_id = ? AND kind = 'executor_seconds' ORDER BY occurred_at`, runID)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	var out []usageRow
	for rows.Next() {
		var r usageRow
		if err := rows.Scan(&r.occurred, &r.quantity, &r.recordedBy, &r.customer, &r.project, &r.price); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestUsageLedgerOnAHubCluster(t *testing.T) {
	if os.Getenv(enableEnv) == "" {
		t.Skipf("%s is not set; this builds cloop and runs hub processes and an agent", enableEnv)
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is required for the stub harness")
	}
	w := newWorld(t)
	w.overlay = func(int) string {
		return "metering:\n  runtime_slice_seconds: 1\n  prices:\n    executor_hour_usd: 3.6\n"
	}
	w.initProjects()
	a := w.startHub()
	b := w.startHub()
	w.startLoadBalancer()
	st := w.waitCluster("two live members and a leader", func(s clusterStatus) bool {
		return s.live() == 2 && s.Leader != ""
	})
	a.id, b.id = w.memberFor(st, a.port), w.memberFor(st, b.port)
	// The project belongs to a customer: its usage is that customer's.
	w.run(w.hubDir, "customer", "create", "acme", "--name", "Acme Corp", "--reason", "cluster usage e2e")
	w.run(w.hubDir, "customer", "assign", "acme", "--project", w.projDir, "--reason", "cluster usage e2e")
	customerID, err := w.queryControlPlane(`SELECT id FROM customers WHERE slug = 'acme'`)
	if err != nil || customerID == "" {
		t.Fatalf("customer acme: %q, %v", customerID, err)
	}

	agentID := w.enrollAndStartAgent()
	st = w.waitCluster("the agent's socket to be recorded", func(s clusterStatus) bool {
		return s.owner("agent", agentID) != ""
	})
	holder := w.hubByID(st.owner("agent", agentID))
	other := a
	if holder == a {
		other = b
	}
	idx := w.projectIndex()
	// Through the member holding the agent's socket, which has it registered
	// already; the other learns of it a moment later.
	w.bindProjectVia(holder, idx, agentID)

	// ── The run, dispatched and metered by the member holding the agent ────
	dispatched := time.Now()
	if r := w.startRun(other, idx); r.status != http.StatusOK || r.servedBy != holder.id {
		t.Fatalf("POST /api/run = %d (served by %s): %s; want it dispatched by %s", r.status, short(r.servedBy), r.body,
			short(holder.id))
	}
	w.waitStubStarts(1)
	runID, err := w.queryControlPlane(`SELECT run_id FROM usage_meters WHERE project = ?`, w.projDir)
	if err != nil || runID == "" {
		t.Fatalf("no runtime meter for the project's run (%v)", err)
	}
	countBy := func(member string) int {
		n := 0
		for _, r := range w.usageRows(runID) {
			if r.recordedBy == member {
				n++
			}
		}
		return n
	}
	w.eventually("the dispatching member to record the run's first seconds", 60*time.Second, func() bool {
		return countBy(holder.id) >= 3
	})

	// ── It dies; the other member adopts the run and carries the meter on ─
	w.kill(holder, syscall.SIGKILL)
	killed := time.Now()
	w.waitClusterVia(other, "the run to be adopted by the surviving member", func(s clusterStatus) bool {
		return s.owner("run", w.projDir) == other.id
	})
	t.Logf("run %s adopted by hub %d %s after hub %d was killed", runID, other.port,
		time.Since(killed).Round(time.Millisecond), holder.port)
	w.eventually("the adopting member to record seconds of the run too", 60*time.Second, func() bool {
		return countBy(other.id) >= 3
	})

	// ── It finishes and is settled by the adopter ──────────────────────────
	if err := os.WriteFile(w.release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	w.waitTaskStatus(1, "done")
	w.waitProjectStatus("complete")
	w.eventually("the run's meter to be settled", 60*time.Second, func() bool {
		got, err := w.queryControlPlane(`SELECT state || '/' || close_reason FROM usage_meters WHERE run_id = ?`, runID)
		return err == nil && got == "closed/settled"
	})
	settled := time.Now()

	// ── The ledger holds the run's time once ───────────────────────────────
	if n, err := w.queryControlPlane(`SELECT COUNT(*) FROM usage_meters WHERE project = ?`, w.projDir); err != nil || n != "1" {
		t.Fatalf("%s runtime meters for one run (%v)", n, err)
	}
	startedAt, _ := w.queryControlPlane(`SELECT started_at FROM usage_meters WHERE run_id = ?`, runID)
	meteredTo, _ := w.queryControlPlane(`SELECT metered_to FROM usage_meters WHERE run_id = ?`, runID)
	var start, end int64
	fmt.Sscan(startedAt, &start)
	fmt.Sscan(meteredTo, &end)
	rows := w.usageRows(runID)
	at := start
	var total float64
	by := map[string]int{}
	// Quantities are seconds as floating point, so an event's end read back
	// from it can be a microsecond out; anything more is a gap or an overlap.
	const slack = 2
	for i, r := range rows {
		if d := r.occurred - at; d > slack || d < -slack {
			t.Fatalf("event %d starts at %d µs, want %d: the run's time has a gap or is counted twice\n%+v", i, r.occurred, at, rows)
		}
		if r.customer != customerID || r.project != w.projDir || math.Abs(r.price-0.001) > 1e-12 {
			t.Fatalf("event %d is %+v, want it acme's, of %s, at $0.001 a second", i, r, w.projDir)
		}
		at = r.occurred + int64(math.Round(r.quantity*1e6))
		total += r.quantity
		by[r.recordedBy]++
	}
	if d := at - end; d > slack || d < -slack {
		t.Fatalf("the events end at %d µs, the meter at %d", at, end)
	}
	if by[holder.id] == 0 || by[other.id] == 0 {
		t.Fatalf("events by member: %v; both members recorded the run, so both must have written some", by)
	}
	runTime := time.UnixMicro(end).Sub(time.UnixMicro(start))
	if lo, hi := 0.9*float64(settled.Sub(killed)), float64(settled.Sub(dispatched))+float64(5*time.Second); float64(runTime) < lo || float64(runTime) > hi {
		t.Fatalf("the run was metered for %s; it ran from %s to before %s", runTime, dispatched.Format(time.TimeOnly),
			settled.Format(time.TimeOnly))
	}
	t.Logf("run %s metered for %.1f s in %d events: %v", runID, total, len(rows), by)

	// ── `cloop usage report` reads it back ─────────────────────────────────
	out := w.runOut(w.hubDir, "usage", "report", "--customer", "acme", "--json",
		"--from", dispatched.Add(-time.Hour).UTC().Format(time.RFC3339))
	var rep struct {
		Customers []struct {
			Slug  string `json:"slug"`
			Usage []struct {
				Kind      string  `json:"kind"`
				Quantity  float64 `json:"quantity"`
				AmountUSD float64 `json:"amount_usd"`
			} `json:"usage"`
		} `json:"customers"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Customers) != 1 || rep.Customers[0].Slug != "acme" {
		t.Fatalf("usage report: %v\n%s", err, out)
	}
	found := false
	for _, u := range rep.Customers[0].Usage {
		if u.Kind == "executor_seconds" {
			found = true
			if math.Abs(u.Quantity-total) > 1e-6 || math.Abs(u.AmountUSD-total*0.001) > 1e-9 {
				t.Fatalf("the report has %v s at $%v, the ledger %v s", u.Quantity, u.AmountUSD, total)
			}
		}
	}
	if !found {
		t.Fatalf("the report has no executor time:\n%s", out)
	}
	if !strings.Contains(out, `"customer_id": "`+customerID+`"`) {
		t.Fatalf("the report does not name the customer's id:\n%s", out)
	}
}
