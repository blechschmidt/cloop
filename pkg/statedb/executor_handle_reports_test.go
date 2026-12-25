package statedb

import (
	"bytes"
	"testing"
	"time"
)

func TestExecutorHandleReportRoundTrips(t *testing.T) {
	db := openFresh(t)
	at := time.Date(2026, 12, 25, 2, 13, 43, 0, time.UTC)

	if _, ok, err := db.ExecutorHandleReport("edge", "h1"); err != nil || ok {
		t.Fatalf("a workload that never reported = %v, %v; want no report and no error", ok, err)
	}
	first := ExecutorHandleReportRow{ExecutorID: "edge", HandleID: "h1", Interim: true, Data: []byte("plan, 1 done"), ReceivedAt: at}
	if err := db.PutExecutorHandleReport(first); err != nil {
		t.Fatal(err)
	}
	// The same handle id on another executor is another workload.
	other := ExecutorHandleReportRow{ExecutorID: "edge-2", HandleID: "h1", Interim: true, Data: []byte("somebody else's"), ReceivedAt: at}
	if err := db.PutExecutorHandleReport(other); err != nil {
		t.Fatal(err)
	}
	// The next report replaces it, and the outcome replaces that.
	last := ExecutorHandleReportRow{ExecutorID: "edge", HandleID: "h1", Data: []byte("outcome"), Error: "partly", ReceivedAt: at.Add(time.Hour)}
	if err := db.PutExecutorHandleReport(last); err != nil {
		t.Fatal(err)
	}
	got, ok, err := db.ExecutorHandleReport("edge", "h1")
	if err != nil || !ok {
		t.Fatalf("read the report back: %v, %v", ok, err)
	}
	if got.Interim || !bytes.Equal(got.Data, last.Data) || got.Error != "partly" || !got.ReceivedAt.Equal(last.ReceivedAt) {
		t.Errorf("report = %+v, want %+v", got, last)
	}

	if err := db.DeleteExecutorHandleReport("edge", "h1"); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteExecutorHandleReport("edge", "h1"); err != nil {
		t.Errorf("deleting a report twice: %v", err)
	}
	if _, ok, _ := db.ExecutorHandleReport("edge", "h1"); ok {
		t.Error("the report is still there after it was deleted")
	}
	if got, ok, _ := db.ExecutorHandleReport("edge-2", "h1"); !ok || string(got.Data) != "somebody else's" {
		t.Errorf("the other executor's report = %q, %v; want it untouched", got.Data, ok)
	}
	if err := db.PutExecutorHandleReport(ExecutorHandleReportRow{HandleID: "h1"}); err == nil {
		t.Error("a report naming no executor was stored")
	}
}

// A report nobody collected goes in time. One whose workload is still tracked
// does not: a run may work on one task for as long as it likes.
func TestStaleHandleReportsArePrunedUnlessTheirWorkloadIsTracked(t *testing.T) {
	db := openFresh(t)
	now := time.Date(2026, 12, 25, 6, 0, 0, 0, time.UTC)
	old := now.Add(-staleHandleReportAge - time.Hour)
	if err := db.PutExecutorHandle(ExecutorHandleRow{HandleID: "tracked", ExecutorID: "edge", ExternalID: "tracked", StartedAt: old}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"tracked", "forgotten"} {
		if err := db.PutExecutorHandleReport(ExecutorHandleReportRow{ExecutorID: "edge", HandleID: id, Interim: true, Data: []byte(id), ReceivedAt: old}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.PutExecutorHandleReport(ExecutorHandleReportRow{ExecutorID: "edge", HandleID: "new", Interim: true, Data: []byte("new"), ReceivedAt: now}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"tracked": true, "forgotten": false, "new": true} {
		if _, ok, err := db.ExecutorHandleReport("edge", id); err != nil || ok != want {
			t.Errorf("report of %q kept = %v (%v), want %v", id, ok, err, want)
		}
	}
}
