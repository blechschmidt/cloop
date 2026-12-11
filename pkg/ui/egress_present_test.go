package ui

import (
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/egressbroker"
	"github.com/blechschmidt/cloop/pkg/gitproxy"
)

// TestPresentedCredentialsJoinTheRunsRedactionAndPushScan (Task 20538): what
// the egress proxy presents on a run's behalf is scrubbed from the run's output
// — held for the workload's handle when it is presented before the workload
// started — and refused in the run's pushes, and in no other run's.
func TestPresentedCredentialsJoinTheRunsRedactionAndPushScan(t *testing.T) {
	svc := withPushScanProxy(t, gitproxy.ScanValues)
	sess := &egressbroker.Session{ID: "sess_presented", RunID: "run_presented"}
	egr := &runEgress{sess: sess, workDir: t.TempDir()}
	liveEgress.add(egr)
	t.Cleanup(func() { liveEgress.remove(egr) })

	early, late := "presented-value-early-0001", "presented-value-late-0002"
	recordPresentedCredential(egressbroker.Presented{SessionID: sess.ID, RunID: sess.RunID, BindingID: "ibd_1",
		SecretName: "api-token", Values: []string{early}})
	ex := &takeoverExecutor{id: "exec-presented", done: make(chan struct{})}
	egr.bindHandle(ex, "handle-presented")
	if got := ex.scrub("handle-presented", "token="+early); strings.Contains(got, early) {
		t.Errorf("a value presented before the workload started is not scrubbed from its output: %q", got)
	}
	recordPresentedCredential(egressbroker.Presented{SessionID: sess.ID, RunID: sess.RunID, BindingID: "ibd_2",
		SecretName: "files-token", Values: []string{late}})
	if got := ex.scrub("handle-presented", "token="+late); strings.Contains(got, late) {
		t.Errorf("a value presented while the workload runs is not scrubbed from its output: %q", got)
	}

	scan := svc.pushScanFor(mintFor(t, svc, "run_presented", ""))
	for _, v := range []string{early, late} {
		if !scanHas(scan, v) {
			t.Errorf("the run's pushes are not scanned for %q", v)
		}
	}
	if other := svc.pushScanFor(mintFor(t, svc, "run_other", "")); scanHas(other, early) || scanHas(other, late) {
		t.Error("another run's pushes are scanned for what was presented for this one")
	}

	// A session the hub does not hold, and an empty presentation, change
	// nothing and do not panic.
	recordPresentedCredential(egressbroker.Presented{SessionID: "sess_unknown", RunID: "run_unknown"})
	recordPresentedCredential(egressbroker.Presented{SessionID: "sess_unknown", Values: []string{"orphan-value-0003"}})
}
