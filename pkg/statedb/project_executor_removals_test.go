package statedb

// What a deleted executor's bindings leave behind.
//
// The bug these cover cost a project its work. pallium-go was bound at
// creation to a remote device and every run of it wrote in that device's
// working copy; the hub's own directory for the project held its state and
// nothing else, which is how a device-bound project is meant to look. The
// device was then removed from the hub, DeleteExecutor dropped the binding
// along with it, and from that moment nothing on the hub said where the
// project's work was. The move that followed read the hub's empty directory
// as the source and finished "done" having carried nothing.

import (
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
)

// TestDeleteExecutorRecordsWhereDeviceWorkWas: a device's bindings are
// recorded before they are dropped, with where on the device each project's
// working copy was.
func TestDeleteExecutorRecordsWhereDeviceWorkWas(t *testing.T) {
	db := openTestDB(t)
	if err := db.UpsertExecutor(ExecutorRow{
		ID: "dev1", Name: "edge", Kind: executor.KindRemoteAgent,
		Inventory: ExecutorInventory{WorkDirRoot: "/var/lib/cloop-executor/work"},
	}); err != nil {
		t.Fatalf("UpsertExecutor: %v", err)
	}
	for _, p := range []string{"/srv/a", "/srv/b"} {
		if err := db.BindProjectExecutor(p, "dev1", "admin@example.test"); err != nil {
			t.Fatalf("BindProjectExecutor(%s): %v", p, err)
		}
	}
	before := time.Now().Add(-time.Second)

	if err := db.DeleteExecutor("dev1"); err != nil {
		t.Fatalf("DeleteExecutor: %v", err)
	}

	// The cascade still happens: nothing stays pinned to an executor the hub
	// no longer has.
	if bindings, err := db.ListProjectExecutorBindings(); err != nil || len(bindings) != 0 {
		t.Fatalf("ListProjectExecutorBindings = %+v, %v; want none", bindings, err)
	}

	rec, ok, err := db.ProjectExecutorRemoval("/srv/a")
	if err != nil || !ok {
		t.Fatalf("ProjectExecutorRemoval(/srv/a) = %+v, %v, %v; want a record", rec, ok, err)
	}
	if rec.ExecutorID != "dev1" || rec.ExecutorName != "edge" || rec.ExecutorKind != executor.KindRemoteAgent {
		t.Errorf("recorded executor = %q/%q/%q, want dev1/edge/%s",
			rec.ExecutorID, rec.ExecutorName, rec.ExecutorKind, executor.KindRemoteAgent)
	}
	// Where to look on the device is the whole point of the record: a person
	// who still has the machine can copy the working copy back from there.
	want := "/var/lib/cloop-executor/work/" + executor.DeviceWorkDir("/srv/a")
	if rec.WorkDir != want {
		t.Errorf("recorded work dir = %q, want %q", rec.WorkDir, want)
	}
	if rec.BoundAt.IsZero() {
		t.Error("recorded bound_at is zero; the binding had one")
	}
	if rec.RemovedAt.Before(before) {
		t.Errorf("recorded removed_at = %s, want at or after %s", rec.RemovedAt, before)
	}

	of, err := db.ProjectExecutorRemovalsOf("dev1")
	if err != nil || len(of) != 2 {
		t.Fatalf("ProjectExecutorRemovalsOf(dev1) = %+v, %v; want both projects", of, err)
	}
	if of[0].ProjectPath != "/srv/a" || of[1].ProjectPath != "/srv/b" {
		t.Errorf("ProjectExecutorRemovalsOf order = %q, %q", of[0].ProjectPath, of[1].ProjectPath)
	}
	if of2, err := db.ProjectExecutorRemovalsOf("someone-else"); err != nil || len(of2) != 0 {
		t.Errorf("ProjectExecutorRemovalsOf(other) = %+v, %v; want none", of2, err)
	}
}

// TestDeleteExecutorRecordsNothingForHostSharedWork: an executor that worked
// in the hub's own directory for the project took nothing away with it, and a
// record saying otherwise would refuse moves that are perfectly safe.
func TestDeleteExecutorRecordsNothingForHostSharedWork(t *testing.T) {
	db := openTestDB(t)
	if err := db.UpsertExecutor(ExecutorRow{ID: "sandbox", Kind: "container"}); err != nil {
		t.Fatalf("UpsertExecutor: %v", err)
	}
	if err := db.BindProjectExecutor("/srv/a", "sandbox", ""); err != nil {
		t.Fatalf("BindProjectExecutor: %v", err)
	}
	if err := db.DeleteExecutor("sandbox"); err != nil {
		t.Fatalf("DeleteExecutor: %v", err)
	}
	if rec, ok, err := db.ProjectExecutorRemoval("/srv/a"); err != nil || ok {
		t.Fatalf("ProjectExecutorRemoval = %+v, %v, %v; want none for a container executor", rec, ok, err)
	}
}

// TestDeleteVirtualExecutorRecordsWhereWorkWas: a virtual executor runs on a
// device and shares its working copies, so its bindings cost the same.
func TestDeleteVirtualExecutorRecordsWhereWorkWas(t *testing.T) {
	db := openTestDB(t)
	if err := db.UpsertExecutor(ExecutorRow{
		ID: "dev1", Name: "edge", Kind: executor.KindRemoteAgent,
		Inventory: ExecutorInventory{WorkDirRoot: "/work"},
	}); err != nil {
		t.Fatalf("UpsertExecutor(device): %v", err)
	}
	if err := db.CreateVirtualExecutor(VirtualExecutor{
		ID: "vx-1", ParentID: "dev1", Name: "hsm", Spec: hsmSpec(), CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateVirtualExecutor: %v", err)
	}
	if err := db.BindProjectExecutor("/srv/a", "vx-1", ""); err != nil {
		t.Fatalf("BindProjectExecutor: %v", err)
	}

	if err := db.DeleteVirtualExecutor("vx-1"); err != nil {
		t.Fatalf("DeleteVirtualExecutor: %v", err)
	}
	rec, ok, err := db.ProjectExecutorRemoval("/srv/a")
	if err != nil || !ok {
		t.Fatalf("ProjectExecutorRemoval = %+v, %v, %v; want a record", rec, ok, err)
	}
	if rec.ExecutorID != "vx-1" || rec.ExecutorKind != executor.KindVirtual {
		t.Errorf("recorded executor = %q/%q, want vx-1/%s", rec.ExecutorID, rec.ExecutorKind, executor.KindVirtual)
	}
}

// TestProjectExecutorRemovalAbsent: a project that never lost a binding this
// way has no record, and that is not an error — the preflight reads "no
// record" as "nothing was lost", which must not be what a failed read says.
func TestProjectExecutorRemovalAbsent(t *testing.T) {
	db := openTestDB(t)
	if rec, ok, err := db.ProjectExecutorRemoval("/srv/never"); err != nil || ok {
		t.Fatalf("ProjectExecutorRemoval = %+v, %v, %v; want (zero, false, nil)", rec, ok, err)
	}
	if all, err := db.ListProjectExecutorRemovals(); err != nil || len(all) != 0 {
		t.Fatalf("ListProjectExecutorRemovals = %+v, %v; want none", all, err)
	}
}
