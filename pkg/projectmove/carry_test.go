package projectmove

// What a move would actually carry away from the source — and the two ways it
// used to carry nothing in silence.
//
// Both were live on 2026-12-23, and together they cost pallium-go its work. The
// project had been bound at creation to a remote device; every run wrote in
// that device's working copy and the hub's own directory for the project held
// its state and nothing else. The device was removed from the hub; the cascade
// in DeleteExecutor dropped the binding, so the project read as unbound, which
// resolves to the hub's own, empty, directory. The move that followed captured
// a 1024-byte (empty) tar, seeded the target with it, and finished "done" with
// no blocker and no warning.

import (
	"errors"
	"testing"
	"time"
)

// removedOn is the record the hub keeps of a device removed while the project
// was bound to it.
func removedOn(id string) *RemovedSource {
	return &RemovedSource{
		ExecutorID:   id,
		ExecutorName: "edge",
		ExecutorKind: "remote",
		WorkDir:      "/var/lib/cloop-executor/work/app-d27e6948",
		BoundAt:      time.Date(2026, 11, 28, 23, 33, 0, 0, time.UTC),
		RemovedAt:    time.Date(2026, 12, 13, 22, 46, 0, 0, time.UTC),
	}
}

// emptyHubTree is the hub's directory for a project that only ever ran on a
// device: no repository, and under .cloop only what the hub itself wrote.
func emptyHubTree(f *fakeEnv) {
	f.binding = ""
	f.tree = Tree{Git: GitState{Dir: testProject.Path}, Files: FileInventory{
		Dir:        testProject.Path + "/.cloop",
		Categories: []FileCategory{{Name: FilesConfig, Files: 1, Bytes: 260}, {Name: FilesOther, Files: 8, Bytes: 88182}},
	}}
	f.hubEntries = nil
}

func TestCarriesNothing(t *testing.T) {
	runScenarios(t, []scenario{{
		// The pallium-go case, exactly.
		name: "work was on a device the hub no longer has",
		setup: func(f *fakeEnv) {
			emptyHubTree(f)
			f.removed = removedOn("AL1ieo5MPB5HtQfo")
		},
		target:  "dev2",
		blocked: true,
		wants: []want{{KindSourceRemoved, SeverityBlocker, "was removed from this hub"},
			{KindSourceRemoved, SeverityBlocker, "/var/lib/cloop-executor/work/app-d27e6948"},
			{KindSourceRemoved, SeverityBlocker, "abandon_source"}},
	}, {
		// Saying "that device is gone, move the project as the hub has it"
		// is exactly what abandon_source is for, and the report then says
		// what is left behind rather than refusing.
		name: "abandoning the source accepts the loss",
		setup: func(f *fakeEnv) {
			emptyHubTree(f)
			f.removed = removedOn("AL1ieo5MPB5HtQfo")
		},
		target: "dev2",
		opts:   Options{AbandonSource: true},
		none:   []Kind{KindSourceRemoved},
	}, {
		// A record is history, not a verdict: once the project's work is
		// back in the tree the move would carry it, and nothing is refused.
		name: "the hub's tree holds the work now",
		setup: func(f *fakeEnv) {
			f.binding = ""
			f.removed = removedOn("AL1ieo5MPB5HtQfo")
		},
		target: "dev2",
		none:   []Kind{KindSourceRemoved, KindNoRepository},
	}, {
		// A capture that carries the project's .cloop work is not an empty
		// one, even without a repository.
		name: "the tree holds work a move delivers",
		setup: func(f *fakeEnv) {
			emptyHubTree(f)
			f.removed = removedOn("AL1ieo5MPB5HtQfo")
			f.tree.Files.Categories = append(f.tree.Files.Categories,
				FileCategory{Name: FilesArtifacts, Files: 3, Bytes: 4096})
		},
		target: "dev2",
		none:   []Kind{KindSourceRemoved},
	}, {
		// No record: a project that never lost a binding is moved as before,
		// empty tree or not — a new project bound to a device at creation is
		// the ordinary case.
		name: "no record, nothing refused",
		setup: func(f *fakeEnv) {
			emptyHubTree(f)
		},
		target: "dev2",
		none:   []Kind{KindSourceRemoved, KindNoRepository},
	}, {
		// A read that fails must not refuse a move on its own, and must not
		// pass in silence either.
		name: "the record could not be read",
		setup: func(f *fakeEnv) {
			emptyHubTree(f)
			f.removedErr = errors.New("database is locked")
		},
		target: "dev2",
		wants:  []want{{KindSourceRemoved, SeverityWarning, "database is locked"}},
	}})
}

func TestWorkingCopyWithoutRepository(t *testing.T) {
	runScenarios(t, []scenario{{
		// A move carries a working copy as a git bundle (movegit.Capture
		// writes none for a directory with no .git), so a tree that is not a
		// repository travels no further than its .cloop files.
		name: "the hub's tree is not a repository and holds files",
		setup: func(f *fakeEnv) {
			emptyHubTree(f)
			f.hubEntries = []string{"Makefile", "cmd", "go.mod", "internal"}
		},
		target:  "dev2",
		blocked: true,
		wants: []want{{KindNoRepository, SeverityBlocker, "not a git repository"},
			{KindNoRepository, SeverityBlocker, "4 entr"},
			{KindNoRepository, SeverityBlocker, "git init"}},
	}, {
		name: "a repository is carried as it always was",
		setup: func(f *fakeEnv) {
			f.binding = ""
			f.hubEntries = []string{"go.mod"}
		},
		target: "dev2",
		none:   []Kind{KindNoRepository},
	}, {
		// The hub sees a device's git state and its .cloop inventory, never
		// the rest of its tree: it cannot say how much would be left behind,
		// only that whatever is there would be.
		name: "a device's working copy is not a repository",
		setup: func(f *fakeEnv) {
			f.binding = "dev1"
			f.deviceTree = &Tree{Git: GitState{Dir: "/var/lib/cloop-executor/work/app-d27e6948"}}
		},
		target: "dev2",
		wants:  []want{{KindNoRepository, SeverityWarning, "not a git repository"}},
	}, {
		// Nothing has ever worked there: there is nothing to leave behind.
		name: "a device that never ran the project",
		setup: func(f *fakeEnv) {
			f.binding = "dev1"
			f.deviceTree = &Tree{Absent: true}
		},
		target: "dev2",
		none:   []Kind{KindNoRepository},
	}, {
		// Source and target share the tree: nothing is captured and nothing
		// has to be a repository for that.
		name: "a move that captures nothing",
		setup: func(f *fakeEnv) {
			emptyHubTree(f)
			f.hubEntries = []string{"Makefile"}
			f.removed = removedOn("AL1ieo5MPB5HtQfo")
		},
		target: "box",
		none:   []Kind{KindNoRepository, KindSourceRemoved},
	}})
}
