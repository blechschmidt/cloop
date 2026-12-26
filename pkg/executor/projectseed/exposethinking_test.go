package projectseed

import (
	"testing"

	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
)

// TestSeedCarriesExposeThinking: a run on an executor that cannot read the
// hub's database shows what its agent thinks exactly when the project says so
// (Task 20559). The option is stored apart from the rest of the project, so it
// would be easy for a seed to leave behind; and a device's workspace is kept
// between runs, so one that served a run while the option was on has to forget
// it when the next seed says off.
func TestSeedCarriesExposeThinking(t *testing.T) {
	isolateHome(t)
	hub := hubProject(t, &state.ProjectState{
		Goal: "g", Plan: &pm.Plan{Goal: "g", Tasks: []*pm.Task{{ID: 1, Title: "t", Status: pm.TaskPending}}},
	})
	if err := state.SetExposeThinking(hub, true); err != nil {
		t.Fatal(err)
	}
	dev := onDevice(t, seedFromHub(t, hub), func(_ string, st *state.ProjectState) {
		if !st.ExposeThinking {
			t.Error("the project exposes thinking, and its run on the device does not know")
		}
	})

	if err := state.SetExposeThinking(hub, false); err != nil {
		t.Fatal(err)
	}
	if err := Write(dev, seedFromHub(t, hub)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	st, err := state.Load(dev)
	if err != nil {
		t.Fatal(err)
	}
	if st.ExposeThinking {
		t.Error("the option was switched off, and the device's next run still exposes thinking")
	}
}
