package statedb

import "testing"

// Task 20559: a run asks for the option alone, at every call to a model; the
// dashboard reads it with the rest of the project. Both have to agree.
func TestExposeThinking(t *testing.T) {
	db := openTestDB(t)
	read := func() (alone, loaded bool) {
		t.Helper()
		alone, err := db.ExposeThinking()
		if err != nil {
			t.Fatal(err)
		}
		st, err := db.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		return alone, st.ExposeThinking
	}
	if alone, loaded := read(); alone || loaded {
		t.Errorf("before anybody set it: %v alone, %v with the project", alone, loaded)
	}
	for _, on := range []bool{true, true, false, false, true} {
		if err := db.SaveExposeThinking(on); err != nil {
			t.Fatal(err)
		}
		if alone, loaded := read(); alone != on || loaded != on {
			t.Errorf("stored %v: read %v alone, %v with the project", on, alone, loaded)
		}
	}
}

// A database that cannot be read is an error, not "off": the run keeps showing
// — or not showing — what it did.
func TestExposeThinkingReportsAnUnreadableDatabase(t *testing.T) {
	db := openTestDB(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if on, err := db.ExposeThinking(); err == nil {
		t.Errorf("a closed database answered %v", on)
	}
}
