package container

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeEngine puts a docker on PATH that lists the given containers as cloop's
// and logs what it is asked.
func fakeEngine(t *testing.T, listed string) (log func() string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$@\" >> '" + path + "'\ncase \"$1\" in ps) printf '%s\\n' " + listed + ";; esac\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() string { b, _ := os.ReadFile(path); return string(b) }
}

func TestRemoveLeftoverRemovesOnlyCloopsOwnContainer(t *testing.T) {
	calls := fakeEngine(t, "cloop-pgo-1 cloop-pgo-12")
	if err := RemoveLeftover(context.Background(), RuntimeDocker, "cloop-pgo-1"); err != nil {
		t.Fatal(err)
	}
	if got := calls(); !strings.Contains(got, "label="+LabelManaged+"=true") || !strings.Contains(got, "rm --force cloop-pgo-1\n") {
		t.Errorf("the engine was asked:\n%s", got)
	}
}

func TestRemoveLeftoverLeavesWhatIsNotThere(t *testing.T) {
	// The engine's name filter matches a part of a name, and what it lists is
	// what carries cloop's label.
	calls := fakeEngine(t, "cloop-pgo-12")
	if err := RemoveLeftover(context.Background(), RuntimeDocker, "cloop-pgo-1"); err != nil {
		t.Errorf("a container that is already gone: %v", err)
	}
	if got := calls(); strings.Contains(got, "rm ") {
		t.Errorf("something was removed:\n%s", got)
	}
}

func TestRemoveLeftoverRefusesWhatItCannotName(t *testing.T) {
	calls := fakeEngine(t, "x")
	for _, c := range []struct{ engine, name string }{
		{RuntimeDocker, ""}, {RuntimeDocker, "--all"}, {"", "cloop-1"}, {"/bin/sh", "cloop-1"},
	} {
		if err := RemoveLeftover(context.Background(), c.engine, c.name); err == nil {
			t.Errorf("RemoveLeftover(%q, %q) was carried out", c.engine, c.name)
		}
	}
	if got := calls(); got != "" {
		t.Errorf("the engine was asked:\n%s", got)
	}
}
