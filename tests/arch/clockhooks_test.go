package arch_test

// Clocks a test build may move, and nothing else may.
//
// ui.SetBillingClock makes a hub bill ahead of the wall clock, and
// cloudcost.SetClock makes a cost sync run as if later. tests/serviceprovider
// needs both: an hour's usage is reported once the hour is over, a sender that
// died holds its claim for ten minutes, and a sync never asks about the day in
// progress, none of which a test can wait for. Its build of the CLI,
// tests/serviceprovider/sphub, sets them from variables of its own before
// running cloop's main.
//
// ui.SetScheduleClock makes a hub fire its schedules by a clock the test
// moves. tests/schedule needs it: a schedule fires again five minutes later at
// the soonest, and a firing counts as missed only once it is more than ten
// minutes late. Its build of the CLI, tests/schedule/schedhub, sets it before
// running cloop's main.
//
// In cloop itself the billing clocks would be a way to bill hours that have
// not ended, to send a report another process still holds, or to call a day
// final before Azure has finished billing it; the schedule clock a way to fire
// a schedule before its time, or to call a firing missed that was not. So no
// file but the one build each hook is for may call it, including the tests of
// the packages that define them: a package test reaches the same clocks
// through the fields it owns.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// clockHook is one hook: the package that defines it, its name, and the one
// directory whose files may call it.
type clockHook struct {
	pkg, fn, caller string
}

func (h clockHook) name() string { return h.pkg + "." + h.fn }

// clockHooks are the hooks.
var clockHooks = []clockHook{
	{pkg: "pkg/ui", fn: "SetBillingClock", caller: "tests/serviceprovider/sphub"},
	{pkg: "pkg/cloudcost", fn: "SetClock", caller: "tests/serviceprovider/sphub"},
	{pkg: "pkg/ui", fn: "SetScheduleClock", caller: "tests/schedule/schedhub"},
}

// clockHookCallerOf is the directory whose files may call hook.
func clockHookCallerOf(hook string) string {
	for _, h := range clockHooks {
		if h.name() == hook {
			return h.caller
		}
	}
	return ""
}

func TestTheClockHooksAreCalledOnlyByTheirTestBuilds(t *testing.T) {
	root := repoRoot(t)
	mod := modulePath(t, root)
	calls, err := clockHookCalls(root, mod)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range calls {
		if caller := clockHookCallerOf(c.hook); c.dir != caller {
			t.Errorf("%s calls %s: only %s may move that clock", c.file, c.hook, caller)
			continue
		}
		seen[c.hook] = true
	}
	// The gate must see the calls it exists for, or it is blind.
	for _, h := range clockHooks {
		if !seen[h.name()] {
			t.Errorf("%s calls no %s any more: the gate is not seeing what it was written for", h.caller, h.name())
		}
	}
}

// The gate must flag a call anywhere else, by any import name.
func TestTheClockHookGateFlagsACallElsewhere(t *testing.T) {
	root := t.TempDir()
	const mod = "example.com/m"
	write := func(rel, src string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module "+mod+"\n")
	const sphub, schedhub = "tests/serviceprovider/sphub", "tests/schedule/schedhub"
	write("cmd/root.go", "package cmd\nimport hub \""+mod+"/pkg/ui\"\nfunc f() { hub.SetBillingClock(nil) }\n")
	write("pkg/x/x_test.go", "package x\nimport \""+mod+"/pkg/cloudcost\"\nfunc g() { cloudcost.SetClock(nil) }\n")
	write(sphub+"/main.go", "package main\nimport \""+mod+"/pkg/ui\"\nfunc main() { ui.SetBillingClock(nil) }\n")
	// The schedule clock's build calling the billing clock, and the billing
	// clock's build the schedule clock: each is a call from the wrong place.
	write(schedhub+"/main.go", "package main\nimport \""+mod+"/pkg/ui\"\n"+
		"func main() { ui.SetScheduleClock(nil); ui.SetBillingClock(nil) }\n")
	write(sphub+"/extra.go", "package main\nimport u \""+mod+"/pkg/ui\"\nfunc x() { u.SetScheduleClock(nil) }\n")
	write("pkg/y/y.go", "package y\nfunc SetClock(any) {}\nfunc h() { SetClock(nil) }\n")

	calls, err := clockHookCalls(root, mod)
	if err != nil {
		t.Fatal(err)
	}
	var got, wrong []string
	for _, c := range calls {
		got = append(got, c.file+" "+c.hook)
		if c.dir != clockHookCallerOf(c.hook) {
			wrong = append(wrong, c.file+" "+c.hook)
		}
	}
	want := []string{"cmd/root.go pkg/ui.SetBillingClock", "pkg/x/x_test.go pkg/cloudcost.SetClock",
		sphub + "/main.go pkg/ui.SetBillingClock", sphub + "/extra.go pkg/ui.SetScheduleClock",
		schedhub + "/main.go pkg/ui.SetScheduleClock", schedhub + "/main.go pkg/ui.SetBillingClock"}
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls found:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	wantWrong := []string{"cmd/root.go pkg/ui.SetBillingClock", "pkg/x/x_test.go pkg/cloudcost.SetClock",
		sphub + "/extra.go pkg/ui.SetScheduleClock", schedhub + "/main.go pkg/ui.SetBillingClock"}
	sort.Strings(wantWrong)
	sort.Strings(wrong)
	if strings.Join(wrong, "\n") != strings.Join(wantWrong, "\n") {
		t.Fatalf("calls from the wrong place:\n%s\nwant:\n%s", strings.Join(wrong, "\n"), strings.Join(wantWrong, "\n"))
	}
}

// clockHookCall is one call of a hook.
type clockHookCall struct {
	file, dir, hook string
}

// clockHookCalls lists every call of a hook in a Go file under root, tests
// included, sorted by file.
func clockHookCalls(root, mod string) ([]clockHookCall, error) {
	var out []clockHookCall
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor":
				return filepath.SkipDir
			}
			if path != root {
				if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
					return filepath.SkipDir // another module
				}
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil // not Go this gate can read; the build says what is wrong with it
		}
		names := map[string]string{} // local name → a package that defines a hook
		for _, imp := range f.Imports {
			ip, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			pkg, ok := strings.CutPrefix(ip, mod+"/")
			if !ok {
				continue
			}
			defines := false
			for _, h := range clockHooks {
				defines = defines || h.pkg == pkg
			}
			if !defines {
				continue
			}
			local := filepath.Base(pkg)
			if imp.Name != nil {
				local = imp.Name.Name
			}
			names[local] = pkg
		}
		if len(names) == 0 {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			x, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			pkg, ok := names[x.Name]
			if !ok {
				return true
			}
			hook := pkg + "." + sel.Sel.Name
			if clockHookCallerOf(hook) == "" {
				return true
			}
			out = append(out, clockHookCall{file: rel, dir: filepath.ToSlash(filepath.Dir(rel)), hook: hook})
			return true
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].file < out[j].file })
	return out, err
}
