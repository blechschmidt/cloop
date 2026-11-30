package arch_test

// Two clocks a test build may move, and nothing else may.
//
// ui.SetBillingClock makes a hub bill ahead of the wall clock, and
// cloudcost.SetClock makes a cost sync run as if later. tests/serviceprovider
// needs both: an hour's usage is reported once the hour is over, a sender that
// died holds its claim for ten minutes, and a sync never asks about the day in
// progress, none of which a test can wait for. Its build of the CLI,
// tests/serviceprovider/sphub, sets them from variables of its own before
// running cloop's main.
//
// In cloop itself either would be a way to bill hours that have not ended, to
// send a report another process still holds, or to call a day final before
// Azure has finished billing it. So no file but that one may call them,
// including the tests of the packages that define them: a package test
// reaches the same clocks through the fields it owns.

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

// clockHooks are the hooks, by the package that defines them.
var clockHooks = map[string]string{
	"pkg/ui":        "SetBillingClock",
	"pkg/cloudcost": "SetClock",
}

// clockHookCaller is the one directory whose files may call them.
const clockHookCaller = "tests/serviceprovider/sphub"

func TestTheClockHooksAreCalledOnlyByTheServiceProviderBuild(t *testing.T) {
	root := repoRoot(t)
	mod := modulePath(t, root)
	calls, err := clockHookCalls(root, mod)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range calls {
		if c.dir != clockHookCaller {
			t.Errorf("%s calls %s: only %s may move a clock cloop bills by", c.file, c.hook, clockHookCaller)
			continue
		}
		seen[c.hook] = true
	}
	// The gate must see the calls it exists for, or it is blind.
	for pkg, fn := range clockHooks {
		if hook := pkg + "." + fn; !seen[hook] {
			t.Errorf("%s calls no %s any more: the gate is not seeing what it was written for", clockHookCaller, hook)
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
	write("cmd/root.go", "package cmd\nimport hub \""+mod+"/pkg/ui\"\nfunc f() { hub.SetBillingClock(nil) }\n")
	write("pkg/x/x_test.go", "package x\nimport \""+mod+"/pkg/cloudcost\"\nfunc g() { cloudcost.SetClock(nil) }\n")
	write(clockHookCaller+"/main.go", "package main\nimport \""+mod+"/pkg/ui\"\nfunc main() { ui.SetBillingClock(nil) }\n")
	write("pkg/y/y.go", "package y\nfunc SetClock(any) {}\nfunc h() { SetClock(nil) }\n")

	calls, err := clockHookCalls(root, mod)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range calls {
		got = append(got, c.file+" "+c.hook)
	}
	want := []string{"cmd/root.go pkg/ui.SetBillingClock", "pkg/x/x_test.go pkg/cloudcost.SetClock",
		clockHookCaller + "/main.go pkg/ui.SetBillingClock"}
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls found:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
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
		names := map[string]string{} // local name → hook
		for _, imp := range f.Imports {
			ip, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			pkg, ok := strings.CutPrefix(ip, mod+"/")
			if !ok {
				continue
			}
			fn, ok := clockHooks[pkg]
			if !ok {
				continue
			}
			local := filepath.Base(pkg)
			if imp.Name != nil {
				local = imp.Name.Name
			}
			names[local] = pkg + "." + fn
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
			hook, ok := names[x.Name]
			if !ok || !strings.HasSuffix(hook, "."+sel.Sel.Name) {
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
