package ui

import (
	"regexp"
	"strings"
	"testing"
)

// TestDeferredScriptsAreOnDemand pins what makes a deferred script cost a
// first paint nothing (Task 20366): it is served at a content-addressed URL,
// named in a <meta> for the code that loads it, and fetched by nothing the
// browser loads unasked. And, because it runs outside the bundle's IIFE, it
// puts nothing on window but its entry point.
func TestDeferredScriptsAreOnDemand(t *testing.T) {
	set := loadAssets()
	if len(deferredScripts) == 0 || len(set.deferred) != len(deferredScripts) {
		t.Fatalf("%d deferred scripts declared, %d built", len(deferredScripts), len(set.deferred))
	}
	eager := map[string]bool{}
	for _, m := range assetRefRe.FindAllStringSubmatch(set.page.contents, -1) {
		eager[m[1]] = true
	}
	globalAssign := regexp.MustCompile(`window\.([A-Za-z_$][\w$]*)\s*=[^=]`)
	for _, d := range deferredScripts {
		stem := strings.TrimSuffix(d.token, ".js")
		meta := regexp.MustCompile(`<meta name="cloop-` + regexp.QuoteMeta(stem) + `-src" content="(/assets/` +
			regexp.QuoteMeta(stem) + `\.[0-9a-f]{16}\.js)">`).FindStringSubmatch(set.page.contents)
		var url string
		switch parent, nested := namedByDeferred(set, d.token); {
		case meta != nil:
			url = meta[1]
		case parent != "":
			// A sub-panel only another deferred script loads (Task 20523):
			// that script carries its URL, and the page nothing.
			url = nested
		default:
			t.Errorf("%s: the page names no cloop-%s-src <meta>, and no deferred script carries its URL", d.token, stem)
			continue
		}
		a := set.byPath[url]
		if a == nil {
			t.Errorf("%s: %s, which the <meta> names, is not served", d.token, url)
			continue
		}
		if eager[url] {
			t.Errorf("%s is referenced by a src or href, so every first paint fetches it", url)
		}
		if a.contents != set.deferred[d.token].served {
			t.Errorf("%s serves something other than the stripped %s", url, d.path)
		}
		var globals []string
		for _, m := range globalAssign.FindAllStringSubmatch(set.deferred[d.token].raw, -1) {
			globals = append(globals, m[1])
		}
		if len(globals) != 1 {
			t.Errorf("%s assigns %d names on window (%v), want exactly its entry point", d.path, len(globals), globals)
		}
		if !strings.HasPrefix(strings.TrimSpace(stripLeadingComments(set.deferred[d.token].raw)), "(function () {") {
			t.Errorf("%s is not wrapped in an IIFE, so its helpers would be globals", d.path)
		}
	}
}

// namedByDeferred returns the deferred script that carries token's URL —
// its {{asset:…}} placeholder filled in by buildAssets — and the URL, or "".
func namedByDeferred(set *assetSet, token string) (string, string) {
	stem := strings.TrimSuffix(token, ".js")
	re := regexp.MustCompile(`/assets/` + regexp.QuoteMeta(stem) + `\.[0-9a-f]{16}\.js`)
	for _, d := range deferredScripts {
		if d.token == token {
			continue
		}
		if url := re.FindString(set.deferred[d.token].served); url != "" {
			return d.token, url
		}
	}
	return "", ""
}

// TestADeferredScriptNamesAnotherByItsServedURL pins the arrangement that
// lets a sub-panel skip the page's <meta> (Task 20523): every {{asset:…}} in
// a deferred script is filled in, with the URL the named script is served at.
func TestADeferredScriptNamesAnotherByItsServedURL(t *testing.T) {
	set := loadAssets()
	for _, d := range deferredScripts {
		if strings.Contains(set.deferred[d.token].served, "{{asset:") {
			t.Errorf("%s still carries an {{asset:…}} placeholder: it names a script queued after it, or none", d.path)
		}
	}
	parent, url := namedByDeferred(set, "customers.js")
	if parent != "settings.js" || set.byPath[url] == nil || set.byPath[url].contents != set.deferred["customers.js"].served {
		t.Fatalf("settings.js should carry the URL customers.js is served at: parent %q, url %q", parent, url)
	}
	if strings.Contains(set.page.contents, "cloop-customers-src") {
		t.Fatal("the page names customers.js: a first paint pays for a sub-panel of Settings")
	}
}

// stripLeadingComments drops the //-comment header a fragment opens with.
func stripLeadingComments(src string) string {
	lines := strings.Split(src, "\n")
	for i, l := range lines {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "//") {
			return strings.Join(lines[i:], "\n")
		}
	}
	return ""
}

// mountedFunctions returns the names a deferred script hands mountPanel — the
// keys of the object literal in its `h.mount({...}` call — or nil when it
// never calls it.
func mountedFunctions(src string) map[string]bool {
	m := regexp.MustCompile(`h\.mount\(\{([^}]*)\}`).FindStringSubmatch(src)
	if m == nil {
		return nil
	}
	out := map[string]bool{}
	for _, f := range strings.Split(m[1], ",") {
		if i := strings.Index(f, ":"); i >= 0 {
			f = f[:i]
		}
		if f = strings.TrimSpace(f); f != "" {
			out[f] = true
		}
	}
	return out
}

// TestDeferredPanelsRouteEveryAction pins the wiring that replaced inline
// handlers in the markup Task 20386 moved into deferred scripts. A deferred
// script may put nothing on window, so its markup names its handlers in
// data-act, data-change, data-input, data-enter and data-dismiss, and
// mountPanel looks each name up among the functions the panel mounts. A name
// the panel does not mount is a control that throws on every press — the bug
// class of Tasks 20033 and 20065, moved somewhere the old gate cannot see.
func TestDeferredPanelsRouteEveryAction(t *testing.T) {
	set := loadAssets()
	routed := regexp.MustCompile(`data-(?:act|change|input|enter|dismiss)="([A-Za-z_$][\w$]*)"`)
	mounting := 0
	for _, d := range deferredScripts {
		src := set.deferred[d.token].raw
		fns := mountedFunctions(src)
		if fns == nil {
			// The panels before Task 20386 (members.js, harness.js, …) draw
			// into markup the page already has and dispatch their own
			// controls; mountPanel does not route them.
			continue
		}
		names := routed.FindAllStringSubmatch(src, -1)
		mounting++
		for _, n := range names {
			if !fns[n[1]] {
				t.Errorf("%s: a control names %q, which its panel does not mount — pressing it throws", d.path, n[1])
			}
		}
		// A data-action in the moved markup is the bundle's, not the panel's:
		// TestDashboard_EveryActionIsRegistered holds it to the registry, and
		// an inline handler there would not run at all (Task 20408).
	}
	if mounting < 7 {
		t.Fatalf("only %d deferred scripts mount markup; the seven of Task 20386 should, so this gate "+
			"has gone vacuous", mounting)
	}
}

// TestDeferredTabsAndShimsResolve checks the other two ends of the move. Every
// tab openDeferredTab loads is an empty panel in index.html — the markup
// arrives with its script — that the script mounts into; and every
// panelAct('<panel>', '<fn>') a bundled control calls names a deferred script
// that mounts that function.
func TestDeferredTabsAndShimsResolve(t *testing.T) {
	set := loadAssets()
	m := regexp.MustCompile(`const DEFERRED_TABS = \[([^\]]*)\]`).FindStringSubmatch(set.bundle)
	if m == nil {
		t.Fatal("01-overview.js no longer declares DEFERRED_TABS; this gate reads it")
	}
	tabs := regexp.MustCompile(`'([a-z-]+)'`).FindAllStringSubmatch(m[1], -1)
	if len(tabs) < 6 {
		t.Fatalf("DEFERRED_TABS names %d tabs, want the six of Task 20386", len(tabs))
	}
	for _, tb := range tabs {
		name := tb[1]
		d, ok := set.deferred[name+".js"]
		if !ok {
			t.Errorf("tab %s is deferred but no deferred script %s.js exists", name, name)
			continue
		}
		if !strings.Contains(set.renderedPage, `<div id="tab-`+name+`" class="tab-panel"></div>`) {
			t.Errorf("index.html's tab-%s panel is not empty: its markup belongs in %s.js, or first "+
				"paint carries it", name, name)
		}
		if !regexp.MustCompile(`h\.mount\(\{[^}]*\}, '` + regexp.QuoteMeta(name) + `'`).MatchString(d.raw) {
			t.Errorf("%s.js does not mount into tab-%s, so opening the tab shows nothing", name, name)
		}
		if fns := mountedFunctions(d.raw); !fns["open"] {
			t.Errorf("%s.js mounts no open(), which openDeferredTab runs on every visit", name)
		}
	}

	shims := regexp.MustCompile(`panelAct\(\\?'([a-z]+)\\?',\s*\\?'([A-Za-z_$][\w$]*)\\?'`)
	calls := shims.FindAllStringSubmatch(set.renderedPage+set.bundle+deferredSource(), -1)
	// The executor cards' actions are each fwd('fn') in deferred/executors.js
	// since Task 20456 (execAct in 23-executors.js before it), which is
	// panelAct('execadmin', 'fn', <the card's index>) (Task 20408).
	cards := 0
	for _, m := range regexp.MustCompile(`\bfwd\('([A-Za-z_$][\w$]*)'\)`).FindAllStringSubmatch(set.deferred["executors.js"].raw, -1) {
		calls = append(calls, []string{m[0], "execadmin", m[1]})
		cards++
	}
	if cards < 7 || len(calls) < 8 {
		t.Fatalf("found %d panelAct calls, %d of them the executor cards'; the cards alone make seven, so "+
			"this gate has gone vacuous", len(calls), cards)
	}
	for _, c := range calls {
		d, ok := set.deferred[c[1]+".js"]
		if !ok {
			t.Errorf("panelAct('%s', '%s') names no deferred script", c[1], c[2])
			continue
		}
		if !mountedFunctions(d.raw)[c[2]] {
			t.Errorf("panelAct('%s', '%s'): %s.js does not mount %s, so the control does nothing",
				c[1], c[2], c[1], c[2])
		}
	}
}
