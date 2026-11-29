package ui

// Settings → Customer and the invitation page in a real browser (Task 20523),
// at a desktop window and a 360 px phone. customer_admin_test.go proves the
// hub's half; this proves the page's: the section's script arrives with
// Settings for a customer's administrator and never for its members, the
// section shows that customer and nothing of another, its controls change
// what the hub holds, nothing on it is wider than the screen, and an
// invitation's link lets its person join with one press. Skips without Chrome
// or node, like the other browser gates here. CUSTOMERS_SHOTS=<dir> keeps the
// screenshots.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/customer"
)

type customersBrowserFit struct {
	Width      int      `json:"width"`
	OverflowPx int      `json:"overflow_px"`
	Outside    []string `json:"outside"`
	Controls   int      `json:"controls"`
	Covered    []string `json:"covered"`
}

type customersBrowserView struct {
	MetaBefore     bool                `json:"meta_before"`
	AfterAsking    bool                `json:"after_asking"`
	Scripts        int                 `json:"scripts"`
	Badge          string              `json:"badge"`
	People         []string            `json:"people"`
	Teams          []string            `json:"teams"`
	RolesExplained int                 `json:"roles_explained"`
	Text           string              `json:"text"`
	Fit            customersBrowserFit `json:"fit"`
}

type customersBrowserState struct {
	Teams       map[string][]string `json:"teams"`
	Shares      map[string]string   `json:"shares"`
	Members     map[string]string   `json:"members"`
	Invitations map[string]string   `json:"invitations"`
	TeamNames   map[string]string   `json:"team_names"`
}

type customersBrowserResult struct {
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
	Member struct {
		SectionShown bool `json:"section_shown"`
		Scripts      int  `json:"scripts"`
	} `json:"member"`
	Desktop         customersBrowserView  `json:"desktop"`
	Phone           customersBrowserView  `json:"phone"`
	ServerAfterTeam customersBrowserState `json:"server_after_team"`
	Link            string                `json:"link"`
	Invitations     []string              `json:"invitations"`
	FitAfter        customersBrowserFit   `json:"fit_after"`
	InvitePage      struct {
		Title      string `json:"title"`
		Customer   string `json:"customer"`
		Role       string `json:"role"`
		Hash       string `json:"hash"`
		Href       string `json:"href"`
		Warns      bool   `json:"warns"`
		OverflowPx int    `json:"overflow_px"`
		Width      int    `json:"width"`
	} `json:"invite_page"`
	Joined struct {
		Title  string  `json:"title"`
		Lead   string  `json:"lead"`
		Stored *string `json:"stored"`
	} `json:"joined"`
	ServerAfterJoin customersBrowserState `json:"server_after_join"`
	Dialogs         []string              `json:"dialogs"`
}

func TestCustomerSectionInBrowser(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("no Chrome/Chromium installed")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the browser")
	}
	t.Setenv("HOME", t.TempDir())
	f := newCustomerAdminFixture(t)

	control := http.NewServeMux()
	control.HandleFunc("GET /state", func(w http.ResponseWriter, r *http.Request) {
		_ = f.srv.teamStore().Refresh()
		_ = f.srv.customerStore().Refresh()
		st := customersBrowserState{Teams: map[string][]string{}, Shares: map[string]string{}, Members: map[string]string{},
			Invitations: map[string]string{}, TeamNames: map[string]string{}}
		for _, team := range f.srv.teamStore().All() {
			if team.CustomerID != f.acme.ID {
				continue
			}
			people := []string{}
			for _, m := range team.Members {
				people = append(people, m.IdentityKey)
			}
			st.Teams[team.Slug] = people
			st.TeamNames[team.Slug] = team.Name
		}
		for _, m := range f.srv.memberStore().MembersOf(f.acmeProject) {
			st.Shares[m.IdentityKey] = string(m.Role)
		}
		if c, ok := f.srv.customerStore().Get("acme"); ok {
			for _, m := range c.Members {
				st.Members[m.IdentityKey] = m.Role
			}
		}
		if invs, err := f.srv.customerStore().Invitations("acme", 0); err == nil {
			for _, inv := range invs {
				st.Invitations[inv.Email] = inv.Status
			}
		}
		_ = json.NewEncoder(w).Encode(st)
	})
	ctl := httptest.NewServer(control)
	defer ctl.Close()

	cookies, _ := json.Marshal(map[string]string{
		"ada": sessionCookie(t, f.clients[acmeAdminEmail], f.ts.URL),
		"mo":  sessionCookie(t, f.clients[acmeMemberEmail], f.ts.URL),
		"nia": sessionCookie(t, f.clients[inviteeEmail], f.ts.URL),
	})
	cmd := exec.Command(node, mustAbs(t, "testdata/customers_browser.js"), chrome, f.ts.URL, ctl.URL, f.acmeProject)
	cmd.Env = append(os.Environ(), "CUSTOMERS_COOKIES="+string(cookies))
	out, err := cmd.Output()
	if os.Getenv("CUSTOMERS_BROWSER_DEBUG") != "" {
		t.Logf("driver output:\n%s", out)
	}
	if err != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("driving the browser failed: %v\nstdout:\n%s\nstderr:\n%s", err, out, stderr)
	}
	var got customersBrowserResult
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decoding results: %v\nraw:\n%s", err, out)
	}
	if got.Error != nil {
		t.Fatalf("driver: %s\npartial results:\n%s", got.Error.Message, out)
	}

	if got.Member.SectionShown || got.Member.Scripts != 0 {
		t.Errorf("acme's member: section shown %v, customers.js fetched %d time(s) — want neither", got.Member.SectionShown, got.Member.Scripts)
	}
	for name, v := range map[string]customersBrowserView{"desktop": got.Desktop, "phone": got.Phone} {
		if v.MetaBefore || !v.AfterAsking || v.Scripts != 1 {
			t.Errorf("%s: the served page names customers.js (%v), it was fetched before Settings asked for the customers (%v), "+
				"or %d times", name, v.MetaBefore, !v.AfterAsking, v.Scripts)
		}
		if !strings.Contains(v.Badge, "Acme") || strings.Join(v.People, ",") != acmeAdminEmail+","+acmeMemberEmail {
			t.Errorf("%s: badge %q, people %v", name, v.Badge, v.People)
		}
		if len(v.Teams) < 2 || v.Teams[0] != f.acme.ID || indexOf(v.Teams, "acme-devs") < 0 || indexOf(v.Teams, "bolt-ops") >= 0 || indexOf(v.Teams, "sre") >= 0 {
			t.Errorf("%s: teams %v — want everyone in acme first, acme-devs, and none of bolt's or the hub's", name, v.Teams)
		}
		if strings.Contains(v.Text, "Bolt") || strings.Contains(v.Text, boltEmail) || v.RolesExplained < 6 {
			t.Errorf("%s: the section names bolt, or explains %d roles:\n%s", name, v.RolesExplained, v.Text)
		}
		if v.Fit.OverflowPx > 0 || len(v.Fit.Outside) > 0 || len(v.Fit.Covered) > 0 || v.Fit.Controls < 8 {
			t.Errorf("%s (%d px): the page overflows by %d px, outside the screen %v, covered %v, %d controls",
				name, v.Fit.Width, v.Fit.OverflowPx, v.Fit.Outside, v.Fit.Covered, v.Fit.Controls)
		}
	}
	if got.Phone.Fit.Width != 360 || got.Desktop.Fit.Width != 1280 {
		t.Errorf("measured at %d and %d px, want 1280 and 360", got.Desktop.Fit.Width, got.Phone.Fit.Width)
	}
	if fit := got.FitAfter; fit.OverflowPx > 0 || len(fit.Outside) > 0 {
		t.Errorf("after the edits the page overflows by %d px, outside %v", fit.OverflowPx, fit.Outside)
	}
	st := got.ServerAfterTeam
	if strings.Join(st.Teams["acme.ops"], ",") != acmeMemberEmail || st.Shares["team:acme.ops"] != "operator" || st.TeamNames["acme.ops"] != "Operations team" {
		t.Errorf("after the section's edits the hub holds teams %v, names %v, shares %v", st.Teams, st.TeamNames, st.Shares)
	}
	if !strings.Contains(got.Link, "/invite#"+customer.InvitationTokenPrefix) || len(got.Invitations) == 0 {
		t.Errorf("the invitation link %q, listed %v", got.Link, got.Invitations)
	}
	p := got.InvitePage
	if p.Hash != "" || strings.Contains(p.Href, customer.InvitationTokenPrefix) {
		t.Errorf("the invitation page kept its token in the address bar: %q", p.Href)
	}
	if p.Customer != "Acme" || !strings.Contains(p.Role, "Member") || !p.Warns || p.OverflowPx > 0 {
		t.Errorf("the invitation page: %+v", p)
	}
	if !strings.HasPrefix(got.Joined.Title, "You joined Acme") || got.Joined.Stored != nil {
		t.Errorf("after joining: %+v", got.Joined)
	}
	if got.ServerAfterJoin.Members[inviteeEmail] != customer.RoleMember || got.ServerAfterJoin.Invitations[inviteeEmail] != customer.InvitationAccepted {
		t.Errorf("after joining the hub holds members %v, invitations %v", got.ServerAfterJoin.Members, got.ServerAfterJoin.Invitations)
	}
}
