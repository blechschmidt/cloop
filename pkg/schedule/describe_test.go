package schedule

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// What the dialog's preview and `cloop schedule` say about an expression
// (Task 20546).
func TestDescribe(t *testing.T) {
	for _, tc := range []struct{ expr, tz, want string }{
		// The task's own example.
		{"0 9 * * 1", "Europe/Berlin", "every Monday at 09:00 Europe/Berlin"},
		// Two spellings of one schedule read alike.
		{"0 9 * * mon", "Europe/Berlin", "every Monday at 09:00 Europe/Berlin"},
		{"0 9 * * 1-5", "UTC", "every weekday at 09:00 UTC"},
		{"0 10 * * sat,sun", "UTC", "every Saturday and Sunday at 10:00 UTC"},
		{"30 8 * * 1,3,5", "UTC", "every Monday, Wednesday and Friday at 08:30 UTC"},
		{"0 7 * * 2-4", "UTC", "every Tuesday to Thursday at 07:00 UTC"},
		{"0 9,17 * * *", "UTC", "every day at 09:00 and 17:00 UTC"},
		{"0 */6 * * *", "UTC", "every day at 00:00, 06:00, 12:00 and 18:00 UTC"},
		{"0 */2 * * *", "UTC", "every 2 hours on the hour UTC"},
		{"15 1-23/2 * * *", "UTC", "every 2 hours at minute 15 from 01:15 UTC"},
		{"*/15 * * * *", "UTC", "every 15 minutes UTC"},
		{"5-59/20 * * * *", "UTC", "every 20 minutes from minute 5 UTC"},
		{"*/15 9-17 * * 1-5", "UTC", "every 15 minutes from 09:00 to 17:45 on weekdays UTC"},
		{"30 9-17 * * *", "UTC", "every hour at minute 30 from 09:30 to 17:30 UTC"},
		{"@hourly", "UTC", "every hour on the hour UTC"},
		{"@daily", "Asia/Tokyo", "every day at 00:00 Asia/Tokyo"},
		{"@weekly", "UTC", "every Sunday at 00:00 UTC"},
		{"@monthly", "UTC", "on the 1st of every month at 00:00 UTC"},
		{"@yearly", "UTC", "on the 1st of January at 00:00 UTC"},
		{"0 0 1,15 * *", "UTC", "on the 1st and 15th of every month at 00:00 UTC"},
		{"0 0 1-7 * *", "UTC", "on the 1st to the 7th of every month at 00:00 UTC"},
		{"0 12 1 1,7 *", "UTC", "on the 1st of January and July at 12:00 UTC"},
		{"0 12 * 3-10 1", "UTC", "every Monday at 12:00 from March to October UTC"},
		{"0 12 * 1,4,7,10 *", "UTC", "every day at 12:00 in January, April, July and October UTC"},
		// Vixie cron's OR of the two day fields, and its AND when one starts
		// with *.
		{"0 9 1 * 1", "UTC", "on the 1st of every month and every Monday at 09:00 UTC"},
		{"0 9 */2 * 1", "UTC", "on days 1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29 and 31 of every month " +
			"when it is Monday at 09:00 UTC"},
		{"23 0-20/2 * * *", "UTC", "at minute 23 of hours 00, 02, 04, 06, 08, 10, 12, 14, 16, 18 and 20 UTC"},
		{"5,10,50 * * * *", "UTC", "at minutes 5, 10 and 50 of every hour UTC"},
		{"0 9 * * 1", "", "every Monday at 09:00"},
	} {
		e, err := Parse(tc.expr)
		if err != nil {
			t.Fatalf("%q: %v", tc.expr, err)
		}
		if got := e.Describe(tc.tz); got != tc.want {
			t.Errorf("%q in %q:\n got %q\nwant %q", tc.expr, tc.tz, got, tc.want)
		}
	}
}

// Every expression the engine takes gets words, and none of them says
// nothing: a fuzzed sweep over the field forms.
func TestDescribeNeverEmpty(t *testing.T) {
	forms := [][]string{
		{"*", "0", "*/5", "5-50/7", "1,2,3", "0-30"},
		{"*", "0", "*/3", "9-17", "1,13", "22"},
		{"*", "1", "*/2", "1-7", "1,15,31", "10-20/3"},
		{"*", "1", "jan", "3-10", "*/4", "2,8"},
		{"*", "0", "1-5", "sat,sun", "*/2", "7"},
	}
	n := 0
	for _, a := range forms[0] {
		for _, b := range forms[1] {
			for _, c := range forms[2] {
				for _, d := range forms[3] {
					for _, f := range forms[4] {
						expr := strings.Join([]string{a, b, c, d, f}, " ")
						e, err := Parse(expr)
						if err != nil {
							if !errors.Is(err, ErrInvalid) {
								t.Fatalf("%q: %v", expr, err)
							}
							continue
						}
						got := e.Describe("UTC")
						if !strings.HasSuffix(got, " UTC") || len(got) < len("at 00:00 UTC") || strings.Contains(got, "  ") {
							t.Errorf("%q reads %q", expr, got)
						}
						n++
					}
				}
			}
		}
	}
	if n < 1000 {
		t.Fatalf("described only %d expressions", n)
	}
}

func TestNextTimes(t *testing.T) {
	c, err := Spec{Name: "n", Cron: "0 9 * * 1", TZ: "Europe/Berlin", Template: Template{Title: "t"}}.Compile(Limits{})
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) // a Sunday
	got := c.NextTimes(from, 5)
	if len(got) != 5 {
		t.Fatalf("got %d times, want 5", len(got))
	}
	for i, at := range got {
		want := time.Date(2026, 12, 14+7*i, 8, 0, 0, 0, time.UTC) // 09:00 CET
		if !at.Equal(want) {
			t.Errorf("firing %d at %s, want %s", i, at, want)
		}
	}
	if n := len(c.NextTimes(from, 1000)); n != MaxNextTimes {
		t.Errorf("asked for 1000, got %d, want the bound %d", n, MaxNextTimes)
	}
	if got := c.Describe(); got != "every Monday at 09:00 Europe/Berlin" {
		t.Errorf("Describe = %q", got)
	}
}

// A gate ahead of the task keeps the task's time limit and requirements; a
// gate alone takes neither; and gate_before means nothing without a gate.
func TestTemplateGateBefore(t *testing.T) {
	base := Template{Title: "Deploy", MaxMinutes: 30, Requirements: []int{2}}
	held := base
	held.HumanGate, held.GateBefore = true, true
	if _, err := held.Normalize(); err != nil {
		t.Fatalf("a gate ahead of the task: %v", err)
	}
	if !held.CreatesWork() || held.GateOnly() {
		t.Error("a gate ahead of the task still creates the task")
	}
	only := base
	only.HumanGate = true
	if _, err := only.Normalize(); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("a gate alone took a time limit: %v", err)
	}
	only.MaxMinutes = 0
	if _, err := only.Normalize(); err == nil {
		t.Error("a gate alone took a requirement")
	}
	only.Requirements = nil
	if _, err := only.Normalize(); err != nil || !only.GateOnly() || only.CreatesWork() {
		t.Errorf("a gate alone: %v", err)
	}
	stray := base
	stray.GateBefore = true
	if _, err := stray.Normalize(); err == nil || !strings.Contains(err.Error(), "human_gate") {
		t.Errorf("gate_before without a gate: %v", err)
	}
}

// Each preset is a schedule the engine takes as it is, under the default
// floor, and the update deployment never runs anything by being saved.
func TestPresets(t *testing.T) {
	ps := Presets()
	if len(ps) != 3 {
		t.Fatalf("%d presets, want 3", len(ps))
	}
	seen := map[string]bool{}
	for _, p := range ps {
		if p.Key == "" || p.Label == "" || p.Summary == "" || seen[p.Key] {
			t.Errorf("preset %+v: a key, a label and a summary each, keys unique", p)
		}
		seen[p.Key] = true
		spec := p.Spec
		spec.TZ = "Europe/Berlin"
		c, err := spec.Compile(Limits{})
		if err != nil {
			t.Errorf("preset %s does not compile: %v", p.Key, err)
			continue
		}
		// Weekly: a week apart, give or take a daylight-saving hour.
		next := c.NextTimes(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), 6)
		for i := 1; i < len(next); i++ {
			if gap := next[i].Sub(next[i-1]); gap < 7*24*time.Hour-time.Hour || gap > 7*24*time.Hour+time.Hour {
				t.Errorf("preset %s fires %s apart: %s", p.Key, gap, c.Describe())
			}
		}
		got, ok := PresetByKey(p.Key)
		if !ok || got.Label != p.Label {
			t.Errorf("PresetByKey(%s) = %+v, %v", p.Key, got, ok)
		}
	}
	scan, _ := PresetByKey(PresetSecurityScan)
	if !scan.Spec.Enabled || scan.Spec.Template.HumanGate || !strings.Contains(scan.Spec.Template.Description, "cloop task add") {
		t.Errorf("the security scan files its findings as tasks, enabled: %+v", scan.Spec)
	}
	patch, _ := PresetByKey(PresetPatchManagement)
	if !strings.Contains(patch.Spec.Template.Description, "pull request") {
		t.Errorf("patch management opens a pull request: %q", patch.Spec.Template.Description)
	}
	deploy, _ := PresetByKey(PresetUpdateDeployment)
	if deploy.Spec.Enabled || !deploy.Spec.Template.HumanGate || !deploy.Spec.Template.GateBefore ||
		!deploy.Spec.Template.CreatesWork() {
		t.Errorf("the update deployment is off by default, with the task behind a human review gate: %+v", deploy.Spec)
	}
	// What a caller is given is its own.
	ps[0].Spec.Template.Tags[0] = "changed"
	if again, _ := PresetByKey(ps[0].Key); again.Spec.Template.Tags[0] == "changed" {
		t.Error("a caller changed the built-in preset")
	}
	if _, ok := PresetByKey("nope"); ok {
		t.Error("an unknown key named a preset")
	}
	if keys := PresetKeys(); len(keys) != 3 || keys[0] != PresetSecurityScan {
		t.Errorf("PresetKeys = %v", keys)
	}
}
