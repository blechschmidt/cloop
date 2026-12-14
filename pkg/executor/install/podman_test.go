package install

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/container"
	"github.com/blechschmidt/cloop/pkg/hostsandbox"
)

// The rootless-podman grant (Task 20554). Its directive set is what running
// podman under the unit on a real systemd 255 required, step by step: info,
// an image load (with setuid files), a sandbox with the driver's own flags and
// limits, one on a bridged network that resolves and connects, and a build.
// These tests hold the drop-in to that set and check that systemd reads it,
// laid over the unit, as meaning exactly that.

// podmanGrantWant is the drop-in's directives, as measured.
var podmanGrantWant = map[string]string{
	"RestrictNamespaces":      "no",
	"NoNewPrivileges":         "no",
	"CapabilityBoundingSet":   "CAP_SETUID CAP_SETGID CAP_DAC_OVERRIDE CAP_SYS_ADMIN CAP_SYS_PTRACE",
	"RestrictSUIDSGID":        "no",
	"RestrictAddressFamilies": "AF_NETLINK",
	"SystemCallFilter":        "@mount seccomp sethostname setdomainname",
	"ProcSubset":              "all",
	"ProtectKernelTunables":   "no",
	"ProtectKernelLogs":       "no",
	"ProtectHostname":         "no",
	"PrivateDevices":          "no",
	"Delegate":                "yes",
	"DelegateSubgroup":        "supervisor",
	"ProtectControlGroups":    "no",
	"Environment":             hostsandbox.RestrictPayloadsEnv + "=1",
}

func TestPodmanDropInGrantsWhatRootlessPodmanNeedsAndNothingElse(t *testing.T) {
	s, err := baseSpec(t).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	sections := parseUnitFile(t, PodmanDropIn(s))
	if len(sections) != 1 || sections["Service"] == nil {
		t.Fatalf("drop-in sections = %v, want only [Service]", sections)
	}
	got := map[string]string{}
	for k, v := range sections["Service"] {
		if len(v) != 1 {
			t.Errorf("%s appears %d times", k, len(v))
		}
		got[k] = v[len(v)-1]
	}
	for k, v := range podmanGrantWant {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := podmanGrantWant[k]; !ok {
			t.Errorf("the drop-in sets %s, which podman was never measured to need", k)
		}
	}
	// What is not in it stays as the unit says: the filesystem, the home
	// directories, the private /tmp, the hidden processes.
	for _, kept := range []string{"ProtectSystem", "ProtectHome", "PrivateTmp", "ProtectProc",
		"ProtectKernelModules", "ProtectClock", "LockPersonality", "UMask"} {
		if _, ok := got[kept]; ok {
			t.Errorf("the drop-in relaxes %s, which podman runs under", kept)
		}
	}
	if !strings.Contains(PodmanDropIn(s), s.User) {
		t.Error("the drop-in does not name the account that was given subordinate IDs")
	}
}

// TestTheDropInStartsTheAgentWhereTheDriverLooks: systemd starts the agent in
// the child the container driver's layout puts it in, so neither moves it.
func TestTheDropInStartsTheAgentWhereTheDriverLooks(t *testing.T) {
	if podmanSupervisorCgroup != container.SupervisorCgroup {
		t.Errorf("DelegateSubgroup=%s, and the driver lays the agent out in %s",
			podmanSupervisorCgroup, container.SupervisorCgroup)
	}
}

// TestPodmanDropInMergesAsSystemdReadsIt asks systemd itself what the unit
// means once the drop-ins are laid over it: `systemd-analyze security
// --offline` reads a unit and its drop-ins from a root directory exactly as
// PID 1 would, merges included, and reports each directive's effect. Without
// the grant the unit is the hardened one; with it, exactly the measured
// relaxations, and the rest of the hardening kept.
func TestPodmanDropInMergesAsSystemdReadsIt(t *testing.T) {
	bin, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze not available")
	}
	analyze := func(t *testing.T, podman bool) string {
		t.Helper()
		root := t.TempDir()
		s := baseSpec(t)
		s.PacketFilter, s.RootlessPodman = true, podman
		plan, err := BuildPlan(s, OutputSystemd)
		if err != nil {
			t.Fatal(err)
		}
		in := &Installer{Root: root, Logf: func(string, ...any) {}}
		if err := in.Apply(plan); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		out, err := exec.Command(bin, "security", "--offline=true", "--root="+root,
			plan.Spec.UnitFileName()).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "Overall exposure") {
			t.Skipf("systemd-analyze security --offline could not run here (%v):\n%s", err, out)
		}
		return string(out)
	}
	line := func(out, directive string) string {
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Fields(l); len(f) >= 2 && f[1] == directive {
				return f[0]
			}
		}
		return ""
	}

	hardened := analyze(t, false)
	granted := analyze(t, true)
	for directive, want := range map[string][2]string{
		// directive: {without the grant, with it} — ✓ restricted, ✗ allowed.
		"RestrictNamespaces=~user":              {"✓", "✗"},
		"RestrictNamespaces=~mnt":               {"✗", "✗"},
		"NoNewPrivileges=":                      {"✓", "✗"},
		"PrivateDevices=":                       {"✓", "✗"},
		"ProtectControlGroups=":                 {"✓", "✗"},
		"Delegate=":                             {"✓", "✗"},
		"RestrictSUIDSGID=":                     {"✓", "✗"},
		"ProtectKernelTunables=":                {"✓", "✗"},
		"ProtectHostname=":                      {"✓", "✗"},
		"SystemCallFilter=~@mount":              {"✓", "✗"},
		"CapabilityBoundingSet=~CAP_SYS_PTRACE": {"✓", "✗"},
		// Kept with the grant.
		"ProtectProc=":                          {"✓", "✓"},
		"ProtectHome=":                          {"✓", "✓"},
		"PrivateTmp=":                           {"✓", "✓"},
		"ProtectKernelModules=":                 {"✓", "✓"},
		"ProtectClock=":                         {"✓", "✓"},
		"SystemCallFilter=~@module":             {"✓", "✓"},
		"SystemCallFilter=~@raw-io":             {"✓", "✓"},
		"CapabilityBoundingSet=~CAP_SYS_MODULE": {"✓", "✓"},
		"CapabilityBoundingSet=~CAP_SYS_RAWIO":  {"✓", "✓"},
	} {
		if got := line(hardened, directive); got != "" && got != want[0] {
			t.Errorf("without the grant, %s reads %s, want %s", directive, got, want[0])
		}
		if got := line(granted, directive); got == "" {
			t.Errorf("systemd-analyze reported nothing for %s", directive)
		} else if got != want[1] {
			t.Errorf("with the grant, %s reads %s, want %s", directive, got, want[1])
		}
	}
}

func TestPodmanDropInPassesSystemdAnalyzeVerify(t *testing.T) {
	bin, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze not available")
	}
	uname, gname := nonRootUnixNames(t)
	s := baseSpec(t)
	s.User, s.Group, s.BinaryPath, s.RootlessPodman, s.PacketFilter = uname, gname, "/bin/sh", true, true
	s.UnitDir = t.TempDir()
	plan, err := BuildPlan(s, OutputSystemd)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	for _, a := range plan.Artifacts {
		if a.Secret {
			continue
		}
		mustWrite(t, a.Path, a.Content, 0o644)
	}
	out, runErr := exec.Command(bin, "verify", plan.Spec.UnitPath()).CombinedOutput()
	var mine []string
	for _, line := range strings.Split(string(out), "\n") {
		// DelegateSubgroup= is systemd 254's; an older one ignores it, as
		// the drop-in says, and the agent moves itself.
		if strings.Contains(line, s.UnitDir) && !strings.Contains(line, "'DelegateSubgroup'") {
			mine = append(mine, line)
		}
	}
	if len(mine) > 0 {
		t.Errorf("systemd-analyze verify objected:\n  %s", strings.Join(mine, "\n  "))
	}
	if runErr != nil && len(mine) == 0 {
		t.Skipf("systemd-analyze could not run here (%v):\n%s", runErr, out)
	}
}

// nonRootUnixNames is currentUnixNames for a test that needs an existing user
// other than root, which the podman grant refuses: the current one, or a
// system account when the tests run as root or as nobody, which systemd
// objects to as a service's user.
func nonRootUnixNames(t *testing.T) (string, string) {
	t.Helper()
	uname, gname := currentUnixNames(t)
	if PodmanUserAllowed(uname) && uname != "nobody" {
		return uname, gname
	}
	for _, name := range []string{"daemon", "bin", "sys"} {
		u, err := user.Lookup(name)
		if err != nil || u.Uid == "0" {
			continue
		}
		gname = u.Username
		if g, gerr := user.LookupGroupId(u.Gid); gerr == nil {
			gname = g.Name
		}
		if validateUnixName("--user", u.Username) == nil && validateUnixName("--group", gname) == nil {
			return u.Username, gname
		}
	}
	t.Skip("running as root, and there is no system account to install for")
	return "", ""
}

// TestPlanCarriesOrRemovesThePodmanDropIn: present when granted, removed when
// not — so a re-install describes the device afterwards — and never in the
// unit itself, which stays byte-identical either way.
func TestPlanCarriesOrRemovesThePodmanDropIn(t *testing.T) {
	s := baseSpec(t)
	plain, err := BuildPlan(s, OutputSystemd)
	if err != nil {
		t.Fatal(err)
	}
	s.RootlessPodman = true
	granted, err := BuildPlan(s, OutputSystemd)
	if err != nil {
		t.Fatal(err)
	}
	if plain.Display != granted.Display {
		t.Error("--podman changed the unit itself; the grant belongs in its drop-in")
	}
	path := granted.Spec.PodmanDropInPath()
	if want := "/etc/systemd/system/cloop-executor.service.d/12-rootless-podman.conf"; path != want {
		t.Errorf("drop-in path = %q, want %q", path, want)
	}
	if !slices.ContainsFunc(granted.Artifacts, func(a Artifact) bool {
		return a.Path == path && a.Content == PodmanDropIn(granted.Spec) && a.Mode == UnitFileMode && !a.Secret
	}) {
		t.Errorf("a plan with the grant does not write %s as PodmanDropIn renders it", path)
	}
	if slices.Contains(granted.Remove, path) {
		t.Error("a plan with the grant also removes its drop-in")
	}
	if !slices.Contains(plain.Remove, path) {
		t.Errorf("a plan without the grant leaves an old drop-in in place: Remove = %v", plain.Remove)
	}
	// The unit says where the relaxation lives.
	if !strings.Contains(granted.Display, path) {
		t.Error("the unit does not name the podman drop-in")
	}
	for _, out := range []Output{OutputShell, OutputDocker} {
		p, err := BuildPlan(s, out)
		if err != nil {
			t.Fatalf("BuildPlan(%s): %v", out, err)
		}
		for _, a := range p.Artifacts {
			if strings.HasSuffix(a.Path, podmanDropInName) {
				t.Errorf("--output %s writes a systemd drop-in", out)
			}
		}
	}
}

func TestNormalizeRefusesPodmanTheDeviceNeverRuns(t *testing.T) {
	for _, tc := range []struct {
		pin *executor.SandboxPin
		ok  bool
	}{
		{nil, true},
		{&executor.SandboxPin{Mode: executor.SandboxModeContainer}, true},
		{&executor.SandboxPin{Mode: executor.SandboxModeContainer, Engine: "podman", Runtime: "runc"}, true},
		{&executor.SandboxPin{Mode: executor.SandboxModeContainer, Engine: "docker"}, false},
		{&executor.SandboxPin{Mode: executor.SandboxModeHost}, false},
	} {
		s := baseSpec(t)
		s.RootlessPodman, s.Sandbox = true, tc.pin
		_, err := s.Normalize()
		if (err == nil) != tc.ok {
			t.Errorf("Normalize(--podman, %+v) = %v, want ok=%t", tc.pin, err, tc.ok)
		}
		if PodmanAllowedBy(tc.pin) != tc.ok {
			t.Errorf("PodmanAllowedBy(%+v) = %t, want %t", tc.pin, !tc.ok, tc.ok)
		}
	}
}

func TestPodmanWantedFollowsTheEngineAndTheLimit(t *testing.T) {
	found := func(string) (string, error) { return "/usr/bin/podman", nil }
	missing := func(string) (string, error) { return "", exec.ErrNotFound }
	const user = DefaultUser
	if !PodmanWanted(found, nil, user) {
		t.Error("podman installed and no limit: not granted")
	}
	if PodmanWanted(missing, nil, user) {
		t.Error("no podman: granted anyway")
	}
	if PodmanWanted(found, &executor.SandboxPin{Mode: executor.SandboxModeHost}, user) {
		t.Error("a device limited to its host would never start podman, and was granted")
	}
	if PodmanWanted(found, &executor.SandboxPin{Mode: executor.SandboxModeContainer, Engine: "docker"}, user) {
		t.Error("a device limited to docker was granted podman's relaxation")
	}
	if !PodmanWanted(found, &executor.SandboxPin{Mode: executor.SandboxModeContainer, Engine: "podman"}, user) {
		t.Error("a device limited to podman was not granted it")
	}
	// Root's podman is rootful, and root would hold the drop-in's
	// capabilities itself.
	for _, root := range []string{"root", "0", ""} {
		if PodmanWanted(found, nil, root) || PodmanUserAllowed(root) {
			t.Errorf("an agent running as %q was granted rootless podman's relaxation", root)
		}
	}
}

// TestNormalizeRefusesPodmanForRoot: --podman with --user root is refused,
// and says why — the grant would hand a root agent its capabilities.
func TestNormalizeRefusesPodmanForRoot(t *testing.T) {
	s := baseSpec(t)
	s.RootlessPodman, s.User = true, "root"
	_, err := s.Normalize()
	if err == nil || !strings.Contains(err.Error(), "rootful") || !strings.Contains(err.Error(), "drop --podman") {
		t.Fatalf("Normalize(--podman --user root) = %v, want a refusal naming why", err)
	}
	s.RootlessPodman = false
	if _, err := s.Normalize(); err != nil {
		t.Fatalf("Normalize(--user root) without --podman = %v", err)
	}
}

// ── subordinate IDs ─────────────────────────────────────────────────────────

func TestNextSubIDStartNeverOverlaps(t *testing.T) {
	parse := func(s string) []subIDRange { return parseSubIDs([]byte(s)) }
	cases := []struct {
		name       string
		uids, gids string
		want       uint64
	}{
		{"empty files", "", "", 100000},
		{"useradd's first two", "claude:100000:65536\nsysutilslimtest:165536:65536\n", "", 231072},
		// This host's own state on 2026-12-14: two accounts sharing one range.
		{"a shared range", "claude:100000:65536\ncloop-executor:100000:65536\n", "", 165536},
		{"the other file has one more", "a:100000:65536\n", "a:100000:65536\nb:165536:1000\n", 166536},
		{"below the floor", "x:1000:2000\n", "", 100000},
		{"comments and junk are skipped", "# c\nbad line\nz:abc:1\na:100000:65536\n", "", 165536},
		// First fit: the gap between two ranges is used when it is wide
		// enough, and passed over when it is not.
		{"a wide gap", "a:100000:65536\nb:300000:65536\n", "", 165536},
		{"a narrow gap", "a:100000:65536\nb:200000:65536\n", "", 265536},
		// podman documents this range for --userns=auto: it reaches the top
		// of the ID space, and everything below it is still free.
		{"podman's auto range", "containers:2147483647:2147483648\n", "", 100000},
		{"unsorted", "b:300000:65536\na:100000:65536\n", "", 165536},
	}
	for _, tc := range cases {
		got, err := nextSubIDStart(parse(tc.uids), parse(tc.gids))
		if err != nil || got != tc.want {
			t.Errorf("%s: nextSubIDStart = %d, %v; want %d", tc.name, got, err, tc.want)
		}
		r := subIDRange{owner: "new", start: got, count: subIDCount}
		if o := overlapping(r, parse(tc.uids), parse(tc.gids)); len(o) != 0 {
			t.Errorf("%s: the new range overlaps %v", tc.name, o)
		}
	}
	if _, err := nextSubIDStart(parse("x:100000:4294867295\n")); err == nil {
		t.Error("a range past 2^32 was handed out")
	}
}

// stagedSubIDs is a staged installer whose /etc holds the given files.
func stagedSubIDs(t *testing.T, subuid, subgid string) (*Installer, string, []string) {
	t.Helper()
	root := t.TempDir()
	if subuid != "" {
		mustWrite(t, filepath.Join(root, "etc", "subuid"), subuid, 0o644)
	}
	if subgid != "" {
		mustWrite(t, filepath.Join(root, "etc", "subgid"), subgid, 0o644)
	}
	var logs []string
	return &Installer{Root: root, Logf: func(f string, a ...any) {
		logs = append(logs, f)
	}}, root, logs
}

func readStaged(t *testing.T, root, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func TestEnsureSubordinateIDsGivesARangeOfItsOwnOnce(t *testing.T) {
	in, root, _ := stagedSubIDs(t, "claude:100000:65536\n", "claude:100000:65536\n")
	s, err := baseSpec(t).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	res, err := in.ensureSubordinateIDs(s)
	if err != nil {
		t.Fatalf("ensureSubordinateIDs: %v", err)
	}
	if !res.Added || res.Start != 165536 || res.Count != subIDCount {
		t.Errorf("result = %+v, want 165536 added", res)
	}
	for _, f := range []string{"/etc/subuid", "/etc/subgid"} {
		body := readStaged(t, root, f)
		if body != "claude:100000:65536\ncloop-executor:165536:65536\n" {
			t.Errorf("%s =\n%s", f, body)
		}
		if st, _ := os.Stat(filepath.Join(root, f)); st.Mode().Perm() != 0o644 {
			t.Errorf("%s mode = %04o, want 0644: newuidmap reads it as the user", f, st.Mode().Perm())
		}
	}
	again, err := in.ensureSubordinateIDs(s)
	if err != nil || again.Added || again.Start != 165536 {
		t.Errorf("a second call = %+v, %v; want the range kept, nothing added", again, err)
	}
	if body := readStaged(t, root, "/etc/subuid"); strings.Count(body, "cloop-executor:") != 1 {
		t.Errorf("a second call added another line:\n%s", body)
	}
}

func TestEnsureSubordinateIDsCompletesAHalfAndReportsASharedRange(t *testing.T) {
	// UIDs already there (shared with claude, as on this host); GIDs missing.
	in, root, _ := stagedSubIDs(t, "claude:100000:65536\ncloop-executor:100000:65536\n", "claude:100000:65536\n")
	s, err := baseSpec(t).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	res, err := in.ensureSubordinateIDs(s)
	if err != nil {
		t.Fatalf("ensureSubordinateIDs: %v", err)
	}
	if body := readStaged(t, root, "/etc/subuid"); body != "claude:100000:65536\ncloop-executor:100000:65536\n" {
		t.Errorf("a range the account had was changed:\n%s", body)
	}
	if body := readStaged(t, root, "/etc/subgid"); body != "claude:100000:65536\ncloop-executor:165536:65536\n" {
		t.Errorf("the missing GID range was not added clear of the others:\n%s", body)
	}
	if !res.Added {
		t.Errorf("result = %+v, want the GIDs reported added", res)
	}

	// Complete now: the overlap is reported, never "fixed" behind the
	// operator's back — podman's store is laid out under the range in use.
	res, err = in.ensureSubordinateIDs(s)
	if err != nil {
		t.Fatal(err)
	}
	if res.Added || !slices.Contains(res.SharedWith, "claude") {
		t.Errorf("result = %+v, want the shared range named and nothing added", res)
	}
}

func TestEnsureSubordinateIDsUsesUsermodOnALiveSystem(t *testing.T) {
	dir := t.TempDir()
	oldU, oldG, oldHas := subUIDFile, subGIDFile, hasUsermod
	subUIDFile, subGIDFile = filepath.Join(dir, "subuid"), filepath.Join(dir, "subgid")
	hasUsermod = func() bool { return true }
	defer func() { subUIDFile, subGIDFile, hasUsermod = oldU, oldG, oldHas }()
	mustWrite(t, subUIDFile, "a:100000:65536\n", 0o644)
	mustWrite(t, subGIDFile, "a:100000:65536\n", 0o644)

	var ran []string
	in := &Installer{Run: func(name string, args ...string) error {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil
	}, Logf: func(string, ...any) {}}
	s := baseSpec(t)
	s.User = "cloop-t-nosuchuser"
	s, err := s.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := in.ensureSubordinateIDs(s); err != nil {
		t.Fatal(err)
	}
	want := "usermod --add-subuids 165536-231071 --add-subgids 165536-231071 cloop-t-nosuchuser"
	if len(ran) != 1 || ran[0] != want {
		t.Errorf("ran %v, want [%s]: shadow's own tool, which locks the files", ran, want)
	}
	if body, _ := os.ReadFile(subUIDFile); string(body) != "a:100000:65536\n" {
		t.Errorf("the file was written beside usermod:\n%s", body)
	}

	in.Run = func(string, ...string) error { return errors.New("usermod: unrecognized option") }
	if _, err := in.ensureSubordinateIDs(s); err == nil || !strings.Contains(err.Error(), "165536-231071") {
		t.Errorf("a failed usermod = %v, want an error naming the range", err)
	}

	// usermod refuses to add to a file that does not exist, so a host that
	// never had a range gets the files written instead.
	if err := os.Remove(subGIDFile); err != nil {
		t.Fatal(err)
	}
	ran = nil
	in.Run = func(name string, args ...string) error {
		ran = append(ran, name)
		return errors.New("usermod: /etc/subgid does not exist, you cannot use the flags -v or -V")
	}
	if _, err := in.ensureSubordinateIDs(s); err != nil {
		t.Fatalf("with /etc/subgid missing: %v", err)
	}
	if len(ran) != 0 {
		t.Errorf("usermod ran with a file missing: %v", ran)
	}
	if body, _ := os.ReadFile(subGIDFile); string(body) != "cloop-t-nosuchuser:165536:65536\n" {
		t.Errorf("subgid = %q", body)
	}
	if body, _ := os.ReadFile(subUIDFile); string(body) != "a:100000:65536\ncloop-t-nosuchuser:165536:65536\n" {
		t.Errorf("subuid = %q", body)
	}
}

// TestAnInstallIsNotAbandonedForWantOfIDs: a device with no range left still
// gets its agent; podman then maps the account's own ID alone, and the
// installer says so.
func TestAnInstallIsNotAbandonedForWantOfIDs(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "subuid"), "everyone:100000:4294867295\n", 0o644)
	var logs []string
	in := &Installer{Root: root, Logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }}
	s := baseSpec(t)
	s.RootlessPodman = true
	plan, err := BuildPlan(s, OutputSystemd)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Apply(plan); err != nil {
		t.Fatalf("Apply abandoned the install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, plan.Spec.UnitPath())); err != nil {
		t.Errorf("no unit: %v", err)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "no free range") {
		t.Errorf("the install did not say why podman has no range: %v", logs)
	}
}

// TestInstallWithPodmanStagesTheGrantAndTheIDs: a full install writes both,
// and a re-install without the grant takes the drop-in away but leaves the
// IDs, which podman's store is laid out under.
func TestInstallWithPodmanStagesTheGrantAndTheIDs(t *testing.T) {
	root := t.TempDir()
	in := &Installer{Root: root, Logf: func(string, ...any) {}}
	s := baseSpec(t)
	s.RootlessPodman = true
	plan, err := BuildPlan(s, OutputSystemd)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Apply(plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := readStaged(t, root, plan.Spec.PodmanDropInPath()); got != PodmanDropIn(plan.Spec) {
		t.Error("the staged drop-in is not PodmanDropIn's rendering")
	}
	for _, f := range []string{"/etc/subuid", "/etc/subgid"} {
		if got := readStaged(t, root, f); got != "cloop-executor:100000:65536\n" {
			t.Errorf("%s = %q", f, got)
		}
	}

	s.RootlessPodman = false
	plan, err = BuildPlan(s, OutputSystemd)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Apply(plan); err != nil {
		t.Fatalf("Apply without the grant: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, plan.Spec.PodmanDropInPath())); !os.IsNotExist(err) {
		t.Errorf("a re-install without the grant left its drop-in (%v)", err)
	}
	if got := readStaged(t, root, "/etc/subuid"); got != "cloop-executor:100000:65536\n" {
		t.Errorf("the IDs went with the grant: %q", got)
	}

	// The init script has no unit to relax, but its user maps IDs all the same.
	shellRoot := t.TempDir()
	sh := baseSpec(t)
	sh.RootlessPodman, sh.InitDir = true, "/etc/init.d"
	plan, err = BuildPlan(sh, OutputShell)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Installer{Root: shellRoot, Logf: func(string, ...any) {}}).Apply(plan); err != nil {
		t.Fatalf("Apply(shell): %v", err)
	}
	if got := readStaged(t, shellRoot, "/etc/subuid"); got != "cloop-executor:100000:65536\n" {
		t.Errorf("shell output: /etc/subuid = %q", got)
	}
}

// ── upgrades ────────────────────────────────────────────────────────────────

// podmanFixture is an upgrade fixture whose subordinate ID files are its own,
// written in place rather than through usermod.
func podmanFixture(t *testing.T, build string) *upgradeFixture {
	t.Helper()
	f := newUpgradeFixture(t, OutputSystemd, build)
	oldU, oldG, oldHas := subUIDFile, subGIDFile, hasUsermod
	subUIDFile, subGIDFile = filepath.Join(f.dir, "etc", "subuid"), filepath.Join(f.dir, "etc", "subgid")
	hasUsermod = func() bool { return false }
	t.Cleanup(func() { subUIDFile, subGIDFile, hasUsermod = oldU, oldG, oldHas })
	return f
}

func (f *upgradeFixture) podmanDropIn() string { return f.spec.PodmanDropInPath() }

func TestUpgradeGrantsPodmanOnACurrentBinary(t *testing.T) {
	f := podmanFixture(t, "SAME BUILD")
	src := f.newBinary(t, "SAME BUILD")

	res, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: src, Podman: PodmanGrant})
	if err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	if res.AlreadyCurrent || res.BinaryReplaced || !res.Restarted || !res.PodmanChanged || !res.PodmanGranted {
		t.Errorf("result = %+v, want the grant written and the agent restarted", res)
	}
	body, err := os.ReadFile(f.podmanDropIn())
	if err != nil || string(body) != PodmanDropIn(f.spec) {
		t.Fatalf("drop-in = %q, %v", body, err)
	}
	for _, file := range []string{subUIDFile, subGIDFile} {
		if b, _ := os.ReadFile(file); string(b) != "cloop-executor:100000:65536\n" {
			t.Errorf("%s = %q, want the user's range", file, b)
		}
	}
	said := strings.Join(res.UnitChanges, "\n")
	if !strings.Contains(said, "subordinate IDs 100000-165535") || !strings.Contains(said, f.podmanDropIn()) {
		t.Errorf("the upgrade did not say what it did: %v", res.UnitChanges)
	}
	if joined := strings.Join(*f.commands, "\n"); !strings.Contains(joined, "systemctl daemon-reload") {
		t.Errorf("the grant was not loaded: %s", joined)
	}

	// Twice over, nothing happens.
	*f.commands = nil
	again, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: src, Podman: PodmanGrant})
	if err != nil {
		t.Fatal(err)
	}
	if !again.AlreadyCurrent || again.PodmanChanged || !again.PodmanGranted || len(*f.commands) != 0 {
		t.Errorf("a repeat grant is not a no-op: %+v, commands %v", again, *f.commands)
	}
}

// TestUpgradeKeepsPodmanUnlessAsked: an upgrade the hub asked for, or a plain
// one, neither widens nor narrows what the agent may do.
func TestUpgradeKeepsPodmanUnlessAsked(t *testing.T) {
	f := podmanFixture(t, "OLD BUILD")
	res, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: f.newBinary(t, "NEW BUILD")})
	if err != nil {
		t.Fatal(err)
	}
	if res.PodmanChanged || res.PodmanGranted {
		t.Errorf("a plain upgrade granted podman: %+v", res)
	}
	if _, err := os.Stat(f.podmanDropIn()); !os.IsNotExist(err) {
		t.Error("a plain upgrade wrote the drop-in")
	}
	if _, err := os.Stat(subUIDFile); !os.IsNotExist(err) {
		t.Error("a plain upgrade gave out subordinate IDs")
	}

	mustWrite(t, f.podmanDropIn(), PodmanDropIn(f.spec), UnitFileMode)
	res, err = f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: f.newBinary(t, "NEWER BUILD")})
	if err != nil {
		t.Fatal(err)
	}
	if res.PodmanChanged || !res.PodmanGranted {
		t.Errorf("a plain upgrade touched an existing grant: %+v", res)
	}
	if _, err := os.Stat(f.podmanDropIn()); err != nil {
		t.Error("a plain upgrade removed the grant")
	}
}

// TestUpgradeNeverGrantsPodmanToARootUnit: the grant follows the user the
// installed unit names, not the upgrade's own --user. A unit that runs the
// agent as root is refused the grant, and loses one it has.
func TestUpgradeNeverGrantsPodmanToARootUnit(t *testing.T) {
	f := podmanFixture(t, "SAME BUILD")
	unit, err := os.ReadFile(f.spec.UnitPath())
	if err != nil {
		t.Fatal(err)
	}
	rootUnit := strings.Replace(string(unit), "User="+f.spec.User+"\n", "User=root\n", 1)
	if rootUnit == string(unit) {
		t.Fatalf("the fixture's unit names no User=%s:\n%s", f.spec.User, unit)
	}
	mustWrite(t, f.spec.UnitPath(), rootUnit, UnitFileMode)
	src := f.newBinary(t, "SAME BUILD")

	_, err = f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: src, Podman: PodmanGrant})
	if err == nil || !strings.Contains(err.Error(), "runs as root") {
		t.Fatalf("--upgrade --podman on a root unit = %v, want a refusal", err)
	}
	if _, err := os.Stat(f.podmanDropIn()); !os.IsNotExist(err) {
		t.Error("the refused grant was written")
	}
	if _, err := os.Stat(subUIDFile); !os.IsNotExist(err) {
		t.Error("the refused grant gave out subordinate IDs")
	}

	// A drop-in a root unit has anyway goes on the next upgrade.
	mustWrite(t, f.podmanDropIn(), PodmanDropIn(f.spec), UnitFileMode)
	res, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: src})
	if err != nil {
		t.Fatal(err)
	}
	if !res.PodmanChanged || res.PodmanGranted || res.PodmanUserAllowed {
		t.Errorf("result = %+v, want the root unit's grant withdrawn", res)
	}
	if _, err := os.Stat(f.podmanDropIn()); !os.IsNotExist(err) {
		t.Error("a root unit kept the grant")
	}
}

// TestUpgradeGivesIDsToTheUnitsUser: a unit installed with --user runs the
// agent as that user, and an upgrade, which is not told it, gives the IDs to
// that user rather than to the default.
func TestUpgradeGivesIDsToTheUnitsUser(t *testing.T) {
	f := podmanFixture(t, "SAME BUILD")
	unit, err := os.ReadFile(f.spec.UnitPath())
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, f.spec.UnitPath(),
		strings.Replace(string(unit), "User="+f.spec.User+"\n", "User=edge-agent\n", 1), UnitFileMode)
	if _, err := f.inst.Upgrade(f.spec, OutputSystemd,
		UpgradeOptions{Source: f.newBinary(t, "SAME BUILD"), Podman: PodmanGrant}); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{subUIDFile, subGIDFile} {
		if b, _ := os.ReadFile(file); string(b) != "edge-agent:100000:65536\n" {
			t.Errorf("%s = %q, want the unit's user's range", file, b)
		}
	}
	if body, _ := os.ReadFile(f.podmanDropIn()); !strings.Contains(string(body), "# edge-agent also has") {
		t.Errorf("the drop-in does not name the unit's user:\n%s", body)
	}
}

func TestUpgradeWithdrawsPodmanAndKeepsTheIDs(t *testing.T) {
	f := podmanFixture(t, "SAME BUILD")
	mustWrite(t, f.podmanDropIn(), PodmanDropIn(f.spec), UnitFileMode)
	mustWrite(t, subUIDFile, "cloop-executor:100000:65536\n", 0o644)
	res, err := f.inst.Upgrade(f.spec, OutputSystemd,
		UpgradeOptions{Source: f.newBinary(t, "SAME BUILD"), Podman: PodmanWithdraw})
	if err != nil {
		t.Fatal(err)
	}
	if !res.PodmanChanged || res.PodmanGranted || !res.Restarted {
		t.Errorf("result = %+v, want the grant withdrawn and the agent restarted", res)
	}
	if _, err := os.Stat(f.podmanDropIn()); !os.IsNotExist(err) {
		t.Error("the drop-in survived its withdrawal")
	}
	if b, _ := os.ReadFile(subUIDFile); string(b) != "cloop-executor:100000:65536\n" {
		t.Errorf("the IDs went with the grant: %q", b)
	}
}

// TestUpgradeGrantAddsMissingIDsToAnExistingDropIn: the drop-in alone is no
// use to podman, so a grant asked for on a device whose user lost its range —
// or never had one — puts the range back, and restarts the agent for it.
func TestUpgradeGrantAddsMissingIDsToAnExistingDropIn(t *testing.T) {
	f := podmanFixture(t, "SAME BUILD")
	mustWrite(t, f.podmanDropIn(), PodmanDropIn(f.spec), UnitFileMode)
	res, err := f.inst.Upgrade(f.spec, OutputSystemd,
		UpgradeOptions{Source: f.newBinary(t, "SAME BUILD"), Podman: PodmanGrant})
	if err != nil {
		t.Fatal(err)
	}
	if res.AlreadyCurrent || !res.Restarted || !res.PodmanGranted || res.PodmanChanged {
		t.Errorf("result = %+v, want the IDs added and the agent restarted, the drop-in left", res)
	}
	if b, _ := os.ReadFile(subGIDFile); string(b) != "cloop-executor:100000:65536\n" {
		t.Errorf("subgid = %q", b)
	}
}

func TestUpgradePodmanDryRunWritesNothing(t *testing.T) {
	f := podmanFixture(t, "SAME BUILD")
	res, err := f.inst.Upgrade(f.spec, OutputSystemd,
		UpgradeOptions{Source: f.newBinary(t, "SAME BUILD"), Podman: PodmanGrant, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	said := strings.Join(res.UnitChanges, "\n")
	if !strings.Contains(said, "would write "+f.podmanDropIn()) || !strings.Contains(said, "would give") {
		t.Errorf("a dry run did not plan the grant: %v", res.UnitChanges)
	}
	if _, err := os.Stat(f.podmanDropIn()); !os.IsNotExist(err) {
		t.Error("a dry run wrote the drop-in")
	}
	if _, err := os.Stat(subUIDFile); !os.IsNotExist(err) {
		t.Error("a dry run gave out subordinate IDs")
	}
	if len(*f.commands) != 0 {
		t.Errorf("a dry run ran commands: %v", *f.commands)
	}
}

func TestUpgradePodmanRollsBackWhenTheAgentDoesNotComeBack(t *testing.T) {
	f := podmanFixture(t, "SAME BUILD")
	calls := 0
	f.inst.Run = func(name string, args ...string) error {
		cmd := strings.TrimSpace(name + " " + strings.Join(args, " "))
		*f.commands = append(*f.commands, cmd)
		if strings.Contains(cmd, "is-active") {
			calls++
			if calls > 1 {
				return exec.ErrNotFound
			}
		}
		return nil
	}
	_, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{
		Source: f.newBinary(t, "SAME BUILD"), Podman: PodmanGrant, SettleTimeout: 1,
	})
	if err == nil {
		t.Fatal("Upgrade reported success though the agent never came back")
	}
	if _, serr := os.Stat(f.podmanDropIn()); !os.IsNotExist(serr) {
		t.Errorf("the drop-in survived a rollback (%v)", serr)
	}
}

// TestUpgradeHoldsThePodmanGrantToTheDevicesLimit: the device's own limit on
// where payloads run decides whether podman can run at all, so --podman is
// refused on a device limited to its host or to docker, and a limit set now
// that rules podman out takes back the grant it made pointless.
func TestUpgradeHoldsThePodmanGrantToTheDevicesLimit(t *testing.T) {
	f := podmanFixture(t, "SAME BUILD")
	hostOnly := SandboxChange{Set: true, Pin: &executor.SandboxPin{Mode: executor.SandboxModeHost}}
	_, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{
		Source: f.newBinary(t, "SAME BUILD"), Podman: PodmanGrant, Sandbox: hostOnly})
	if err == nil || !strings.Contains(err.Error(), "never runs") {
		t.Errorf("--podman with --sandbox host = %v, want a refusal", err)
	}
	if _, err := os.Stat(f.podmanDropIn()); !os.IsNotExist(err) {
		t.Error("a refused grant wrote its drop-in")
	}

	mustWrite(t, f.podmanDropIn(), PodmanDropIn(f.spec), UnitFileMode)
	res, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{
		Source: f.newBinary(t, "SAME BUILD"), Sandbox: hostOnly})
	if err != nil {
		t.Fatalf("--sandbox host: %v", err)
	}
	if !res.PodmanChanged || res.PodmanGranted {
		t.Errorf("result = %+v, want the grant taken back with the limit", res)
	}
	if _, err := os.Stat(f.podmanDropIn()); !os.IsNotExist(err) {
		t.Error("the grant survived a limit that rules podman out")
	}

	// A plain upgrade of a device whose limit already rules podman out
	// changes nothing: only a limit set now takes the grant back.
	mustWrite(t, f.podmanDropIn(), PodmanDropIn(f.spec), UnitFileMode)
	res, err = f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: f.newBinary(t, "NEWER BUILD")})
	if err != nil {
		t.Fatal(err)
	}
	if res.PodmanChanged || !res.PodmanGranted {
		t.Errorf("a plain upgrade changed the grant: %+v", res)
	}
}

func TestPodmanUpgradeIsSystemdOnly(t *testing.T) {
	f := newUpgradeFixture(t, OutputShell, "SAME BUILD")
	_, err := f.inst.Upgrade(f.spec, OutputShell,
		UpgradeOptions{Source: f.newBinary(t, "SAME BUILD"), Podman: PodmanGrant})
	if err == nil || !strings.Contains(err.Error(), "--podman") {
		t.Errorf("a podman grant on the init script = %v, want a refusal naming --podman", err)
	}
}

// TestRemedyNamesTheGrant: the sentence a device prints when its podman
// cannot run carries the command that fixes it, with the operator's unit.
func TestRemedyNamesTheGrant(t *testing.T) {
	if got := ContainerWorkloadRelaxationFor("cloop-executor.service", "cloop-executor"); !strings.Contains(got,
		"`sudo "+PodmanGrantProcedure+"`") || strings.Contains(got, "--service-name") {
		t.Errorf("default unit: %s", got)
	}
	if got := ContainerWorkloadRelaxationFor("edge.service", "edge"); !strings.Contains(got,
		PodmanGrantProcedure+" --service-name edge`") {
		t.Errorf("named unit: %s", got)
	}
	if got := ContainerWorkloadRelaxationFor("", ""); strings.Contains(got, "%!") {
		t.Errorf("placeholders: %s", got)
	}
}

// TestBootstrapPassesPodmanThrough: by default the bootstrap script names no
// --podman, so the installer decides from the device; given one, in either
// form, the script hands it on as it was written.
func TestBootstrapPassesPodmanThrough(t *testing.T) {
	for _, tc := range []struct {
		name, args, want string
	}{
		{"the installer decides", "", ""},
		{"granted", "--podman", "--podman=true"},
		{"withheld", "--podman=false", "--podman=false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			stub := filepath.Join(work, "stub", "cloop")
			writeFile(t, stub, []byte(stubCloop(t, edgeBuildReport(21, channelHubCommit))), 0o755)
			harness := `set -eu
. "$1"
id() { echo 0; }
find_or_fetch_cloop() { echo "$STUB"; }
if (main $TEST_ARGS); then echo MAIN-OK; else echo MAIN-REFUSED; fi
`
			out, err := runHarness(t, work, channelScript(true), harness, []string{
				"STUB=" + stub, "TEST_ARGS=" + tc.args, "CLOOP_ENROLL_BUNDLE=cloopenroll1.test"})
			if err != nil || !strings.Contains(out, "MAIN-OK") {
				t.Fatalf("main did not succeed: %v\n%s", err, out)
			}
			args, _ := os.ReadFile(filepath.Join(work, "args.log"))
			switch {
			case tc.want == "" && strings.Contains(string(args), "--podman"):
				t.Errorf("a --podman nobody asked for was passed: %s", args)
			case tc.want != "" && !strings.Contains(string(args), tc.want):
				t.Errorf("the agent installer was not passed %q: %s", tc.want, args)
			}
		})
	}
}
