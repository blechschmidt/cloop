package install

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// unitWithoutOOMPolicy is the unit a release before Task 57 rendered.
func unitWithoutOOMPolicy(s Spec) string {
	return strings.Replace(SystemdUnit(s), oomPolicy+"\n", "", 1)
}

// A process the kernel kills for memory does not take the unit down, and a full
// install says so in the unit and nowhere else.
func TestGeneratedUnitOutlivesAKillForMemory(t *testing.T) {
	plan, err := BuildPlan(baseSpec(t), OutputSystemd)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if got := parseUnitFile(t, plan.Display)["Service"]["OOMPolicy"]; !slices.Equal(got, []string{"continue"}) {
		t.Errorf("OOMPolicy = %v, want continue", got)
	}
	dropIn := plan.Spec.RestartGuardDropInPath()
	if !slices.Contains(plan.Remove, dropIn) || slices.ContainsFunc(plan.Artifacts, func(a Artifact) bool { return a.Path == dropIn }) {
		t.Errorf("a full install keeps the drop-in beside the unit that makes it redundant")
	}
	if got := parseUnitFile(t, RestartGuardDropIn(plan.Spec)); len(got) != 1 || len(got["Service"]) != 1 ||
		!slices.Equal(got["Service"]["OOMPolicy"], []string{"continue"}) {
		t.Errorf("the drop-in sets %v, want OOMPolicy=continue and nothing else", got)
	}
}

// needrestart evaluates the file as Perl, as root, and dies of a file it cannot
// read — for every service on the device. So it is given to Perl here, the way
// needrestart does it.
func TestNeedrestartIsToldToLeaveTheAgentAlone(t *testing.T) {
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("perl not available")
	}
	s := baseSpec(t)
	s.ServiceName, s.User = "cloop-executor.lab_2", "agent"
	s, err = s.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if got := s.NeedrestartConfPath(); got != "/etc/needrestart/conf.d/cloop-executor.lab_2.conf" {
		t.Errorf("the file is %s, which needrestart does not read", got)
	}
	conf := filepath.Join(t.TempDir(), "agent.conf")
	if err := os.WriteFile(conf, []byte(NeedrestartConf(s)), 0o644); err != nil {
		t.Fatal(err)
	}
	// The loop at the end of needrestart.conf, and the lookup in needrestart
	// itself, for each unit on the command line.
	script := `our %nrconf = (override_rc => { qr(^dbus) => 0 });
my $fn = shift;
eval do { local(@ARGV, $/) = $fn; <>};
die "Error parsing $fn: $@" if($@);
foreach my $rc (@ARGV) {
	my $restart = 1;
	foreach my $re (keys %{$nrconf{override_rc}}) {
		next unless($rc =~ /$re/);
		$restart = $nrconf{override_rc}->{$re};
		last;
	}
	print "$rc $restart\n";
}`
	out, err := exec.Command(perl, "-w", "-e", script, conf, "cloop-executor.lab_2.service", "cloop-executorXlab_2.service",
		"cloop-executor.lab_2.service.d", "ssh.service", "dbus.service").CombinedOutput()
	if err != nil {
		t.Fatalf("perl: %v\n%s", err, out)
	}
	want := "cloop-executor.lab_2.service 0\ncloop-executorXlab_2.service 1\ncloop-executor.lab_2.service.d 1\n" +
		"ssh.service 1\ndbus.service 0\n"
	if string(out) != want {
		t.Errorf("needrestart would decide\n%swant\n%s", out, want)
	}
}

// An image is built, or a test run, on a machine whose needrestart it does not
// concern.
func TestAUnitWrittenElsewhereLeavesNeedrestartAlone(t *testing.T) {
	s := baseSpec(t)
	s.UnitDir = filepath.Join(t.TempDir(), "etc", "systemd", "system")
	plan, err := BuildPlan(s, OutputSystemd)
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.Spec.NeedrestartConfPath(); got != "" ||
		slices.ContainsFunc(plan.Artifacts, func(a Artifact) bool { return a.IfDir != "" }) {
		t.Errorf("a unit written to %s has needrestart told in %q", s.UnitDir, got)
	}
	changes, err := (&Installer{}).planRestartGuard(plan.Spec, OutputSystemd)
	if err != nil || len(changes) != 0 {
		t.Errorf("an upgrade there plans %v (%v)", changes, err)
	}
}

func TestInstallTellsNeedrestartOnlyWhereThereIsOne(t *testing.T) {
	for _, has := range []bool{true, false} {
		root := t.TempDir()
		if has {
			if err := os.MkdirAll(filepath.Join(root, DefaultNeedrestartDir, "conf.d"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		plan, err := BuildPlan(baseSpec(t), OutputSystemd)
		if err != nil {
			t.Fatal(err)
		}
		if err := (&Installer{Root: root}).Apply(plan); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(filepath.Join(root, plan.Spec.NeedrestartConfPath()))
		if has && (err != nil || string(body) != NeedrestartConf(plan.Spec)) {
			t.Errorf("a device with needrestart: %q, %v", body, err)
		}
		if _, err := os.Stat(filepath.Join(root, DefaultNeedrestartDir)); !has && !os.IsNotExist(err) {
			t.Errorf("a device without needrestart was given its configuration (%v)", err)
		}
	}
}

// The device this is about was installed before any of it, and an upgrade is
// what reaches it.
func TestUpgradeGuardsAnOlderDevice(t *testing.T) {
	f := newUpgradeFixture(t, OutputSystemd, "SAME BUILD")
	mustWrite(t, f.spec.UnitPath(), unitWithoutOOMPolicy(f.spec), UnitFileMode)
	mustWrite(t, filepath.Join(f.spec.NeedrestartDir, "needrestart.conf"), "# needrestart\n", 0o644)
	src := f.newBinary(t, "SAME BUILD")

	planned, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: src, DryRun: true})
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	for _, path := range []string{f.spec.RestartGuardDropInPath(), f.spec.NeedrestartConfPath()} {
		if said := strings.Join(planned.UnitChanges, "\n"); !strings.Contains(said, "would write "+path) {
			t.Errorf("a dry run does not plan %s: %v", path, planned.UnitChanges)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("a dry run wrote %s (%v)", path, err)
		}
	}

	res, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: src})
	if err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	if len(res.UnitChanges) != 2 || !res.Restarted {
		t.Errorf("the upgrade says %v (restarted %v)", res.UnitChanges, res.Restarted)
	}
	for path, want := range map[string]string{
		f.spec.RestartGuardDropInPath(): RestartGuardDropIn(f.spec),
		f.spec.NeedrestartConfPath():    NeedrestartConf(f.spec),
	} {
		if body, err := os.ReadFile(path); err != nil || string(body) != want {
			t.Errorf("%s = %q, %v", path, body, err)
		}
	}
	again, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: src})
	if err != nil {
		t.Fatalf("second Upgrade: %v", err)
	}
	if !again.AlreadyCurrent {
		t.Errorf("a repeated upgrade is not a no-op: %+v", again)
	}
}

// What somebody on the device decided stays decided.
func TestUpgradeLeavesAnOperatorsOwnChoiceAlone(t *testing.T) {
	f := newUpgradeFixture(t, OutputSystemd, "SAME BUILD")
	mustWrite(t, f.spec.UnitPath(), strings.Replace(SystemdUnit(f.spec), oomPolicy, "OOMPolicy=stop", 1), UnitFileMode)
	const theirs = "# restart it, please\n$nrconf{override_rc}{qr(^cloop-executor)} = 1;\n"
	mustWrite(t, f.spec.NeedrestartConfPath(), theirs, 0o644)
	res, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: f.newBinary(t, "SAME BUILD")})
	if err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	if !res.AlreadyCurrent {
		t.Errorf("the upgrade changed what the operator had decided: %v", res.UnitChanges)
	}
	if body, _ := os.ReadFile(f.spec.NeedrestartConfPath()); string(body) != theirs {
		t.Errorf("their file now reads %q", body)
	}
}

func TestUpgradeRollsTheGuardBack(t *testing.T) {
	f := newUpgradeFixture(t, OutputSystemd, "SAME BUILD")
	mustWrite(t, f.spec.UnitPath(), unitWithoutOOMPolicy(f.spec), UnitFileMode)
	mustWrite(t, filepath.Join(f.spec.NeedrestartDir, "needrestart.conf"), "# needrestart\n", 0o644)
	calls := 0
	f.inst.Run = func(name string, args ...string) error {
		if strings.Contains(strings.Join(args, " "), "is-active") {
			if calls++; calls > 1 {
				return exec.ErrNotFound
			}
		}
		return nil
	}
	if _, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: f.newBinary(t, "SAME BUILD"), SettleTimeout: 1}); err == nil {
		t.Fatal("Upgrade reported success though the agent never came back")
	}
	for _, path := range []string{f.spec.RestartGuardDropInPath(), f.spec.NeedrestartConfPath()} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s survived a rollback (%v)", path, err)
		}
	}
}

// The hub's upgrades are carried out by a helper that may write the binary and
// nothing under /etc. They used to fail over a drop-in the device had not asked
// for.
func TestAnUpgradeThatMayNotWriteEtcStillUpgrades(t *testing.T) {
	f := newUpgradeFixture(t, OutputSystemd, "OLD BUILD")
	mustWrite(t, f.spec.UnitPath(), strings.Replace(unitWithoutLandlock(f.spec), oomPolicy+"\n", "", 1), UnitFileMode)
	mustWrite(t, filepath.Join(f.spec.NeedrestartDir, "needrestart.conf"), "# needrestart\n", 0o644)
	etc := filepath.Join(f.dir, "etc")
	real := access
	access = func(path string, mode uint32) error {
		if strings.HasPrefix(path, etc) {
			if _, err := os.Stat(path); err == nil {
				return unix.EROFS
			}
		}
		return real(path, mode)
	}
	t.Cleanup(func() { access = real })
	var said []string
	f.inst.Logf = func(format string, args ...any) { said = append(said, fmt.Sprintf(format, args...)) }

	res, err := f.inst.Upgrade(f.spec, OutputSystemd, UpgradeOptions{Source: f.newBinary(t, "NEW BUILD")})
	if err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	if !res.BinaryReplaced || len(res.UnitChanges) != 0 {
		t.Errorf("BinaryReplaced=%v, changes %v; want the binary alone", res.BinaryReplaced, res.UnitChanges)
	}
	log := strings.Join(said, "\n")
	for _, path := range []string{f.spec.HostSandboxDropInPath(), f.spec.RestartGuardDropInPath(), f.spec.NeedrestartConfPath()} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s was written (%v)", path, err)
		}
		if !strings.Contains(log, "note: "+path+" cannot be written from here") {
			t.Errorf("nothing says %s is missing:\n%s", path, log)
		}
	}
}

func TestTheGuardIsForSystemdUnits(t *testing.T) {
	for _, out := range []Output{OutputShell, OutputDocker} {
		p, err := BuildPlan(baseSpec(t), out)
		if err != nil {
			t.Fatalf("BuildPlan(%s): %v", out, err)
		}
		if slices.ContainsFunc(p.Artifacts, func(a Artifact) bool { return a.IfDir != "" }) {
			t.Errorf("--output %s configures needrestart", out)
		}
		changes, err := (&Installer{Root: t.TempDir()}).planRestartGuard(p.Spec, out)
		if err != nil || len(changes) != 0 {
			t.Errorf("--output %s plans %v (%v)", out, changes, err)
		}
	}
}
