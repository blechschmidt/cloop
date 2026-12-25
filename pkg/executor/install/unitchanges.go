package install

// unitchanges.go is everything an upgrade may change beside the binary: the
// packet-filter grant (Task 20352), the update channel and the remote-upgrade
// helper (Task 20376), the Landlock grant (Task 49), and what keeps the device
// from restarting the agent under its runs (Task 57). Each is a file next to the
// unit, or needrestart's — never the unit itself, which an upgrade cannot
// honestly re-render (see upgrade.go) — and the first three are changed only
// when the operator on the device asks for it, so a plain --upgrade keeps them
// as they are. The last two are the exception, since neither grants the agent
// anything, and hostsandbox.go and restartguard.go say what a device without
// them suffers: an agent that refuses every payload the hub asks it to confine,
// and runs that end with a system update.
//
// They are planned, applied and rolled back as one set: if the agent does not
// come back after the upgrade, every file goes back to what it was, along with
// the binary.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/provenance"
)

// RemoteUpgradeChange is what an upgrade does to the remote-upgrade helper.
type RemoteUpgradeChange int

const (
	// RemoteUpgradeKeep leaves the helper as the device has it.
	RemoteUpgradeKeep RemoteUpgradeChange = iota
	// RemoteUpgradeGrant installs and arms it.
	RemoteUpgradeGrant
	// RemoteUpgradeWithdraw disarms and removes it.
	RemoteUpgradeWithdraw
)

// Kinds of file change, for the descriptions.
const (
	changePacketFilter  = "packet-filter"
	changeHostSandbox   = "host-sandbox"
	changeOOMPolicy     = "oom-policy"
	changeNeedrestart   = "needrestart"
	changePodman        = "podman"
	changeChannel       = "channel"
	changeSandbox       = "sandbox"
	changeHelperService = "helper-service"
	changeHelperPath    = "helper-path"
)

// unitChanges is the set an upgrade applies beside the binary.
type unitChanges struct {
	files []*dropInChange

	packetFilter        *dropInChange
	packetFilterGranted bool

	// podman is the rootless-podman grant's change (Task 20554), nil for
	// none; podmanGranted whether the device has it afterwards. podmanIDs
	// says the service user still needs subordinate IDs, which applying the
	// set gives it, and podmanIDResult what it was given.
	podman         *dropInChange
	podmanGranted  bool
	podmanIDs      bool
	podmanIDResult SubIDResult
	// podmanUser is the user the installed unit runs the agent as, "" when
	// there is no unit to read it from and the upgrade's own Spec says;
	// podmanUserAllowed whether that user can have the grant.
	podmanUser        string
	podmanUserAllowed bool

	channelChanged              bool
	channelBefore, channelAfter provenance.Channel

	sandboxChanged              bool
	sandboxBefore, sandboxAfter *executor.SandboxPin

	helperGrant, helperWithdraw bool
	helperBefore, helperAfter   bool

	applied bool
}

func (u *unitChanges) empty() bool { return u == nil || (len(u.files) == 0 && !u.podmanIDs) }

// planUnitChanges decides every change the options ask for. Nothing is
// written.
func (in *Installer) planUnitChanges(s Spec, out Output, opts UpgradeOptions) (*unitChanges, error) {
	u := &unitChanges{}
	pf, granted, err := in.planPacketFilter(s, out, opts.PacketFilter)
	if err != nil {
		return nil, err
	}
	u.packetFilterGranted = granted
	if pf != nil {
		pf.kind = changePacketFilter
		u.packetFilter = pf
		u.files = append(u.files, pf)
	}

	// The Landlock grant, asked for by nobody: a device whose unit forbids
	// those three calls refuses every confined payload, and the upgrade is
	// the only route that reaches an installed device without the enrollment
	// bundle (hostsandbox.go).
	hs, err := in.planHostSandbox(s, out)
	if err != nil {
		return nil, err
	}
	if hs != nil {
		u.files = append(u.files, hs)
	}

	// And what keeps the device from ending its runs, which nobody asks for
	// either (restartguard.go).
	guard, err := in.planRestartGuard(s, out)
	if err != nil {
		return nil, err
	}
	u.files = append(u.files, guard...)

	// The device's own limit on where payloads run, planned before the
	// podman grant below, which follows it.
	sb, sbBefore, sbAfter, err := in.planSandbox(s, out, opts.Sandbox)
	if err != nil {
		return nil, err
	}

	// The rootless-podman grant (Task 20554): changed only when asked, like
	// the packet filter, since it widens what the agent may do — except that
	// a limit the operator sets now, which rules podman out, takes back the
	// grant it made pointless.
	podman := opts.Podman
	if !PodmanAllowedBy(sbAfter) {
		switch {
		case podman == PodmanGrant:
			return nil, fmt.Errorf("install: --podman relaxes the unit for an engine this device never runs: "+
				"its own limit runs payloads only %s", sbAfter.Where())
		case podman == PodmanKeep && opts.Sandbox.Set:
			podman = PodmanWithdraw
		}
	}
	// The grant is for the user the installed unit runs the agent as, which
	// an upgrade is not told: its --user is only the default. Never root.
	ps := s
	if user, ok := in.installedUnitUser(s); ok {
		ps.User = user
		u.podmanUser = user
	}
	u.podmanUserAllowed = PodmanUserAllowed(ps.User)
	if !u.podmanUserAllowed {
		switch {
		case podman == PodmanGrant:
			return nil, errPodmanForRoot(ps.User)
		case podman == PodmanKeep && out == OutputSystemd:
			podman = PodmanWithdraw
		}
	}
	pd, podmanAfter, err := in.planPodman(ps, out, podman)
	if err != nil {
		return nil, err
	}
	u.podmanGranted = podmanAfter
	if pd != nil {
		u.podman = pd
		u.files = append(u.files, pd)
	}
	if podman == PodmanGrant {
		if u.podmanIDs, err = in.subIDsMissing(ps); err != nil {
			return nil, err
		}
	}

	ch, before, after, err := in.planChannel(s, out, opts.Channel)
	if err != nil {
		return nil, err
	}
	u.channelBefore, u.channelAfter = before, after
	if ch != nil {
		u.channelChanged = true
		u.files = append(u.files, ch)
	}

	// The device's own limit on where payloads run (Task 20553), planned
	// above: changed only when the operator names one, like the channel.
	u.sandboxBefore, u.sandboxAfter = sbBefore, sbAfter
	if sb != nil {
		u.sandboxChanged = true
		u.files = append(u.files, sb)
	}

	helper, hadHelper, hasHelper, err := in.planHelper(s, out, opts.RemoteUpgrade)
	if err != nil {
		return nil, err
	}
	u.helperBefore, u.helperAfter = hadHelper, hasHelper
	if len(helper) > 0 {
		u.files = append(u.files, helper...)
		u.helperGrant = opts.RemoteUpgrade == RemoteUpgradeGrant
		u.helperWithdraw = opts.RemoteUpgrade == RemoteUpgradeWithdraw
	}
	return u, nil
}

// access is access(2), replaced in tests.
var access = unix.Access

// outOfReach reports whether path is on a filesystem this process sees as
// read-only, for a change nobody asked for: it is then left out, and said, not
// tried. The remote-upgrade helper is such a process (remoteupgrade.go). It may
// write the binary and nothing under /etc, and an upgrade the hub asked for was
// refused altogether over a drop-in the device was only to have gained by the
// way (Task 57). An --upgrade run on the device itself brings it.
func (in *Installer) outOfReach(path, without string) bool {
	dir := in.path(filepath.Dir(path))
	err := access(dir, unix.W_OK)
	for errors.Is(err, fs.ErrNotExist) && dir != filepath.Dir(dir) {
		dir = filepath.Dir(dir)
		err = access(dir, unix.W_OK)
	}
	if !errors.Is(err, unix.EROFS) {
		return false
	}
	in.logf("note: %s cannot be written from here, and without it %s; "+
		"`cloop executor agent install --upgrade`, run as root on the device, writes it", path, without)
	return true
}

// fileState reads one file of the set.
func (in *Installer) fileState(path string) (body []byte, exists bool, err error) {
	body, err = os.ReadFile(in.path(path))
	switch {
	case err == nil:
		return body, true, nil
	case os.IsNotExist(err):
		return nil, false, nil
	}
	return nil, false, fmt.Errorf("install: read %s: %w", path, err)
}

// planChannel decides the channel drop-in, returning the change (nil for
// none) and the channel before and after it. c empty keeps it.
func (in *Installer) planChannel(s Spec, out Output, c provenance.Channel) (
	change *dropInChange, before, after provenance.Channel, err error,
) {
	current, exists, err := in.fileState(s.ChannelDropInPath())
	if err != nil {
		return nil, "", "", err
	}
	before = provenance.ChannelStable
	if exists {
		before = provenance.ChannelEdge
		if ch, err := channelFromAssignments(envAssignments(string(current))); err == nil {
			before = ch
		}
	}
	if c == "" {
		return nil, before, before, nil
	}
	if out != OutputSystemd {
		return nil, before, before, fmt.Errorf("install: --channel applies to --output systemd only: it is "+
			"a systemd drop-in, and the %s output has no way to keep it across upgrades", out)
	}
	switch c {
	case provenance.ChannelEdge:
		want := ChannelDropIn(s, c)
		if exists && slices.Equal(unitDirectives(string(current)), unitDirectives(want)) {
			return nil, before, c, nil
		}
		return &dropInChange{kind: changeChannel, path: s.ChannelDropInPath(), next: want,
			previous: current, existed: exists, channelAfter: c}, before, c, nil
	case provenance.ChannelStable:
		if !exists {
			return nil, before, c, nil
		}
		return &dropInChange{kind: changeChannel, path: s.ChannelDropInPath(),
			previous: current, existed: true, channelAfter: c}, before, c, nil
	}
	return nil, before, before, fmt.Errorf("install: unknown channel %q", c)
}

// envAssignments returns the Environment= assignments in a unit file body.
func envAssignments(body string) []string {
	var out []string
	for _, d := range unitDirectives(body) {
		if v, ok := strings.CutPrefix(d, "Environment="); ok {
			out = append(out, strings.Fields(v)...)
		}
	}
	return out
}

// planHelper decides the remote-upgrade helper's two units, returning the
// changes and whether the device has the helper before and after them.
func (in *Installer) planHelper(s Spec, out Output, change RemoteUpgradeChange) (
	changes []*dropInChange, before, after bool, err error,
) {
	files := []struct {
		kind, path, want string
	}{
		{changeHelperService, s.UpgradeHelperServicePath(), UpgradeHelperService(s)},
		{changeHelperPath, s.UpgradeHelperPathUnitPath(), UpgradeHelperPathUnit(s)},
	}
	type state struct {
		body   []byte
		exists bool
	}
	states := make([]state, len(files))
	for i, f := range files {
		body, exists, err := in.fileState(f.path)
		if err != nil {
			return nil, false, false, err
		}
		states[i] = state{body, exists}
	}
	// The path unit is what arms the helper; it is what "installed" means.
	before = states[1].exists
	if change == RemoteUpgradeKeep {
		return nil, before, before, nil
	}
	if out != OutputSystemd {
		return nil, before, before, fmt.Errorf("install: --remote-upgrade applies to --output systemd only: the "+
			"helper is a root systemd unit, and the %s output has no equivalent", out)
	}
	for i, f := range files {
		st := states[i]
		switch change {
		case RemoteUpgradeGrant:
			if st.exists && slices.Equal(unitDirectives(string(st.body)), unitDirectives(f.want)) {
				continue
			}
			changes = append(changes, &dropInChange{kind: f.kind, path: f.path, next: f.want,
				previous: st.body, existed: st.exists})
		case RemoteUpgradeWithdraw:
			if st.exists {
				changes = append(changes, &dropInChange{kind: f.kind, path: f.path, previous: st.body, existed: true})
			}
		}
	}
	return changes, before, change == RemoteUpgradeGrant, nil
}

// applyUnitChanges writes the set. On a failure part-way, what was written is
// put back before the error is returned.
func (in *Installer) applyUnitChanges(s Spec, u *unitChanges) error {
	if u.empty() {
		return nil
	}
	// Before the drop-in that lets podman map them: an agent restarted with
	// the grant and no IDs would come back with a podman that cannot start.
	// Kept on a rollback — the store podman lays out is owned by them.
	if u.podmanIDs {
		ids := s
		if u.podmanUser != "" {
			ids.User = u.podmanUser
		}
		res, err := in.ensureSubordinateIDs(ids)
		if err != nil {
			return err
		}
		u.podmanIDResult = res
	}
	if u.helperWithdraw {
		// Disarmed while its unit file still exists, so systemctl can find it.
		_ = in.run("systemctl", "disable", "--now", s.UpgradeHelperPathUnitName())
	}
	for i, c := range u.files {
		if err := in.applyDropIn(s, c); err != nil {
			for j := i - 1; j >= 0; j-- {
				_ = in.restoreDropIn(s, u.files[j])
			}
			return err
		}
	}
	u.applied = true
	if u.helperGrant {
		if err := in.run("systemctl", "daemon-reload"); err != nil {
			in.logf("note: systemctl daemon-reload failed: %v", err)
		}
		if err := in.run("systemctl", "enable", "--now", s.UpgradeHelperPathUnitName()); err != nil {
			_ = in.restoreUnitChanges(s, u)
			return fmt.Errorf("install: arm %s: %w", s.UpgradeHelperPathUnitName(), err)
		}
	}
	return nil
}

// restoreUnitChanges puts back what applyUnitChanges wrote.
func (in *Installer) restoreUnitChanges(s Spec, u *unitChanges) error {
	if u.empty() || !u.applied {
		return nil
	}
	if u.helperGrant {
		_ = in.run("systemctl", "disable", "--now", s.UpgradeHelperPathUnitName())
	}
	var failed []string
	for j := len(u.files) - 1; j >= 0; j-- {
		if err := in.restoreDropIn(s, u.files[j]); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", u.files[j].path, err))
		}
	}
	u.applied = false
	if err := in.run("systemctl", "daemon-reload"); err != nil {
		in.logf("note: systemctl daemon-reload failed: %v", err)
	}
	if u.helperWithdraw {
		_ = in.run("systemctl", "enable", "--now", s.UpgradeHelperPathUnitName())
	}
	if len(failed) > 0 {
		return fmt.Errorf("restoring %s", strings.Join(failed, "; "))
	}
	return nil
}

// describe says what the set did, or with dryRun would do, one line per
// change, for the log and the CLI.
func (u *unitChanges) describe(dryRun bool) []string {
	if u.empty() {
		return nil
	}
	var out []string
	if u.podmanIDs {
		switch r := u.podmanIDResult; {
		case dryRun:
			out = append(out, "would give the agent's user subordinate IDs for rootless podman to map")
		case r.Added:
			out = append(out, fmt.Sprintf("gave the agent's user subordinate IDs %d-%d for rootless podman",
				r.Start, r.Start+r.Count-1))
		}
	}
	helperSaid := false
	for _, c := range u.files {
		switch c.kind {
		case changePacketFilter:
			out = append(out, c.describe(dryRun))
		case changeHostSandbox:
			out = append(out, c.describeHostSandbox(dryRun))
		case changeOOMPolicy, changeNeedrestart:
			out = append(out, c.describeRestartGuard(dryRun))
		case changePodman:
			out = append(out, c.describePodman(dryRun))
		case changeChannel:
			out = append(out, c.describeChannel(dryRun))
		case changeSandbox:
			out = append(out, c.describeSandbox(dryRun))
		case changeHelperService, changeHelperPath:
			if helperSaid {
				continue
			}
			helperSaid = true
			out = append(out, u.describeHelper(dryRun))
		}
	}
	return out
}

func (c *dropInChange) describeChannel(dryRun bool) string {
	switch {
	case c.next == "" && dryRun:
		return "would remove " + c.path + ", returning the agent to the stable channel (releases only)"
	case c.next == "":
		return "removed " + c.path + ": the agent follows the stable channel (releases only)"
	case dryRun:
		return "would write " + c.path + ", putting the agent on the " + string(c.channelAfter) + " channel"
	}
	return "wrote " + c.path + ": the agent follows the " + string(c.channelAfter) +
		" channel — signed builds of main as well as releases"
}

func (u *unitChanges) describeHelper(dryRun bool) string {
	switch {
	case u.helperWithdraw && dryRun:
		return "would disarm and remove the remote-upgrade helper; the hub could no longer upgrade this device"
	case u.helperWithdraw:
		return "removed the remote-upgrade helper: the hub can no longer upgrade this device"
	case dryRun:
		return "would install and arm the remote-upgrade helper, so the hub can upgrade this device"
	}
	return "installed and armed the remote-upgrade helper: the hub can upgrade this device to a verified build"
}
