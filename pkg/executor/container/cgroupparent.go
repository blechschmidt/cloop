package container

// cgroupparent.go decides where a rootless podman makes a sandbox's cgroup
// (Task 20554).
//
// Every sandbox has a resource limit — the driver caps PIDs even when nothing
// else is — and a limit is a cgroup the engine creates and writes. A rootless
// podman can only do that in a cgroup subtree that belongs to its user. In a
// login session that is the user's systemd instance, which podman asks for a
// scope over D-Bus. An executor agent installed as a system service has no
// such instance: its user is a system account with no session, and the unit's
// ProtectHome= hides /run/user anyway. What it has is its own unit's cgroup,
// delegated to it by the installer's podman drop-in (Delegate=yes).
//
// Left to itself, podman puts a sandbox's cgroup beside the unit's, where the
// agent's user may not create one, and runc refuses the start ("rootless needs
// no limits + no cgrouppath when no permission is granted for cgroups").
// podman's --cgroups=split puts it inside the caller's cgroup instead, but it
// first moves everything in that cgroup — the agent included — into a
// "runtime" child, every time: after six sandboxes the agent sat six levels
// deep. So the agent lays its delegated cgroup out once, the way systemd's
// DelegateSubgroup= would:
//
//	<unit>/supervisor   the agent and everything it starts
//	<unit>/sandboxes    podman's --cgroup-parent, one libpod-<id> per sandbox
//
// and enables the CPU, memory and PID controllers on the unit's cgroup and on
// sandboxes, which cgroup v2 allows only once no process sits in them. Where
// systemd is new enough (254) to start the agent in <unit>/supervisor itself
// (the drop-in's DelegateSubgroup=), nothing needs moving, and a restart never
// finds the unit's cgroup with controllers on and a process to attach.
//
// It happens only in a process that asked for it (UseDelegatedCgroup: the
// executor agent, whose unit delegates the cgroup for this), and only where it
// is the way: a rootless podman, on the unified hierarchy, in a cgroup this
// process owns and may write, with no session bus podman would ask instead.
// Anywhere else the engine keeps its default, and no cgroup is rearranged.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// Where the delegation is read from. Variables so a test can point them at a
// fixture.
var (
	procSelfCgroup = "/proc/self/cgroup"
	cgroupFSRoot   = "/sys/fs/cgroup"
	userRunDir     = "/run/user"
)

const (
	// SupervisorCgroup is the leaf the agent runs in, and sandboxesCgroup the
	// parent of every sandbox's cgroup, both beneath the agent's own
	// delegated cgroup. The installer's podman drop-in names the first in
	// DelegateSubgroup=.
	SupervisorCgroup = "supervisor"
	sandboxesCgroup  = "sandboxes"
)

// sandboxControllers are the controllers a sandbox's limits are written
// through: --cpus, --memory and --pids-limit.
var sandboxControllers = []string{"cpu", "memory", "pids"}

var (
	// layoutWanted is set by UseDelegatedCgroup.
	layoutWanted atomic.Bool

	// parentMu guards parentPath, the sandboxes' parent once laid out. A
	// failure is not kept: the next start tries again.
	parentMu   sync.Mutex
	parentPath string
)

// UseDelegatedCgroup lets this process lay out the cgroup its service unit
// delegated to it, for the sandboxes a rootless podman it starts makes (see
// the file header). The executor agent calls it as it starts. Without it,
// SandboxCgroupParent returns "" and the process's cgroup is left as it is.
func UseDelegatedCgroup() { layoutWanted.Store(true) }

// rootful reports whether this process runs as root, whose podman is rootful
// and makes cgroups where it likes. A variable so a test run as root can see
// the rootless path.
var rootful = func() bool { return os.Geteuid() == 0 }

// SandboxCgroupParent returns the cgroup, relative to the cgroup root, in which
// a rootless podman started by this process makes each sandbox's cgroup, laying
// it out the first time it is asked (see the file header). It returns "" with
// no error where the engine needs none, or keeps its default: in a process that
// did not ask (UseDelegatedCgroup), as root, on the legacy hierarchy (where
// podman does without the limits), or with a session bus to ask systemd for a
// scope. An error says why a rootless podman here could not apply a sandbox's
// limits at all; the next call tries again.
func SandboxCgroupParent() (string, error) {
	if !layoutWanted.Load() {
		return "", nil
	}
	parentMu.Lock()
	defer parentMu.Unlock()
	if parentPath != "" {
		return parentPath, nil
	}
	p, err := sandboxCgroupParent()
	if err != nil {
		return "", err
	}
	parentPath = p
	return p, nil
}

// sandboxCgroupParent is SandboxCgroupParent without the request or the cache.
func sandboxCgroupParent() (string, error) {
	if rootful() {
		return "", nil
	}
	if _, err := os.Stat(filepath.Join(cgroupFSRoot, "cgroup.controllers")); err != nil {
		return "", nil
	}
	if userSessionBus() {
		return "", nil
	}
	own, err := delegatedCgroup()
	if err != nil {
		return "", fmt.Errorf("rootless podman cannot apply a sandbox's resource limits here: %w, and there "+
			"is no systemd user session to ask for one", err)
	}
	unit := own
	if parent := filepath.Dir(own); filepath.Base(own) == SupervisorCgroup && ownCgroup(parent) == nil {
		// Started there — by systemd, for the drop-in's DelegateSubgroup= —
		// or moved there earlier in the unit's life by a build this process
		// replaced in place.
		unit = parent
	} else if err := vacate(unit); err != nil {
		return "", fmt.Errorf("rootless podman cannot apply a sandbox's resource limits here: %w", err)
	}
	if err := prepareSandboxes(unit); err != nil {
		return "", fmt.Errorf("rootless podman cannot apply a sandbox's resource limits here: %w", err)
	}
	return filepath.Join(unit, sandboxesCgroup), nil
}

// vacate moves every process in unit (a path below the cgroup root) into
// unit/supervisor, which cgroup v2 requires before the unit's children may
// have controllers.
func vacate(unit string) error {
	supervisor := filepath.Join(cgroupFSRoot, unit, SupervisorCgroup)
	if err := os.Mkdir(supervisor, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("make %s: %w", filepath.Join(unit, SupervisorCgroup), err)
	}
	return moveProcesses(filepath.Join(cgroupFSRoot, unit), supervisor)
}

// prepareSandboxes enables the sandbox controllers on unit, which holds no
// process of its own, and on unit/sandboxes, making it if need be. Both writes
// are idempotent.
func prepareSandboxes(unit string) error {
	dir := filepath.Join(cgroupFSRoot, unit)
	controllers, err := availableControllers(dir)
	if err != nil {
		return err
	}
	if err := enableControllers(dir, controllers); err != nil {
		return err
	}
	sandboxes := filepath.Join(dir, sandboxesCgroup)
	if err := os.Mkdir(sandboxes, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("make %s: %w", filepath.Join(unit, sandboxesCgroup), err)
	}
	return enableControllers(sandboxes, controllers)
}

// moveProcesses moves every process of the cgroup at from into the one at to.
// A process that exits meanwhile is no longer anywhere to move; one that
// appears meanwhile (a child forked as the agent starts) is caught on the next
// pass. A variable so a test with a fixture, where cgroup.procs is an ordinary
// file, can stand in for the kernel.
var moveProcesses = func(from, to string) error {
	procs := filepath.Join(from, "cgroup.procs")
	for pass := 0; pass < 5; pass++ {
		pids, err := readPIDs(procs)
		if err != nil {
			return err
		}
		if len(pids) == 0 {
			return nil
		}
		for _, pid := range pids {
			// Written one at a time: the kernel takes one PID per write.
			err := writeCgroupFile(filepath.Join(to, "cgroup.procs"), strconv.Itoa(pid))
			if err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("move process %d into %s: %w", pid, to, err)
			}
		}
	}
	// The fifth pass may have emptied it.
	if pids, err := readPIDs(procs); err != nil || len(pids) == 0 {
		return err
	}
	return fmt.Errorf("%s still holds processes after five passes", from)
}

func readPIDs(path string) ([]int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var pids []int
	for _, f := range strings.Fields(string(raw)) {
		if pid, err := strconv.Atoi(f); err == nil {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// availableControllers returns which of sandboxControllers the cgroup at dir
// may hand on, and refuses one that offers none of them.
func availableControllers(dir string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "cgroup.controllers"))
	if err != nil {
		return nil, fmt.Errorf("read the controllers of %s: %w", dir, err)
	}
	have := strings.Fields(string(raw))
	var out []string
	for _, c := range sandboxControllers {
		for _, h := range have {
			if h == c {
				out = append(out, c)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s offers none of the %s controllers a sandbox's limits need", dir,
			strings.Join(sandboxControllers, ", "))
	}
	return out, nil
}

// enableControllers turns controllers on for the children of the cgroup at
// dir.
func enableControllers(dir string, controllers []string) error {
	var b strings.Builder
	for i, c := range controllers {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("+" + c)
	}
	if err := writeCgroupFile(filepath.Join(dir, "cgroup.subtree_control"), b.String()); err != nil {
		return fmt.Errorf("enable %s for the children of %s: %w", b.String(), dir, err)
	}
	return nil
}

// writeCgroupFile writes one of a cgroup's interface files. On the cgroup
// filesystem the file is the kernel's and always exists, so the mode never
// applies there; it is the mode a test's fixture, an ordinary directory, gets.
func writeCgroupFile(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o644)
}

// RootlessCgroupIssue says why a rootless podman started by this process
// could not apply a sandbox's resource limits, or "" when it can. The
// executor agent reports it with the engine, so a device that would fail every
// start says so before anything is dispatched to it.
func RootlessCgroupIssue() string {
	if _, err := SandboxCgroupParent(); err != nil {
		return err.Error()
	}
	return ""
}

// delegatedCgroup returns this process's cgroup on the unified hierarchy, as
// a path below the cgroup root, when it is one this process may create cgroups
// in, and why not otherwise.
func delegatedCgroup() (string, error) {
	raw, err := os.ReadFile(procSelfCgroup)
	if err != nil {
		return "", fmt.Errorf("its cgroup cannot be read: %w", err)
	}
	path, ok := unifiedCgroupPath(string(raw))
	if !ok {
		return "", errors.New("it is not on the unified cgroup hierarchy")
	}
	path = filepath.Clean("/" + path)
	if err := ownCgroup(path); err != nil {
		return "", err
	}
	return path, nil
}

// ownCgroup reports why the cgroup at path, below the cgroup root, is not one
// this process may create cgroups in and enable controllers for: one its user
// owns, on a writable hierarchy. nil when it is.
func ownCgroup(path string) error {
	dir := filepath.Join(cgroupFSRoot, path)
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("its cgroup %s cannot be read: %w", path, err)
	}
	if owner, ok := fileOwner(info); !ok || owner.uid != os.Geteuid() {
		return fmt.Errorf("its cgroup %s belongs to uid %d, not to this agent's user (uid %d) — the unit "+
			"does not delegate it (Delegate=yes)", path, owner.uid, os.Geteuid())
	}
	// Owned is not enough: ProtectControlGroups= mounts the hierarchy
	// read-only, and a read-only cgroup is no more use than a foreign one.
	if !writable(dir) {
		return fmt.Errorf("its cgroup %s is not writable — the unit protects the cgroup hierarchy "+
			"(ProtectControlGroups=)", path)
	}
	return nil
}

// writable reports whether this process may write the cgroup at dir: create
// cgroups in it and enable its children's controllers.
func writable(dir string) bool {
	return unix.Access(filepath.Join(dir, "cgroup.subtree_control"), unix.W_OK) == nil
}

// unifiedCgroupPath returns the path in a /proc/self/cgroup body's "0::" line.
func unifiedCgroupPath(body string) (string, bool) {
	for _, line := range strings.Split(body, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok && strings.HasPrefix(rest, "/") {
			return rest, true
		}
	}
	return "", false
}

// userSessionBus reports whether this user has a session bus podman could ask
// systemd for a scope over: the one DBUS_SESSION_BUS_ADDRESS names, or the
// conventional socket in the user's runtime directory.
func userSessionBus() bool {
	var candidates []string
	if addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" {
		for _, part := range strings.Split(addr, ";") {
			for _, kv := range strings.Split(strings.TrimPrefix(part, "unix:"), ",") {
				if p, ok := strings.CutPrefix(kv, "path="); ok {
					candidates = append(candidates, p)
				}
			}
		}
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		candidates = append(candidates, filepath.Join(dir, "bus"))
	}
	candidates = append(candidates, filepath.Join(userRunDir, strconv.Itoa(os.Geteuid()), "bus"))
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.Mode()&os.ModeSocket != 0 {
			return true
		}
	}
	return false
}
