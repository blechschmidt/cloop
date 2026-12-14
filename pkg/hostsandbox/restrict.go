package hostsandbox

// restrict.go puts back on a host payload what an executor agent's unit gives
// up for rootless podman (Task 20554).
//
// The agent's unit sets NoNewPrivileges=yes and RestrictNamespaces=~user, and
// everything the agent starts inherits both: a payload that finds a setuid
// binary gains nothing by running it, and it cannot create the user namespace
// that most kernel privilege escalations start from. A device that runs
// rootless podman cannot keep either for the agent itself. podman re-execs
// itself into a user namespace, and maps its subordinate IDs with
// newuidmap(1) and newgidmap(1), which are setuid root; the installer's podman
// drop-in therefore lifts both, and asks the agent, through
// RestrictPayloadsEnv, to restore them on what the hub runs on the host. The
// agent then keeps each such payload, and each terminal, in the host sandbox
// (Policy, with DenyUserNamespaces), where it cannot write what the agent
// runs next, and starts the harness's own installer and its version probes —
// vendor code it trusts as far as itself — through the restrict helper here:
// no_new_privs and the same user-namespace filter, then the program. That is
// a restriction, not a boundary: a program it starts can still write what the
// agent can. The container engine is what the agent starts without either.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// RestrictArg puts this binary into the restrict helper. Its argv is
// [binary, RestrictArg, path, argv0, args...]: path is the file to exec,
// already resolved by the caller, and argv0 onwards is the program's own
// argument vector.
const RestrictArg = "__cloop-restrict"

// RestrictPayloadsEnv, set to 1 in the executor agent's environment, asks the
// agent to restore on its host payloads what its unit no longer gives them:
// no_new_privs and no user namespaces, and confinement to their project in the
// host sandbox. The installer's podman drop-in sets it beside the relaxations
// rootless podman needs.
const RestrictPayloadsEnv = "CLOOP_AGENT_RESTRICT_PAYLOADS"

// RestrictPayloadsRequested reports whether value — the environment
// variable's — asks for the restrictions. Only an explicit yes does.
func RestrictPayloadsRequested(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// IsRestrictInvocation reports whether args — os.Args — ask for the restrict
// helper: the binary, RestrictArg, a path and at least argv0.
func IsRestrictInvocation(args []string) bool {
	return len(args) >= 4 && args[1] == RestrictArg
}

// WithRestrictions rewrites cmd, which has not been started, so that the
// program it names runs with no_new_privs set and no way to create or join a
// user namespace: cmd starts this binary as the helper, which sets both on
// itself and execs the program in place. The process is the program's from
// then on — the same pid, signals, exit status and start time — so a caller
// that tracks it notices nothing.
//
// A command whose program was not found is left as it is, so its Start fails
// exactly as it would have. A program named by a path is checked here, for the
// same reason: the helper could only report a missing file as the program's
// exit status, after the start had already succeeded.
func WithRestrictions(cmd *exec.Cmd) error {
	if cmd == nil {
		return errors.New("hostsandbox: no command to restrict")
	}
	if cmd.Process != nil {
		return errors.New("hostsandbox: the command has already been started")
	}
	if cmd.Err != nil {
		return nil
	}
	path := cmd.Path
	if path == "" {
		return errors.New("hostsandbox: the command names no program")
	}
	if !filepath.IsAbs(path) {
		// What the child would resolve after changing into cmd.Dir.
		abs, err := filepath.Abs(filepath.Join(cmd.Dir, path))
		if err != nil {
			return fmt.Errorf("hostsandbox: resolve %q: %w", path, err)
		}
		path = abs
	}
	if info, err := os.Stat(path); err != nil {
		return err
	} else if info.IsDir() || info.Mode().Perm()&0o111 == 0 {
		return &os.PathError{Op: "exec", Path: cmd.Path, Err: os.ErrPermission}
	}
	helper, err := HelperPath()
	if err != nil {
		return err
	}
	args := cmd.Args
	if len(args) == 0 {
		args = []string{cmd.Path}
	}
	env := cmd.Env
	if env == nil {
		env = os.Environ()
	}
	cmd.Env = holdLoaderEnv(env)
	cmd.Args = append([]string{helper, RestrictArg, path}, args...)
	cmd.Path = helper
	return nil
}

// heldEnvPrefix carries, through a helper, the variables the dynamic loader
// acts on as a program starts.
//
// Both helpers are this binary, started with the workload's environment, and
// a cgo build of it is a dynamically linked program: the loader would load an
// LD_PRELOAD or LD_AUDIT library the workload's environment named, and run its
// code, before the helper has confined anything. So the helpers are started
// with those variables renamed, and give them back, as they were, to the
// program they exec once it is confined.
const heldEnvPrefix = "CLOOP_HELD_ENV_"

// loaderEnv reports whether an assignment is one a dynamic loader reads at
// start: glibc's LD_* and GLIBC_TUNABLES, musl's LD_*.
func loaderEnv(kv string) bool {
	return strings.HasPrefix(kv, "LD_") || strings.HasPrefix(kv, "GLIBC_TUNABLES=")
}

// holdLoaderEnv renames the loader's variables for a helper's start. An
// assignment that already carries the prefix is dropped: it is not the
// workload's, and restoring it would hand the program a variable nobody gave
// it.
func holdLoaderEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		switch {
		case strings.HasPrefix(kv, heldEnvPrefix):
		case loaderEnv(kv):
			out = append(out, heldEnvPrefix+kv)
		default:
			out = append(out, kv)
		}
	}
	return out
}

// restoreLoaderEnv gives the held variables back their names, for the program
// a helper execs. A loader variable the helper was started with despite the
// hold is dropped: it came from nowhere the workload's environment says.
func restoreLoaderEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		switch {
		case strings.HasPrefix(kv, heldEnvPrefix):
			out = append(out, strings.TrimPrefix(kv, heldEnvPrefix))
		case loaderEnv(kv):
		default:
			out = append(out, kv)
		}
	}
	return out
}
