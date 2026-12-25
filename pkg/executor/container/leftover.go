package container

import (
	"context"
	"fmt"
	"strings"
)

// RemoveLeftover stops and removes the container name under engine: one a
// driver in a process that is gone started, and that nothing follows any more
// (Task 57).
//
// It needs no Executor, because there is none to ask: the driver that started
// the container was built for the settings of its dispatch, in another process.
// name is what that driver called it (HandleRecord.ExternalID) and engine the
// runtime it recorded, which is held to the same allowlist a configured one is.
// A container that does not carry cloop's own label is refused rather than
// removed, whatever the record says: the record is a file, and this is somebody
// else's workload if it is wrong. One that is already gone is success.
func RemoveLeftover(ctx context.Context, engine, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || strings.HasPrefix(name, "-") {
		return fmt.Errorf("container: %q names no container to remove", name)
	}
	if strings.TrimSpace(engine) == "" {
		return fmt.Errorf("container: the engine that runs %s was not recorded", name)
	}
	rt, err := DetectRuntime(engine)
	if err != nil {
		return err
	}
	res, err := runCLITimeout(ctx, rt, shortCmdTimeout, "ps", "--all",
		"--filter", "name=^/?"+name+"$",
		"--filter", "label="+LabelManaged+"=true",
		"--format", "{{.Names}}")
	if err != nil {
		return fmt.Errorf("container: look for %s: %w", name, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("container: look for %s: %s", name, firstLine(res.Stderr))
	}
	found := false
	for _, n := range strings.Fields(res.Stdout) {
		found = found || n == name
	}
	if !found {
		return nil
	}
	res, err = runCLITimeout(ctx, rt, shortCmdTimeout, "rm", "--force", name)
	if err != nil {
		return fmt.Errorf("container: remove %s: %w", name, err)
	}
	if res.ExitCode != 0 && !strings.Contains(strings.ToLower(res.Stderr), "no such container") {
		return fmt.Errorf("container: remove %s: %s", name, firstLine(res.Stderr))
	}
	return nil
}
