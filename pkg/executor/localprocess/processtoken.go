package localprocess

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ProcessToken returns what tells the process pid names now from any other that
// is given the number later: the boot it runs in and when in that boot it
// started. It is the identity this driver adopts its own children by, for a
// caller that has to recognise a process it did not start (Task 57): an agent
// reading its predecessor's ledger, which must not touch what another agent
// that is still running wrote there.
func ProcessToken(pid int) (string, error) {
	id, alive, err := probeProcess(pid)
	if err != nil {
		return "", err
	}
	if !alive {
		return "", fmt.Errorf("%w: pid %d has exited", errProcessGone, pid)
	}
	return id.bootID + ":" + strconv.FormatUint(id.startTicks, 10), nil
}

// ProcessGone reports whether the process token was taken from has ended: its
// number is unused, or names another process now. An answer it cannot give —
// no token, a procfs that cannot be read — is false, because every caller takes
// "gone" as leave to act on what the process owned.
func ProcessGone(pid int, token string) bool {
	boot, ticks, ok := strings.Cut(strings.TrimSpace(token), ":")
	if !ok || boot == "" {
		return false
	}
	start, err := strconv.ParseUint(ticks, 10, 64)
	if err != nil {
		return false
	}
	if _, err := bootID(); err != nil {
		return false
	}
	err = (procIdentity{bootID: boot, startTicks: start}).verify(pid)
	return errors.Is(err, errProcessGone) || errors.Is(err, errIdentityMismatch)
}
