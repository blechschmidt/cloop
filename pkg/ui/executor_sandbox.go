package ui

// executor_sandbox.go connects the per-executor sandbox configuration to the two
// things that need it: the dispatch path, which must be told an executor's mode
// on every start, and the admin panel, which must describe what the device on
// the other end can actually do (Task 20307).

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// remoteSandboxMinVersion is the protocol version an agent needs before it can
// honour a container mode. Re-exported under this package's name so the panel's
// warning text and the driver's refusal quote one number.
const remoteSandboxMinVersion = remote.MinSandboxModeVersion

// sandboxSettingsFactory builds the per-executor resolver the agent hub installs
// on every device executor it creates.
//
// The returned inner function is called on *every* dispatch, which is the whole
// design: an admin's change in the Executors panel governs the next task without
// the device reconnecting. That costs one indexed primary-key lookup per start,
// against a dispatch that is about to cross a network and clone a repository.
//
// It deliberately does not cache. A cache here would reintroduce exactly the
// staleness the per-dispatch read exists to remove, and the window it opened
// would be one in which the hub believed an executor was contained while the
// device was still being told otherwise.
func sandboxSettingsFactory(db *statedb.DB) func(string) func() (executor.SandboxSettings, error) {
	if db == nil {
		// No control plane means no configuration to read, which the driver
		// treats as "unset" and runs as it always did. A non-nil function
		// returning zero values would be indistinguishable in behaviour but
		// would hide the absence from anything inspecting the hub's options.
		return nil
	}
	return func(executorID string) func() (executor.SandboxSettings, error) {
		return func() (executor.SandboxSettings, error) {
			return statedb.SandboxSettingsFor(db, executorID)
		}
	}
}

// executorSandboxSummary is what a fleet card says about one executor's
// containment. A compact projection of the configuration rather than the whole
// record: the card has room for a chip, and the dialog is where the detail goes.
type executorSandboxSummary struct {
	Mode    string `json:"mode,omitempty"`
	Engine  string `json:"engine,omitempty"`
	Runtime string `json:"runtime,omitempty"`
	Image   string `json:"image,omitempty"`
	// Network is the container network payloads join. The card's tooltip has
	// always read it; until Task 20345 nothing filled it in, so every
	// container-mode card claimed "none".
	Network string `json:"network,omitempty"`
	// Configured distinguishes an admin's explicit default from an executor
	// nobody has looked at.
	Configured bool `json:"configured"`
}

// applySandboxModes attaches each executor's configured sandbox mode to its card.
//
// # Why the card needs this and not just the dialog
//
// The capability chips already render `isolation: remote` for every enrolled
// device, and they render it identically whether that device runs payloads in a
// container or as a bare host process — because before this configuration
// existed, "remote" was the only thing the control plane could honestly say.
// An admin scanning the fleet for the machines that are *not* contained had
// nothing to look at.
//
// So the mode goes on the card. The runtime comes with it, because a container
// on runc and a container on kata are different boundaries and the chip that
// says "container" alone would flatten them.
//
// One query for the whole fleet, which is why statedb has ListExecutorSandboxes
// rather than only the per-executor read: a lookup per card would be N queries
// on the dashboard's most-refreshed panel.
//
// A nil database or a failed query leaves every card unannotated rather than
// failing the list. That is the safe direction here — an absent chip claims
// nothing — and it matches the handler's existing stance that a panel rendering
// the host executor beats a panel rendering an error.
func applySandboxModes(views []executorView, db *statedb.DB) []executorView {
	if db == nil || len(views) == 0 {
		return views
	}
	rows, err := db.ListExecutorSandboxes()
	if err != nil || len(rows) == 0 {
		return views
	}
	byID := make(map[string]statedb.ExecutorSandbox, len(rows))
	for _, r := range rows {
		byID[r.ExecutorID] = r
	}
	for i := range views {
		rec, ok := byID[views[i].ID]
		if !ok {
			continue
		}
		views[i].Sandbox = &executorSandboxSummary{
			Mode:       string(rec.Settings.Mode),
			Engine:     rec.Settings.Engine,
			Runtime:    rec.Settings.Runtime,
			Image:      rec.Settings.Image,
			Network:    rec.Settings.Network,
			Configured: true,
		}
	}
	return views
}

// sandboxModeNames renders the selectable modes for the API.
func sandboxModeNames() []string {
	modes := executor.SandboxModes()
	out := make([]string, 0, len(modes))
	for _, m := range modes {
		out = append(out, string(m))
	}
	return out
}

// sandboxTargetInfo is what the live fleet can say about one executor, as far as
// the sandbox panel is concerned.
type sandboxTargetInfo struct {
	// known reports that this ID resolved to something at all. False for a typo
	// or for a device whose enrollment was revoked.
	known bool
	// remote reports that this is an enrolled device — the only kind of executor
	// whose sandbox mode this setting governs.
	remote bool
	// connected reports that a session is live. It gates the warnings: telling
	// an admin that an offline device "reported no container engine" would be
	// blaming the device for being switched off.
	connected bool
	// engines is what the device reported it can drive at its last connect.
	engines []string
	// engineIssues maps an engine the device has installed but cannot drive
	// to the reason, as the device reported it (protocol v34). Empty from an
	// agent below MinContainerEngineProbeVersion, which is why
	// enginesProbed is kept beside it: "nothing wrong" and "never asked"
	// must not render as the same card.
	engineIssues map[string]string
	// enginesProbed reports that the agent proved its engines rather than
	// listing what was on PATH.
	enginesProbed bool
	// protocol is the negotiated protocol version, or 0 when offline.
	protocol int
	// sandboxCapable reports that the agent can honour a container mode.
	sandboxCapable bool
	// virtProbed reports that the agent is new enough to have been asked
	// whether it can start a VM. False means "unknown", which is why it is
	// kept separate from virtualization rather than folded into it.
	virtProbed bool
	// virtualization reports that the device can open /dev/kvm. Meaningful
	// only when virtProbed.
	virtualization bool
}

// executorInventory describes one executor for the sandbox panel.
//
// Unknown is a legitimate answer and is not an error: the hub may not have been
// built yet in a test, the agent hub may be unavailable, and an ID may name an
// executor registered by config rather than by enrollment. In each case the
// panel still renders and still saves — the configuration row is keyed by ID and
// does not require the executor to exist, which is what lets an admin configure
// a device before its first connect.
func (s *Server) executorInventory(id string) sandboxTargetInfo {
	info := sandboxTargetInfo{}

	// The registry answers "is there an executor by this name, and what kind" for
	// every driver, including the ones the hub built from config.
	if ex, err := executor.DefaultRegistry.Get(id); err == nil {
		info.known = true
		info.remote = ex.Kind() == executor.KindRemoteAgent
	}

	hub, err := s.remoteHub()
	if err != nil || hub == nil {
		// Not returned to the client. The panel's job is to configure an
		// executor, and a hub that failed to build does not stop a row being
		// written — it only costs the advisory half of the view.
		return info
	}
	rex, ok := hub.Executor(id)
	if !ok {
		return info
	}
	info.known = true
	info.remote = true
	info.connected = rex.Connected()
	info.protocol = rex.ProtocolVersion()
	info.sandboxCapable = remote.SupportsSandboxMode(info.protocol)
	info.engines = rex.AgentCapabilities().ContainerRuntimes
	info.engineIssues = rex.AgentCapabilities().ContainerRuntimeIssues
	info.enginesProbed = remote.ProbesContainerEngines(info.protocol)
	info.virtProbed = remote.SupportsVirtualizationProbe(info.protocol)
	info.virtualization = rex.AgentCapabilities().Virtualization
	return info
}

// devicePinFor is the limit a device's own operator put on where its payloads
// run (Task 20553): what its live session reported, or — while it is offline —
// what its last hello stored. Nil for no limit, and for a device that never
// said.
func devicePinFor(row statedb.ExecutorRow, live *remote.Executor) *executor.SandboxPin {
	if live != nil {
		if caps, ok := live.AgentInventory(); ok {
			return caps.SandboxPin.Normalized()
		}
	}
	return storedSandboxPin(row.Capabilities)
}

// storedSandboxPin reads the limit out of a stored hello advertisement.
func storedSandboxPin(raw json.RawMessage) *executor.SandboxPin {
	if len(raw) == 0 {
		return nil
	}
	var caps struct {
		SandboxPin *executor.SandboxPin `json:"sandbox_pin"`
	}
	if json.Unmarshal(raw, &caps) != nil {
		return nil
	}
	return caps.SandboxPin.Normalized()
}

// deviceSandboxPin is devicePinFor for one executor ID.
func (s *Server) deviceSandboxPin(db *statedb.DB, id string) *executor.SandboxPin {
	var live *remote.Executor
	if hub, err := s.remoteHub(); err == nil && hub != nil {
		if ex, ok := hub.Executor(id); ok {
			live = ex
		}
	}
	var row statedb.ExecutorRow
	if db != nil {
		if r, err := db.GetExecutor(id); err == nil {
			row = r
		}
	}
	return devicePinFor(row, live)
}

// applySandboxPins adds to each device's card the limit its enrollment asked
// for, and the warning when that, the device's own limit and the hub's
// settings do not agree (Task 20553). One query for the fleet, like
// applySandboxModes; a failed one leaves the cards without the enrollment's
// half, which claims nothing.
func applySandboxPins(views []executorView, db *statedb.DB) []executorView {
	if len(views) == 0 {
		return views
	}
	enrolled := map[string]*executor.SandboxPin{}
	if db != nil {
		if rows, err := db.ListEnrollmentTokens(); err == nil {
			for _, r := range rows {
				if r.RedeemedAgentID != "" && r.Sandbox != nil {
					enrolled[r.RedeemedAgentID] = r.Sandbox
				}
			}
		}
	}
	for i := range views {
		v := &views[i]
		v.EnrolledSandbox = enrolled[v.ID]
		if v.SandboxPin != nil {
			v.SandboxPinLabel = v.SandboxPin.Describe()
		}
		v.SandboxPinIssue = sandboxPinIssue(*v)
	}
	return views
}

// sandboxPinIssue is the card's warning about a device's limit, or "".
func sandboxPinIssue(v executorView) string {
	if v.SandboxPin != nil && v.Sandbox != nil && v.Sandbox.Configured {
		settings := executor.SandboxSettings{
			Mode:    executor.SandboxMode(v.Sandbox.Mode),
			Engine:  v.Sandbox.Engine,
			Runtime: v.Sandbox.Runtime,
			Image:   v.Sandbox.Image,
			Network: v.Sandbox.Network,
		}
		if _, err := v.SandboxPin.Apply(settings); err != nil {
			return "This executor's sandbox settings ask for " + settings.Describe() + ", and the device " +
				"lets payloads run only " + v.SandboxPin.Where() + ", a limit only root on the device " +
				"can change. Nothing is dispatched to it until they agree: edit Sandbox to match the limit, " +
				"or reset it."
		}
	}
	// Only once the device has said anything at all: a device enrolled a
	// moment ago and not yet connected has reported no limit because it has
	// reported nothing.
	if v.EnrolledSandbox != nil && v.Inventory != nil && !v.SandboxPin.Satisfies(v.EnrolledSandbox) {
		return "This device was enrolled to run payloads only " + v.EnrolledSandbox.Where() +
			", and it now reports " + reportedLimit(v.SandboxPin) + ". Its " +
			"operator changed the limit on the device, which is theirs to change: the hub holds it to what it " +
			"reports. Re-install it with " + strings.Join(v.EnrolledSandbox.Args(), " ") + " to restore the limit."
	}
	return ""
}

// reportedLimit names what a device reports, for "it now reports …".
func reportedLimit(p *executor.SandboxPin) string {
	if !p.Pinned() {
		return "no limit"
	}
	return "a limit to " + p.Describe()
}

// describePinOrNone renders a reported limit for a sentence.
func describePinOrNone(p *executor.SandboxPin) string {
	if !p.Pinned() {
		return "no limit"
	}
	return "only " + p.Where()
}

// sandboxPinAudit is how an audit row records a limit: its words and its
// flags, or "none".
func sandboxPinAudit(p *executor.SandboxPin) string {
	if !p.Pinned() {
		return "none"
	}
	return strings.Join(p.Args(), " ")
}

// auditSandboxPinChange records a device reporting a different limit than it
// last did (Task 20553). Best-effort, like every emitter.
func auditSandboxPinChange(db *statedb.DB, agent remote.AgentRecord, before, after *executor.SandboxPin) {
	if db == nil || before.Equal(after) {
		return
	}
	detail := map[string]any{
		"from": sandboxPinAudit(before),
		"to":   sandboxPinAudit(after),
		"name": agent.Name,
	}
	if rec, err := db.GetEnrollmentToken(agent.EnrollmentID); err == nil && rec.Sandbox != nil {
		detail["enrolled"] = sandboxPinAudit(rec.Sandbox)
	}
	statedb.AuditExecutorLifecycle(db, statedb.ExecutorAuditInput{
		Action:     "sandbox_pin",
		ExecutorID: agent.AgentID,
		Actor:      "agent:" + agent.AgentID,
		Detail:     detail,
	})
	fmt.Fprintf(os.Stderr, "ui: executor %s (%s) reports a new limit on where its payloads run: %s (was: %s)\n",
		agent.AgentID, agent.Name, describePinOrNone(after), describePinOrNone(before))
}
