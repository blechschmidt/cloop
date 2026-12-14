package ui

// executors_inventory.go makes the edge fleet legible: which cloop build each
// device is running, what hardware it has, which harnesses it can actually
// invoke — and whether its build has fallen behind the control plane's.
//
// None of this was new information. The agent already sent a build version in
// its hello frame and a full capability advertisement alongside it; the hub
// decoded both and kept neither in a form anything could use. The version had
// no column, so it was dropped at the handshake. The capabilities went into an
// opaque JSON blob that the panel never rendered. So an operator running a
// fleet of edge devices could not answer the two questions that matter after a
// partial rollout — "what is each device running" and "which ones are stale" —
// from the control plane at all.
//
// Two design points worth stating because the obvious alternatives are wrong:
//
//   - Inventory is refreshed on every *connect*, not at enrollment. Enrollment
//     happens once; upgrades happen repeatedly, and they are precisely the
//     event that changes these facts. Recording at enrollment would have
//     reproduced in the database the same staleness the frozen agent version
//     produced on the wire.
//   - The live session wins over the stored row whenever there is one. A
//     stored version describes some past moment; for "what is on this device
//     right now", the connected agent is the only authority, and the row is a
//     cache of it for when the device is offline.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/version"
)

// AgentUpgradeCommand is the procedure that actually upgrades a device.
//
// It is a constant because it used to be a lie in three places. The Executors
// panel told operators to run `cloop executor agent install --upgrade`, and
// cmd/executor_install_cmd.go defined no such flag — so the one command the UI
// offered as a remedy failed with an unknown-flag error. The flag now exists
// (see install.Upgrade), and naming it from one place means the string and the
// flag cannot drift apart again.
//
// An alias rather than a second literal: the scheduler emits the same sentence
// when it refuses a device for being below the fleet's build floor, and two
// copies of an operator instruction is how one of them goes stale.
const AgentUpgradeCommand = executor.AgentUpgradeProcedure

// upgradeHint is the sentence appended to a skew message, naming the procedure
// that works for this hub's build. Kept separate from pkg/version's prose so
// the version package stays free of any opinion about how cloop is deployed —
// and written by pkg/executor's helper, because "copy the new binary and run
// --upgrade" was untrue on a hub running an unreleased build (Task 20371).
func upgradeHint() string { return executor.AgentUpgradeAdvice() }

// inventoryFromCaps projects an agent's advertisement onto the queryable
// inventory columns.
//
// Deliberately a projection and not a replacement: the full advertisement still
// goes to capabilities_json, so a field added to AgentCapabilities later is
// preserved even before it gets a column of its own.
func inventoryFromCaps(caps remote.AgentCapabilities, agentVersion string) statedb.ExecutorInventory {
	return statedb.ExecutorInventory{
		AgentVersion:      agentVersion,
		OS:                caps.OS,
		Arch:              caps.Arch,
		CPUs:              caps.CPUs,
		MemoryMB:          caps.MemoryMB,
		Harnesses:         caps.Harnesses,
		ContainerRuntimes: caps.ContainerRuntimes,
		WorkDirRoot:       caps.WorkDirRoot,
	}
}

// makeExecutorConnectRecorder refreshes a device's row every time it connects,
// so the stored build version and inventory track what is actually running
// rather than what was running the day it enrolled.
//
// Read-modify-write rather than a targeted UPDATE: UpsertExecutor's conflict
// clause overwrites name and enrolled_by from the incoming row, so building a
// partial row here would blank the enrollment provenance on every reconnect.
// Reading first also means a device whose row was deleted while its credential
// stayed valid gets a row back instead of silently having no inventory.
func makeExecutorConnectRecorder(db *statedb.DB) func(remote.AgentRecord, remote.AgentCapabilities, string) {
	return func(agent remote.AgentRecord, caps remote.AgentCapabilities, agentVersion string) {
		row, err := db.GetExecutor(agent.AgentID)
		if err != nil {
			// No row: reconstruct what the enrollment recorder would have
			// written. Not an error worth surfacing — the agent is connected
			// and working either way, and refusing to record its inventory
			// would only widen the gap this function exists to close.
			row = statedb.ExecutorRow{
				ID:         agent.AgentID,
				Name:       agent.Name,
				Kind:       executor.KindRemoteAgent,
				CreatedAt:  agent.CreatedAt,
				EnrolledBy: agent.EnrollmentID,
			}
		}
		// A device whose limit on where payloads run is not the one it last
		// reported (Task 20553): its operator re-installed it with another
		// --sandbox. The device is the authority, so this is no refusal — but
		// a containment boundary changing is a row in the trail, said in the
		// device's name, since nobody on the hub made the change.
		if err == nil {
			auditSandboxPinChange(db, agent, storedSandboxPin(row.Capabilities), caps.SandboxPin)
		}
		row.Status = remote.StatusOnline
		row.Inventory = inventoryFromCaps(caps, agentVersion)
		// The credential's labels, always — including none: they are the
		// hub's record of the device that label grants are judged by (Task
		// 20432), and a row that kept labels the credential no longer carries
		// would show the panel a match the grants do not make. Never caps'
		// labels, which are the device's own claim.
		row.Labels = agent.Labels
		// Keep the full advertisement too: the inventory columns are a subset,
		// and a capability that has no column yet must not be lost.
		if encoded, mErr := json.Marshal(caps); mErr == nil {
			row.Capabilities = encoded
		}
		if err := db.UpsertExecutor(row); err != nil {
			fmt.Fprintf(os.Stderr, "ui: record executor %s build version: %v\n", agent.AgentID, err)
		}
	}
}

// makeExecutorConnectBroadcaster wraps the connect recorder so a device that
// reconnects on a new build updates open dashboards immediately, which is the
// whole point of noticing the upgrade.
func (s *Server) makeExecutorConnectBroadcaster(
	inner func(remote.AgentRecord, remote.AgentCapabilities, string),
) func(remote.AgentRecord, remote.AgentCapabilities, string) {
	return func(agent remote.AgentRecord, caps remote.AgentCapabilities, agentVersion string) {
		if inner != nil {
			inner(agent, caps, agentVersion)
		}
		s.broadcastExecutorUpdate("connected", agent.AgentID)
	}
}

// ---------------------------------------------------------------------------
// View
// ---------------------------------------------------------------------------

// executorInventoryView is the panel's typed view of one device's inventory.
//
// It exists because the stored capabilities were surfaced as a json.RawMessage
// the frontend never unpacked, which made every one of these fields invisible
// and unfilterable. Naming them here is what lets the panel show "4 cores /
// 7.7 GB / claude, codex" instead of nothing.
type executorInventoryView struct {
	// AgentVersion is the build the device reports. Empty for a backend that
	// is not a device.
	AgentVersion string `json:"agent_version,omitempty"`
	// AgentVersionLabel is AgentVersion rendered for display, naming the two
	// kinds of "unknown" rather than leaving a blank cell.
	AgentVersionLabel string `json:"agent_version_label,omitempty"`
	OS                string `json:"os,omitempty"`
	Arch              string `json:"arch,omitempty"`
	CPUs              int    `json:"cpus,omitempty"`
	MemoryMB          int    `json:"memory_mb,omitempty"`
	// MemoryLabel is MemoryMB in human units, computed here so every client
	// renders it identically.
	MemoryLabel       string   `json:"memory_label,omitempty"`
	Harnesses         []string `json:"harnesses,omitempty"`
	ContainerRuntimes []string `json:"container_runtimes,omitempty"`
	// ContainerRuntimeIssues maps an engine installed on the device that its
	// agent cannot drive to the reason (protocol v34). Live-only: it is not a
	// projected inventory column, because an offline device's unusable engine
	// is not something an operator can act on, while a connected device's is
	// the explanation for a card with no engine chips on a machine that
	// plainly has podman.
	ContainerRuntimeIssues map[string]string `json:"container_runtime_issues,omitempty"`
	WorkDirRoot            string            `json:"workdir_root,omitempty"`
	// BuildSequence is the device's build's first-parent position on main
	// (Task 20380): the order its installer holds every upgrade to, refusing a
	// build earlier than this. Zero when the build carries none — one from
	// before builds were stamped, which no rollback protection covers yet.
	BuildSequence int `json:"build_sequence,omitempty"`
	// Live reports that these values came from a connected session rather than
	// from the stored row, so the panel can mark an offline device's inventory
	// as last-known rather than current.
	Live bool `json:"live"`
}

// executorSkewView is one device's build compared against the hub's.
type executorSkewView struct {
	// Skew is the classification: none|patch|behind|ahead|legacy|unknown|
	// unversioned|older.
	Skew string `json:"skew"`
	// Material is whether an operator should act on it now. Patch drift across
	// a fleet is normal, and flagging it would train operators to ignore the
	// warning that matters.
	Material bool `json:"material"`
	// HubVersion is what the control plane is running, so the comparison can
	// be checked rather than taken on trust.
	HubVersion string `json:"hub_version,omitempty"`
	// DeviceProtocol is the protocol the connected device's agent speaks, 0
	// when it is offline; HubProtocol the one this hub speaks. A device below
	// the hub's protocol is material skew whatever its build string says, and
	// the note says so in those terms (Task 20371).
	DeviceProtocol int `json:"device_protocol,omitempty"`
	HubProtocol    int `json:"hub_protocol,omitempty"`
	// Note is the operator-facing sentence, including the remediation.
	Note string `json:"note,omitempty"`
}

// hubVersion is the control-plane build every device is compared against. It
// reads executor.HubBuild, the build pkg/executor writes its upgrade advice
// for, so a note's comparison and its remedy can never describe two hubs — and
// a test pins both with one assignment.
func hubVersion() string { return executor.HubBuild() }

// annotateInventory fills a view's inventory and version-skew fields.
//
// The live session is preferred over the stored row, and the row is the
// fallback for an offline device — which is the case where an operator most
// needs to know what a device *was* running, since they cannot ask it.
func annotateInventory(ctx context.Context, view *executorView, row statedb.ExecutorRow, live *remote.Executor) {
	// Only devices have a build of their own. A container or Kubernetes
	// executor runs this very binary, so reporting "version skew" against the
	// hub would be comparing the hub with itself.
	if row.Kind != executor.KindRemoteAgent {
		return
	}

	// Where the device lets payloads run, as its own operator limited it
	// (Task 20553): the live session's word, or the last hello's offline.
	view.SandboxPin = devicePinFor(row, live)

	inv := row.Inventory
	fromSession := false
	var engineIssues map[string]string
	// The full advertisement is stored beside the inventory columns, so an
	// offline device's last-known sequence survives without a column of its own.
	sequence := storedBuildSequence(row.Capabilities)
	if live != nil {
		if caps, ok := live.AgentInventory(); ok {
			inv = inventoryFromCaps(caps, live.AgentVersion())
			fromSession = true
			sequence = max(caps.BuildSequence, 0)
			engineIssues = caps.ContainerRuntimeIssues
		}
	}

	if inv.Known() || fromSession {
		view.Inventory = &executorInventoryView{
			AgentVersion:           inv.AgentVersion,
			AgentVersionLabel:      agentVersionLabel(inv.AgentVersion),
			OS:                     inv.OS,
			Arch:                   inv.Arch,
			CPUs:                   inv.CPUs,
			MemoryMB:               inv.MemoryMB,
			MemoryLabel:            memoryLabel(inv.MemoryMB),
			Harnesses:              inv.Harnesses,
			ContainerRuntimes:      inv.ContainerRuntimes,
			ContainerRuntimeIssues: engineIssues,
			WorkDirRoot:            inv.WorkDirRoot,
			BuildSequence:          sequence,
			Live:                   fromSession,
		}
	}

	hub := hubVersion()
	deviceProtocol := 0
	if live != nil {
		deviceProtocol = live.DeviceProtocol()
	}
	// What the Upgrade dialog offers: never a release that would lower the
	// device's protocol, and never the hub's own version when that is not a
	// release (Task 20371) — except, for a device whose operator put it on the
	// edge channel, the hub's own build as CI signed it, once CI has published
	// it (Task 20376). The channel is the device's to report and the hub's
	// only to read.
	channel := ""
	if live != nil {
		channel = live.UpdateChannel()
	}
	view.UpdateChannel = channel
	// Ordered by the device's place on main too (Task 20380): a build its
	// installer would refuse as earlier is never offered. Only a connected
	// device's sequence is current enough to decide an offer on.
	liveSequence := 0
	if live != nil {
		liveSequence = live.BuildSequence()
	}
	switch channel {
	case executor.ChannelEdge:
		lookupCtx, cancel := context.WithTimeout(ctx, edgeLookupTimeout)
		view.UpgradeTarget, view.UpgradeLabel, view.UpgradeNote = executor.EdgeUpgradeOffer(
			"This device's agent", executor.DeviceBuild{Protocol: deviceProtocol, Sequence: liveSequence},
			remote.ProtocolVersion, hubEdgeOffer(lookupCtx))
		cancel()
	default:
		view.UpgradeTarget, view.UpgradeNote = executor.UpgradeOffer("This device's agent", deviceProtocol,
			remote.ProtocolVersion)
		view.UpgradeTarget, view.UpgradeNote = executor.GuardReleaseOffer("This device's agent", liveSequence,
			view.UpgradeTarget, view.UpgradeNote)
		if channel == executor.ChannelStable && !strings.Contains(view.UpgradeNote, executor.EdgeOptIn) {
			if hint := executor.StableChannelHint(); hint != "" {
				view.UpgradeNote += " " + hint
			}
		}
	}
	// Rollback protection (Task 20421): a device whose build carries no
	// sequence — every release before v0.0.5, any build stamped by hand — has
	// an installer with nothing to order an upgrade by. The last known build
	// counts for an offline device, as for the doctor.
	if inv.Known() || fromSession {
		storedCaps := struct {
			UpdateChannel string `json:"update_channel"`
			RemoteUpgrade bool   `json:"remote_upgrade"`
		}{}
		_ = json.Unmarshal(row.Capabilities, &storedCaps)
		devChannel, remoteUpgrade := storedCaps.UpdateChannel, storedCaps.RemoteUpgrade
		if live != nil {
			if caps, ok := live.AgentInventory(); ok {
				devChannel, remoteUpgrade = caps.UpdateChannel, caps.RemoteUpgrade
			}
		}
		if sequence <= 0 {
			note, remedy := executor.RollbackUnprotected("This device's agent", inv.AgentVersion, devChannel,
				remoteUpgrade)
			view.RollbackNote = note + " " + remedy
		}
	}
	// A device that said, when it connected, that it cannot carry an upgrade
	// out is warned about rather than shut out: that answer is as old as its
	// session, and the device answers a request from a preflight it runs then
	// — so an operator who has fixed the cause since is not refused until the
	// agent reconnects.
	if live != nil {
		if caps, ok := live.AgentInventory(); ok && !caps.RemoteUpgrade && caps.RemoteUpgradeIssue != "" {
			view.UpgradeNote = joinNote("When it connected, this device said it cannot carry out an upgrade: "+
				strings.TrimSuffix(caps.RemoteUpgradeIssue, ".")+". Upgrade asks it again, and it answers with "+
				"the reason if that is still so.", view.UpgradeNote)
		}
	}

	// Ordered by the place on main both builds carry, where their version
	// strings cannot be: a device on the latest release under a hub running
	// a build of main is older, not incomparable (Task 20452).
	skew, note := version.ClassifyBuilds(version.BuildRef{Version: hub, Sequence: executor.HubSequence()},
		version.BuildRef{Version: inv.AgentVersion, Sequence: sequence})
	sv := &executorSkewView{
		Skew:           string(skew),
		HubVersion:     hub,
		DeviceProtocol: deviceProtocol,
		HubProtocol:    remote.ProtocolVersion,
	}
	view.VersionSkew = sv
	switch {
	case deviceProtocol > 0 && deviceProtocol < remote.ProtocolVersion:
		// The protocol says what the build string cannot. Two dev builds are
		// "unversioned" to each other, and that is all Classify can say about
		// the reference deployment — but its device speaks v14 to a v16 hub,
		// so whatever needs v15 or v16 is refused there, and that is the
		// sentence an operator needs.
		sv.Material = true
		sv.Note = executor.NeedsProtocol("This device's agent", deviceProtocol, remote.ProtocolVersion,
			"for everything it can ask of a device", "")
	case skew == version.SkewNone:
		// Nothing to say. Reported anyway so a client can distinguish
		// "compared, and uniform" from "never compared".
	case skew == version.SkewAhead:
		// The note names the remedy itself — upgrade the hub — and advice to
		// upgrade the device would contradict it.
		sv.Material, sv.Note = skew.Material(), note
	default:
		sv.Material = skew.Material()
		if note != "" {
			sv.Note = note + " " + upgradeHint()
		}
	}
}

// storedBuildSequence reads the build sequence out of a device's stored
// capability advertisement (Task 20380); see remote.StoredBuildSequence.
func storedBuildSequence(raw json.RawMessage) int { return remote.StoredBuildSequence(raw) }

// sessionProtocolOf is the protocol the live session to ex's device
// negotiated, for a refusal that has to say which one the device speaks: 0 when
// ex is not a device, or its device is offline — and the helper then says only
// that it speaks an older protocol than is needed.
func sessionProtocolOf(ex executor.Executor) int {
	switch x := ex.(type) {
	case *remote.Executor:
		return x.ProtocolVersion()
	case *remote.Virtual:
		return x.Parent().ProtocolVersion()
	}
	return 0
}

// agentVersionLabel renders a reported build for display.
//
// The two kinds of unknown are kept apart because they call for different
// actions: a device that reported nothing predates version reporting, while one
// reporting the placeholder is definitely running a build older than this
// feature and is worth upgrading first.
func agentVersionLabel(v string) string {
	switch v {
	case "":
		return "unreported"
	case version.LegacyAgentVersion:
		return "legacy (pre-" + version.LegacyAgentVersion + " placeholder)"
	default:
		return v
	}
}

// memoryLabel renders megabytes in the unit an operator thinks in. Zero means
// the agent could not detect it, which is not "no memory" and so renders as
// nothing at all rather than "0 MB".
func memoryLabel(mb int) string {
	switch {
	case mb <= 0:
		return ""
	case mb < 1024:
		return fmt.Sprintf("%d MB", mb)
	default:
		return fmt.Sprintf("%.1f GB", float64(mb)/1024)
	}
}

// joinNote puts two sentences of a note together, either possibly empty.
func joinNote(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + " " + b
}
