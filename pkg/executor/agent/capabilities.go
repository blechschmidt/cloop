package agent

// capabilities.go answers "what is this device, and what can it run?"
//
// The control plane needs this to schedule: sending a task that shells out to
// `claude` to a device without the CLI installed produces a confusing
// exit-127 failure minutes later, when it could have been an immediate,
// legible "no enrolled agent has the claude harness". Advertising capabilities
// up front turns a runtime failure into a scheduling decision.
//
// Everything here degrades to zero or empty rather than failing. A device
// whose memory cannot be read is still a perfectly good executor; refusing to
// enroll it because /proc/meminfo had an unexpected format would be absurd.

import (
	"bufio"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/hostsandbox"
)

// knownContainerRuntimes are the runtimes the container executor can drive.
// Detected so the control plane can avoid routing container-isolated work to a
// device that would have to run it on bare metal.
var knownContainerRuntimes = []string{"docker", "podman", "nerdctl"}

// knownHarnesses are the agent CLIs a cloop workload might invoke. This list
// mirrors the providers cloop supports; a device missing all of them can still
// run shell workloads, so an empty result is informative, not fatal.
var knownHarnesses = []string{"claude", "copilot", "codex", "gemini", "cloop"}

// DetectOptions tunes capability detection.
type DetectOptions struct {
	// WorkDirRoot is the confinement root to advertise.
	WorkDirRoot string
	// MaxConcurrent is the agent's workload ceiling.
	MaxConcurrent int
	// Labels are selectors set on the device, advertised as its own claim;
	// no grant is matched against them (Task 20432).
	Labels map[string]string
	// LookPath overrides exec.LookPath for tests.
	LookPath func(string) (string, error)
	// MemoryMB overrides memory detection for tests; -1 forces "unknown".
	MemoryMB int
	// KVMDevice overrides the virtualization device probed by
	// detectVirtualization. Tests point it at a temp file; empty means
	// KVMDevice.
	KVMDevice string
	// SysfsRoot and DevRoot override where the USB inventory is read from
	// (Task 20345). Tests point them at fixture trees; empty means /sys and
	// /dev.
	SysfsRoot string
	DevRoot   string
	// ProbePacketFilter reports whether a host-side packet filter can be
	// installed, and why not. Nil skips the probe and reports none, which is
	// what every caller but the agent itself wants: the probe runs nft(8).
	ProbePacketFilter func() (bool, string)
	// ProbeOCIRuntimes lists the OCI runtimes a container engine has
	// registered. Nil skips it, for the same reason: the probe runs the
	// engine.
	ProbeOCIRuntimes func(engine string) []string
	// ProbeContainerEngine reports whether an engine found on PATH can
	// actually be driven from this process, and why not when it cannot. Nil
	// skips the probe and advertises every engine on PATH — what this package
	// did before the probe existed, and what a test building capabilities
	// wants, since the probe shells out to docker and podman on whatever
	// machine it happens to run on.
	ProbeContainerEngine func(engine string) (bool, string)
}

// KVMDevice is the device QEMU opens to use hardware virtualization. Its
// absence is what makes a Kata sandbox impossible rather than merely slow:
// Kata passes accel=kvm unconditionally and the QEMU it bundles is built
// --disable-tcg, so there is no software-emulation fallback to degrade to.
const KVMDevice = "/dev/kvm"

// Detect gathers this device's capabilities.
func Detect(opts DetectOptions) remote.AgentCapabilities {
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}

	caps := remote.AgentCapabilities{
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		CPUs:          runtime.NumCPU(),
		WorkDirRoot:   opts.WorkDirRoot,
		MaxConcurrent: opts.MaxConcurrent,
		Labels:        opts.Labels,
	}

	// Workspace provisioning is git and nothing else, so the capability is
	// exactly "is git on this PATH". Advertising it is what lets the control
	// plane refuse to place a private-repository run on a device that would
	// otherwise accept the start and run the harness against an empty tree —
	// the failure this whole mechanism exists to turn into a scheduling
	// decision rather than a confusing transcript.
	if _, err := lookPath("git"); err == nil {
		caps.WorkspaceProvisioning = true
		// The same binary answers both questions, and the two failures are the
		// same shape at opposite ends of a run: without git this device can
		// neither fetch the tree nor give the work back, and in each case it
		// would otherwise accept the start and produce a transcript that looks
		// exactly like a run that worked.
		caps.WriteBack = true
		// And a shipped branch is built with nothing but git too: a feature
		// placed on a device without it would run on its base commit with
		// none of its work (Task 20367).
		caps.BranchBundles = true
	}

	switch {
	case opts.MemoryMB > 0:
		caps.MemoryMB = opts.MemoryMB
	case opts.MemoryMB == 0:
		caps.MemoryMB = detectMemoryMB()
	}

	caps.Virtualization = detectVirtualization(opts.KVMDevice)
	// Whether a host payload can be confined (Task 20501).
	caps.HostSandbox = hostsandbox.Available() == nil

	// An engine is advertised only once it has answered.
	//
	// The rule here is detectVirtualization's, applied to the capability that
	// had been exempt from it: a binary on PATH is the container engine
	// equivalent of a /dev/kvm that stats but will not open. The installer's
	// hardened unit is the reason that distinction is not academic — it denies
	// user namespaces, so a rootless podman on PATH cannot re-exec itself and
	// every single invocation fails — and a device that advertised it anyway
	// had container mode chosen from the panel's own chips, then failed every
	// dispatch and every isolation probe with an error that named the image
	// rather than the engine.
	//
	// Unprobed (ProbeContainerEngine nil) keeps the old answer rather than
	// reporting none: "not asked" must not render as "broken".
	for _, rt := range knownContainerRuntimes {
		if _, err := lookPath(rt); err != nil {
			continue
		}
		if opts.ProbeContainerEngine == nil {
			caps.ContainerRuntimes = append(caps.ContainerRuntimes, rt)
			continue
		}
		usable, issue := opts.ProbeContainerEngine(rt)
		if usable {
			caps.ContainerRuntimes = append(caps.ContainerRuntimes, rt)
			continue
		}
		if issue == "" {
			issue = "the engine did not answer, and said nothing about why"
		}
		if caps.ContainerRuntimeIssues == nil {
			caps.ContainerRuntimeIssues = map[string]string{}
		}
		caps.ContainerRuntimeIssues[rt] = issue
	}
	for _, h := range knownHarnesses {
		if _, err := lookPath(h); err == nil {
			caps.Harnesses = append(caps.Harnesses, h)
		}
	}

	// The hardware and network controls a virtual executor is built from
	// (Task 20345). Reported by every agent, not only one that has been
	// configured for them, because the admin choosing a device for a sandbox
	// has to see what is attached before anything references it.
	caps.USBDevices = scanUSB(opts.SysfsRoot, opts.DevRoot)
	if opts.ProbePacketFilter != nil {
		caps.PacketFilter, caps.PacketFilterIssue = opts.ProbePacketFilter()
	}
	if opts.ProbeOCIRuntimes != nil {
		seen := map[string]bool{}
		for _, engine := range caps.ContainerRuntimes {
			for _, rt := range opts.ProbeOCIRuntimes(engine) {
				if !seen[rt] {
					seen[rt] = true
					caps.OCIRuntimes = append(caps.OCIRuntimes, rt)
				}
			}
		}
		sort.Strings(caps.OCIRuntimes)
	}
	return caps
}

// detectVirtualization reports whether this device can start a VM.
//
// It opens the device rather than stat-ing it, for the reason the container
// driver's own probe does: /dev/kvm is mode 0660 root:kvm on most
// distributions, so a stat succeeds for a user who cannot use it, and an agent
// running as a non-root service user is exactly the case that would then
// advertise a hypervisor it cannot start. What the hypervisor needs is an open,
// so an open is what is tested.
//
// Any failure is reported as false. That is the safe direction here and the
// opposite of the rule for the rest of this file: elsewhere an unreadable
// /proc/meminfo must not cost a device its enrollment, but a device that cannot
// prove it can virtualize must not be described as if it could.
func detectVirtualization(device string) bool {
	if device == "" {
		device = KVMDevice
	}
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// procMeminfo is where detectMemoryMB reads memory first. A variable so a test
// can take it away, as the installed unit's ProcSubset=pid does.
var procMeminfo = "/proc/meminfo"

// detectMemoryMB reads total system memory, returning 0 when it cannot.
//
// Only Linux is implemented: /proc/meminfo, and sysinfo(2) where /proc/meminfo
// cannot be read — which is every agent the installer set up, because its unit
// sets ProcSubset=pid (Task 20512). That is not an oversight: the edge devices
// this feature targets are overwhelmingly Linux, and the field is advisory
// scheduling metadata. A macOS agent reports 0 and is scheduled on its other
// attributes rather than being excluded.
func detectMemoryMB() int {
	if mb := meminfoMemoryMB(); mb > 0 {
		return mb
	}
	return sysinfoMemoryMB()
}

// meminfoMemoryMB reads MemTotal from procMeminfo, 0 when it cannot.
func meminfoMemoryMB() int {
	f, err := os.Open(procMeminfo)
	if err != nil {
		return 0
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		rest, ok := strings.CutPrefix(line, "MemTotal:")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			return 0
		}
		kb, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return 0
		}
		return int(kb / 1024)
	}
	return 0
}

// HasHarness reports whether caps advertises a given harness, for schedulers
// matching a project's provider against a device.
func HasHarness(caps remote.AgentCapabilities, name string) bool {
	for _, h := range caps.Harnesses {
		if h == name {
			return true
		}
	}
	return false
}

// HasContainerRuntime reports whether caps advertises any container runtime.
func HasContainerRuntime(caps remote.AgentCapabilities) bool {
	return len(caps.ContainerRuntimes) > 0
}
