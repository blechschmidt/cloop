package executor

// sandboxpin.go is the device's half of the question sandboxmode.go answers on
// the hub: where does a payload run on this machine (Task 20553)?
//
// SandboxSettings is the hub's answer, read per dispatch and sent in every
// start frame, and until this file it was the only answer: the agent ran what
// it was told. That is right for a device the hub's administrators own
// outright. It is not right for a machine whose owner lends it to the hub on
// conditions — a build box that may run payloads only under gVisor, a
// hardware-debugging host that has no business running containers — because
// whoever controls the hub, legitimately or not, could change the condition
// from the Executors panel without the owner ever knowing.
//
// A SandboxPin is that condition, set where only the device's own root can set
// it: the installer writes it into a drop-in beside the agent's unit, or the
// operator passes it as flags to a foreground agent. The agent checks every
// start frame, virtual executor dispatch and isolation probe against it, fills
// in what the hub left unset, and refuses what contradicts it. The hub learns
// the pin from the agent's hello and shows it, but nothing the hub sends can
// change it.
//
// A pin limits; it does not configure everything. A field left empty in the
// pin is still the hub's to choose — a device limited to "container" lets the
// hub pick the engine, the runtime, the image and the network, and one limited
// to "container with runtime runsc" lets it pick only the image and the
// network. That keeps the device's operator deciding the boundary and the
// hub's administrators deciding what runs inside it.

import (
	"errors"
	"fmt"
	"strings"
)

// Environment variables a device's sandbox limit is read from when no flag
// names it. The installer's drop-in sets them (install.SandboxDropIn), so an
// installed agent's limit lives in a root-owned file beside its unit rather
// than in its command line, and `install --upgrade` can keep or change it
// without the enrollment bundle.
const (
	SandboxPinEnv        = "CLOOP_AGENT_SANDBOX"
	SandboxPinEngineEnv  = "CLOOP_AGENT_SANDBOX_ENGINE"
	SandboxPinRuntimeEnv = "CLOOP_AGENT_SANDBOX_RUNTIME"
)

// SandboxPinHub is the --sandbox value that sets no limit: the hub decides
// where payloads run, per executor, in its Executors panel. It is the
// default, and the behaviour of every device installed before limits existed.
const SandboxPinHub = "hub"

// SandboxPin is the limit a device's own operator puts on how payloads run on
// it. The zero value, like a nil pointer, sets no limit.
type SandboxPin struct {
	// Mode is host (payloads run as processes on the device's host) or
	// container (they run in a container on it).
	Mode SandboxMode `json:"mode"`
	// Engine is the only container engine payloads may run under. Empty lets
	// the hub choose, or the device detect one. Container mode only.
	Engine string `json:"engine,omitempty"`
	// Runtime is the only OCI runtime payloads may run under. Empty lets the
	// hub choose, which includes the engine's default. Container mode only.
	Runtime string `json:"runtime,omitempty"`
}

// ErrSandboxPinned reports sandbox settings that a device's own limit does
// not allow. The hub treats it as a refusal to run, like an unsupported
// capability: the device can do it, but its operator has said no.
var ErrSandboxPinned = errors.New("the device limits where its payloads run")

// SandboxPinConflict says which part of a request a device's limit refused.
type SandboxPinConflict struct {
	// Pin is the device's limit.
	Pin SandboxPin
	// Asked describes what the request asked for instead, in words.
	Asked string
}

func (e *SandboxPinConflict) Error() string {
	return fmt.Sprintf("payloads on this device are limited to %s by its own operator, and the "+
		"sandbox settings ask for %s. Only root on the device can change the limit (cloop executor "+
		"agent install --upgrade --sandbox …); set this executor's sandbox to match it, or leave it unset",
		e.Pin.Describe(), e.Asked)
}

// Unwrap makes every conflict an ErrSandboxPinned.
func (e *SandboxPinConflict) Unwrap() error { return ErrSandboxPinned }

// ParseSandboxPin builds a pin from the three flag values. An empty mode, or
// "hub", sets no limit and returns nil; an engine or runtime without
// container mode is an error rather than ignored, because an operator who
// typed --sandbox-runtime runsc believes they limited something.
func ParseSandboxPin(mode, engine, runtime string) (*SandboxPin, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	engine = strings.TrimSpace(engine)
	runtime = strings.TrimSpace(runtime)
	switch m {
	case "", SandboxPinHub:
		if engine != "" || runtime != "" {
			return nil, fmt.Errorf("--sandbox-engine and --sandbox-runtime limit a container sandbox: " +
				"pass --sandbox container with them")
		}
		return nil, nil
	case string(SandboxModeHost), string(SandboxModeContainer):
	default:
		return nil, fmt.Errorf("--sandbox %q is not one of host, container or %s", mode, SandboxPinHub)
	}
	p := &SandboxPin{Mode: SandboxMode(m), Engine: engine, Runtime: runtime}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// Pinned reports whether p sets a limit at all.
func (p *SandboxPin) Pinned() bool {
	return p != nil && strings.TrimSpace(string(p.Mode)) != ""
}

// Normalized returns a copy with whitespace trimmed, or nil when p sets no
// limit, so a stored or decoded pin compares and prints the same way however
// it was written.
func (p *SandboxPin) Normalized() *SandboxPin {
	if !p.Pinned() {
		return nil
	}
	out := SandboxPin{
		Mode:    SandboxMode(strings.ToLower(strings.TrimSpace(string(p.Mode)))),
		Engine:  strings.TrimSpace(p.Engine),
		Runtime: strings.TrimSpace(p.Runtime),
	}
	return &out
}

// Validate reports whether p is a limit this build can enforce. Nil is valid
// and sets none.
func (p *SandboxPin) Validate() error {
	n := p.Normalized()
	if n == nil {
		return nil
	}
	switch n.Mode {
	case SandboxModeHost:
		if n.Engine != "" || n.Runtime != "" {
			return fmt.Errorf("a host sandbox limit names no container engine or runtime (got engine %q, "+
				"runtime %q)", n.Engine, n.Runtime)
		}
		return nil
	case SandboxModeContainer:
	default:
		return fmt.Errorf("sandbox limit %q is not host or container", n.Mode)
	}
	if !ValidContainerEngine(n.Engine) {
		return fmt.Errorf("container engine %q is not one of %s", n.Engine, strings.Join(ContainerEngines(), ", "))
	}
	return ValidateRuntimeName(n.Runtime)
}

// Equal reports whether two pins set the same limit.
func (p *SandboxPin) Equal(o *SandboxPin) bool {
	a, b := p.Normalized(), o.Normalized()
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// Satisfies reports whether p limits payloads at least as far as required
// does, in every respect required names: the same mode, and the same engine
// and runtime where required names one. A device may limit more than it was
// asked to; it may not limit less. Nil required is satisfied by anything.
func (p *SandboxPin) Satisfies(required *SandboxPin) bool {
	r := required.Normalized()
	if r == nil {
		return true
	}
	h := p.Normalized()
	if h == nil || h.Mode != r.Mode {
		return false
	}
	if r.Engine != "" && h.Engine != r.Engine {
		return false
	}
	return r.Runtime == "" || h.Runtime == r.Runtime
}

// Apply holds hub-sent settings to the limit: what the settings leave unset
// is filled from the pin, and what contradicts it is refused with a
// *SandboxPinConflict. Nil sets no limit and returns s normalized.
//
// It never weakens what was asked: a host limit refuses a container request
// rather than running it on the host, and a container limit refuses a host
// request rather than starting a container the hub did not expect.
func (p *SandboxPin) Apply(s SandboxSettings) (SandboxSettings, error) {
	s = s.Normalize()
	pin := p.Normalized()
	if pin == nil {
		return s, nil
	}
	conflict := func(asked string) (SandboxSettings, error) {
		return SandboxSettings{}, &SandboxPinConflict{Pin: *pin, Asked: asked}
	}
	switch pin.Mode {
	case SandboxModeHost:
		if s.Mode == SandboxModeContainer {
			return conflict("a container (" + s.Describe() + ")")
		}
		return SandboxSettings{Mode: SandboxModeHost}, nil
	case SandboxModeContainer:
		if s.Mode == SandboxModeHost {
			return conflict("a process on the device's own host")
		}
		s.Mode = SandboxModeContainer
		if pin.Engine != "" {
			if s.Engine != "" && s.Engine != pin.Engine {
				return conflict(fmt.Sprintf("the container engine %q", s.Engine))
			}
			s.Engine = pin.Engine
		}
		if pin.Runtime != "" {
			if s.Runtime != "" && s.Runtime != pin.Runtime {
				return conflict(fmt.Sprintf("the container runtime %q", s.Runtime))
			}
			s.Runtime = pin.Runtime
		}
		return s, nil
	}
	// Validate refuses any other mode before a pin is used; refusing here too
	// keeps an unknown limit from ever reading as none.
	return conflict(s.Describe())
}

// Describe renders the limit for a banner, a log line or an error.
func (p *SandboxPin) Describe() string {
	n := p.Normalized()
	if n == nil {
		return "no limit (the hub decides)"
	}
	if n.Mode == SandboxModeHost {
		return "the device's own host"
	}
	var parts []string
	if n.Engine != "" {
		parts = append(parts, "engine "+n.Engine)
	}
	if n.Runtime != "" {
		parts = append(parts, "runtime "+n.Runtime)
	}
	if len(parts) == 0 {
		return "a container (any engine and runtime)"
	}
	return "a container (" + strings.Join(parts, ", ") + ")"
}

// Where renders where the limit lets payloads run, for a sentence that reads
// "payloads run only …": "on the device's own host", "in a container
// (runtime runsc)". Nil, which sets no limit, is "where the hub decides".
func (p *SandboxPin) Where() string {
	n := p.Normalized()
	switch {
	case n == nil:
		return "where the hub decides"
	case n.Mode == SandboxModeHost:
		return "on the device's own host"
	}
	return "in " + n.Describe()
}

// Args renders the limit as the agent's and the installer's flags, in the
// order an operator reads them. Nil renders none: no limit is the default.
func (p *SandboxPin) Args() []string {
	n := p.Normalized()
	if n == nil {
		return nil
	}
	args := []string{"--sandbox", string(n.Mode)}
	if n.Engine != "" {
		args = append(args, "--sandbox-engine", n.Engine)
	}
	if n.Runtime != "" {
		args = append(args, "--sandbox-runtime", n.Runtime)
	}
	return args
}

// Env renders the limit as the environment the installer's drop-in sets:
// NAME=value pairs, the mode first. Nil renders none.
func (p *SandboxPin) Env() []string {
	n := p.Normalized()
	if n == nil {
		return nil
	}
	env := []string{SandboxPinEnv + "=" + string(n.Mode)}
	if n.Engine != "" {
		env = append(env, SandboxPinEngineEnv+"="+n.Engine)
	}
	if n.Runtime != "" {
		env = append(env, SandboxPinRuntimeEnv+"="+n.Runtime)
	}
	return env
}
