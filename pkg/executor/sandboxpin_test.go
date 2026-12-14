package executor

// Tests for a device's own sandbox limit (Task 20553). The properties that
// matter are the ones that make it a limit rather than a default: it fills
// in only what the hub left unset, it never turns a request into a weaker
// one, and a malformed limit is an error rather than "no limit".

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseSandboxPin(t *testing.T) {
	cases := []struct {
		mode, engine, runtime string
		want                  *SandboxPin
		err                   string
	}{
		{"", "", "", nil, ""},
		{"hub", "", "", nil, ""},
		{" HUB ", "", "", nil, ""},
		{"host", "", "", &SandboxPin{Mode: SandboxModeHost}, ""},
		{"container", "", "", &SandboxPin{Mode: SandboxModeContainer}, ""},
		{"container", "podman", "runsc", &SandboxPin{Mode: SandboxModeContainer, Engine: "podman", Runtime: "runsc"}, ""},
		{"Container", " docker ", " kata ", &SandboxPin{Mode: SandboxModeContainer, Engine: "docker", Runtime: "kata"}, ""},
		// A runtime without container mode is a mistake, not "no limit".
		{"", "", "runsc", nil, "pass --sandbox container"},
		{"hub", "docker", "", nil, "pass --sandbox container"},
		{"host", "", "runsc", nil, "names no container engine or runtime"},
		{"vm", "", "", nil, "not one of host, container or hub"},
		{"container", "lxc", "", nil, "not one of docker"},
		{"container", "", "/usr/bin/runsc", nil, "not a path"},
		{"container", "", "-v", nil, "may not start with a dash"},
	}
	for _, c := range cases {
		got, err := ParseSandboxPin(c.mode, c.engine, c.runtime)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("ParseSandboxPin(%q,%q,%q) error = %v, want one containing %q", c.mode, c.engine, c.runtime, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseSandboxPin(%q,%q,%q): %v", c.mode, c.engine, c.runtime, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParseSandboxPin(%q,%q,%q) = %+v, want %+v", c.mode, c.engine, c.runtime, got, c.want)
		}
	}
}

func TestSandboxPinApply(t *testing.T) {
	gvisor := &SandboxPin{Mode: SandboxModeContainer, Runtime: "runsc"}
	anyContainer := &SandboxPin{Mode: SandboxModeContainer}
	podman := &SandboxPin{Mode: SandboxModeContainer, Engine: "podman", Runtime: "runsc"}
	host := &SandboxPin{Mode: SandboxModeHost}
	container := func(engine, runtime string) SandboxSettings {
		return SandboxSettings{Mode: SandboxModeContainer, Engine: engine, Runtime: runtime, Image: "alpine:3.20", Network: "bridge"}
	}

	cases := []struct {
		name string
		pin  *SandboxPin
		in   SandboxSettings
		want SandboxSettings
		bad  string
	}{
		{"no limit passes the hub's settings through", nil, container("docker", "runc"), container("docker", "runc"), ""},
		{"no limit keeps unset unset", nil, SandboxSettings{}, SandboxSettings{}, ""},
		{"unset becomes the pinned container", gvisor, SandboxSettings{},
			SandboxSettings{Mode: SandboxModeContainer, Runtime: "runsc"}, ""},
		{"unset runtime is filled in, the hub's image and network kept", gvisor, container("", ""),
			SandboxSettings{Mode: SandboxModeContainer, Runtime: "runsc", Image: "alpine:3.20", Network: "bridge"}, ""},
		{"the pinned runtime asked for explicitly", gvisor, container("docker", "runsc"), container("docker", "runsc"), ""},
		{"a weaker runtime is refused", gvisor, container("", "runc"), SandboxSettings{}, `runtime "runc"`},
		{"a stronger-sounding runtime is refused too: the limit is exact", gvisor, container("", "kata"), SandboxSettings{}, `runtime "kata"`},
		{"host is refused on a container device", gvisor, SandboxSettings{Mode: SandboxModeHost}, SandboxSettings{}, "own host"},
		{"any container takes the hub's runtime", anyContainer, container("docker", "kata"), container("docker", "kata"), ""},
		{"any container still refuses host", anyContainer, SandboxSettings{Mode: SandboxModeHost}, SandboxSettings{}, "own host"},
		{"the engine is filled in", podman, container("", ""),
			SandboxSettings{Mode: SandboxModeContainer, Engine: "podman", Runtime: "runsc", Image: "alpine:3.20", Network: "bridge"}, ""},
		{"another engine is refused", podman, container("docker", "runsc"), SandboxSettings{}, `engine "docker"`},
		{"host limit keeps host", host, SandboxSettings{Mode: SandboxModeHost}, SandboxSettings{Mode: SandboxModeHost}, ""},
		{"host limit turns unset into host", host, SandboxSettings{}, SandboxSettings{Mode: SandboxModeHost}, ""},
		{"host limit refuses a container", host, container("docker", "runsc"), SandboxSettings{}, "a container"},
	}
	for _, c := range cases {
		got, err := c.pin.Apply(c.in)
		if c.bad != "" {
			if err == nil {
				t.Errorf("%s: Apply = %+v, want a refusal", c.name, got)
				continue
			}
			if !errors.Is(err, ErrSandboxPinned) {
				t.Errorf("%s: error %v is not ErrSandboxPinned", c.name, err)
			}
			var conflict *SandboxPinConflict
			if !errors.As(err, &conflict) || !strings.Contains(conflict.Asked, c.bad) {
				t.Errorf("%s: error %v does not name %q", c.name, err, c.bad)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: Apply = %+v, want %+v", c.name, got, c.want)
		}
	}
}

// A pin with a mode this build does not know must refuse rather than read as
// no limit: the zero-value direction of a security setting is the dangerous one.
func TestSandboxPinUnknownModeRefuses(t *testing.T) {
	p := &SandboxPin{Mode: "vm"}
	if err := p.Validate(); err == nil {
		t.Fatal("Validate accepted an unknown mode")
	}
	if _, err := p.Apply(SandboxSettings{}); err == nil {
		t.Fatal("Apply let an unknown mode through")
	}
}

func TestSandboxPinSatisfies(t *testing.T) {
	gvisor := &SandboxPin{Mode: SandboxModeContainer, Runtime: "runsc"}
	cases := []struct {
		name     string
		have     *SandboxPin
		required *SandboxPin
		want     bool
	}{
		{"nothing required", nil, nil, true},
		{"nothing required of a limited device", gvisor, nil, true},
		{"required but unlimited", nil, gvisor, false},
		{"exactly as required", &SandboxPin{Mode: SandboxModeContainer, Runtime: "runsc"}, gvisor, true},
		{"limited further than required", &SandboxPin{Mode: SandboxModeContainer, Engine: "docker", Runtime: "runsc"}, gvisor, true},
		{"another runtime", &SandboxPin{Mode: SandboxModeContainer, Runtime: "runc"}, gvisor, false},
		{"any runtime where one was required", &SandboxPin{Mode: SandboxModeContainer}, gvisor, false},
		{"host where a container was required", &SandboxPin{Mode: SandboxModeHost}, &SandboxPin{Mode: SandboxModeContainer}, false},
		{"host as required", &SandboxPin{Mode: SandboxModeHost}, &SandboxPin{Mode: SandboxModeHost}, true},
	}
	for _, c := range cases {
		if got := c.have.Satisfies(c.required); got != c.want {
			t.Errorf("%s: Satisfies = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSandboxPinRendering(t *testing.T) {
	p := &SandboxPin{Mode: SandboxModeContainer, Engine: "podman", Runtime: "runsc"}
	if got, want := p.Args(), []string{"--sandbox", "container", "--sandbox-engine", "podman", "--sandbox-runtime", "runsc"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Args = %q, want %q", got, want)
	}
	if got, want := p.Env(), []string{"CLOOP_AGENT_SANDBOX=container", "CLOOP_AGENT_SANDBOX_ENGINE=podman", "CLOOP_AGENT_SANDBOX_RUNTIME=runsc"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Env = %q, want %q", got, want)
	}
	if got := p.Describe(); got != "a container (engine podman, runtime runsc)" {
		t.Errorf("Describe = %q", got)
	}
	var none *SandboxPin
	if none.Args() != nil || none.Env() != nil || none.Pinned() {
		t.Error("a nil pin rendered a limit")
	}
	if got := (&SandboxPin{Mode: SandboxModeHost}).Describe(); got != "the device's own host" {
		t.Errorf("host Describe = %q", got)
	}
	// Where reads after "payloads run only …".
	for pin, want := range map[*SandboxPin]string{
		p:                            "in a container (engine podman, runtime runsc)",
		{Mode: SandboxModeHost}:      "on the device's own host",
		{Mode: SandboxModeContainer}: "in a container (any engine and runtime)",
		nil:                          "where the hub decides",
	} {
		if got := pin.Where(); got != want {
			t.Errorf("Where(%+v) = %q, want %q", pin, got, want)
		}
	}
	// The flags parse back to the pin they came from.
	args := p.Args()
	back, err := ParseSandboxPin(args[1], args[3], args[5])
	if err != nil || !back.Equal(p) {
		t.Errorf("round trip: %+v, %v", back, err)
	}
}
