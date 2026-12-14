package remote

// engineissues_test.go bounds what a device may say about its own container
// engines (protocol v34).
//
// The map is agent-supplied free text, keyed by what is supposed to be an
// engine name, and it is stored by the hub and rendered beside an engine
// selector. Both halves are therefore checked at the boundary rather than
// trusted: a key is kept only when it names an engine this build knows, and a
// value only after it has been flattened and bounded.

import (
	"encoding/json"
	"strings"
	"testing"
)

func helloWithEngineIssues(t *testing.T, issues map[string]string) AgentCapabilities {
	t.Helper()
	payload, err := json.Marshal(HelloPayload{
		Capabilities: AgentCapabilities{
			OS: "linux", Arch: "amd64",
			ContainerRuntimeIssues: issues,
		},
	})
	if err != nil {
		t.Fatalf("marshal hello: %v", err)
	}
	p, err := DecodeHello(Frame{Type: TypeHello, Payload: payload})
	if err != nil {
		t.Fatalf("DecodeHello: %v", err)
	}
	return p.Capabilities
}

func TestHelloKeepsAKnownEnginesIssue(t *testing.T) {
	caps := helloWithEngineIssues(t, map[string]string{
		"podman": "`podman info` failed: cannot re-exec process",
	})
	if got := caps.ContainerRuntimeIssues["podman"]; !strings.Contains(got, "cannot re-exec process") {
		t.Errorf("ContainerRuntimeIssues[podman] = %q, want the device's reason", got)
	}
}

// A key that is not an engine would put a device's free text where the panel
// expects a name.
func TestHelloDropsAnIssueForSomethingThatIsNotAnEngine(t *testing.T) {
	caps := helloWithEngineIssues(t, map[string]string{
		"<script>":                "anything",
		"../../etc/passwd":        "anything",
		"podman; rm -rf /":        "anything",
		"a-very-long-engine-name": "anything",
	})
	if len(caps.ContainerRuntimeIssues) != 0 {
		t.Errorf("ContainerRuntimeIssues = %v, want every unknown key dropped", caps.ContainerRuntimeIssues)
	}
}

func TestHelloBoundsAnOverlongIssue(t *testing.T) {
	caps := helloWithEngineIssues(t, map[string]string{
		"docker": strings.Repeat("x", maxEngineIssueText*3),
	})
	if got := len(caps.ContainerRuntimeIssues["docker"]); got != maxEngineIssueText {
		t.Errorf("len = %d, want %d", got, maxEngineIssueText)
	}
}

func TestHelloFlattensControlCharactersInAnIssue(t *testing.T) {
	caps := helloWithEngineIssues(t, map[string]string{"docker": "a\nb\x00c"})
	if got := caps.ContainerRuntimeIssues["docker"]; strings.ContainsAny(got, "\n\x00") {
		t.Errorf("issue = %q, want control characters flattened", got)
	}
}

// An empty reason is no reason: it would render as an engine condemned with a
// blank explanation.
func TestHelloDropsAnEmptyIssue(t *testing.T) {
	caps := helloWithEngineIssues(t, map[string]string{"docker": "   "})
	if caps.ContainerRuntimeIssues != nil {
		t.Errorf("ContainerRuntimeIssues = %v, want nil", caps.ContainerRuntimeIssues)
	}
}

// The gate the panel reads. An agent below it reported PATH contents, so an
// empty engine list from one means something weaker than "nothing works".
func TestProbesContainerEnginesGate(t *testing.T) {
	if ProbesContainerEngines(MinContainerEngineProbeVersion - 1) {
		t.Error("an agent below the gate must not be treated as having probed its engines")
	}
	if !ProbesContainerEngines(MinContainerEngineProbeVersion) {
		t.Error("the first version that probes must be reported as probing")
	}
	if !ProbesContainerEngines(ProtocolVersion) {
		t.Error("this build's own agents probe their engines")
	}
}
