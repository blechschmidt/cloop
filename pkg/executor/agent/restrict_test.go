package agent

import (
	"errors"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
)

// TestARestrictedAgentKeepsEveryHostPayloadToItsProject (Task 20554): an agent
// whose unit gave up NoNewPrivileges and RestrictNamespaces=~user for rootless
// podman confines every payload it runs on its host, whatever the hub asked,
// and refuses one it cannot confine; a container payload, and an agent with
// its unit's own restrictions, are left as they were.
func TestARestrictedAgentKeepsEveryHostPayloadToItsProject(t *testing.T) {
	restricted := &Agent{cfg: Config{RestrictPayloads: true}}
	plain := &Agent{cfg: Config{}}
	host := func() remote.StartPayload {
		return remote.StartPayload{Spec: executor.Spec{Argv: []string{"cloop", "run"}}}
	}
	container := func() remote.StartPayload {
		p := host()
		p.Sandbox = executor.SandboxSettings{Mode: executor.SandboxModeContainer}
		return p
	}

	p := host()
	if refusal := restricted.restrictHostPayload(&p); refusal != "" || !p.Spec.ConfineToProject {
		t.Errorf("a restricted agent's host payload: refusal %q, confined %t", refusal, p.Spec.ConfineToProject)
	}
	p = host()
	p.Sandbox = executor.SandboxSettings{Mode: executor.SandboxModeHost}
	if restricted.restrictHostPayload(&p); !p.Spec.ConfineToProject {
		t.Error("a payload the hub put on the host explicitly was not confined")
	}
	p = container()
	if refusal := restricted.restrictHostPayload(&p); refusal != "" || p.Spec.ConfineToProject {
		t.Errorf("a container payload: refusal %q, confined %t — the engine confines it", refusal,
			p.Spec.ConfineToProject)
	}
	p = host()
	if refusal := plain.restrictHostPayload(&p); refusal != "" || p.Spec.ConfineToProject {
		t.Errorf("an agent under its full unit changed the payload: refusal %q, confined %t", refusal,
			p.Spec.ConfineToProject)
	}

	old := hostSandboxAvailable
	hostSandboxAvailable = func() error { return errors.New("Landlock ABI 1 is below 3") }
	defer func() { hostSandboxAvailable = old }()
	p = host()
	refusal := restricted.restrictHostPayload(&p)
	for _, want := range []string{"rootless podman", "Landlock ABI 1 is below 3", "container mode", "--podman=false"} {
		if !strings.Contains(refusal, want) {
			t.Errorf("refusal %q does not say %q", refusal, want)
		}
	}
	p = container()
	if refusal := restricted.restrictHostPayload(&p); refusal != "" {
		t.Errorf("a container payload was refused for want of the host sandbox: %q", refusal)
	}
}

// TestARestrictedAgentKeepsEveryTerminalToItsWorkload (Task 20554): on a
// device whose unit gave up no_new_privs and user namespaces for rootless
// podman, a terminal beside a container is kept to the workload's directory
// in the host sandbox, with no user namespace, rather than left with the
// agent's reach; one beside a confined workload keeps that workload's sandbox;
// and an agent under its full unit confines only the latter.
func TestARestrictedAgentKeepsEveryTerminalToItsWorkload(t *testing.T) {
	restricted := &Agent{cfg: Config{RestrictPayloads: true}}
	plain := &Agent{cfg: Config{}}
	beside := &workload{}

	conf := restricted.terminalConfinement(beside, "/var/lib/cloop-executor/work/proj-1a2b3c4d")
	if conf == nil || conf.HostSandbox == nil {
		t.Fatal("a restricted agent's terminal beside a container is not confined")
	}
	if conf.WorkDir != "/var/lib/cloop-executor/work/proj-1a2b3c4d" || !conf.HostSandbox.DenyUserNamespaces {
		t.Errorf("terminal sandbox = %+v (%+v), want the workload's directory and no user namespaces",
			conf, conf.HostSandbox)
	}
	if len(conf.HostSandbox.ReadWrite) != 0 || conf.HostSandbox.Home != "" {
		t.Errorf("the terminal may write more than the workload's directory: %+v", conf.HostSandbox)
	}
	if plain.terminalConfinement(beside, "/work/proj") != nil {
		t.Error("an agent under its full unit confined a terminal beside a container")
	}

	confined := &workload{}
	confined.setConfined(executor.Spec{WorkDir: "/work/proj-a", ConfineToProject: true,
		HostSandbox: &executor.HostSandbox{Home: "/work/.proj-a.home", DenyUserNamespaces: true}})
	for _, a := range []*Agent{restricted, plain} {
		got := a.terminalConfinement(confined, "/work/proj-a")
		if got == nil || got.HostSandbox == nil || got.HostSandbox.Home != "/work/.proj-a.home" {
			t.Errorf("a terminal beside a confined workload did not get its sandbox: %+v", got)
		}
	}
}
