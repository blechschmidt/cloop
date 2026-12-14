package container

// imagereach_test.go pins the difference between "that image is not here" and
// "nothing could be asked" (protocol v34).
//
// `image inspect` fails the same way for both, and the driver reported both as
// the first. On a device whose agent cannot invoke its engine at all, the
// isolation probe's recorded failure therefore read "image
// ghcr.io/…/cloop-harness:latest is not present locally (fix: podman pull …):
// cannot clone: Operation not permitted" — a headline that contradicted the
// clause after it, about an image that was sitting in the store.

import (
	"context"
	"strings"
	"testing"
)

// absentImageStub is an engine that works and does not have the image.
const absentImageStub = `image) echo "Error: No such image: $5" >&2; exit 1 ;;
info) echo "29.1.3" ;;`

// unreachableEngineStub is an engine that cannot be driven at all: every
// subcommand fails the same way, which is what a rootless podman does under a
// unit that denies it a user namespace.
const unreachableEngineStub = `image) echo "cannot clone: Operation not permitted" >&2; echo "Error: cannot re-exec process" >&2; exit 125 ;;
info) echo "cannot clone: Operation not permitted" >&2; echo "Error: cannot re-exec process" >&2; exit 125 ;;`

// silentEngineStub exits 0 for info and prints nothing: a client with no
// server behind it, which must not be read as a healthy engine.
const silentEngineStub = `image) echo "Error: No such image: $5" >&2; exit 1 ;;
info) exit 0 ;;`

func TestInspectImageReportsAnAbsentImageAsAbsent(t *testing.T) {
	rt := stubRuntime(t, absentImageStub)
	_, err := InspectImage(context.Background(), rt, "example.com/img:1")
	if err == nil {
		t.Fatal("want an error for an image the engine does not have")
	}
	if !strings.Contains(err.Error(), "is not present locally") {
		t.Errorf("err = %v, want the absent-image diagnosis", err)
	}
	if !strings.Contains(err.Error(), "pull example.com/img:1") {
		t.Errorf("err = %v, want the pull command named", err)
	}
}

func TestInspectImageDoesNotBlameTheImageWhenTheEngineIsUnreachable(t *testing.T) {
	rt := stubRuntime(t, unreachableEngineStub)
	_, err := InspectImage(context.Background(), rt, "example.com/img:1")
	if err == nil {
		t.Fatal("want an error when the engine cannot be driven")
	}
	msg := err.Error()
	if strings.Contains(msg, "is not present locally") {
		t.Errorf("err = %v — the engine never answered, so the image's presence is unknown", err)
	}
	if !strings.Contains(msg, "cannot be driven from here") {
		t.Errorf("err = %v, want the engine named as the failure", err)
	}
	// The engine's own diagnosis, not just its verdict: "cannot clone:
	// Operation not permitted" is the line that identifies the cause, and it
	// is what engineRemedy on the agent recognises too.
	if !strings.Contains(msg, "cannot clone: Operation not permitted") {
		t.Errorf("err = %v, want the engine's own words kept", err)
	}
	// The operator's next move must not be a pull.
	if strings.Contains(msg, "pull example.com/img:1") {
		t.Errorf("err = %v, want no pull advice for an engine that cannot be asked", err)
	}
}

// A client that exits 0 and reports no server is unreachable too: this is what
// `docker version --format {{.Client.Version}}` would have called healthy.
func TestEngineUnreachableRejectsAServerlessClient(t *testing.T) {
	why, down := engineUnreachable(context.Background(), stubRuntime(t, silentEngineStub))
	if !down {
		t.Fatalf("engineUnreachable = (%q, %v), want unreachable", why, down)
	}
	if !strings.Contains(why, "no server") {
		t.Errorf("reason = %q, want it to say no server answered", why)
	}
}

func TestEngineUnreachableAcceptsAWorkingEngine(t *testing.T) {
	why, down := engineUnreachable(context.Background(), stubRuntime(t, absentImageStub))
	if down {
		t.Fatalf("engineUnreachable = (%q, %v), want reachable", why, down)
	}
}

// An engine with no query of its own must leave the caller's diagnosis alone
// rather than have it replaced by a guess.
func TestEngineUnreachableSilentForAnUnknownEngine(t *testing.T) {
	rt := stubRuntime(t, unreachableEngineStub)
	rt.Name = "nerdctl"
	if why, down := engineUnreachable(context.Background(), rt); down || why != "" {
		t.Errorf("engineUnreachable = (%q, %v), want (\"\", false)", why, down)
	}
}

// The caller's own deadline must not be read as a broken engine: the two
// produce the same failed command and the remedies have nothing in common.
func TestEngineUnreachableSilentWhenTheCallersContextIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if why, down := engineUnreachable(ctx, stubRuntime(t, unreachableEngineStub)); down {
		t.Errorf("engineUnreachable = (%q, %v), want (\"\", false) for a cancelled caller", why, down)
	}
}
