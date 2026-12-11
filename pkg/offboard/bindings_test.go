package offboard

// Offboarding ends where the hub's egress proxy presents a departed person's
// proxy-only credentials (Task 20537), the way it revokes their grants: under a
// legal hold too, since a binding is authority to spend the credential and
// evidence of nothing, and without touching anybody else's.

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

type bindingWorld struct {
	*credWorld
	aliceSecret                    secretbroker.Secret
	aliceBinding, bobBinding, orgB secretbroker.InjectionBinding
}

func newBindingWorld(t *testing.T) *bindingWorld {
	t.Helper()
	w := &bindingWorld{credWorld: newCredWorld(t)}
	ctx := context.Background()
	mint := func(name, owner string) secretbroker.Secret {
		t.Helper()
		payload, err := json.Marshal(map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "zz" + name + "-value"}})
		if err != nil {
			t.Fatal(err)
		}
		s, err := w.broker.Mint(ctx, secretbroker.MintRequest{Name: name, Kind: secretbroker.KindEgressCredential,
			Payload: payload, Actor: "seed", Owner: owner, Personal: owner != ""})
		if err != nil {
			t.Fatalf("mint %s: %v", name, err)
		}
		return s
	}
	bind := func(secret, owner, project, host string) secretbroker.InjectionBinding {
		t.Helper()
		dest, err := secretbroker.ParseDestination("https://" + host)
		if err != nil {
			t.Fatal(err)
		}
		ib, err := w.broker.Bind(ctx, secretbroker.BindRequest{SecretRef: secret, ProjectID: project,
			Destinations: []secretbroker.Destination{dest}, Actor: owner,
			Viewer:    secretbroker.Viewer{Identity: owner},
			Authority: secretbroker.ProjectAuthorityFunc(func(string, secretbroker.Secret) error { return nil }),
			Reach:     secretbroker.ProjectReach{ProjectID: project, Unfiltered: true}})
		if err != nil {
			t.Fatalf("bind %s: %v", secret, err)
		}
		return ib
	}
	w.aliceSecret = mint("alice-api", "alice@example.com")
	mint("bob-api", "bob@example.com")
	mint("org-api", "")
	// Alice's credential, presented for bob's project: what bob's project
	// loses when she leaves.
	w.aliceBinding = bind("alice-api", "alice@example.com", "/srv/bob", "alice.example.com")
	w.bobBinding = bind("bob-api", "bob@example.com", "/srv/bob", "bob.example.com")
	w.orgB = bind("org-api", "maintainer@example.com", "/srv/bob", "org.example.com")
	return w
}

func (w *bindingWorld) binding(t *testing.T, id string) secretbroker.InjectionBinding {
	t.Helper()
	ib, err := w.store.GetInjectionBinding(id)
	if err != nil {
		t.Fatal(err)
	}
	return ib
}

func TestOffboardingEndsTheBindingsOfTheirProxyOnlyCredentials(t *testing.T) {
	for _, hold := range []bool{false, true} {
		name := "destroyed"
		if hold {
			name = "legal hold"
		}
		t.Run(name, func(t *testing.T) {
			w := newBindingWorld(t)
			o := w.options("alice@example.com")
			o.KeepCredentials = hold

			o.DryRun = true
			plan, err := Run(o)
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.Credentials.Bindings) != 1 || plan.Credentials.Bindings[0].ID != w.aliceBinding.ID ||
				plan.Credentials.Bindings[0].Project != "/srv/bob" || plan.Credentials.Bindings[0].SecretName != "alice-api" {
				t.Fatalf("planned bindings = %+v", plan.Credentials.Bindings)
			}
			if !w.binding(t, w.aliceBinding.ID).Standing() {
				t.Fatal("a dry run ended a binding")
			}

			o.DryRun = false
			rep, err := Run(o)
			if err != nil || !rep.OK() {
				t.Fatalf("offboard: %v %+v", err, rep.Failures)
			}
			if len(rep.BindingsEnded) != 1 || rep.BindingsEnded[0].ID != w.aliceBinding.ID {
				t.Fatalf("ended = %+v", rep.BindingsEnded)
			}
			got := w.binding(t, w.aliceBinding.ID)
			if got.Standing() || got.UnboundCause != secretbroker.UnbindOwnerOffboarded {
				t.Fatalf("alice's binding after offboarding: %+v", got)
			}
			if w.secretExists(t, w.aliceSecret) != hold {
				t.Errorf("alice's secret exists = %v under hold = %v", !hold, hold)
			}
			for _, keep := range []string{w.bobBinding.ID, w.orgB.ID} {
				if !w.binding(t, keep).Standing() {
					t.Errorf("binding %s, not alice's, was ended", keep)
				}
			}
			// The proxy now has nothing of hers to present for bob's project.
			_, err = w.broker.ProxyCredential(context.Background(), secretbroker.InjectionRequest{
				ProjectID: "/srv/bob", Scheme: "https", Host: "alice.example.com", Port: 443, Path: "/", Method: "GET"})
			if err == nil {
				t.Error("alice's credential is still presented for bob's project")
			}
		})
	}
}
