package provision

// A deactivation at the identity provider suspends where the hub's egress
// proxy presents the person's proxy-only credentials, as it suspends their
// grants, and a reactivation lifts exactly that (Task 20537).

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

func TestDeactivationSuspendsTheBindingsOfTheirProxyOnlyCredentials(t *testing.T) {
	w := newWorld(t, MatchEmail)
	ctx := context.Background()
	bind := func(name, owner, host string) secretbroker.InjectionBinding {
		t.Helper()
		payload, err := json.Marshal(map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "zz" + name}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.broker.Mint(ctx, secretbroker.MintRequest{Name: name, Kind: secretbroker.KindEgressCredential,
			Payload: payload, Actor: owner, Owner: owner, Personal: true}); err != nil {
			t.Fatal(err)
		}
		dest, err := secretbroker.ParseDestination("https://" + host)
		if err != nil {
			t.Fatal(err)
		}
		ib, err := w.broker.Bind(ctx, secretbroker.BindRequest{SecretRef: name, ProjectID: "/srv/bob",
			Destinations: []secretbroker.Destination{dest}, Actor: owner, Viewer: secretbroker.Viewer{Identity: owner},
			Authority: secretbroker.ProjectAuthorityFunc(func(string, secretbroker.Secret) error { return nil }),
			Reach:     secretbroker.ProjectReach{ProjectID: "/srv/bob", Unfiltered: true}})
		if err != nil {
			t.Fatal(err)
		}
		return ib
	}
	alice := bind("alice-api", aliceEmail, "alice.example.com")
	bob := bind("bob-api", "bob@example.com", "bob.example.com")
	binding := func(id string) secretbroker.InjectionBinding {
		t.Helper()
		all, err := w.broker.ListBindings(secretbroker.BindingFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, ib := range all {
			if ib.ID == id {
				return ib
			}
		}
		t.Fatalf("binding %s is gone", id)
		return secretbroker.InjectionBinding{}
	}
	present := func(host string) error {
		_, err := w.broker.ProxyCredential(ctx, secretbroker.InjectionRequest{ProjectID: "/srv/bob", Scheme: "https",
			Host: host, Port: 443, Path: "/", Method: "GET"})
		return err
	}

	id := w.create(aliceUser)["id"].(string)
	w.mustPatch(id, entraDisable)
	if got := binding(alice.ID); got.SuspendedAt.IsZero() || !got.Standing() {
		t.Fatalf("alice's binding after deactivation: %+v; want suspended, not ended", got)
	}
	if got := binding(bob.ID); !got.SuspendedAt.IsZero() {
		t.Fatalf("bob's binding was suspended: %+v", got)
	}
	if err := present("alice.example.com"); !errors.Is(err, secretbroker.ErrNoInjection) {
		t.Fatalf("alice's credential presented while she is deactivated: %v", err)
	}
	if err := present("bob.example.com"); err != nil {
		t.Fatalf("bob's credential refused: %v", err)
	}
	rows := w.audit("scim.user_suspend")
	if l, _ := rows[0]["bindings_suspended"].([]any); len(l) != 1 || l[0] != alice.ID {
		t.Fatalf("scim.user_suspend.bindings_suspended = %v", rows[0]["bindings_suspended"])
	}

	w.mustPatch(id, entraEnable)
	if got := binding(alice.ID); !got.SuspendedAt.IsZero() || !got.Active() {
		t.Fatalf("alice's binding after reactivation: %+v", got)
	}
	if err := present("alice.example.com"); err != nil {
		t.Fatalf("alice's credential after reactivation: %v", err)
	}
	lift := w.audit("scim.user_reactivate")
	if l, _ := lift[0]["bindings_resumed"].([]any); len(l) != 1 || l[0] != alice.ID {
		t.Fatalf("scim.user_reactivate.bindings_resumed = %v", lift[0]["bindings_resumed"])
	}
}
