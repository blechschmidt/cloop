package secretstore_test

// Proxy-only credentials over the SQLite store (Task 20537): what only a real
// database shows — a binding made by one process is presented by another, the
// audit rows it leaves name the binding and never the credential, and the
// secret's deletion ends it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func TestInjectionBindingsOverSQLite(t *testing.T) {
	ctx := context.Background()
	db, path := openTestDB(t)
	b := newBroker(t, db)
	if !b.KeepsBindings() {
		t.Fatal("the SQLite store keeps no injection bindings")
	}
	token := "zzproxyonly" + strings.Repeat("q", 24)
	payload, err := json.Marshal(map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": token}})
	if err != nil {
		t.Fatal(err)
	}
	sec, err := b.Mint(ctx, secretbroker.MintRequest{Name: "api", Kind: secretbroker.KindEgressCredential,
		Payload: payload, Actor: "maintainer@corp"})
	if err != nil {
		t.Fatal(err)
	}
	dest, err := secretbroker.ParseDestination("https://api.example.com/v1", "GET")
	if err != nil {
		t.Fatal(err)
	}
	ib, err := b.Bind(ctx, secretbroker.BindRequest{
		SecretRef: "api", ProjectID: "/srv/app", Destinations: []secretbroker.Destination{dest}, Actor: "maintainer@corp",
		Viewer:    secretbroker.Viewer{Identity: "maintainer@corp"},
		Authority: secretbroker.ProjectAuthorityFunc(func(string, secretbroker.Secret) error { return nil }),
		Reach:     secretbroker.ProjectReach{ProjectID: "/srv/app", Unfiltered: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Another process presents it.
	other, err := statedb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	b2 := newBroker(t, other)
	inj, err := b2.ProxyCredential(ctx, secretbroker.InjectionRequest{ProjectID: "/srv/app", RunID: "run-7",
		Scheme: "https", Host: "api.example.com", Port: 443, Path: "/v1/x", Method: "GET"})
	if err != nil || inj.BindingID != ib.ID || inj.Credential.Bearer.Token != token {
		t.Fatalf("presented by another process: %+v, %v", inj, err)
	}
	if _, err := b2.ProxyCredential(ctx, secretbroker.InjectionRequest{ProjectID: "/srv/other", Scheme: "https",
		Host: "api.example.com", Port: 443, Path: "/v1/x", Method: "GET", BindingID: ib.ID}); !errors.Is(err, secretbroker.ErrInjectionRefused) {
		t.Fatalf("another project's run asking for the binding: %v", err)
	}
	// Never through a lease, whatever a row says.
	if _, err := b.Grant(ctx, secretbroker.GrantRequest{SecretRef: "api", Subject: mustSubject(t, "project:/srv/app"),
		Actor: "maintainer@corp"}); err == nil {
		t.Fatal("an egress_credential was granted")
	}

	if err := b.DeleteSecret(ctx, sec.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	ended, err := b2.ListBindings(secretbroker.BindingFilter{ProjectID: "/srv/app"})
	if err != nil || len(ended) != 1 || ended[0].Standing() || ended[0].UnboundCause != secretbroker.UnbindSecretDeleted {
		t.Fatalf("after deletion: %+v, %v", ended, err)
	}

	events, _, err := db.ListAuditEvents(statedb.AuditFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, ev := range events {
		if strings.Contains(ev.Payload, token) {
			t.Fatalf("audit row %s carries the credential: %s", ev.EventType, ev.Payload)
		}
		if !strings.HasPrefix(ev.EventType, "egress_credential.") {
			continue
		}
		seen[ev.EventType]++
		var p map[string]any
		if err := json.Unmarshal([]byte(ev.Payload), &p); err != nil {
			t.Fatal(err)
		}
		if ev.EventType != string(secretbroker.ActionEgressCredentialCreate) && p["binding_id"] != ib.ID {
			t.Errorf("%s row names binding %v, want %s", ev.EventType, p["binding_id"], ib.ID)
		}
	}
	for _, a := range []secretbroker.Action{secretbroker.ActionEgressCredentialCreate, secretbroker.ActionEgressCredentialBind,
		secretbroker.ActionEgressCredentialUse, secretbroker.ActionEgressCredentialRefuse, secretbroker.ActionEgressCredentialUnbind} {
		if seen[string(a)] == 0 {
			t.Errorf("no %s row persisted (rows: %v)", a, seen)
		}
	}
}

// TestConcurrentBindsAcrossProcessesLeaveOne: two hub processes — two handles
// on one database — bind different credentials to the same destination of a
// project at once. The conflict check runs in the insert's own write
// transaction, so exactly one binding stands.
func TestConcurrentBindsAcrossProcessesLeaveOne(t *testing.T) {
	ctx := context.Background()
	db, path := openTestDB(t)
	brokers := []*secretbroker.Broker{newBroker(t, db)}
	for i := 0; i < 3; i++ {
		other, err := statedb.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = other.Close() })
		brokers = append(brokers, newBroker(t, other))
	}
	const perBroker = 3
	for i := 0; i < len(brokers)*perBroker; i++ {
		payload, _ := json.Marshal(map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": fmt.Sprintf("zzrace-token-%d", i)}})
		if _, err := brokers[0].Mint(ctx, secretbroker.MintRequest{Name: fmt.Sprintf("racer-%d", i),
			Kind: secretbroker.KindEgressCredential, Payload: payload, Actor: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	dest, err := secretbroker.ParseDestination("https://api.example.com/v1")
	if err != nil {
		t.Fatal(err)
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		won  int
		bad  []error
		gate = make(chan struct{})
	)
	for i := 0; i < len(brokers)*perBroker; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-gate
			_, err := brokers[i%len(brokers)].Bind(ctx, secretbroker.BindRequest{SecretRef: fmt.Sprintf("racer-%d", i),
				ProjectID: "/srv/app", Destinations: []secretbroker.Destination{dest}, Actor: "t",
				Viewer:    secretbroker.Viewer{Identity: "t"},
				Authority: secretbroker.ProjectAuthorityFunc(func(string, secretbroker.Secret) error { return nil }),
				Reach:     secretbroker.ProjectReach{ProjectID: "/srv/app", Unfiltered: true}})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				won++
			case !errors.Is(err, secretbroker.ErrBindingConflict):
				bad = append(bad, err)
			}
		}(i)
	}
	close(gate)
	wg.Wait()
	if len(bad) > 0 {
		t.Fatalf("binds failed other than by conflict: %v", bad)
	}
	standing, err := brokers[1].ListBindings(secretbroker.BindingFilter{ProjectID: "/srv/app", StandingOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if won != 1 || len(standing) != 1 {
		t.Fatalf("%d binds succeeded and %d bindings stand; want exactly one of each", won, len(standing))
	}
}
