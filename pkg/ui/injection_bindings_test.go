package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// TestRemovingAProjectEndsItsCredentialBindings (Task 20537): the bindings of
// the proxy-only credentials presented for a project end when it leaves the
// hub — keyed by path, they would otherwise be presented for whatever is
// registered there next — and another project's stand.
func TestRemovingAProjectEndsItsCredentialBindings(t *testing.T) {
	f, other := newReadersFixture(t)
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := secretstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := secretbroker.NewCipherWithKey([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := secretbroker.New(store, secretbroker.WithCipher(cipher), secretbroker.WithAuditor(secretstore.NewAuditor(db)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	payload, _ := json.Marshal(map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "zzremovedproject"}})
	if _, err := b.Mint(ctx, secretbroker.MintRequest{Name: "api", Kind: secretbroker.KindEgressCredential,
		Payload: payload, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	dest, err := secretbroker.ParseDestination("https://api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	bind := func(project string) secretbroker.InjectionBinding {
		t.Helper()
		ib, err := b.Bind(ctx, secretbroker.BindRequest{SecretRef: "api", ProjectID: project,
			Destinations: []secretbroker.Destination{dest}, Actor: "test", Viewer: secretbroker.Viewer{Identity: "test"},
			Authority: secretbroker.ProjectAuthorityFunc(func(string, secretbroker.Secret) error { return nil }),
			Reach:     secretbroker.ProjectReach{ProjectID: project, Unfiltered: true}})
		if err != nil {
			t.Fatal(err)
		}
		return ib
	}
	gone, kept := bind(f.project), bind(other)

	if code, body := f.call(t, f.alice, http.MethodDelete, "/api/projects/"+itoa(f.idx(t, f.alice, f.project)), nil); code != http.StatusOK {
		t.Fatalf("remove the project: %d %v", code, body)
	}
	all, err := b.ListBindings(secretbroker.BindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, ib := range all {
		switch ib.ID {
		case gone.ID:
			if ib.Standing() || ib.UnboundCause != secretbroker.UnbindProjectDeleted {
				t.Errorf("the removed project's binding: %+v", ib)
			}
		case kept.ID:
			if !ib.Standing() {
				t.Errorf("another project's binding ended: %+v", ib)
			}
		}
	}
	evs, _, err := db.ListAuditEvents(statedb.AuditFilter{EventType: string(secretbroker.ActionEgressCredentialUnbind), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || !strings.Contains(evs[0].Payload, gone.ID) || !strings.Contains(evs[0].Payload, "project_deleted") {
		t.Fatalf("unbind rows = %+v", evs)
	}
}
