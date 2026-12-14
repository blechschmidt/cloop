package secretbroker

// The openrouter_api_key kind (Task 20550): a person's OpenRouter key, checked
// when it is stored, delivered as OPENROUTER_API_KEY and nothing else, named in
// the preview the hub's preflight reads, re-derivable for the relay and for an
// adopted run's scrubbing, and shareable as a Claude credential is.

import (
	"context"
	"errors"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
)

func testOpenRouterKey(seed uint64) string {
	return redacttest.OpenRouterKey(rand.New(rand.NewPCG(20550, seed)))
}

func mintOpenRouter(t *testing.T, b *Broker, name, owner, key string) Secret {
	t.Helper()
	req := MintRequest{Name: name, Kind: KindOpenRouterKey, Payload: []byte(key + "\n"), Actor: "test"}
	if owner != "" {
		req.Owner, req.Personal, req.Actor = owner, true, owner
	}
	s, err := b.Mint(context.Background(), req)
	if err != nil {
		t.Fatalf("mint %s: %v", name, err)
	}
	return s
}

func TestOpenRouterKeyPayloadIsOneKey(t *testing.T) {
	b, _, audit, _ := newTestBroker(t)
	key := testOpenRouterKey(1)
	for _, c := range []struct {
		name, payload, want string
	}{
		{"empty", "  \n", "empty"},
		{"an Anthropic key", "sk-ant-api03-" + strings.Repeat("a", 40), "sk-or-"},
		{"pasted with its variable name", "OPENROUTER_API_KEY=" + key, "sk-or-"},
		{"pasted with a quote", key + `"`, "something else"},
		{"two keys", key + " " + key, "something else"},
		{"far too long", "sk-or-v1-" + strings.Repeat("a", 300), "under"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := b.Mint(context.Background(), MintRequest{Name: "or-" + strings.ReplaceAll(c.name, " ", "-"),
				Kind: KindOpenRouterKey, Payload: []byte(c.payload), Actor: "test"})
			if !errors.Is(err, ErrInvalidSecret) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Mint = %v, want ErrInvalidSecret naming %q", err, c.want)
			}
			if strings.Contains(err.Error(), key) {
				t.Fatal("the refusal quotes the key")
			}
		})
	}
	for _, ev := range audit.all() {
		if strings.Contains(ev.Reason, key) {
			t.Fatal("an audit row carries the key")
		}
	}
	if _, err := ParseKind("OpenRouter_API_Key"); err != nil {
		t.Errorf("ParseKind: %v", err)
	}
	if !KindOpenRouterKey.Shareable() || !KindOpenRouterKey.DeliversEnv() || KindOpenRouterKey.ProxyOnly() {
		t.Error("an OpenRouter key is shareable, delivered as a variable and not proxy-only")
	}
}

func TestOpenRouterKeyIsDeliveredAsItsOneVariable(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	key := testOpenRouterKey(2)
	s := mintOpenRouter(t, b, "alice-openrouter", "", key)
	g := grantTo(t, b, s.ID, "project:/srv/app", Constraints{}, time.Hour)

	if _, err := b.Grant(context.Background(), GrantRequest{SecretRef: s.ID,
		Subject: Subject{Type: SubjectProject, Value: "/srv/app"}, TTL: time.Hour, Actor: "test",
		Constraints: Constraints{EnvKeys: []string{"ANTHROPIC_API_KEY"}}}); !errors.Is(err, ErrInvalidConstraint) {
		t.Fatalf("a grant narrowing an OpenRouter key to another variable = %v, want ErrInvalidConstraint", err)
	}

	offers, err := b.EnvOffers(Requester{ExecutorID: "e1", ProjectID: "/srv/app"})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, o := range offers {
		if o.Grant.ID == g.ID {
			found = true
			if !reflect.DeepEqual(o.Keys, []string{OpenRouterKeyVar}) {
				t.Errorf("offer keys = %v, want only %s", o.Keys, OpenRouterKeyVar)
			}
		}
	}
	if !found {
		t.Fatalf("the preflight's preview leaves the OpenRouter grant out: %+v", offers)
	}

	lease, err := b.LeaseFor(context.Background(), Requester{ExecutorID: "e1", ProjectID: "/srv/app"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	var mat *Material
	for i := range lease.Materials {
		if lease.Materials[i].GrantID == g.ID {
			mat = &lease.Materials[i]
		}
	}
	if mat == nil {
		t.Fatal("the lease does not carry the OpenRouter grant")
	}
	if !reflect.DeepEqual(mat.Env, map[string]string{OpenRouterKeyVar: key}) ||
		!reflect.DeepEqual(mat.SensitiveEnv, []string{OpenRouterKeyVar}) || len(mat.Files) != 0 {
		t.Fatalf("material: env keys %v sensitive %v files %d", keysOf(mat.Env), mat.SensitiveEnv, len(mat.Files))
	}
	var scanned bool
	for _, v := range lease.CredentialValues() {
		if v.Value == key {
			scanned = true
		}
	}
	if !scanned {
		t.Error("the key is not among the values a push scan and the output redaction are given")
	}

	up, err := b.EnvUpstream(lease.ID, g.ID, OpenRouterKeyVar)
	if err != nil || up != key {
		t.Fatalf("EnvUpstream = %v (matches: %v), want the key the relay re-derives", err, up == key)
	}
	vals := b.RedactionCredentials(lease.ID)
	var rederived bool
	for _, v := range vals {
		if v.Value == key {
			rederived = true
		}
	}
	if !rederived {
		t.Error("an adopted run's scrubbing cannot re-derive the key")
	}
}

func TestAnOpenRouterKeyIsSharedAsAClaudeCredentialIs(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	s := mintOpenRouter(t, b, "alice-openrouter", "alice@corp", testOpenRouterKey(3))
	share(t, b, s.ID, alice(), "bob@corp")
	got, err := b.store.GetSecret(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.SharedWithIdentity("bob@corp") || got.SharedWithIdentity("carol@corp") {
		t.Fatalf("shared with %v", got.SharedWith)
	}
	// Bob spends it only through a grant he makes himself.
	g, err := b.Grant(context.Background(), GrantRequest{
		Viewer: bob(), SecretRef: s.ID, Subject: Subject{Type: SubjectProject, Value: "/srv/bob"},
		TTL: 2 * time.Hour, Actor: "bob@corp",
	})
	if err != nil {
		t.Fatalf("bob grants the key shared with him: %v", err)
	}
	if g.Delegate != "bob@corp" {
		t.Errorf("the grant names %q as its maker", g.Delegate)
	}
	if _, err := b.Grant(context.Background(), GrantRequest{
		Viewer: carol(), SecretRef: s.ID, Subject: Subject{Type: SubjectProject, Value: "/srv/carol"},
		TTL: time.Hour, Actor: "carol@corp",
	}); err == nil {
		t.Fatal("carol, whom nobody shared it with, granted alice's key")
	}
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestOpenRouterKeyOpensOnlyForItsOwner: the hub asks OpenRouter about a key
// for its owner alone (Task 20551) — a person's own key, never a colleague's,
// a key merely shared with them, or a shared key asked for in a person's name;
// and on a hub without sign-on a shared key, never a person's.
func TestOpenRouterKeyOpensOnlyForItsOwner(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	aliceKey, sharedKey := testOpenRouterKey(11), testOpenRouterKey(12)
	mine := mintOpenRouter(t, b, "alice-openrouter", "alice@corp", aliceKey)
	hub := mintOpenRouter(t, b, "hub-openrouter", "", sharedKey)
	share(t, b, mine.ID, alice(), "bob@corp")
	env, err := b.Mint(context.Background(), MintRequest{Name: "alice-env", Kind: KindEnv, Owner: "alice@corp",
		Personal: true, Actor: "alice@corp", Payload: []byte(`{"OPENROUTER_API_KEY":"` + testOpenRouterKey(13) + `"}`)})
	if err != nil {
		t.Fatal(err)
	}

	got, err := b.OpenRouterKey(mine.ID, "alice@corp")
	if err != nil || string(got) != aliceKey {
		t.Fatalf("alice's own key for alice = %q, %v", got, err)
	}
	if got, err = b.OpenRouterKey("hub-openrouter", ""); err != nil || string(got) != sharedKey {
		t.Fatalf("the shared key for nobody in particular = %q, %v", got, err)
	}
	for _, c := range []struct {
		what, ref, owner string
		want             error
	}{
		{"alice's key for bob, who it is shared with", mine.ID, "bob@corp", ErrSecretNotFound},
		{"alice's key for carol", mine.ID, "carol@corp", ErrSecretNotFound},
		{"alice's key for nobody in particular", mine.ID, "", ErrNotOwner},
		{"the shared key in alice's name", hub.ID, "alice@corp", ErrSecretNotFound},
		{"an env secret holding a key", env.ID, "alice@corp", ErrInvalidKind},
		{"a secret that does not exist", "no-such-secret", "alice@corp", ErrSecretNotFound},
	} {
		got, err := b.OpenRouterKey(c.ref, c.owner)
		if !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s = %q, %v; want %v", c.what, got, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), aliceKey) || strings.Contains(err.Error(), sharedKey)) {
			t.Errorf("%s: the refusal quotes a key: %v", c.what, err)
		}
	}
}
