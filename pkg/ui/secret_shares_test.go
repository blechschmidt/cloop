package ui

// Sharing a personal Claude credential over the hub (Task 20533): the Secrets
// page's routes, what each person's list says, the Claude credential dialog
// spending a share, the preflight counting it for the person it is shared with
// and nobody else, and a share that ends taking the credential back — from the
// grants its person made, and from their running leases that hold it through
// the owner's own grant.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// ── HTTP ─────────────────────────────────────────────────────────────────────

const shareTokenValue = "sk-ant-oat01-share-http-canary-0123456789"

type shareListRow struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Owner        string `json:"owner"`
	Mine         bool   `json:"mine"`
	SharedWithMe bool   `json:"shared_with_me"`
	SharedWith   []struct {
		Identity string `json:"identity"`
	} `json:"shared_with"`
	Shareable    bool   `json:"shareable"`
	ShareBlocked string `json:"share_blocked"`
}

func (f *personalFixture) secretRows(t *testing.T, who string) (map[string]shareListRow, string) {
	t.Helper()
	code, body := getFull(t, f.clients[who], f.base+"/api/secrets")
	if code != http.StatusOK {
		t.Fatalf("%s GET /api/secrets = %d: %s", who, code, body)
	}
	var env struct {
		Secrets  []shareListRow `json:"secrets"`
		Identity string         `json:"identity"`
		Sharing  bool           `json:"sharing"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("decode: %v\n%s", err, body)
	}
	if !env.Sharing {
		t.Fatalf("%s: the list says this hub cannot share: %s", who, body)
	}
	out := map[string]shareListRow{}
	for _, s := range env.Secrets {
		out[s.Name] = s
	}
	return out, env.Identity
}

func (f *personalFixture) mintEnv(t *testing.T, who, name, payload string) string {
	t.Helper()
	code, body := f.postJSON(t, who, "/api/secrets", map[string]any{
		"name": name, "kind": "env", "payload": payload, "personal": true,
		// What the Claude credential card records about a pasted token: the
		// owner's project, which is not the business of a person it is
		// shared with.
		"metadata": map[string]string{"project": "alice-private-project"},
	})
	if code != http.StatusOK {
		t.Fatalf("%s stores %s = %d: %s", who, name, code, body)
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.ID == "" {
		t.Fatalf("decode %s: %v", body, err)
	}
	return out.ID
}

func TestSharingAClaudeCredentialFromTheSecretsPage(t *testing.T) {
	f := newPersonalFixture(t)
	claude := f.mintEnv(t, "alice", "alice-claude", `{"CLAUDE_CODE_OAUTH_TOKEN":"`+shareTokenValue+`"}`)
	mixed := f.mintEnv(t, "alice", "alice-mixed",
		`{"CLAUDE_CODE_OAUTH_TOKEN":"`+shareTokenValue+`","AWS_SECRET_ACCESS_KEY":"aws-canary-0123456789"}`)

	rows, me := f.secretRows(t, "alice")
	if me != "alice@corp.example" {
		t.Fatalf("the list names the caller %q", me)
	}
	if !rows["alice-claude"].Shareable || rows["alice-mixed"].Shareable {
		t.Fatalf("shareable: claude %v, mixed %v; want only the Claude-only secret", rows["alice-claude"].Shareable,
			rows["alice-mixed"].Shareable)
	}
	if !strings.Contains(rows["alice-mixed"].ShareBlocked, "AWS_SECRET_ACCESS_KEY") {
		t.Errorf("why the mixed secret cannot be shared: %q", rows["alice-mixed"].ShareBlocked)
	}

	sharePath := "/api/secrets/" + claude + "/shares"
	for _, tc := range []struct {
		who, path string
		with      string
		want      int
	}{
		{"alice", "/api/secrets/" + mixed + "/shares", "bob@corp.example", http.StatusConflict},
		{"alice", sharePath, "team:engineers", http.StatusBadRequest},
		{"alice", sharePath, "not an identity", http.StatusBadRequest},
		{"alice", sharePath, "alice@corp.example", http.StatusBadRequest},
		// Not shared with bob yet, so it does not exist for him.
		{"bob", sharePath, "lead@corp.example", http.StatusNotFound},
		// An administrator may see it and may not share it.
		{"root", sharePath, "lead@corp.example", http.StatusForbidden},
	} {
		if code, body := f.postJSON(t, tc.who, tc.path, map[string]any{"with": tc.with}); code != tc.want {
			t.Errorf("%s shares %s with %q = %d, want %d: %s", tc.who, tc.path, tc.with, code, tc.want, body)
		}
	}

	code, body := f.postJSON(t, "alice", sharePath, map[string]any{"with": "Bob@Corp.Example"})
	if code != http.StatusOK || !strings.Contains(body, `"identity":"bob@corp.example"`) || !strings.Contains(body, `"added":true`) {
		t.Fatalf("alice shares with bob = %d: %s", code, body)
	}
	if strings.Contains(body, shareTokenValue) {
		t.Fatal("the share response carries the token")
	}

	// What each person's list says.
	rows, _ = f.secretRows(t, "alice")
	if got := rows["alice-claude"]; !got.Mine || len(got.SharedWith) != 1 || got.SharedWith[0].Identity != "bob@corp.example" {
		t.Fatalf("alice's row: %+v", got)
	}
	rows, _ = f.secretRows(t, "bob")
	got, ok := rows["alice-claude"]
	if !ok || !got.SharedWithMe || got.Mine || got.Owner != "alice@corp.example" || len(got.SharedWith) != 0 || got.Shareable {
		t.Fatalf("bob's row: %+v (present %v) — shared with him, not his, and not who else holds it", got, ok)
	}
	if _, ok := rows["alice-mixed"]; ok {
		t.Fatal("bob sees a secret nobody shared with him")
	}
	if _, body := getFull(t, f.clients["bob"], f.base+"/api/secrets"); strings.Contains(body, "alice-private-project") {
		t.Fatal("bob's list carries alice's own notes on the secret she shared with him")
	}
	if rows, _ := f.secretRows(t, "lead"); func() bool { _, ok := rows["alice-claude"]; return ok }() {
		t.Fatal("a maintainer it is not shared with sees it")
	}
	if code, _ := f.postJSON(t, "bob", sharePath, map[string]any{"with": "lead@corp.example"}); code != http.StatusForbidden {
		t.Errorf("bob passes it on = %d, want 403", code)
	}
	if code, _ := f.do(t, "bob", http.MethodDelete, "/api/secrets/"+claude, ""); code == http.StatusOK {
		t.Error("bob deleted a secret shared with him")
	}

	// Bob spends it from the Claude credential dialog on a project he manages.
	code, body = f.postJSON(t, "bob", "/api/projects/0/harness-credential", map[string]any{"secret": claude, "ttl_minutes": 120})
	if code != http.StatusOK {
		t.Fatalf("bob grants the shared credential = %d: %s", code, body)
	}
	var granted struct {
		Granted struct {
			GrantID string `json:"grant_id"`
		} `json:"granted"`
	}
	if err := json.Unmarshal([]byte(body), &granted); err != nil || granted.Granted.GrantID == "" {
		t.Fatalf("decode %s: %v", body, err)
	}
	grantRow := func(who string) (map[string]any, bool) {
		_, gb := getFull(t, f.clients[who], f.base+"/api/grants")
		var env struct {
			Grants []map[string]any `json:"grants"`
		}
		_ = json.Unmarshal([]byte(gb), &env)
		for _, g := range env.Grants {
			if g["id"] == granted.Granted.GrantID {
				return g, true
			}
		}
		return nil, false
	}
	if g, ok := grantRow("bob"); !ok || g["delegate"] != "bob@corp.example" || g["owner"] != "alice@corp.example" {
		t.Fatalf("bob's view of the grant he made: %v (present %v)", g, ok)
	}
	if _, ok := grantRow("alice"); !ok {
		t.Fatal("alice cannot see a grant of her own credential")
	}

	// Alice stops sharing: bob's grant is revoked, and the secret leaves his list.
	code, body = f.do(t, "alice", http.MethodDelete, sharePath+"/"+url.PathEscape("bob@corp.example"), "")
	if code != http.StatusOK || !strings.Contains(body, granted.Granted.GrantID) || !strings.Contains(body, `"removed":true`) {
		t.Fatalf("alice stops sharing = %d: %s", code, body)
	}
	if g, _ := grantRow("alice"); g == nil || g["status"] != "revoked" {
		t.Fatalf("bob's grant after the share ended: %v", g)
	}
	if rows, _ := f.secretRows(t, "bob"); func() bool { _, ok := rows["alice-claude"]; return ok }() {
		t.Fatal("bob still sees it after the share ended")
	}
	if code, _ := f.postJSON(t, "bob", "/api/projects/0/harness-credential", map[string]any{"secret": claude}); code == http.StatusOK {
		t.Fatal("bob granted it after the share ended")
	}

	// Shared again, bob gives it back himself; he cannot end anybody else's.
	if code, body := f.postJSON(t, "alice", sharePath, map[string]any{"with": "bob@corp.example"}); code != http.StatusOK {
		t.Fatalf("share again = %d: %s", code, body)
	}
	if code, body := f.postJSON(t, "alice", sharePath, map[string]any{"with": "lead@corp.example"}); code != http.StatusOK {
		t.Fatalf("share with lead = %d: %s", code, body)
	}
	if code, _ := f.do(t, "bob", http.MethodDelete, sharePath+"/lead@corp.example", ""); code != http.StatusForbidden {
		t.Errorf("bob ends lead's share = %d, want 403", code)
	}
	if code, body := f.do(t, "alice", http.MethodDelete, sharePath+"/not-an-identity", ""); code != http.StatusBadRequest {
		t.Errorf("stopping a share with no identity = %d, want 400: %s", code, body)
	}
	if code, body := f.do(t, "bob", http.MethodDelete, sharePath+"/bob@corp.example", ""); code != http.StatusOK {
		t.Fatalf("bob gives it back = %d: %s", code, body)
	}
	rows, _ = f.secretRows(t, "alice")
	if sw := rows["alice-claude"].SharedWith; len(sw) != 1 || sw[0].Identity != "lead@corp.example" {
		t.Fatalf("after bob gave it back alice's row lists %+v, want lead only", sw)
	}
}

// ── the preflight and the lease ──────────────────────────────────────────────

// TestASharedClaudeCredentialCountsForItsPeopleOnly: alice's personal token,
// shared with bob, counts for bob's runs only where bob granted it himself — her
// own grant to the project still counts for her alone, so sharing never changes
// what bob's runs use without him choosing it — never for carol's, never while
// alice is denied on the hub, and not after the share ends.
func TestASharedClaudeCredentialCountsForItsPeopleOnly(t *testing.T) {
	f := newHarnessFixture(t)
	project := statedbtest.Dir(t)
	ex := deviceExec()
	ex.id = "share-dispatch-device"
	ex.shares = true
	registerStub(t, ex)
	if err := executor.Bind(project, ex.ID()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { executor.DefaultRegistry.Unbind(project) })

	aliceToken := fakeAnthropicToken("oat01", "alicesh")
	sec := f.env(t, "alice-claude", map[string]string{envClaudeOAuthToken: aliceToken}, "alice@corp.example")
	f.grant(t, sec, "project:"+project, time.Hour)
	as := func(who string) *harnessClearance {
		return newHarnessClearance(project, harnessWho{identity: who, personal: true}, "")
	}
	refused := func(who, when string) {
		t.Helper()
		_, _, err := startWorkloadAs(nil, as(who), who, project, []string{"cloop", "run"}, nil)
		if e, ok := asHarnessRefusal(err); !ok || e.Code != codeHarnessCredentialMissing {
			t.Fatalf("%s's dispatch %s: %v, want harness_credential_missing", who, when, err)
		}
	}
	refused("bob@corp.example", "before alice shares it")

	alice := secretbroker.Viewer{Identity: "alice@corp.example"}
	bob := secretbroker.Viewer{Identity: "bob@corp.example"}
	if _, _, err := f.b.ShareSecret(t.Context(), secretbroker.ShareRequest{
		SecretRef: sec.ID, With: "bob@corp.example", Viewer: alice, Actor: "alice@corp.example",
	}); err != nil {
		t.Fatal(err)
	}
	refused("bob@corp.example", "when only alice granted it")

	if _, err := f.b.Grant(t.Context(), secretbroker.GrantRequest{
		Viewer: bob, SecretRef: sec.ID, Subject: secretbroker.Subject{Type: secretbroker.SubjectProject, Value: project},
		TTL: time.Hour, Actor: "bob@corp.example",
	}); err != nil {
		t.Fatalf("bob grants the credential shared with him: %v", err)
	}
	ex.running.Store(true)
	if _, _, err := startWorkloadAs(nil, as("bob@corp.example"), "bob@corp.example", project, []string{"cloop", "run"}, nil); err != nil {
		t.Fatalf("bob's dispatch once he granted it: %v", err)
	}
	specs := ex.started()
	if len(specs) != 1 || !strings.Contains(strings.Join(specs[0].Env, "\n"), envClaudeOAuthToken+"="+aliceToken) {
		t.Fatal("bob's run did not receive the credential shared with him")
	}
	var bobs *secretLease
	for _, sl := range liveLeases.snapshot() {
		if sl.lease != nil && sl.lease.ProjectID == project {
			bobs = sl
		}
	}
	if bobs == nil || bobs.lease.ActsFor != "bob@corp.example" {
		t.Fatalf("bob's run holds no lease that says it acts for him: %+v", bobs)
	}
	// The run ends, and its lease with it.
	ex.running.Store(false)
	deadline := time.Now().Add(10 * time.Second)
	for liveLeases.get(bobs.lease.ID) != nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	refused("carol@corp.example", "when it is not shared with her")

	// While its owner is denied on the hub, nobody she shared it with spends it.
	deny, err := f.db.PutRoleBinding(statedb.RoleBindingRow{
		Effect: statedb.RoleEffectDeny, Claim: "email", Value: "alice@corp.example", Reason: "left", CreatedBy: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	refused("bob@corp.example", "while alice is denied")
	if _, err := f.db.DeleteRoleBinding(deny.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := f.b.UnshareSecret(t.Context(), secretbroker.UnshareRequest{
		SecretRef: sec.ID, With: "bob@corp.example", Viewer: alice, Actor: "alice@corp.example",
	}); err != nil {
		t.Fatal(err)
	}
	refused("bob@corp.example", "after the share ended")
}

// TestALeaseWithdrawsAPersonalCredentialThatDoesNotCountForItsRun: a lease
// issued under a withholding decided before a share ended still carries the
// credential; checked again as it is issued, it gives back every personal
// harness credential that does not count for the person its run acts for, and
// keeps the rest. A lease left with nothing is not handed out at all.
func TestALeaseWithdrawsAPersonalCredentialThatDoesNotCountForItsRun(t *testing.T) {
	t.Setenv(secretbroker.EnvPassphraseKey, "share-late-check-unit-passphrase")
	dir := setupProjectDir(t, "share late check", nil)
	broker, closeDB, err := openUIBroker(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeDB)
	ctx := context.Background()
	alice := secretbroker.Viewer{Identity: "alice@corp.example"}
	sec, err := broker.Mint(ctx, secretbroker.MintRequest{
		Name: "alice-claude", Kind: secretbroker.KindEnv, Payload: []byte(`{"CLAUDE_CODE_OAUTH_TOKEN":"` + shareTokenValue + `"}`),
		Actor: "alice@corp.example", Owner: "alice@corp.example", Personal: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := broker.Mint(ctx, secretbroker.MintRequest{
		Name: "metrics", Kind: secretbroker.KindEnv, Payload: []byte(`{"METRICS_TOKEN":"metrics-share-canary-02"}`), Actor: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := broker.ShareSecret(ctx, secretbroker.ShareRequest{SecretRef: sec.ID, With: "bob@corp.example", Viewer: alice}); err != nil {
		t.Fatal(err)
	}
	execID := "share-late-check-" + strings.ReplaceAll(t.Name(), "/", "-")
	subject := secretbroker.Subject{Type: secretbroker.SubjectExecutor, Value: execID}
	// Alice's own grant: it counts for her runs, not for bob's.
	if _, err := broker.Grant(ctx, secretbroker.GrantRequest{Viewer: alice, SecretRef: sec.ID, Subject: subject,
		TTL: time.Hour, Actor: "alice"}); err != nil {
		t.Fatal(err)
	}
	ex := &revokeRecordingExec{stubExec: stubExec{id: execID, caps: executor.Capabilities{SupportsSecretFiles: true}}}
	if err := executor.Register(ex); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { executor.DefaultRegistry.Unregister(execID) })

	if sl := acquireSecretLease(dir, dir, ex, "run_bob_only", nil, "bob@corp.example"); sl != nil {
		held := sl.broker.HeldGrantIDs(sl.lease.ID)
		sl.Close()
		t.Fatalf("bob's run was leased %v: alice's own grant does not count for him", held)
	}
	orgGrant, err := broker.Grant(ctx, secretbroker.GrantRequest{SecretRef: other.ID, Subject: subject, TTL: time.Hour, Actor: "test"})
	if err != nil {
		t.Fatal(err)
	}
	sl := acquireSecretLease(dir, dir, ex, "run_bob", nil, "bob@corp.example")
	if sl == nil {
		t.Fatal("no lease for bob's run, which the organisation's grant reaches")
	}
	stopKeepaliveForTest(sl)
	t.Cleanup(sl.Close)
	if got := sl.broker.HeldGrantIDs(sl.lease.ID); !slices.Equal(got, []string{orgGrant.ID}) {
		t.Fatalf("bob's lease carries %v, want only the organisation's grant", got)
	}
	if env := strings.Join(sl.Env(), "\n"); strings.Contains(env, shareTokenValue) {
		t.Fatal("alice's token is still in the environment bob's run would get")
	}
	mine := acquireSecretLease(dir, dir, ex, "run_alice", nil, "alice@corp.example")
	if mine == nil {
		t.Fatal("no lease for alice's own run")
	}
	stopKeepaliveForTest(mine)
	t.Cleanup(mine.Close)
	if got := mine.broker.HeldGrantIDs(mine.lease.ID); len(got) != 2 {
		t.Fatalf("alice's own run carries %v, want both grants", got)
	}
}

// TestStoppingAShareTakesTheCredentialBackFromThePersonsRunningLeases: bob's
// run holds alice's first credential through a grant he made, which he has
// since replaced with one of her second credential — a supersession, so the
// lease keeps the first one standing on the second grant, and no revocation of
// a grant of the first secret reaches it. When alice stops sharing the first
// one with bob, his lease gives it back, keeps the rest, and withholds it from
// then on; her own run's lease is untouched.
func TestStoppingAShareTakesTheCredentialBackFromThePersonsRunningLeases(t *testing.T) {
	t.Setenv(secretbroker.EnvPassphraseKey, "share-take-back-unit-passphrase")
	// A hub cluster member records its leases; this test plays one.
	prevHolder := leaseHolderID
	leaseHolderID = func() string { return "hub_share_take_back" }
	t.Cleanup(func() { leaseHolderID = prevHolder })
	dir := setupProjectDir(t, "share take back", nil)
	broker, closeDB, err := openUIBroker(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeDB)
	ctx := context.Background()
	alice := secretbroker.Viewer{Identity: "alice@corp.example"}
	bob := secretbroker.Viewer{Identity: "bob@corp.example"}
	mint := func(name, token string) secretbroker.Secret {
		t.Helper()
		sec, err := broker.Mint(ctx, secretbroker.MintRequest{
			Name: name, Kind: secretbroker.KindEnv, Payload: []byte(`{"CLAUDE_CODE_OAUTH_TOKEN":"` + token + `"}`),
			Actor: "alice@corp.example", Owner: "alice@corp.example", Personal: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := broker.ShareSecret(ctx, secretbroker.ShareRequest{SecretRef: sec.ID, With: "bob@corp.example",
			Viewer: alice, Actor: "alice"}); err != nil {
			t.Fatal(err)
		}
		return sec
	}
	first := mint("alice-claude", shareTokenValue)
	second := mint("alice-claude-2", shareTokenValue+"-2")
	other, err := broker.Mint(ctx, secretbroker.MintRequest{
		Name: "metrics", Kind: secretbroker.KindEnv, Payload: []byte(`{"METRICS_TOKEN":"metrics-share-canary-01"}`), Actor: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	execID := "share-take-back-" + strings.ReplaceAll(t.Name(), "/", "-")
	subject := secretbroker.Subject{Type: secretbroker.SubjectExecutor, Value: execID}
	grant := func(v secretbroker.Viewer, sec secretbroker.Secret) secretbroker.Grant {
		t.Helper()
		g, err := broker.Grant(ctx, secretbroker.GrantRequest{Viewer: v, SecretRef: sec.ID, Subject: subject,
			Constraints: secretbroker.Constraints{EnvKeys: []string{"CLAUDE_CODE_OAUTH_TOKEN"}}, TTL: time.Hour, Actor: v.Identity})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	bobsFirst := grant(bob, first)
	otherGrant, err := broker.Grant(ctx, secretbroker.GrantRequest{SecretRef: other.ID, Subject: subject,
		Constraints: secretbroker.Constraints{EnvKeys: []string{"METRICS_TOKEN"}}, TTL: time.Hour, Actor: "test"})
	if err != nil {
		t.Fatal(err)
	}

	ex := &revokeRecordingExec{stubExec: stubExec{id: execID, caps: executor.Capabilities{SupportsSecretFiles: true}}}
	if err := executor.Register(ex); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { executor.DefaultRegistry.Unregister(execID) })
	srv := New(dir, 0, "")
	lease := func(run, who string, want int) *secretLease {
		sl := acquireSecretLease(dir, dir, ex, run, nil, who)
		if sl == nil || sl.lease == nil {
			t.Fatalf("no lease for %s", run)
		}
		stopKeepaliveForTest(sl)
		t.Cleanup(sl.Close)
		if got := sl.broker.HeldGrantIDs(sl.lease.ID); len(got) != want {
			t.Fatalf("%s carries %v, want %d grants", run, got, want)
		}
		return sl
	}
	bobs := lease("run_bob", "bob@corp.example", 2)
	alices := lease("run_alice", "alice@corp.example", 2)
	ex.mu.Lock()
	ex.held = bobs.lease.ID
	ex.mu.Unlock()

	// Bob replaces his grant with one of alice's second credential.
	bobsSecond := grant(bob, second)
	if _, _, err := broker.Supersede(ctx, bobsFirst.ID, bobsSecond.ID, "bob"); err != nil {
		t.Fatal(err)
	}

	un, err := broker.UnshareSecret(ctx, secretbroker.UnshareRequest{SecretRef: first.ID, With: "bob@corp.example",
		Viewer: alice, Actor: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if len(un.Revoked) != 0 {
		t.Fatalf("revoked %+v: bob's grant of the first credential was already superseded", un.Revoked)
	}
	bs, err := srv.openBrokers()
	if err != nil {
		t.Fatal(err)
	}
	defer bs.close()
	taken := srv.takeBackShared(ctx, bs, un.Secret, un.Identity, "alice-claude is no longer shared with bob", "alice")

	if len(taken) != 1 || taken[0].LeaseID != bobs.lease.ID || taken[0].GrantID != bobsFirst.ID || !taken[0].Kept {
		t.Fatalf("taken back = %+v; want bob's superseded grant from his lease, which goes on", taken)
	}
	if got := bobs.broker.HeldGrantIDs(bobs.lease.ID); !slices.Equal(got, []string{otherGrant.ID}) {
		t.Fatalf("bob's lease carries %v, want only %s", got, otherGrant.ID)
	}
	if got := alices.broker.HeldGrantIDs(alices.lease.ID); len(got) != 2 {
		t.Fatalf("alice's own run lost %v", got)
	}
	asked := false
	for _, req := range ex.asked() {
		if req.LeaseID == bobs.lease.ID && req.GrantID == bobsFirst.ID {
			asked = true
		}
		if req.LeaseID == alices.lease.ID {
			t.Fatalf("alice's lease was asked to give something back: %+v", req)
		}
	}
	if !asked {
		t.Fatal("the executor holding bob's lease was never asked to give the credential back")
	}
	rec, err := broker.LeaseRecordFor(bobs.lease.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, withheld := rec.Requester.Withhold[bobsFirst.ID]; !withheld {
		t.Fatalf("bob's lease record withholds %v: a renewal would deliver the credential again", rec.Requester.Withhold)
	}
	revs, err := broker.LeaseRevocationsFor(bobs.lease.ID)
	if err != nil || !slices.ContainsFunc(revs, func(r secretbroker.LeaseRevocation) bool { return r.GrantID == bobsFirst.ID }) {
		t.Fatalf("no revocation of the grant on bob's lease is on record: %+v (%v)", revs, err)
	}
	// Shared again, nothing more is taken.
	if _, _, err := broker.ShareSecret(ctx, secretbroker.ShareRequest{SecretRef: first.ID, With: "bob@corp.example", Viewer: alice}); err != nil {
		t.Fatal(err)
	}
	again, _ := broker.DescribeSecret(first.ID)
	if more := srv.takeBackShared(ctx, bs, again, "bob@corp.example", "x", "alice"); len(more) != 0 {
		t.Fatalf("a share that stands took %+v back", more)
	}
}
