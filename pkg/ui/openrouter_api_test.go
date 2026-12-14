package ui

// Tests for the dashboard's OpenRouter routes (Task 20551): the model catalog
// the pickers search, and the credit and rate limit of a person's own key.
//
// Against a fake OpenRouter that records the key each request carried, they
// pin what only the hub can get wrong: who may ask, whose key is sent, how
// often OpenRouter is asked, what a failing OpenRouter looks like, that no
// answer or push carries a key, and that a key's figures reach its owner's
// dashboards and nobody else's.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// fakeOR stands in for OpenRouter's API root.
type fakeOR struct {
	srv *httptest.Server

	mu         sync.Mutex
	modelAuths []string           // the Authorization of each catalog request
	keyAuths   []string           // the Authorization of each key request
	usage      map[string]float64 // what each key has spent, by key
	modelsFail int                // a status the catalog answers with instead
	keyFail    int                // a status the key endpoint answers with instead
	echoKey    bool               // whether a failure quotes the key it was sent
	hold       chan struct{}      // when set, the catalog waits for it to close
}

const fakeORCatalog = `{"data":[
 {"id":"anthropic/claude-opus-5.5","name":"Anthropic: Claude Opus 5.5","context_length":1000000,
  "pricing":{"prompt":"0.000004","completion":"0.00002"}},
 {"id":"openrouter/auto","name":"Auto Router","context_length":2000000,"pricing":{"prompt":"-1","completion":"-1"}},
 {"id":"meta/muse-ember-1.1:free","name":"Meta: Muse Ember 1.1 (free)","context_length":131072,
  "pricing":{"prompt":"0","completion":"0"}},
 {"id":"not a slug","name":"Broken","pricing":{"prompt":"1","completion":"1"}}
]}`

func newFakeOR(t *testing.T) *fakeOR {
	t.Helper()
	f := &fakeOR{usage: map[string]float64{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		key := strings.TrimPrefix(auth, "Bearer ")
		switch r.URL.Path {
		case "/api/v1/models":
			f.mu.Lock()
			f.modelAuths = append(f.modelAuths, auth)
			fail, hold, echo := f.modelsFail, f.hold, f.echoKey
			f.mu.Unlock()
			if hold != nil {
				<-hold
			}
			if fail != 0 {
				w.WriteHeader(fail)
				msg := "upstream is down"
				if echo {
					msg += " for " + key
				}
				_, _ = fmt.Fprintf(w, `{"error":{"code":%d,"message":%q}}`, fail, msg)
				return
			}
			_, _ = w.Write([]byte(fakeORCatalog))
		case "/api/v1/key":
			f.mu.Lock()
			f.keyAuths = append(f.keyAuths, auth)
			fail, used, echo := f.keyFail, f.usage[key], f.echoKey
			f.mu.Unlock()
			if fail != 0 {
				w.WriteHeader(fail)
				msg := "No auth credentials found"
				if echo {
					msg += " for " + key
				}
				_, _ = fmt.Fprintf(w, `{"error":{"code":%d,"message":%q}}`, fail, msg)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				// The label is part of the key; the hub must never read it.
				"label": key[:min(12, len(key))] + "..." + key[max(0, len(key)-4):],
				"limit": 50, "limit_remaining": 50 - used, "limit_reset": "monthly", "usage": used,
				"usage_daily": used, "usage_weekly": used, "usage_monthly": used, "is_free_tier": false,
				"free_model_daily_requests": map[string]any{"used": 3, "limit": 1000, "remaining": 997},
				"rate_limit":                map[string]any{"requests": -1, "interval": "10s", "note": "deprecated"},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOR) calls() (models, keys []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.modelAuths...), append([]string(nil), f.keyAuths...)
}

func (f *fakeOR) set(fn func(*fakeOR)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// orClock is a clock a test moves forward.
type orClock struct{ off atomic.Int64 }

func (c *orClock) now() time.Time       { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *orClock) skip(d time.Duration) { c.off.Add(int64(d)) }

// newOpenRouterFixture is newPersonalFixture's hub — alice and bob operators,
// lead a maintainer, root an administrator — asking fake for OpenRouter.
func newOpenRouterFixture(t *testing.T) (*personalFixture, *fakeOR, *orClock) {
	t.Helper()
	fake, clock := newFakeOR(t), &orClock{}
	f := newPersonalFixture(t, func(s *Server) {
		s.openRouterAPI = fake.srv.URL + "/api/v1"
		s.openRouterNow = clock.now
	})
	return f, fake, clock
}

// mintORKey stores key as who's own OpenRouter key and returns its id.
func (f *personalFixture) mintORKey(t *testing.T, who, name, key string) string {
	t.Helper()
	code, body := f.postJSON(t, who, "/api/secrets", map[string]any{
		"name": name, "kind": "openrouter_api_key", "payload": key, "personal": true,
	})
	if code != http.StatusOK {
		t.Fatalf("%s stores an OpenRouter key = %d\n%s", who, code, body)
	}
	var v struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &v); err != nil || v.ID == "" {
		t.Fatalf("decode the stored secret: %v\n%s", err, body)
	}
	return v.ID
}

// catalogOf GETs path as who and decodes the catalog.
func (f *personalFixture) catalogOf(t *testing.T, who, path string) (int, openRouterCatalogView, string) {
	t.Helper()
	code, body := getFull(t, f.clients[who], f.base+path)
	var v openRouterCatalogView
	if code == http.StatusOK {
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatalf("decode %s: %v\n%s", path, err, body)
		}
	}
	return code, v, body
}

// keyOf GETs /api/openrouter/key as who.
func (f *personalFixture) keyOf(t *testing.T, who string) (openRouterKeyView, string) {
	t.Helper()
	code, body := getFull(t, f.clients[who], f.base+"/api/openrouter/key")
	if code != http.StatusOK {
		t.Fatalf("%s GET /api/openrouter/key = %d\n%s", who, code, body)
	}
	var v openRouterKeyView
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("decode: %v\n%s", err, body)
	}
	return v, body
}

func TestOpenRouterModels_GatedAsThePickersWrite(t *testing.T) {
	f, fake, _ := newOpenRouterFixture(t)
	for _, c := range []struct {
		who, path string
		want      int
	}{
		// A project's picker: config.write on it, which an operator lacks.
		{"alice", "/api/openrouter/models", http.StatusForbidden},
		{"lead", "/api/openrouter/models", http.StatusOK},
		{"root", "/api/openrouter/models", http.StatusOK},
		// The New project dialog's: creating a project, project.write.
		{"bob", "/api/projects/new/openrouter-models", http.StatusForbidden},
		{"lead", "/api/projects/new/openrouter-models", http.StatusOK},
	} {
		if code, _, body := f.catalogOf(t, c.who, c.path); code != c.want {
			t.Errorf("%s GET %s = %d, want %d\n%s", c.who, c.path, code, c.want, body)
		}
	}
	// Nobody signed in gets nothing, and OpenRouter is not asked for them.
	resp, err := http.Get(f.base + "/api/openrouter/models")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("an anonymous GET = %d, want 401", resp.StatusCode)
	}
	if models, _ := fake.calls(); len(models) != 1 {
		t.Errorf("OpenRouter was asked for its catalog %d times for three answers; the hub keeps it", len(models))
	}
}

func TestOpenRouterModels_OneFetchAnHourPerHubWithTheCallersOwnKey(t *testing.T) {
	f, fake, clock := newOpenRouterFixture(t)
	leadKey, rootKey := orKey(101), orKey(102)
	f.mintORKey(t, "lead", "lead-openrouter", leadKey)
	f.mintORKey(t, "root", "root-openrouter", rootKey)

	code, v, body := f.catalogOf(t, "lead", "/api/openrouter/models")
	if code != http.StatusOK {
		t.Fatalf("lead GET = %d\n%s", code, body)
	}
	// slug, name, context length and prices per million tokens; a variable
	// price is none, and a row with no valid slug is not offered.
	if len(v.Models) != 3 || v.Stale || v.Error != "" {
		t.Fatalf("catalog = %+v, want the fake's three valid models", v)
	}
	opus := v.Models[0]
	if opus.Slug != "anthropic/claude-opus-5.5" || opus.Name != "Anthropic: Claude Opus 5.5" || opus.ContextLength != 1000000 ||
		opus.Prompt == nil || *opus.Prompt != 4 || opus.Completion == nil || *opus.Completion != 20 {
		t.Errorf("the first model = %+v, want Claude Opus 5.5 at $4/$20 per million tokens", opus)
	}
	if auto := v.Models[1]; auto.Prompt != nil || auto.Completion != nil {
		t.Errorf("the router's variable price = %v/%v, want none", auto.Prompt, auto.Completion)
	}
	if free := v.Models[2]; free.Prompt == nil || *free.Prompt != 0 {
		t.Errorf("a free model's price = %v, want $0", free.Prompt)
	}

	// Within the hour every caller is answered from what the hub holds.
	clock.skip(59 * time.Minute)
	for _, who := range []string{"root", "lead", "root"} {
		if code, _, body := f.catalogOf(t, who, "/api/openrouter/models"); code != http.StatusOK {
			t.Fatalf("%s GET = %d\n%s", who, code, body)
		}
	}
	models, _ := fake.calls()
	if len(models) != 1 || models[0] != "Bearer "+leadKey {
		t.Fatalf("catalog requests = %q; want one, with the asking person's own key", models)
	}

	// An hour on, the next caller's own key fetches it again.
	clock.skip(2 * time.Minute)
	if code, _, body := f.catalogOf(t, "root", "/api/openrouter/models"); code != http.StatusOK {
		t.Fatalf("root GET = %d\n%s", code, body)
	}
	if models, _ = fake.calls(); len(models) != 2 || models[1] != "Bearer "+rootKey {
		t.Fatalf("catalog requests after the hour = %q; want a second, with root's key", models)
	}
}

func TestOpenRouterModels_NoKeyOfTheirOwnAsksWithNone(t *testing.T) {
	// The hub's own key is never anybody's: lead has none, so OpenRouter's
	// public catalog is asked for with none.
	t.Setenv("OPENROUTER_API_KEY", orKey(103))
	t.Setenv("CLOOP_OPENROUTER_API_KEY", orKey(104))
	f, fake, _ := newOpenRouterFixture(t)
	f.mintORKey(t, "alice", "alice-openrouter", orKey(105)) // someone else's
	if code, _, body := f.catalogOf(t, "lead", "/api/openrouter/models"); code != http.StatusOK {
		t.Fatalf("lead GET = %d\n%s", code, body)
	}
	if models, _ := fake.calls(); len(models) != 1 || models[0] != "" {
		t.Fatalf("catalog requests = %q; want one with no key", models)
	}
}

func TestOpenRouterModels_ConcurrentCallersShareOneFetch(t *testing.T) {
	f, fake, _ := newOpenRouterFixture(t)
	hold := make(chan struct{})
	fake.set(func(f *fakeOR) { f.hold = hold })
	var wg sync.WaitGroup
	codes := make([]int, 6)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := f.clients["lead"].Get(f.base + "/api/openrouter/models")
			if err != nil {
				return
			}
			resp.Body.Close()
			codes[i] = resp.StatusCode
		}()
	}
	waitCluster(t, "the first catalog request to reach OpenRouter", func() bool {
		models, _ := fake.calls()
		return len(models) == 1
	})
	// The others wait on the one in flight rather than asking again.
	time.Sleep(200 * time.Millisecond)
	close(hold)
	wg.Wait()
	for i, c := range codes {
		if c != http.StatusOK {
			t.Errorf("caller %d = %d", i, c)
		}
	}
	if models, _ := fake.calls(); len(models) != 1 {
		t.Fatalf("%d concurrent callers made %d catalog requests; want one", len(codes), len(models))
	}
}

func TestOpenRouterModels_FailingUpstream(t *testing.T) {
	f, fake, clock := newOpenRouterFixture(t)
	key := orKey(106)
	f.mintORKey(t, "lead", "lead-openrouter", key)
	fake.set(func(f *fakeOR) { f.modelsFail, f.echoKey = http.StatusServiceUnavailable, true })

	// Nothing held: a 502 that says why and points at the slug field, and
	// never the key OpenRouter's answer quoted.
	code, _, body := f.catalogOf(t, "lead", "/api/openrouter/models")
	if code != http.StatusBadGateway || !strings.Contains(body, "upstream is down") ||
		!strings.Contains(body, "openrouter_catalog_unavailable") || !strings.Contains(body, "slug") {
		t.Fatalf("a failing OpenRouter = %d\n%s", code, body)
	}
	if strings.Contains(body, key) {
		t.Fatalf("the refusal quotes the key:\n%s", body)
	}
	// Within the minute the failure is the answer, and OpenRouter is let be.
	clock.skip(30 * time.Second)
	if code, _, _ := f.catalogOf(t, "lead", "/api/openrouter/models"); code != http.StatusBadGateway {
		t.Fatalf("the failure's minute = %d", code)
	}
	if models, _ := fake.calls(); len(models) != 1 {
		t.Fatalf("catalog requests in the failure's minute = %d, want 1", len(models))
	}

	// OpenRouter back: the catalog is fetched and served.
	fake.set(func(f *fakeOR) { f.modelsFail = 0 })
	clock.skip(time.Minute)
	if code, v, body := f.catalogOf(t, "lead", "/api/openrouter/models"); code != http.StatusOK || len(v.Models) != 3 || v.Stale {
		t.Fatalf("after recovery = %d %+v\n%s", code, v, body)
	}
	// Down again an hour later: the older catalog is served, marked stale,
	// with why it could not be refreshed.
	fake.set(func(f *fakeOR) { f.modelsFail = http.StatusInternalServerError })
	clock.skip(61 * time.Minute)
	code, v, body := f.catalogOf(t, "lead", "/api/openrouter/models")
	if code != http.StatusOK || len(v.Models) != 3 || !v.Stale || !strings.Contains(v.Error, "upstream is down") {
		t.Fatalf("a failed refresh = %d %+v\n%s", code, v, body)
	}
	if strings.Contains(body, key) {
		t.Fatalf("the stale catalog's error quotes the key:\n%s", body)
	}
}

func TestOpenRouterKey_FiguresOfTheCallersOwnKeyOnly(t *testing.T) {
	f, fake, clock := newOpenRouterFixture(t)
	aliceKey, bobKey, aliceOld := orKey(110), orKey(111), orKey(112)
	fake.set(func(f *fakeOR) { f.usage[aliceKey], f.usage[bobKey], f.usage[aliceOld] = 12.5, 3, 40 })
	f.mintORKey(t, "alice", "alice-old-openrouter", aliceOld)
	// The newer of alice's two keys is the one described.
	aliceID := f.mintORKey(t, "alice", "alice-openrouter", aliceKey)
	f.mintORKey(t, "bob", "bob-openrouter", bobKey)

	v, _ := f.keyOf(t, "alice")
	if !v.HasKey || v.SecretID != aliceID || v.SecretName != "alice-openrouter" || v.Keys != 2 || v.Hub ||
		v.Usage == nil || *v.Usage != 12.5 || v.Remaining == nil || *v.Remaining != 37.5 || v.Limit == nil || *v.Limit != 50 ||
		v.LimitReset != "monthly" || v.FreeRequests == nil || v.FreeRequests.Limit != 1000 || v.RateLimit != nil || v.Error != "" {
		t.Fatalf("alice's figures = %+v", v)
	}
	b, _ := f.keyOf(t, "bob")
	if !b.HasKey || b.SecretName != "bob-openrouter" || b.Usage == nil || *b.Usage != 3 {
		t.Fatalf("bob's figures = %+v, want his own key's", b)
	}
	// lead has none: shared secrets and other people's keys are not his.
	if l, _ := f.keyOf(t, "lead"); l.HasKey || l.SecretID != "" || l.Usage != nil {
		t.Fatalf("lead, who holds no key, = %+v", l)
	}
	_, keys := fake.calls()
	if len(keys) != 2 || keys[0] != "Bearer "+aliceKey || keys[1] != "Bearer "+bobKey {
		t.Fatalf("key requests = %q; want alice's and bob's own, each once", keys)
	}

	// Kept at least a minute: alice asking again costs OpenRouter nothing.
	clock.skip(50 * time.Second)
	f.keyOf(t, "alice")
	if _, keys = fake.calls(); len(keys) != 2 {
		t.Fatalf("key requests within the minute = %d, want 2", len(keys))
	}
	fake.set(func(f *fakeOR) { f.usage[aliceKey] = 20 })
	clock.skip(15 * time.Second)
	if v, _ = f.keyOf(t, "alice"); v.Usage == nil || *v.Usage != 20 {
		t.Fatalf("alice's figures a minute on = %+v, want them asked for again", v)
	}

	// A key OpenRouter refuses says so, and how to fix it.
	fake.set(func(f *fakeOR) { f.keyFail = http.StatusUnauthorized })
	clock.skip(2 * time.Minute)
	if v, _ = f.keyOf(t, "alice"); !v.HasKey || v.Code != "openrouter_key_refused" || v.Error == "" || v.Usage != nil {
		t.Fatalf("a refused key = %+v", v)
	}
}

func TestOpenRouterKey_NothingCarriesTheKey(t *testing.T) {
	f, fake, clock := newOpenRouterFixture(t)
	key, next := orKey(120), orKey(121)
	id := f.mintORKey(t, "lead", "lead-openrouter", key)
	tail := func(k string) string { return k[len(k)-12:] }
	carries := func(what, body string, keys ...string) {
		t.Helper()
		for _, k := range keys {
			if strings.Contains(body, k) || strings.Contains(body, tail(k)) {
				t.Errorf("%s carries a key, or the end of one:\n%s", what, body)
			}
		}
	}

	_, body := f.keyOf(t, "lead")
	carries("the key's figures", body, key)
	_, _, body = f.catalogOf(t, "lead", "/api/openrouter/models")
	carries("the catalog", body, key)
	_, body = getFull(t, f.clients["lead"], f.base+"/api/secrets")
	carries("the secrets list", body, key)

	// A failing OpenRouter that quotes the key it was sent.
	fake.set(func(f *fakeOR) { f.keyFail, f.echoKey = http.StatusUnauthorized, true })
	clock.skip(2 * time.Minute)
	_, body = f.keyOf(t, "lead")
	carries("a refusal quoting the key", body, key)

	// Replacing it: neither the answer nor the refusal of a bad paste
	// carries a key.
	code, body := f.postJSON(t, "lead", "/api/secrets/"+id+"/renew", map[string]any{"token": next})
	if code != http.StatusOK {
		t.Fatalf("replace = %d\n%s", code, body)
	}
	carries("the replacement's answer", body, key, next)
	bad := "sk-or-v1-" + strings.Repeat("Z", 20) + " pasted with a note"
	code, body = f.postJSON(t, "lead", "/api/secrets/"+id+"/renew", map[string]any{"token": bad})
	if code != http.StatusBadRequest || strings.Contains(body, "ZZZZZZZZ") {
		t.Fatalf("a bad paste = %d, and must not be quoted:\n%s", code, body)
	}
}

func TestOpenRouterKey_ReplacedInPlaceByItsOwnerAfterARecentSignIn(t *testing.T) {
	f, fake, clock := newOpenRouterFixture(t)
	key, next := orKey(130), orKey(131)
	fake.set(func(f *fakeOR) { f.usage[key], f.usage[next] = 7, 1 })
	id := f.mintORKey(t, "alice", "alice-openrouter", key)
	if v, _ := f.keyOf(t, "alice"); v.Usage == nil || *v.Usage != 7 {
		t.Fatalf("before = %+v", v)
	}

	// Somebody else may not put a key into alice's secret: not bob, and not
	// an administrator, who may delete it but not spend or fill it.
	for _, who := range []string{"bob", "root"} {
		if code, body := f.postJSON(t, who, "/api/secrets/"+id+"/renew", map[string]any{"token": next}); code == http.StatusOK {
			t.Fatalf("%s replaced alice's key: %s", who, body)
		}
	}
	// A paste that is not a key is refused.
	if code, body := f.postJSON(t, "alice", "/api/secrets/"+id+"/renew", map[string]any{"token": ""}); code != http.StatusBadRequest {
		t.Fatalf("an empty paste = %d\n%s", code, body)
	}

	// An old sign-in is asked to confirm it is her.
	f.idp.setSignedInAt(time.Now().Add(-5 * time.Hour))
	f.idp.sub, f.idp.email, f.idp.groups = "sub-alice", "alice@corp.example", []string{"engineers"}
	stale := jarClient(t)
	login(t, stale, f.ts)
	f.clients["alice-stale"] = stale
	code, body := f.postJSON(t, "alice-stale", "/api/secrets/"+id+"/renew", map[string]any{"token": next})
	if code != http.StatusUnauthorized || !strings.Contains(body, "REAUTH_REQUIRED") {
		t.Fatalf("a replacement on an old sign-in = %d, want 401 REAUTH_REQUIRED\n%s", code, body)
	}

	code, body = f.postJSON(t, "alice", "/api/secrets/"+id+"/renew", map[string]any{"token": next})
	var out openRouterKeyReplaced
	if code != http.StatusOK || json.Unmarshal([]byte(body), &out) != nil || out.ID != id || !out.Replaced ||
		out.Kind != "openrouter_api_key" {
		t.Fatalf("replace = %d\n%s", code, body)
	}
	// The same secret holds the new key.
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := secretstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	broker, err := secretbroker.New(store)
	if err != nil {
		t.Fatal(err)
	}
	got, err := broker.OpenRouterKey(id, "alice@corp.example")
	if err != nil || string(got) != next {
		t.Fatalf("the secret now holds %d bytes, %v; want the new key", len(got), err)
	}
	// And its figures are the new key's at once: the old ones were the old
	// key's, not this secret's.
	if v, _ := f.keyOf(t, "alice"); v.SecretID != id || v.Usage == nil || *v.Usage != 1 {
		t.Fatalf("after = %+v, want the new key's figures", v)
	}
	_ = clock
}

// orFeed is one dashboard socket's openrouter_key messages.
type orFeed struct {
	what string
	msgs chan openRouterKeyView
}

func openORFeed(t *testing.T, f *personalFixture, who string) *orFeed {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	before := f.srv.roomSize(hubRoomGlobal)
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.base, "http")+"/api/ws?scope=global",
		&websocket.DialOptions{HTTPClient: f.clients[who]})
	if err != nil {
		t.Fatalf("%s: dial: %v", who, err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	feed := &orFeed{what: who, msgs: make(chan openRouterKeyView, 16)}
	go func() {
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var msg wsMessage
			if json.Unmarshal(raw, &msg) != nil || msg.Type != "openrouter_key" {
				continue
			}
			var v openRouterKeyView
			if json.Unmarshal(msg.Data, &v) == nil {
				feed.msgs <- v
			}
		}
	}()
	waitCluster(t, who+"'s dashboard to join the hub-wide room", func() bool { return f.srv.roomSize(hubRoomGlobal) > before })
	return feed
}

func (o *orFeed) next(t *testing.T) openRouterKeyView {
	t.Helper()
	select {
	case v := <-o.msgs:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("%s's dashboard was sent no openrouter_key", o.what)
	}
	return openRouterKeyView{}
}

func (o *orFeed) quiet(t *testing.T) {
	t.Helper()
	select {
	case v := <-o.msgs:
		t.Fatalf("%s's dashboard was sent %+v, and should have been sent nothing", o.what, v)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestOpenRouterKey_PushedToItsOwnersDashboardsOnly(t *testing.T) {
	f, fake, clock := newOpenRouterFixture(t)
	aliceKey, bobKey := orKey(140), orKey(141)
	fake.set(func(f *fakeOR) { f.usage[aliceKey], f.usage[bobKey] = 2, 9 })
	f.mintORKey(t, "alice", "alice-openrouter", aliceKey)
	f.mintORKey(t, "bob", "bob-openrouter", bobKey)
	alice, bob := openORFeed(t, f, "alice"), openORFeed(t, f, "bob")

	// Only a dashboard that showed the figures is sent them.
	f.srv.pushOpenRouterKeys(context.Background())
	alice.quiet(t)
	bob.quiet(t)

	f.keyOf(t, "alice")
	fake.set(func(f *fakeOR) { f.usage[aliceKey] = 4 })
	clock.skip(2 * time.Minute)
	f.srv.pushOpenRouterKeys(context.Background())
	got := alice.next(t)
	if !got.HasKey || got.SecretName != "alice-openrouter" || got.Usage == nil || *got.Usage != 4 {
		t.Fatalf("alice was pushed %+v, want her key's new figures", got)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), aliceKey) || strings.Contains(string(raw), aliceKey[len(aliceKey)-4:]+`"`) {
		t.Fatalf("the push carries the key: %s", raw)
	}
	bob.quiet(t)

	// Within the minute the push is the cached figures: OpenRouter is not
	// asked once a push.
	_, before := fake.calls()
	f.srv.pushOpenRouterKeys(context.Background())
	alice.next(t)
	if _, after := fake.calls(); len(after) != len(before) {
		t.Fatalf("a push within the minute asked OpenRouter again (%d → %d)", len(before), len(after))
	}

	// A watcher whose dashboards are gone is forgotten.
	f.keyOf(t, "lead")
	f.srv.pushOpenRouterKeys(context.Background())
	f.srv.openRouter.mu.Lock()
	_, leadWatched := f.srv.openRouter.watchers["lead@corp.example"]
	f.srv.openRouter.mu.Unlock()
	if leadWatched {
		t.Fatal("lead, with no dashboard connected, is still sent his figures")
	}
}

func TestProviderModelSet_TakesOpenRouterSlugs(t *testing.T) {
	f, _, _ := newOpenRouterFixture(t)
	code, body := f.postJSON(t, "lead", "/api/options/provider",
		map[string]any{"provider": "openrouter", "model": "anthropic/claude-opus-5.5"})
	if code != http.StatusOK || !strings.Contains(body, `"provider":"openrouter"`) {
		t.Fatalf("set openrouter = %d\n%s", code, body)
	}
	for _, model := range []string{"claude-opus-5-5", "anthropic/claude opus", "../../etc/passwd"} {
		if code, body := f.postJSON(t, "lead", "/api/options/provider", map[string]any{"model": model}); code != http.StatusBadRequest {
			t.Errorf("model %q on an OpenRouter project = %d, want 400\n%s", model, code, body)
		}
	}
	if code, body := f.postJSON(t, "lead", "/api/options/provider", map[string]any{"provider": "nonesuch"}); code != http.StatusBadRequest {
		t.Errorf("an unknown provider = %d\n%s", code, body)
	}
	ps, err := state.Load(f.srv.WorkDir)
	if err != nil || ps.Provider != "openrouter" || ps.Model != "anthropic/claude-opus-5.5" {
		t.Fatalf("the project = %v / %q / %q", err, ps.Provider, ps.Model)
	}

	// Settings: the project's default provider and OpenRouter model.
	for _, kv := range [][2]string{{"provider", "openrouter"}, {"openrouter.model", "openai/gpt-6.3-astra"}} {
		if code, body := f.postJSON(t, "lead", "/api/config/set", map[string]any{"key": kv[0], "value": kv[1]}); code != http.StatusOK {
			t.Fatalf("config set %s = %d\n%s", kv[0], code, body)
		}
	}
	if code, body := f.postJSON(t, "lead", "/api/config/set", map[string]any{"key": "openrouter.model", "value": "gpt 6"}); code != http.StatusBadRequest {
		t.Errorf("a model that is not a slug = %d\n%s", code, body)
	}
	code, body = getFull(t, f.clients["lead"], f.base+"/api/config")
	if code != http.StatusOK || !strings.Contains(body, `"openrouter":{"model":"openai/gpt-6.3-astra"}`) ||
		!strings.Contains(body, `"provider":"openrouter"`) {
		t.Fatalf("GET /api/config = %d\n%s", code, body)
	}
}

// TestClusterSendsOpenRouterFiguresFromTheMemberHoldingTheSocket: behind a
// load balancer a dashboard's request for its key's figures and its socket
// can reach two members; the one holding the socket is the one that sends
// them on, and the other forgets the watch.
func TestClusterSendsOpenRouterFiguresFromTheMemberHoldingTheSocket(t *testing.T) {
	key := orKey(150)
	// A hub without sign-on: whoever is there spends the hub's own key.
	t.Setenv("OPENROUTER_API_KEY", key)
	dir, a, b := clusterPair(t)
	fake := newFakeOR(t)
	fake.set(func(f *fakeOR) { f.usage[key] = 6 })
	a.srv.openRouterAPI = fake.srv.URL + "/api/v1"
	b.srv.openRouterAPI = fake.srv.URL + "/api/v1"
	socket := subscribe(t, b.srv, dir, "admin@example.com")

	resp, err := http.Get(a.ts.URL + "/api/openrouter/key")
	if err != nil {
		t.Fatal(err)
	}
	var v openRouterKeyView
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil || resp.StatusCode != http.StatusOK || !v.HasKey || !v.Hub {
		t.Fatalf("GET on member a = %d %+v, %v", resp.StatusCode, v, err)
	}
	resp.Body.Close()
	waitCluster(t, "member b to hear of the watch", func() bool {
		b.srv.openRouter.mu.Lock()
		defer b.srv.openRouter.mu.Unlock()
		_, ok := b.srv.openRouter.watchers[""]
		return ok
	})

	b.srv.pushOpenRouterKeys(context.Background())
	msg := nextMessage(t, socket, "openrouter_key")
	if err := json.Unmarshal(msg.Data, &v); err != nil || !v.HasKey || v.Usage == nil || *v.Usage != 6 {
		t.Fatalf("member b sent %s, %v", msg.Data, err)
	}
	if strings.Contains(string(msg.Data), key) {
		t.Fatalf("the push carries the key: %s", msg.Data)
	}
	a.srv.pushOpenRouterKeys(context.Background())
	a.srv.openRouter.mu.Lock()
	_, kept := a.srv.openRouter.watchers[""]
	a.srv.openRouter.mu.Unlock()
	if kept {
		t.Fatal("member a, holding no socket, kept the watch")
	}
}
