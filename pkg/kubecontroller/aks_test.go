package kubecontroller

// aks_test.go runs the aks node provisioner and the Azure token sources
// against a fake Azure (Task 20525): Entra ID's token endpoint, the instance
// metadata service, and enough of Resource Manager's agent pool API — create,
// read, update with eTags, deleteMachines, delete, list with paging — to hold
// the provisioner to what the real one asks: the body of every write, the
// headers that keep it from clobbering anything, and the tags that keep it
// off agent pools that are not its own.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fakeSubscription = "00000000-1111-2222-3333-444444444444"
	fakeTenant       = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	fakeClientID     = "cccccccc-0000-0000-0000-000000000001"
	fakeARMToken     = "arm-token-0123456789"
)

// fakeAzure is Entra ID, the metadata service and Resource Manager.
type fakeAzure struct {
	t   *testing.T
	srv *httptest.Server

	mu    sync.Mutex
	pools map[string]map[string]any // name → agent pool as stored
	etag  int
	calls []fakeCall
	// bodies are the PUT/POST bodies, by "METHOD name".
	bodies map[string][]map[string]any
	// headers are the conditional headers of each PUT.
	headers map[string][]http.Header
	// tokenRequests counts token exchanges; assertions are the client
	// assertions presented.
	tokenRequests int
	assertions    []string
	imdsRequests  int
	// busyFor answers a write 409 while set; quotaFor refuses a write to
	// that agent pool 400 QuotaExceeded.
	busyFor  string
	quotaFor string
	// reads counts GETs of each agent pool; settleAfter moves a pool from
	// Creating to Succeeded after that many reads.
	reads       map[string]int
	settleAfter int
}

func newFakeAzure(t *testing.T) *fakeAzure {
	t.Helper()
	a := &fakeAzure{t: t, pools: map[string]map[string]any{}, bodies: map[string][]map[string]any{},
		headers: map[string][]http.Header{}, reads: map[string]int{}, settleAfter: 1}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(a.route))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeAzure) agentPoolsPath() string {
	return "/subscriptions/" + fakeSubscription + "/resourceGroups/rg-aks/providers/Microsoft.ContainerService/" +
		"managedClusters/prod/agentPools"
}

func writeARM(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func armErr(w http.ResponseWriter, code int, c, msg string) {
	writeARM(w, code, map[string]any{"error": map[string]any{"code": c, "message": msg}})
}

func (a *fakeAzure) route(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.calls = append(a.calls, fakeCall{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery})
	a.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
		a.handleEntra(w, r)
		return
	case r.URL.Path == "/metadata/identity/oauth2/token":
		a.handleIMDS(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+fakeARMToken {
		armErr(w, 401, "InvalidAuthenticationToken", "the access token is invalid")
		return
	}
	if r.URL.Query().Get("api-version") != DefaultAKSAPIVersion {
		armErr(w, 400, "InvalidApiVersionParameter", "api-version "+r.URL.Query().Get("api-version"))
		return
	}
	base := a.agentPoolsPath()
	if !strings.HasPrefix(r.URL.Path, base) {
		armErr(w, 404, "ResourceNotFound", r.URL.Path)
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	name, action, _ := strings.Cut(rest, "/")
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case name == "" && r.Method == http.MethodGet:
		a.handleList(w, r)
	case action == "deleteMachines" && r.Method == http.MethodPost:
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		a.bodies["POST "+name] = append(a.bodies["POST "+name], body)
		p, ok := a.pools[name]
		if !ok {
			armErr(w, 404, "NotFound", name)
			return
		}
		props := p["properties"].(map[string]any)
		machines, _ := body["machineNames"].([]any)
		props["count"] = props["count"].(float64) - float64(len(machines))
		props["provisioningState"] = "Updating"
		writeARM(w, 202, nil)
	case action == "" && r.Method == http.MethodGet:
		p, ok := a.pools[name]
		if !ok {
			armErr(w, 404, "NotFound", "agent pool "+name+" not found")
			return
		}
		a.reads[name]++
		props := p["properties"].(map[string]any)
		if st, _ := props["provisioningState"].(string); st != "Succeeded" && a.reads[name] >= a.settleAfter {
			props["provisioningState"] = "Succeeded"
		}
		writeARM(w, 200, p)
	case action == "" && r.Method == http.MethodPut:
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			armErr(w, 400, "InvalidRequestContent", err.Error())
			return
		}
		a.bodies["PUT "+name] = append(a.bodies["PUT "+name], body)
		a.headers["PUT "+name] = append(a.headers["PUT "+name], r.Header.Clone())
		if a.busyFor == name {
			armErr(w, 409, "OperationNotAllowed", "another operation is in progress")
			return
		}
		if a.quotaFor == name {
			armErr(w, 400, "QuotaExceeded", "Operation could not be completed as it results in exceeding approved "+
				"standardDSv5Family Cores quota")
			return
		}
		cur, exists := a.pools[name]
		if r.Header.Get("If-None-Match") == "*" && exists {
			armErr(w, 412, "PreconditionFailed", "the agent pool exists")
			return
		}
		if m := r.Header.Get("If-Match"); m != "" && (!exists || cur["properties"].(map[string]any)["eTag"] != m) {
			armErr(w, 412, "PreconditionFailed", "the eTag does not match")
			return
		}
		props, _ := body["properties"].(map[string]any)
		for _, ro := range readOnlyProps {
			if _, has := props[ro]; has {
				armErr(w, 400, "PropertyChangeNotAllowed", ro+" is read-only")
				return
			}
		}
		a.etag++
		props["eTag"] = fmt.Sprintf("etag-%d", a.etag)
		props["provisioningState"] = "Creating"
		if exists {
			props["provisioningState"] = "Updating"
		}
		a.reads[name] = 0
		stored := map[string]any{"id": a.agentPoolsPath() + "/" + name, "name": name, "properties": props}
		a.pools[name] = stored
		code := 201
		if exists {
			code = 200
		}
		writeARM(w, code, stored)
	case action == "" && r.Method == http.MethodDelete:
		if _, ok := a.pools[name]; !ok {
			writeARM(w, 204, nil)
			return
		}
		delete(a.pools, name)
		writeARM(w, 202, nil)
	default:
		armErr(w, 405, "MethodNotAllowed", r.Method)
	}
}

// handleList pages the agent pools two at a time.
func (a *fakeAzure) handleList(w http.ResponseWriter, r *http.Request) {
	names := make([]string, 0, len(a.pools))
	for n := range a.pools {
		names = append(names, n)
	}
	sortStrings(names)
	skip := 0
	fmt.Sscan(r.URL.Query().Get("skip"), &skip)
	page := map[string]any{"value": []any{}}
	var items []any
	for i := skip; i < len(names) && i < skip+2; i++ {
		items = append(items, a.pools[names[i]])
	}
	if items != nil {
		page["value"] = items
	}
	if skip+2 < len(names) {
		page["nextLink"] = a.srv.URL + a.agentPoolsPath() + "?api-version=" + DefaultAKSAPIVersion + "&skip=" +
			fmt.Sprint(skip+2)
	}
	writeARM(w, 200, page)
}

func (a *fakeAzure) handleEntra(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	a.mu.Lock()
	a.tokenRequests++
	a.assertions = append(a.assertions, r.Form.Get("client_assertion"))
	a.mu.Unlock()
	switch {
	case !strings.HasPrefix(r.URL.Path, "/"+fakeTenant+"/"),
		r.Form.Get("grant_type") != "client_credentials",
		r.Form.Get("client_id") != fakeClientID,
		r.Form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
		r.Form.Get("scope") != a.srv.URL+"/.default":
		writeARM(w, 400, map[string]any{"error": "invalid_request", "error_description": "AADSTS90002: bad request " +
			r.Form.Encode()})
		return
	case r.Form.Get("client_assertion") == "expired":
		writeARM(w, 401, map[string]any{"error": "invalid_client",
			"error_description": "AADSTS700024: Client assertion is not within its valid time range."})
		return
	}
	writeARM(w, 200, map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": fakeARMToken})
}

func (a *fakeAzure) handleIMDS(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.imdsRequests++
	a.mu.Unlock()
	q := r.URL.Query()
	if r.Header.Get("Metadata") != "true" || q.Get("api-version") != "2018-02-01" || q.Get("resource") != a.srv.URL+"/" {
		writeARM(w, 400, map[string]any{"error": "invalid_request", "error_description": "bad IMDS request"})
		return
	}
	if id := q.Get("client_id"); id != "" && id != fakeClientID {
		writeARM(w, 400, map[string]any{"error": "invalid_request", "error_description": "Identity not found"})
		return
	}
	// The metadata service writes its numbers as strings.
	writeARM(w, 200, map[string]any{"access_token": fakeARMToken, "expires_in": "3599", "expires_on": "0",
		"resource": a.srv.URL + "/", "token_type": "Bearer"})
}

func sortStrings(xs []string) {
	for i := 1; i < len(xs); i++ {
		for j := i; j > 0 && xs[j] < xs[j-1]; j-- {
			xs[j], xs[j-1] = xs[j-1], xs[j]
		}
	}
}

// staticCredential is a fixed ARM token.
type staticCredential string

func (s staticCredential) Token(context.Context) (string, error) { return string(s), nil }
func (staticCredential) Kind() string                            { return "static" }

func newTestAKS(t *testing.T, a *fakeAzure) NodeProvisioner {
	t.Helper()
	saved := aksReadCache
	aksReadCache = 0
	t.Cleanup(func() { aksReadCache = saved })
	p, err := NewAKSProvisioner(AKSConfig{SubscriptionID: fakeSubscription, ResourceGroup: "rg-aks", Cluster: "prod",
		Endpoint: a.srv.URL, Credential: staticCredential(fakeARMToken), HTTPClient: a.srv.Client(), OSSKU: "AzureLinux"})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func acmeGroup(count int) NodeGroup {
	return NodeGroup{Name: nodeGroupName("pool-acme"), PoolID: "pool-acme", Customer: acmeCustomer,
		Hub: "hub-0123456789abcdef", Namespace: "runners", ExecutorPool: "acme", VMSize: "Standard_D4s_v5",
		Zones: []string{"1", "2"}, Count: count}
}

func TestTheAKSProvisionerCreatesTheAgentPoolTaggedLabelledAndTainted(t *testing.T) {
	a := newFakeAzure(t)
	p := newTestAKS(t, a)
	ctx := context.Background()
	g := acmeGroup(0)
	// No demand, no agent pool: nothing is created for nothing.
	if st, err := p.Ensure(ctx, g); err != nil || st.Exists || len(a.bodies) != 0 {
		t.Fatalf("an agent pool for no nodes: %+v %v %v", st, err, a.bodies)
	}
	g.Count = 2
	st, err := p.Ensure(ctx, g)
	if err != nil || !st.Exists || !st.Busy || st.ProvisioningState != "Creating" {
		t.Fatalf("create = %+v, %v", st, err)
	}
	body := a.bodies["PUT "+g.Name][0]["properties"].(map[string]any)
	want := map[string]any{"count": 2.0, "vmSize": "Standard_D4s_v5", "mode": "User", "osType": "Linux",
		"type": "VirtualMachineScaleSets", "enableAutoScaling": false, "osSKU": "AzureLinux"}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("properties.%s = %v, want %v", k, body[k], v)
		}
	}
	if fmt.Sprint(body["availabilityZones"]) != "[1 2]" {
		t.Errorf("zones %v", body["availabilityZones"])
	}
	labels := body["nodeLabels"].(map[string]any)
	if labels[NodeLabelCustomer] != acmeCustomer || labels[NodeLabelPool] != "pool-acme" {
		t.Errorf("node labels %v", labels)
	}
	if fmt.Sprint(body["nodeTaints"]) != "[cloop.io/customer="+acmeCustomer+":NoSchedule cloop.io/pool=pool-acme:NoSchedule]" {
		t.Errorf("node taints %v", body["nodeTaints"])
	}
	tags := body["tags"].(map[string]any)
	for k, v := range map[string]string{TagCustomer: acmeCustomer, TagPool: "pool-acme", TagHub: "hub-0123456789abcdef",
		TagNamespace: "runners", TagExecutorPool: "acme"} {
		if tags[k] != v {
			t.Errorf("tag %s = %v, want %s", k, tags[k], v)
		}
	}
	if h := a.headers["PUT "+g.Name][0]; h.Get("If-None-Match") != "*" {
		t.Errorf("a create without If-None-Match: %v", h)
	}
	// Settled after a read; asking again for the same changes nothing.
	if st, err := p.Ensure(ctx, g); err != nil || st.Busy || st.Count != 2 || len(a.bodies["PUT "+g.Name]) != 1 {
		t.Fatalf("a second ensure = %+v, %v, %d writes", st, err, len(a.bodies["PUT "+g.Name]))
	}
}

func TestTheAKSProvisionerGrowsByReadModifyWriteAndNeverShrinksByCount(t *testing.T) {
	a := newFakeAzure(t)
	p := newTestAKS(t, a)
	ctx := context.Background()
	g := acmeGroup(1)
	if _, err := p.Ensure(ctx, g); err != nil {
		t.Fatal(err)
	}
	// Someone set properties of their own, and a user label: kept.
	a.mu.Lock()
	props := a.pools[g.Name]["properties"].(map[string]any)
	props["osDiskSizeGB"] = 128.0
	props["kubeletConfig"] = map[string]any{"podPidsLimit": 1024.0}
	props["nodeLabels"].(map[string]any)["team"] = "platform"
	props["provisioningState"] = "Succeeded"
	props["nodeImageVersion"] = "AKSUbuntu-2204gen2-202611.01.0"
	etag := props["eTag"]
	a.mu.Unlock()

	g.Count = 3
	if st, err := p.Ensure(ctx, g); err != nil || st.Count != 3 {
		t.Fatalf("grow = %+v, %v", st, err)
	}
	puts := a.bodies["PUT "+g.Name]
	body := puts[len(puts)-1]["properties"].(map[string]any)
	if body["count"] != 3.0 || body["osDiskSizeGB"] != 128.0 || body["kubeletConfig"] == nil ||
		body["nodeLabels"].(map[string]any)["team"] != "platform" {
		t.Fatalf("the update dropped what it read: %v", body)
	}
	hs := a.headers["PUT "+g.Name]
	if hs[len(hs)-1].Get("If-Match") != etag {
		t.Fatalf("the update was not guarded by the eTag %v: %v", etag, hs[len(hs)-1])
	}
	// Fewer wanted: the count is left as it is; nodes go only by name.
	a.mu.Lock()
	a.pools[g.Name]["properties"].(map[string]any)["provisioningState"] = "Succeeded"
	a.mu.Unlock()
	writes := len(a.bodies["PUT "+g.Name])
	g.Count = 1
	if st, err := p.Ensure(ctx, g); err != nil || st.Count != 3 || len(a.bodies["PUT "+g.Name]) != writes {
		t.Fatalf("a smaller ask = %+v, %v; it must not shrink the pool", st, err)
	}
	if err := p.Shrink(ctx, g, []string{"aks-cp-1-vmss000001", "aks-cp-1-vmss000002"}); err != nil {
		t.Fatal(err)
	}
	if b := a.bodies["POST "+g.Name]; len(b) != 1 || fmt.Sprint(b[0]["machineNames"]) != "[aks-cp-1-vmss000001 aks-cp-1-vmss000002]" {
		t.Fatalf("deleteMachines %v", b)
	}
	// While Azure works on it, nothing more is asked.
	writes = len(a.bodies["PUT "+g.Name])
	a.mu.Lock()
	a.settleAfter = 100
	a.mu.Unlock()
	g.Count = 5
	if st, err := p.Ensure(ctx, g); err != nil || !st.Busy || len(a.bodies["PUT "+g.Name]) != writes {
		t.Fatalf("ensure while busy = %+v, %v", st, err)
	}
}

// TestAnAgentPoolThatCannotGrowIsStillReadAsOurs: Azure refusing a scale-up
// (a quota) is an error, and the agent pool as it was read comes with it, so
// the controller still knows whose its nodes are.
func TestAnAgentPoolThatCannotGrowIsStillReadAsOurs(t *testing.T) {
	a := newFakeAzure(t)
	p := newTestAKS(t, a)
	ctx := context.Background()
	g := acmeGroup(1)
	if _, err := p.Ensure(ctx, g); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.pools[g.Name]["properties"].(map[string]any)["provisioningState"] = "Succeeded"
	a.quotaFor = g.Name
	a.mu.Unlock()
	g.Count = 3
	st, err := p.Ensure(ctx, g)
	var ae *ARMError
	if !errors.As(err, &ae) || ae.Code != "QuotaExceeded" {
		t.Fatalf("a refused scale-up: %v", err)
	}
	if !st.Exists || !ownedBy(st.Tags, g) || st.Count != 1 {
		t.Fatalf("the agent pool as read = %+v; want it ours, at one node", st)
	}
}

func TestTheAKSProvisionerTouchesOnlyItsOwnAgentPools(t *testing.T) {
	a := newFakeAzure(t)
	p := newTestAKS(t, a)
	ctx := context.Background()
	g := acmeGroup(1)
	// An agent pool of the same name somebody else made.
	a.pools[g.Name] = map[string]any{"name": g.Name, "properties": map[string]any{"count": 3.0,
		"vmSize": "Standard_D4s_v5", "provisioningState": "Succeeded",
		"tags": map[string]any{TagPool: "pool-acme", TagNamespace: "other-team", TagExecutorPool: "acme"}}}
	if _, err := p.Ensure(ctx, g); !errors.Is(err, errNotOurs) {
		t.Fatalf("ensure over another's agent pool: %v", err)
	}
	if err := p.Shrink(ctx, g, []string{"n"}); !errors.Is(err, errNotOurs) {
		t.Fatalf("shrink another's agent pool: %v", err)
	}
	if err := p.Delete(ctx, g); !errors.Is(err, errNotOurs) {
		t.Fatalf("delete another's agent pool: %v", err)
	}
	if len(a.bodies) != 0 || a.pools[g.Name] == nil {
		t.Fatalf("another's agent pool was written: %v", a.bodies)
	}
}

func TestWhatCannotChangeInPlaceIsAMismatchNotAWrite(t *testing.T) {
	a := newFakeAzure(t)
	p := newTestAKS(t, a)
	ctx := context.Background()
	g := acmeGroup(1)
	if _, err := p.Ensure(ctx, g); err != nil {
		t.Fatal(err)
	}
	writes := len(a.bodies["PUT "+g.Name])
	for name, change := range map[string]func(*NodeGroup){
		"another VM size":  func(g *NodeGroup) { g.VMSize = "Standard_D8s_v5" },
		"other zones":      func(g *NodeGroup) { g.Zones = []string{"3"} },
		"another customer": func(g *NodeGroup) { g.Customer = globexCustomer },
	} {
		next := g
		change(&next)
		st, err := p.Ensure(ctx, next)
		if err != nil || st.Mismatch == "" {
			t.Errorf("%s: %+v, %v; want a mismatch", name, st, err)
		}
	}
	if len(a.bodies["PUT "+g.Name]) != writes {
		t.Fatal("a mismatch was written over")
	}
	if err := p.Delete(ctx, g); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.pools[g.Name]; ok {
		t.Fatal("not deleted")
	}
	if err := p.Delete(ctx, g); err != nil {
		t.Fatalf("deleting what is gone: %v", err)
	}
}

func TestTheAKSProvisionerListsItsAgentPoolsAcrossPages(t *testing.T) {
	a := newFakeAzure(t)
	p := newTestAKS(t, a)
	for i, ns := range []string{"runners", "runners", "other", "runners"} {
		name := fmt.Sprintf("cp%010d", i)
		a.pools[name] = map[string]any{"name": name, "properties": map[string]any{"count": 1.0,
			"provisioningState": "Succeeded", "tags": map[string]any{TagPool: "pool-" + name, TagNamespace: ns,
				TagExecutorPool: "x"}}}
	}
	a.pools["nodepool1"] = map[string]any{"name": "nodepool1", "properties": map[string]any{"count": 3.0, "mode": "System"}}
	got, err := p.List(context.Background(), "runners")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range got {
		names = append(names, g.Name)
	}
	if fmt.Sprint(names) != "[cp0000000000 cp0000000001 cp0000000003]" {
		t.Fatalf("listed %v; want this namespace's three, across pages, and never the system pool", names)
	}
}

func TestARefusalFromAzureIsReportedWithoutTheToken(t *testing.T) {
	a := newFakeAzure(t)
	p, err := NewAKSProvisioner(AKSConfig{SubscriptionID: fakeSubscription, ResourceGroup: "rg-aks", Cluster: "prod",
		Endpoint: a.srv.URL, Credential: staticCredential("wrong-token-xyz"), HTTPClient: a.srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Ensure(context.Background(), acmeGroup(1))
	var ae *ARMError
	if !errors.As(err, &ae) || ae.Status != 401 || ae.Code != "InvalidAuthenticationToken" ||
		strings.Contains(err.Error(), "wrong-token-xyz") {
		t.Fatalf("refusal: %v", err)
	}
	// A busy agent pool answers 409 to a write: not an error, a wait.
	q := newTestAKS(t, a)
	g := acmeGroup(1)
	a.busyFor = g.Name
	if st, err := q.Ensure(context.Background(), g); err != nil || !st.Busy {
		t.Fatalf("409 = %+v, %v", st, err)
	}
	// A write to an agent pool that exists, answered 409: still the agent
	// pool as read, so whose it is stays known.
	a.mu.Lock()
	a.busyFor = ""
	a.mu.Unlock()
	if _, err := q.Ensure(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.pools[g.Name]["properties"].(map[string]any)["provisioningState"] = "Succeeded"
	a.busyFor = g.Name
	a.mu.Unlock()
	g.Count = 2
	if st, err := q.Ensure(context.Background(), g); err != nil || !st.Busy || !ownedBy(st.Tags, g) || st.Count != 1 {
		t.Fatalf("409 to a scale-up = %+v, %v", st, err)
	}
}

func TestTheAKSProvisionerRefusesWhatIsNotAnAKSCluster(t *testing.T) {
	for name, cfg := range map[string]AKSConfig{
		"no subscription":         {ResourceGroup: "rg", Cluster: "c", Credential: staticCredential("t")},
		"a path in the group":     {SubscriptionID: fakeSubscription, ResourceGroup: "rg/../x", Cluster: "c", Credential: staticCredential("t")},
		"a cluster with a slash":  {SubscriptionID: fakeSubscription, ResourceGroup: "rg", Cluster: "c/d", Credential: staticCredential("t")},
		"plain http":              {SubscriptionID: fakeSubscription, ResourceGroup: "rg", Cluster: "c", Endpoint: "http://arm", Credential: staticCredential("t")},
		"no credential":           {SubscriptionID: fakeSubscription, ResourceGroup: "rg", Cluster: "c"},
		"an api-version injected": {SubscriptionID: fakeSubscription, ResourceGroup: "rg", Cluster: "c", APIVersion: "2024-09-01&x=y", Credential: staticCredential("t")},
	} {
		if _, err := NewAKSProvisioner(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestWorkloadIdentityExchangesTheProjectedTokenAndRereadsItWhenRotated(t *testing.T) {
	a := newFakeAzure(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "azure-identity-token")
	if err := os.WriteFile(file, []byte("projected-token-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	env := map[string]string{"AZURE_FEDERATED_TOKEN_FILE": file, "AZURE_CLIENT_ID": fakeClientID,
		"AZURE_TENANT_ID": fakeTenant, "AZURE_AUTHORITY_HOST": a.srv.URL + "/"}
	cred, err := NewAzureCredential(AzureAuthConfig{ARMEndpoint: a.srv.URL, HTTPClient: a.srv.Client(),
		Getenv: func(k string) string { return env[k] }, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if cred.Kind() != AzureAuthWorkloadIdentity {
		t.Fatalf("auto chose %s with a federated token file", cred.Kind())
	}
	for i := 0; i < 3; i++ {
		tok, err := cred.Token(context.Background())
		if err != nil || tok != fakeARMToken {
			t.Fatalf("token = %q, %v", tok, err)
		}
	}
	if a.tokenRequests != 1 || a.assertions[0] != "projected-token-1" {
		t.Fatalf("%d exchanges with %v; want one, cached", a.tokenRequests, a.assertions)
	}
	// The kubelet rotated the file; the token lapses: the new one is used.
	if err := os.WriteFile(file, []byte("projected-token-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(56 * time.Minute)
	if _, err := cred.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.tokenRequests != 2 || a.assertions[1] != "projected-token-2" {
		t.Fatalf("after expiry: %d exchanges with %v", a.tokenRequests, a.assertions)
	}
	// A refusal says why, scrubbed.
	if err := os.WriteFile(file, []byte("expired"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	if _, err := cred.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "AADSTS700024") {
		t.Fatalf("an expired assertion: %v", err)
	}
	// And without what it needs, it will not start.
	for _, missing := range []string{"AZURE_CLIENT_ID", "AZURE_TENANT_ID"} {
		e := map[string]string{}
		for k, v := range env {
			if k != missing {
				e[k] = v
			}
		}
		if _, err := NewAzureCredential(AzureAuthConfig{Mode: AzureAuthWorkloadIdentity,
			Getenv: func(k string) string { return e[k] }}); err == nil {
			t.Errorf("workload identity without %s was accepted", missing)
		}
	}
	if _, err := NewAzureCredential(AzureAuthConfig{Mode: AzureAuthWorkloadIdentity, ClientID: "c",
		TenantID: "../../evil", TokenFile: file}); err == nil {
		t.Error("a tenant that is a path was accepted")
	}
}

func TestManagedIdentityAsksTheMetadataServiceDirectly(t *testing.T) {
	a := newFakeAzure(t)
	now := time.Now()
	cred, err := NewAzureCredential(AzureAuthConfig{Mode: AzureAuthManagedIdentity, ClientID: fakeClientID,
		ARMEndpoint: a.srv.URL, IMDSEndpoint: a.srv.URL + "/metadata/identity/oauth2/token",
		HTTPClient: a.srv.Client(), Now: func() time.Time { return now }, Getenv: func(string) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if tok, err := cred.Token(context.Background()); err != nil || tok != fakeARMToken {
			t.Fatalf("token = %q, %v", tok, err)
		}
	}
	if a.imdsRequests != 1 {
		t.Fatalf("%d metadata requests; want one, cached by expires_in", a.imdsRequests)
	}
	// auto without a federated token file is the managed identity — a named
	// one: the node's own answers every Pod on the node, runners included.
	auto, err := NewAzureCredential(AzureAuthConfig{ClientID: fakeClientID, Getenv: func(string) string { return "" }})
	if err != nil || auto.Kind() != AzureAuthManagedIdentity {
		t.Fatalf("auto = %v, %v", auto, err)
	}
	if _, err := NewAzureCredential(AzureAuthConfig{Getenv: func(string) string { return "" }}); err == nil ||
		!strings.Contains(err.Error(), "user-assigned") {
		t.Fatalf("a managed identity with no client ID: %v", err)
	}
	if _, err := NewAzureCredential(AzureAuthConfig{Mode: "client-secret"}); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	// The real client never goes through a proxy to the metadata service.
	c := httpClientOr(nil, false)
	if tr, ok := c.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatal("the metadata service is reached through a proxy")
	}
}

// TestTheAKSProvisionerUnderTheController runs a controller whose node
// provisioner is the aks one, against the fake Azure: a dedicated pool's
// demand creates its agent pool as the hub's customer's, and its revocation
// deletes it.
func TestTheAKSProvisionerUnderTheController(t *testing.T) {
	a := newFakeAzure(t)
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newTestAKS(t, a)
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2}))
	r.start(withProvisioner(prov))
	name := nodeGroupName(r.hub.poolID)
	r.eventually("the agent pool created", func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		p, ok := a.pools[name]
		if !ok {
			return false
		}
		tags := p["properties"].(map[string]any)["tags"].(map[string]any)
		return tags[TagCustomer] == acmeCustomer && tags[TagPool] == r.hub.poolID && tags[TagHub] == r.hub.hubID &&
			tags[TagExecutorPool] == "acme" && tags[TagNamespace] == testNS
	})
	r.eventually("the status names the agent pool", func() bool {
		st := r.status("acme")
		return st.Nodes != nil && st.Nodes.NodePool == name && st.Nodes.Provisioner == ProvisionerAKS
	})
	r.hub.set(func(h *fakeHub) { h.revokedPool = true })
	r.eventually("the agent pool deleted", func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		_, ok := a.pools[name]
		return !ok
	})
}
