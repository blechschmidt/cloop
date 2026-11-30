package serviceprovider_test

// azure_test.go: a fake of the Azure a service provider's cloop runs on, on
// one TLS listener at this host's address on the cluster's network.
//
//   - Microsoft Entra ID as the hub's identity provider: the tenant's OpenID
//     Connect discovery document and signing keys, which the hub checks when
//     it starts with single sign-on on. Nobody signs in during the test; the
//     suite drives the hub with its static token.
//   - Microsoft Entra ID's token endpoint. The hub signs in with a client
//     secret, as an application granted Cost Management Reader on the
//     subscription. The executor controller signs in with workload identity:
//     the ServiceAccount token Kubernetes projects into its Pod, which the
//     fake verifies as Entra verifies a federated credential — the cluster's
//     own signature (its published keys), its issuer, the ServiceAccount as
//     subject and api://AzureADTokenExchange as audience.
//   - Role assignments. The controller's identity may read, write and delete
//     the cluster's agent pools and delete their machines, and nothing else;
//     the hub's may query Cost Management on the subscription, and nothing
//     else. Anything else is answered 403 AuthorizationFailed and recorded.
//   - Resource Manager's AKS agent pools: create, read, update with eTags,
//     deleteMachines, delete and list. Their nodes are real: each instance is
//     a k3s agent that joins the suite's cluster named, labelled and tainted
//     as AKS names, labels and taints an agent pool's nodes, with its scale
//     set instance as provider ID. The fake keeps every node's life — when it
//     was asked for, came up and went — which is what it bills by.
//   - Cost Management's Query API, answering from the lines the test bills,
//     grouped by day, resource and one tag's value as Azure groups them, and
//     the Retail Prices API.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker/secretbrokertest"
)

// The fake cloud's names. The GUIDs are made up and fixed: a run's logs read
// the same every time.
const (
	azTenant       = "5c0f5a5e-0000-4000-8000-00000000c10a"
	azSubscription = "5c0f5a5e-1111-4111-8111-00000000c10a"
	azHubClient    = "5c0f5a5e-2222-4222-8222-00000000c10a"
	azCtlClient    = "5c0f5a5e-3333-4333-8333-00000000c10a"
	azGroup        = "rg-cloop-sp"
	azCluster      = "aks-cloop-sp"
	azRegion       = "westeurope"
	// azVMSize is a GPU size, priced by the hour like one: a node lives a few
	// minutes here, and a smaller size's few minutes come to less than a
	// cent, which no invoice carries.
	azVMSize     = "Standard_NC48ads_A100_v4"
	azAKSVersion = "2024-09-01"
	// azPricePerHour is the Linux pay-as-you-go price of an hour of azVMSize
	// in azRegion, as the fake's price list has it.
	azPricePerHour = 8.1
	// tokenExchangeAudience is the audience Entra takes a federated token for.
	tokenExchangeAudience = "api://AzureADTokenExchange"
)

// azNodeGroup is the resource group AKS keeps a cluster's machines in.
var azNodeGroup = strings.ToLower("MC_" + azGroup + "_" + azCluster + "_" + azRegion)

// azScope is the subscription the hub reads billed cost for.
const azScope = "/subscriptions/" + azSubscription

// azNode is one node of an agent pool: a scale set instance, as the fake
// cloud keeps it.
type azNode struct {
	Pool       string
	Name       string
	Instance   int
	ScaleSet   string // the scale set's resource ID
	ResourceID string // the instance's
	Tags       map[string]string
	Asked      time.Time // the write that asked for it
	Ready      time.Time
	Removed    time.Time
	Failed     string
}

// agentPool is an agent pool as the fake keeps it.
type agentPool struct {
	name     string
	props    map[string]any
	scaleSet string // the scale set's name
	next     int
	live     map[string]*azNode
	pending  int
	deleting bool
}

// billedLine is a resource's cost on a day, as Cost Management reports it.
type billedLine struct {
	ResourceID string
	Day        time.Time
	Tags       map[string]string
	Cost, USD  float64
	Currency   string
}

// armCall is one request Resource Manager or Cost Management answered.
type armCall struct {
	At     time.Time
	Who    string // hub, controller, or ""
	Method string
	Path   string
	Status int
	Body   map[string]any
	Header http.Header
}

// federated is one federated identity credential: whose tokens Entra takes
// for which application.
type federated struct {
	Issuer, Subject string
}

// fakeAzure is the fake cloud.
type fakeAzure struct {
	t       *testing.T
	ctx     context.Context
	cluster *k3s
	srv     *httptest.Server
	base    string

	hubSecret string
	// idpKey signs nothing in the test; its public half is what the tenant
	// publishes for single sign-on.
	idpKey *rsa.PrivateKey

	mu        sync.Mutex
	fed       map[string]federated // client ID → the credential it trusts
	jwks      map[string]*rsa.PublicKey
	tokens    map[string]string // access token → hub | controller
	issued    int
	exchanges []federatedExchange
	pools     map[string]*agentPool
	etag      int
	nodes     []*azNode
	calls     []armCall
	denied    []string
	billed    []billedLine
	queries   int
	// changed is closed and replaced whenever a node comes or goes.
	changed chan struct{}
}

// federatedExchange is a federated token the controller presented.
type federatedExchange struct {
	Issuer, Subject string
	Audience        []string
	Verified        bool
	Err             string
}

func newFakeAzure(ctx context.Context, t *testing.T, cluster *k3s, leaf secretbrokertest.Leaf) *fakeAzure {
	t.Helper()
	f := &fakeAzure{t: t, ctx: ctx, cluster: cluster, hubSecret: "hub~" + randomAlnum(t, 34), fed: map[string]federated{},
		tokens: map[string]string{}, pools: map[string]*agentPool{}, changed: make(chan struct{})}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.idpKey = key
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.route))
	_ = f.srv.Listener.Close()
	f.srv.Listener = listenOn(t, cluster.gateway)
	f.srv.TLS = tlsServing(leaf)
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	f.base = f.srv.URL
	return f
}

// trust records a federated identity credential on the controller's
// application: Entra then takes that ServiceAccount's tokens, signed by the
// cluster, for it.
func (f *fakeAzure) trust(clientID, issuer, subject string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fed[clientID] = federated{Issuer: issuer, Subject: subject}
}

// clusterKeys records the cluster's ServiceAccount signing keys, from its
// JWKS.
func (f *fakeAzure) clusterKeys(jwks []byte) error {
	var set struct {
		Keys []struct {
			Kty, Kid, N, E string
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwks, &set); err != nil {
		return err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			return fmt.Errorf("key %s is not base64url", k.Kid)
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if len(keys) == 0 {
		return errors.New("the cluster publishes no RSA key")
	}
	f.mu.Lock()
	f.jwks = keys
	f.mu.Unlock()
	return nil
}

func (f *fakeAzure) route(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/"+azTenant+"/v2.0/.well-known/openid-configuration":
		f.discovery(w)
	case r.URL.Path == "/"+azTenant+"/discovery/v2.0/keys":
		f.keys(w)
	case r.URL.Path == "/"+azTenant+"/oauth2/v2.0/token":
		f.token(w, r)
	case r.URL.Path == "/api/retail/prices":
		f.retail(w, r)
	case strings.HasSuffix(r.URL.Path, "/providers/Microsoft.CostManagement/query"):
		f.query(w, r)
	case strings.Contains(r.URL.Path, "/providers/Microsoft.ContainerService/managedClusters/"):
		f.agentPools(w, r)
	default:
		armError(w, http.StatusNotFound, "ResourceNotFound", "no such resource: "+r.URL.Path)
	}
}

// issuer is the tenant's OpenID Connect issuer, as Entra names it.
func (f *fakeAzure) issuer() string { return f.base + "/" + azTenant + "/v2.0" }

// discovery is the tenant's OpenID Connect discovery document.
func (f *fakeAzure) discovery(w http.ResponseWriter) {
	tenant := f.base + "/" + azTenant
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": f.issuer(), "authorization_endpoint": tenant + "/oauth2/v2.0/authorize",
		"token_endpoint": tenant + "/oauth2/v2.0/token", "jwks_uri": tenant + "/discovery/v2.0/keys",
		"end_session_endpoint":     tenant + "/oauth2/v2.0/logout",
		"response_types_supported": []string{"code", "id_token", "code id_token"},
		"subject_types_supported":  []string{"pairwise"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported": []string{"openid", "profile", "email", "offline_access"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "private_key_jwt",
			"client_secret_basic"},
		"claims_supported": []string{"sub", "iss", "aud", "exp", "iat", "nonce", "name", "email", "groups", "roles"},
	})
}

// keys is the tenant's signing keys.
func (f *fakeAzure) keys(w http.ResponseWriter) {
	pub := f.idpKey.PublicKey
	writeJSON(w, http.StatusOK, map[string]any{"keys": []any{map[string]any{"kty": "RSA", "use": "sig",
		"kid": "sp-e2e-1", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())}}})
}

// token is Entra ID's token endpoint: the client-credentials grant, with a
// client secret or a federated client assertion.
func (f *fakeAzure) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		entraError(w, http.StatusBadRequest, "invalid_request", "AADSTS900144: the request body must be a form")
		return
	}
	form := r.PostForm
	if form.Get("grant_type") != "client_credentials" || form.Get("scope") != f.base+"/.default" {
		entraError(w, http.StatusBadRequest, "invalid_request", "AADSTS70011: the grant or the scope is not one this "+
			"tenant issues tokens for")
		return
	}
	who := ""
	switch id := form.Get("client_id"); id {
	case azHubClient:
		if form.Get("client_assertion") != "" || form.Get("client_secret") != f.hubSecret {
			entraError(w, http.StatusUnauthorized, "invalid_client", "AADSTS7000215: Invalid client secret provided.")
			return
		}
		who = "hub"
	case azCtlClient:
		if form.Get("client_secret") != "" ||
			form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			entraError(w, http.StatusUnauthorized, "invalid_client", "AADSTS700016: the controller's application "+
				"has no secret: it signs in with a federated token alone")
			return
		}
		ex := f.verifyFederated(id, form.Get("client_assertion"))
		f.mu.Lock()
		f.exchanges = append(f.exchanges, ex)
		f.mu.Unlock()
		if !ex.Verified {
			entraError(w, http.StatusUnauthorized, "invalid_client", "AADSTS700213: No matching federated identity "+
				"record found for presented assertion: "+ex.Err)
			return
		}
		who = "controller"
	default:
		entraError(w, http.StatusBadRequest, "unauthorized_client", "AADSTS700016: Application with identifier '"+id+
			"' was not found in the directory")
		return
	}
	f.mu.Lock()
	f.issued++
	tok := fmt.Sprintf("arm-%s-%d-%s", who, f.issued, randomHex(f.t, 24))
	f.tokens[tok] = who
	f.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": tok})
}

// verifyFederated checks a client assertion as Entra checks a federated
// credential: signed by the issuer's published key, issued by it, for the
// configured subject and the token-exchange audience, and unexpired.
func (f *fakeAzure) verifyFederated(clientID, assertion string) (ex federatedExchange) {
	fail := func(format string, args ...any) federatedExchange {
		ex.Err = fmt.Sprintf(format, args...)
		return ex
	}
	f.mu.Lock()
	cred, ok := f.fed[clientID]
	keys := f.jwks
	f.mu.Unlock()
	if !ok {
		return fail("no federated credential is configured for %s", clientID)
	}
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return fail("the assertion is not a JWT")
	}
	var hdr struct{ Alg, Kid string }
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud any    `json:"aud"`
		Exp int64  `json:"exp"`
		Nbf int64  `json:"nbf"`
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(hb, &hdr) != nil || json.Unmarshal(pb, &claims) != nil {
		return fail("the assertion does not decode")
	}
	ex.Issuer, ex.Subject = claims.Iss, claims.Sub
	switch a := claims.Aud.(type) {
	case string:
		ex.Audience = []string{a}
	case []any:
		for _, v := range a {
			if s, ok := v.(string); ok {
				ex.Audience = append(ex.Audience, s)
			}
		}
	}
	key := keys[hdr.Kid]
	if hdr.Alg != "RS256" || key == nil {
		return fail("signed with %s key %q, which the issuer does not publish", hdr.Alg, hdr.Kid)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return fail("the signature does not verify against the issuer's key: %v", err)
	}
	now := time.Now().Unix()
	audOK := false
	for _, a := range ex.Audience {
		audOK = audOK || a == tokenExchangeAudience
	}
	switch {
	case claims.Iss != cred.Issuer:
		return fail("issued by %q, not %q", claims.Iss, cred.Issuer)
	case claims.Sub != cred.Subject:
		return fail("for %q, not %q", claims.Sub, cred.Subject)
	case !audOK:
		return fail("for %v, not %s", ex.Audience, tokenExchangeAudience)
	case claims.Exp <= now || claims.Nbf > now+60:
		return fail("outside its validity")
	}
	ex.Verified = true
	return ex
}

// principal is whom the request's bearer token was issued to.
func (f *fakeAzure) principal(r *http.Request) string {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokens[tok]
}

// authorize answers for the role assignments: whom may do what where.
func (f *fakeAzure) authorize(w http.ResponseWriter, r *http.Request, who, need, action, scope string) bool {
	switch {
	case who == "":
		armError(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "The access token is invalid.")
		return false
	case who != need:
		f.mu.Lock()
		f.denied = append(f.denied, who+" "+r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		armError(w, http.StatusForbidden, "AuthorizationFailed", fmt.Sprintf("The client '%s' does not have "+
			"authorization to perform action '%s' over scope '%s' or the scope is invalid.", who, action, scope))
		return false
	}
	return true
}

// agentPoolsBase is the managed cluster's agent pools.
func agentPoolsBase() string {
	return "/subscriptions/" + azSubscription + "/resourceGroups/" + azGroup +
		"/providers/Microsoft.ContainerService/managedClusters/" + azCluster + "/agentPools"
}

// agentPools is Resource Manager's agent pool API.
func (f *fakeAzure) agentPools(w http.ResponseWriter, r *http.Request) {
	who := f.principal(r)
	rec := armCall{At: time.Now(), Who: who, Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone()}
	if r.Body != nil && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = json.Unmarshal(raw, &rec.Body)
	}
	sw := &statusWriter{ResponseWriter: w}
	defer func() {
		rec.Status = sw.status
		f.mu.Lock()
		f.calls = append(f.calls, rec)
		f.mu.Unlock()
	}()
	w = sw
	clusterScope := strings.TrimSuffix(agentPoolsBase(), "/agentPools")
	if !f.authorize(w, r, who, "controller", "Microsoft.ContainerService/managedClusters/agentPools/"+
		map[string]string{"GET": "read", "PUT": "write", "DELETE": "delete", "POST": "deleteMachines/action"}[r.Method],
		clusterScope) {
		return
	}
	if r.URL.Query().Get("api-version") != azAKSVersion {
		armError(w, http.StatusBadRequest, "InvalidApiVersionParameter", "api-version '"+
			r.URL.Query().Get("api-version")+"' is not supported here")
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, agentPoolsBase())
	if !ok {
		armError(w, http.StatusNotFound, "ResourceNotFound", "no managed cluster at "+r.URL.Path)
		return
	}
	name, action, _ := strings.Cut(strings.Trim(rest, "/"), "/")
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case name == "" && r.Method == http.MethodGet:
		f.listPools(w, r)
	case action == "" && r.Method == http.MethodGet:
		ap, ok := f.pools[name]
		if !ok {
			armError(w, http.StatusNotFound, "NotFound", "agent pool "+name+" was not found")
			return
		}
		writeJSON(w, http.StatusOK, f.view(ap))
	case action == "" && r.Method == http.MethodPut:
		f.putPool(w, r, name, rec.Body)
	case action == "deleteMachines" && r.Method == http.MethodPost:
		f.deleteMachines(w, name, rec.Body)
	case action == "" && r.Method == http.MethodDelete:
		ap, ok := f.pools[name]
		if !ok {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !ap.deleting {
			ap.deleting = true
			ap.props["provisioningState"] = "Deleting"
			ap.pending += len(ap.live)
			for _, n := range ap.live {
				go f.bringDown(ap, n)
			}
			if len(ap.live) == 0 {
				delete(f.pools, name)
			}
		}
		w.WriteHeader(http.StatusAccepted)
	default:
		armError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", r.Method+" "+r.URL.Path)
	}
}

// readOnly are agent pool properties ARM reports and refuses in a write.
var readOnly = []string{"provisioningState", "nodeImageVersion", "currentOrchestratorVersion", "eTag", "status"}

// putPool creates or updates an agent pool. The caller holds mu.
func (f *fakeAzure) putPool(w http.ResponseWriter, r *http.Request, name string, body map[string]any) {
	props, _ := body["properties"].(map[string]any)
	if props == nil {
		armError(w, http.StatusBadRequest, "InvalidRequestContent", "the request has no properties")
		return
	}
	for _, ro := range readOnly {
		if _, has := props[ro]; has {
			armError(w, http.StatusBadRequest, "PropertyChangeNotAllowed", ro+" is read-only")
			return
		}
	}
	cur, exists := f.pools[name]
	switch {
	case r.Header.Get("If-None-Match") == "*" && exists:
		armError(w, http.StatusPreconditionFailed, "PreconditionFailed", "the agent pool exists")
		return
	case r.Header.Get("If-Match") != "" && (!exists || cur.props["eTag"] != r.Header.Get("If-Match")):
		armError(w, http.StatusPreconditionFailed, "PreconditionFailed", "the eTag does not match")
		return
	case exists && (cur.deleting || cur.pending > 0 || cur.props["provisioningState"] != "Succeeded"):
		armError(w, http.StatusConflict, "OperationNotAllowed", "Operation is not allowed because there's an "+
			"in progress operation on the agent pool")
		return
	}
	count := jsonInt(props["count"])
	if count < 0 || count > 10 {
		armError(w, http.StatusBadRequest, "InvalidParameter", "count must be 0 to 10 here")
		return
	}
	if exists && count < len(cur.live) {
		// AKS picks the instances it deletes when a count drops; the
		// controller never asks that, and the test would see it.
		armError(w, http.StatusBadRequest, "InvalidParameter", "the fake does not scale down by count")
		return
	}
	if !exists {
		if props["mode"] != "User" || props["osType"] != "Linux" || props["type"] != "VirtualMachineScaleSets" {
			armError(w, http.StatusBadRequest, "InvalidParameter", "a User Linux scale set agent pool is all this "+
				"fake creates: "+jsonOf(props))
			return
		}
		cur = &agentPool{name: name, scaleSet: fmt.Sprintf("aks-%s-%s-vmss", name, digitsOf(name)), live: map[string]*azNode{}}
		f.pools[name] = cur
	}
	next := map[string]any{}
	for k, v := range props {
		next[k] = v
	}
	f.etag++
	next["eTag"] = fmt.Sprintf(`"%d"`, f.etag)
	next["nodeImageVersion"] = "AKSUbuntu-2204gen2containerd-202411.12.0"
	next["currentOrchestratorVersion"] = "1.30.4"
	state := "Updating"
	if !exists {
		state = "Creating"
	}
	have := len(cur.live)
	next["provisioningState"] = state
	cur.props = next
	for i := have; i < count; i++ {
		f.addNode(cur)
	}
	if cur.pending == 0 {
		cur.props["provisioningState"] = "Succeeded"
	}
	code := http.StatusOK
	if !exists {
		code = http.StatusCreated
	}
	writeJSON(w, code, f.view(cur))
}

// addNode asks for one more instance of ap. The caller holds mu.
func (f *fakeAzure) addNode(ap *agentPool) {
	i := ap.next
	ap.next++
	tags := map[string]string{}
	if m, ok := ap.props["tags"].(map[string]any); ok {
		for k, v := range m {
			tags[k], _ = v.(string)
		}
	}
	ss := "/subscriptions/" + azSubscription + "/resourceGroups/" + azNodeGroup +
		"/providers/Microsoft.Compute/virtualMachineScaleSets/" + ap.scaleSet
	n := &azNode{Pool: ap.name, Name: fmt.Sprintf("%s%06d", ap.scaleSet, i), Instance: i, ScaleSet: ss,
		ResourceID: ss + "/virtualMachines/" + strconv.Itoa(i), Tags: tags, Asked: time.Now()}
	ap.live[n.Name] = n
	ap.pending++
	f.nodes = append(f.nodes, n)
	labels := map[string]string{
		"kubernetes.azure.com/agentpool": ap.name, "agentpool": ap.name, "kubernetes.azure.com/mode": "user",
		"kubernetes.azure.com/cluster": azNodeGroup, "node.kubernetes.io/instance-type": jsonString(ap.props["vmSize"]),
		"topology.kubernetes.io/region": azRegion, "topology.kubernetes.io/zone": "0",
	}
	if m, ok := ap.props["nodeLabels"].(map[string]any); ok {
		for k, v := range m {
			labels[k], _ = v.(string)
		}
	}
	var taints []string
	if l, ok := ap.props["nodeTaints"].([]any); ok {
		for _, v := range l {
			if s, ok := v.(string); ok {
				taints = append(taints, s)
			}
		}
	}
	spec := agentSpec{Name: n.Name, ProviderID: "azure://" + n.ResourceID, Labels: labels, Taints: taints}
	go f.bringUp(ap, n, spec)
}

// bringUp starts a node and waits for it to be Ready.
func (f *fakeAzure) bringUp(ap *agentPool, n *azNode, spec agentSpec) {
	err := f.cluster.startAgent(f.ctx, spec)
	if err == nil {
		deadline := time.Now().Add(4 * time.Minute)
		for !f.cluster.nodeReady(f.ctx, n.Name) {
			if time.Now().After(deadline) || f.ctx.Err() != nil {
				err = fmt.Errorf("node %s did not become Ready: %s", n.Name, tail(f.cluster.logsOf(n.Name), 15))
				break
			}
			time.Sleep(time.Second)
		}
	}
	f.mu.Lock()
	if err != nil {
		n.Failed = err.Error()
		ap.props["provisioningState"] = "Failed"
		f.t.Errorf("the fake cloud could not bring up %s: %v", n.Name, err)
	} else {
		n.Ready = time.Now()
	}
	ap.pending--
	if ap.pending == 0 && err == nil && !ap.deleting {
		ap.props["provisioningState"] = "Succeeded"
	}
	f.signal()
	f.mu.Unlock()
}

// bringDown stops a node, and with the last of a deleted agent pool's, the
// agent pool.
func (f *fakeAzure) bringDown(ap *agentPool, n *azNode) {
	err := f.cluster.stopAgent(f.ctx, n.Name)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err != nil {
		f.t.Errorf("the fake cloud could not remove %s: %v", n.Name, err)
	}
	n.Removed = time.Now()
	delete(ap.live, n.Name)
	ap.pending--
	if ap.pending <= 0 {
		ap.pending = 0
		if ap.deleting && len(ap.live) == 0 {
			delete(f.pools, ap.name)
		} else if !ap.deleting {
			ap.props["provisioningState"] = "Succeeded"
		}
	}
	f.signal()
}

// deleteMachines deletes the named instances. The caller holds mu.
func (f *fakeAzure) deleteMachines(w http.ResponseWriter, name string, body map[string]any) {
	ap, ok := f.pools[name]
	if !ok {
		armError(w, http.StatusNotFound, "NotFound", "agent pool "+name+" was not found")
		return
	}
	if ap.pending > 0 || ap.props["provisioningState"] != "Succeeded" {
		armError(w, http.StatusConflict, "OperationNotAllowed", "an operation is in progress on the agent pool")
		return
	}
	machines, _ := body["machineNames"].([]any)
	var gone []*azNode
	for _, m := range machines {
		s, _ := m.(string)
		n, ok := ap.live[s]
		if !ok {
			armError(w, http.StatusBadRequest, "InvalidParameter", "machine "+s+" is not in agent pool "+name)
			return
		}
		gone = append(gone, n)
	}
	if len(gone) == 0 {
		armError(w, http.StatusBadRequest, "InvalidParameter", "no machines named")
		return
	}
	ap.props["count"] = jsonInt(ap.props["count"]) - len(gone)
	ap.props["provisioningState"] = "Updating"
	f.etag++
	ap.props["eTag"] = fmt.Sprintf(`"%d"`, f.etag)
	ap.pending += len(gone)
	for _, n := range gone {
		go f.bringDown(ap, n)
	}
	w.WriteHeader(http.StatusAccepted)
}

// listPools pages the agent pools two at a time. The caller holds mu.
func (f *fakeAzure) listPools(w http.ResponseWriter, r *http.Request) {
	names := make([]string, 0, len(f.pools))
	for n := range f.pools {
		names = append(names, n)
	}
	sort.Strings(names)
	skip, _ := strconv.Atoi(r.URL.Query().Get("skip"))
	items := []any{}
	for i := skip; i < len(names) && i < skip+2; i++ {
		items = append(items, f.view(f.pools[names[i]]))
	}
	page := map[string]any{"value": items}
	if skip+2 < len(names) {
		page["nextLink"] = f.base + agentPoolsBase() + "?api-version=" + azAKSVersion + "&skip=" + strconv.Itoa(skip+2)
	}
	writeJSON(w, http.StatusOK, page)
}

// view is an agent pool as ARM answers for it. The caller holds mu.
func (f *fakeAzure) view(ap *agentPool) map[string]any {
	props := map[string]any{}
	for k, v := range ap.props {
		props[k] = v
	}
	return map[string]any{"id": agentPoolsBase() + "/" + ap.name, "name": ap.name,
		"type": "Microsoft.ContainerService/managedClusters/agentPools", "properties": props}
}

// signal wakes whoever waits for a node to come or go. The caller holds mu.
func (f *fakeAzure) signal() {
	close(f.changed)
	f.changed = make(chan struct{})
}

// waitNodes waits until cond, given every node the fake ever made, holds.
func (f *fakeAzure) waitNodes(t *testing.T, what string, timeout time.Duration, cond func([]azNode) (bool, string)) []azNode {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		f.mu.Lock()
		snap := f.nodesLocked()
		ch := f.changed
		f.mu.Unlock()
		ok, note := cond(snap)
		if ok {
			return snap
		}
		if note != "" {
			last = note
		}
		left := time.Until(deadline)
		if left <= 0 {
			t.Fatalf("timed out after %s waiting for %s; last: %s", timeout, what, last)
		}
		select {
		case <-ch:
		case <-time.After(min(left, 2*time.Second)):
		}
	}
}

// allNodes is every node the fake ever made, as it stands now.
func (f *fakeAzure) allNodes() []azNode {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nodesLocked()
}

func (f *fakeAzure) nodesLocked() []azNode {
	out := make([]azNode, 0, len(f.nodes))
	for _, n := range f.nodes {
		c := *n
		out = append(out, c)
	}
	return out
}

// writes is every agent pool write since since, of pool name ("" for all).
func (f *fakeAzure) writes(name string, since time.Time) []armCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []armCall
	for _, c := range f.calls {
		if c.Method == http.MethodGet || c.At.Before(since) {
			continue
		}
		if name == "" || strings.Contains(c.Path, "/agentPools/"+name) {
			out = append(out, c)
		}
	}
	return out
}

// bill adds lines to what Cost Management reports.
func (f *fakeAzure) bill(lines ...billedLine) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.billed = append(f.billed, lines...)
}

// query is Cost Management's Query API: POST {scope}/providers/
// Microsoft.CostManagement/query, daily, grouped by resource and one tag.
func (f *fakeAzure) query(w http.ResponseWriter, r *http.Request) {
	who := f.principal(r)
	scope := strings.TrimSuffix(r.URL.Path, "/providers/Microsoft.CostManagement/query")
	if !f.authorize(w, r, who, "hub", "Microsoft.CostManagement/query/action", scope) {
		return
	}
	if r.Method != http.MethodPost {
		armError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", r.Method)
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body struct {
		Type       string            `json:"type"`
		Timeframe  string            `json:"timeframe"`
		TimePeriod map[string]string `json:"timePeriod"`
		Dataset    struct {
			Granularity string `json:"granularity"`
			Aggregation map[string]struct {
				Name     string `json:"name"`
				Function string `json:"function"`
			} `json:"aggregation"`
			Grouping []struct {
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"grouping"`
		} `json:"dataset"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		armError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	if len(body.Dataset.Grouping) > 2 || len(body.Dataset.Aggregation) > 2 {
		armError(w, http.StatusBadRequest, "BadRequest", "Query can have up to 2 group by clauses.")
		return
	}
	if body.Timeframe != "Custom" || body.Dataset.Granularity != "Daily" || len(body.Dataset.Grouping) != 2 ||
		body.Dataset.Grouping[0].Name != "ResourceId" || body.Dataset.Grouping[1].Type != "TagKey" {
		armError(w, http.StatusBadRequest, "BadRequest", "unexpected query shape: "+string(raw))
		return
	}
	withUSD := false
	for _, a := range body.Dataset.Aggregation {
		withUSD = withUSD || a.Name == "CostUSD"
	}
	tag := body.Dataset.Grouping[1].Name
	from, err1 := time.Parse(time.RFC3339, body.TimePeriod["from"])
	to, err2 := time.Parse(time.RFC3339, body.TimePeriod["to"])
	if err1 != nil || err2 != nil {
		armError(w, http.StatusBadRequest, "BadRequest", "bad time period")
		return
	}
	f.mu.Lock()
	f.queries++
	type key struct {
		day               time.Time
		id, val, currency string
	}
	sums := map[key][2]float64{}
	var keys []key
	lscope := strings.ToLower(scope)
	for _, b := range f.billed {
		if b.Day.Before(dayOf(from)) || b.Day.After(to) {
			continue
		}
		if id := strings.ToLower(b.ResourceID); id != lscope && !strings.HasPrefix(id, lscope+"/") {
			continue
		}
		k := key{b.Day, strings.ToLower(b.ResourceID), b.Tags[tag], b.Currency}
		if _, ok := sums[k]; !ok {
			keys = append(keys, k)
		}
		s := sums[k]
		s[0] += b.Cost
		s[1] += b.USD
		sums[k] = s
	}
	f.mu.Unlock()
	sort.Slice(keys, func(i, j int) bool {
		if !keys[i].day.Equal(keys[j].day) {
			return keys[i].day.Before(keys[j].day)
		}
		if keys[i].id != keys[j].id {
			return keys[i].id < keys[j].id
		}
		return keys[i].val < keys[j].val
	})
	columns := []map[string]string{{"name": "Cost", "type": "Number"}}
	if withUSD {
		columns = append(columns, map[string]string{"name": "CostUSD", "type": "Number"})
	}
	columns = append(columns, map[string]string{"name": "UsageDate", "type": "Number"},
		map[string]string{"name": "ResourceId", "type": "String"}, map[string]string{"name": "TagKey", "type": "String"},
		map[string]string{"name": "TagValue", "type": "String"}, map[string]string{"name": "Currency", "type": "String"})
	rows := [][]any{}
	for _, k := range keys {
		s := sums[k]
		row := []any{s[0]}
		if withUSD {
			row = append(row, s[1])
		}
		tagKey := ""
		if k.val != "" {
			tagKey = tag
		}
		date, _ := strconv.Atoi(k.day.Format("20060102"))
		row = append(row, date, k.id, tagKey, k.val, strings.ToUpper(k.currency))
		rows = append(rows, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": r.URL.Path, "name": "query-" + randomHex(f.t, 8),
		"type": "Microsoft.CostManagement/query", "properties": map[string]any{"nextLink": nil, "columns": columns,
			"rows": rows}})
}

var retailFilter = regexp.MustCompile(`(armRegionName|armSkuName) eq '([^']*)'`)

// retail is the Retail Prices API: public, unauthenticated.
func (f *fakeAzure) retail(w http.ResponseWriter, r *http.Request) {
	want := map[string]string{}
	for _, m := range retailFilter.FindAllStringSubmatch(r.URL.Query().Get("$filter"), -1) {
		want[m[1]] = m[2]
	}
	items := []any{}
	if strings.EqualFold(want["armRegionName"], azRegion) && strings.EqualFold(want["armSkuName"], azVMSize) {
		primary := true
		base := map[string]any{"currencyCode": "USD", "tierMinimumUnits": 0.0, "armRegionName": azRegion,
			"effectiveStartDate": "2024-01-01T00:00:00Z", "productName": "Virtual Machines NCads A100 v4 Series",
			"serviceName": "Virtual Machines", "unitOfMeasure": "1 Hour", "type": "Consumption",
			"isPrimaryMeterRegion": &primary, "armSkuName": azVMSize}
		with := func(price float64, meter, product, sku string) map[string]any {
			m := map[string]any{}
			for k, v := range base {
				m[k] = v
			}
			m["retailPrice"], m["unitPrice"], m["meterName"], m["skuName"] = price, price, meter, sku
			if product != "" {
				m["productName"] = product
			}
			return m
		}
		// The Linux hour, and beside it what a price list holds for the same
		// size that is not it: Windows, Spot and Low Priority.
		const meter = "NC48ads A100 v4"
		items = append(items, with(9.57, meter, "Virtual Machines NCads A100 v4 Series Windows", meter),
			with(azPricePerHour, meter, "", meter), with(1.62, meter+" Spot", "", meter+" Spot"),
			with(1.62, meter+" Low Priority", "", meter+" Low Priority"))
	}
	writeJSON(w, http.StatusOK, map[string]any{"BillingCurrency": "USD", "CustomerEntityId": "Default",
		"CustomerEntityType": "Retail", "Items": items, "NextPageLink": nil, "Count": len(items)})
}

// statusWriter remembers the status a handler answered with.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func armError(w http.ResponseWriter, code int, c, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]string{"code": c, "message": msg}})
}

func entraError(w http.ResponseWriter, code int, c, desc string) {
	writeJSON(w, code, map[string]any{"error": c, "error_description": desc})
}

func jsonInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	}
	return 0
}

func jsonString(v any) string {
	s, _ := v.(string)
	return s
}

// digitsOf is the eight digits AKS puts in a scale set's name, here derived
// from the agent pool's name so they read the same across a run.
func digitsOf(name string) string {
	sum := sha256.Sum256([]byte(name))
	n := new(big.Int).SetBytes(sum[:8])
	return fmt.Sprintf("%08d", new(big.Int).Mod(n, big.NewInt(100000000)).Int64())
}
