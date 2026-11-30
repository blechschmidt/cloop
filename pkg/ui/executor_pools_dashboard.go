package ui

// executor_pools_dashboard.go: adding a Kubernetes executor pool in one step,
// and watching it scale (Task 20486).
//
//	POST /api/executor-pools                    with "credential": true, the pool, its access list and a
//	                                            controller credential at once, and the commands that install
//	                                            its controller with them filled in (shown once)
//	POST /api/executor-pools/{id}/cordon        hold the pool: no run is handed to its runners, no runner minted
//	POST /api/executor-pools/{id}/uncordon      release it
//	GET  /charts/cloop-executor-controller.tgz  this build's executor controller chart, for `helm install`
//
// The pool list and a pool's detail carry what the hub knows of its
// controllers and what that adds up to: the newest controller's build and
// protocol, when one last made contact, its count of the runners' volumes, and
// the problems executorpool.Assess finds — the same function hub doctor calls,
// so the dashboard and the doctor cannot disagree about a stuck pool.

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/deploy/helm"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executorpool"
	"github.com/blechschmidt/cloop/pkg/kubecontroller"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// poolCreateRequest is POST /api/executor-pools's body: the pool's definition,
// and what makes the create a one-step install.
type poolCreateRequest struct {
	executorpool.Spec
	// Audience admits these principals to the pool's access list in the
	// same request, before anything can use the pool. Empty leaves it open to
	// everyone a project binding sends there.
	Audience []poolAudienceRequest `json:"audience,omitempty"`
	// Credential mints a controller credential with the pool and returns it,
	// once, with the commands that install the controller.
	Credential bool `json:"credential,omitempty"`
	// Kubernetes shapes those commands.
	Kubernetes *poolInstallRequest `json:"kubernetes,omitempty"`
	// Customer gives the pool to a customer — its ID or slug — as it is made
	// (Task 20530): a hub administrator's request only. The pool is assigned
	// before its credential is minted, so no controller ever runs it as
	// nobody's, and the install commands name the customer.
	Customer string `json:"customer,omitempty"`
}

// poolInstallRequest is how the controller's release is to be installed.
type poolInstallRequest struct {
	// Namespace and Release default to cloop-<pool> and the pool's name.
	Namespace string `json:"namespace,omitempty"`
	Release   string `json:"release,omitempty"`
	// MinRunners is the idle target: runners kept started beyond the demand.
	MinRunners int `json:"min_runners,omitempty"`
	// Persistence gives runners volumes that outlive them.
	Persistence *poolPersistenceRequest `json:"persistence,omitempty"`
	// DedicatedNodes gives the pool nodes of its own (Task 20530).
	DedicatedNodes *poolNodesRequest `json:"dedicated_nodes,omitempty"`
}

// poolNodesRequest is the dedicated nodes a pool asks for: an AKS agent pool
// the controller keeps, or nodes an operator labels and taints.
type poolNodesRequest struct {
	// Provisioner is aks or static.
	Provisioner    string   `json:"provisioner"`
	VMSize         string   `json:"vm_size,omitempty"`
	MinNodes       int      `json:"min_nodes,omitempty"`
	MaxNodes       int      `json:"max_nodes"`
	RunnersPerNode int      `json:"runners_per_node,omitempty"`
	ScaleDownDelay string   `json:"scale_down_delay,omitempty"`
	Zones          []string `json:"zones,omitempty"`
	// AKS and Azure are for the aks provisioner: the cluster the agent
	// pools are made in, and how the controller signs in to Azure.
	AKS   *poolAKSRequest   `json:"aks,omitempty"`
	Azure *poolAzureRequest `json:"azure,omitempty"`
}

// poolAKSRequest names an AKS cluster.
type poolAKSRequest struct {
	SubscriptionID string `json:"subscription_id"`
	ResourceGroup  string `json:"resource_group"`
	ClusterName    string `json:"cluster_name"`
}

// poolAzureRequest is how the controller signs in to Azure Resource Manager:
// workload-identity (the default) or managed-identity, never a secret.
type poolAzureRequest struct {
	Auth     string `json:"auth,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	TenantID string `json:"tenant_id,omitempty"`
}

// installNodes is the plan's half of n.
func (n *poolNodesRequest) installNodes() *kubecontroller.InstallNodes {
	if n == nil {
		return nil
	}
	out := &kubecontroller.InstallNodes{Provisioner: n.Provisioner, VMSize: n.VMSize, MinNodes: n.MinNodes,
		MaxNodes: n.MaxNodes, RunnersPerNode: n.RunnersPerNode, ScaleDownDelay: n.ScaleDownDelay,
		Zones: append([]string(nil), n.Zones...)}
	if a := n.AKS; a != nil {
		out.AKS = kubecontroller.InstallAKS{SubscriptionID: a.SubscriptionID, ResourceGroup: a.ResourceGroup,
			ClusterName: a.ClusterName}
	}
	if a := n.Azure; a != nil {
		out.Azure = kubecontroller.InstallAzure{Auth: a.Auth, ClientID: a.ClientID, TenantID: a.TenantID}
	}
	return out
}

// poolPersistenceRequest is the runner volumes' defaults.
type poolPersistenceRequest struct {
	Enabled       bool   `json:"enabled"`
	StorageClass  string `json:"storage_class,omitempty"`
	Size          string `json:"size,omitempty"`
	ReclaimPolicy string `json:"reclaim_policy,omitempty"`
}

// poolInstallView is the install block a create answers with.
type poolInstallView struct {
	// Command is the block to paste; empty when Unavailable says why not.
	Command     string `json:"command,omitempty"`
	Unavailable string `json:"unavailable,omitempty"`
	Chart       string `json:"chart"`
	Release     string `json:"release"`
	Namespace   string `json:"namespace"`
	// CredentialSecret is the Secret the credential is kept in.
	CredentialSecret string `json:"credential_secret"`
	HubURL           string `json:"hub_url"`
	Pin              string `json:"pin,omitempty"`
	ImageTag         string `json:"image_tag"`
	// Notes are what to know before pasting.
	Notes []string `json:"notes,omitempty"`
}

// poolHealthView is what the hub knows of a pool's controllers, and what it
// makes of it.
type poolHealthView struct {
	// Problems are executorpool.Assess's, most serious first.
	Problems []executorpool.Problem `json:"problems"`
	// Waiting counts the runs in the pool's queue.
	Waiting int `json:"waiting"`
	// LastContact is the latest use of any live controller credential.
	LastContact time.Time `json:"last_contact,omitzero"`
	// Controller is the controller that made it.
	Controller *poolControllerView `json:"controller,omitempty"`
	// Storage is the newest count of the runners' volumes a controller sent.
	Storage *executorpool.StorageUsage `json:"storage,omitempty"`
	// LiveCredentials counts the controller credentials not revoked.
	LiveCredentials int `json:"live_credentials"`
}

// poolControllerView is the controller a pool heard from last.
type poolControllerView struct {
	CredentialID string    `json:"credential_id"`
	Version      string    `json:"version,omitempty"`
	Protocol     int       `json:"protocol"`
	Behind       bool      `json:"behind"`
	LastContact  time.Time `json:"last_contact"`
}

// poolHealth reads pool's health; nil when it cannot be read, which the views
// leave out rather than guess.
func (s *Server) poolHealth(store *executorpool.Store, pool executorpool.Pool) *poolHealthView {
	in, err := store.HealthInputFor(pool)
	if err != nil {
		return nil
	}
	h := &poolHealthView{Problems: executorpool.Assess(in), Waiting: in.Waiting, LastContact: in.LastContact(),
		Storage: in.Storage()}
	if h.Problems == nil {
		h.Problems = []executorpool.Problem{}
	}
	for _, c := range in.Credentials {
		if !c.Revoked() {
			h.LiveCredentials++
		}
	}
	if c, ok := in.Controller(); ok {
		h.Controller = &poolControllerView{CredentialID: c.ID, Version: c.ControllerVersion,
			Protocol: c.ControllerProtocol, Behind: c.ControllerProtocol < executorpool.ControllerProtocol,
			LastContact: c.LastUsedAt}
	}
	return h
}

// newPoolView is a pool as the API shows it, with its health when asked.
func (s *Server) newPoolView(store *executorpool.Store, p executorpool.Pool, health bool) poolView {
	v := poolView{Pool: p, Binding: p.Binding(), Cordoned: p.Cordoned()}
	if health && store != nil && !p.Revoked() {
		v.Health = s.poolHealth(store, p)
	}
	return v
}

// validPoolAudience refuses an access list entry the store would refuse,
// before the pool it is for exists.
func validPoolAudience(entries []poolAudienceRequest) error {
	if len(entries) > 64 {
		return errors.New("at most 64 access list entries at once")
	}
	for _, e := range entries {
		kind := strings.ToLower(strings.TrimSpace(e.Kind))
		value := strings.TrimSpace(e.Value)
		switch {
		case kind != "user" && kind != "group" && kind != "role":
			return fmt.Errorf("access list entry %q: the principal kind must be user, group or role", e.Kind+":"+e.Value)
		case value == "" || len(value) > 320 || strings.ContainsAny(value, "\n\r\t"):
			return fmt.Errorf("access list entry %q names no principal", e.Kind+":"+e.Value)
		}
	}
	return nil
}

// poolInstallPlan is the controller install for spec as this request reached
// the hub: its URL, its pin, the chart it serves and the image tag of its
// build.
//
// customer is the customer that owns the pool, "" for none: the hub renders it
// as the ExecutorPool's spec.customer (Task 20525) from its own record, never
// from anything the request says.
func (s *Server) poolInstallPlan(r *http.Request, spec executorpool.Spec, customer string, req *poolInstallRequest) kubecontroller.InstallPlan {
	base := s.externalBaseURL(r)
	tag, _ := kubecontroller.ControllerImageTag(hubVersion())
	plan := kubecontroller.InstallPlan{Chart: base + kubecontroller.ChartArchivePath, PoolName: spec.Name, HubURL: base,
		HubCAPin: s.transportPin(), ImageTag: tag, MaxRunners: spec.MaxRunners, Customer: customer}
	if req != nil {
		plan.Namespace, plan.Release, plan.MinRunners = req.Namespace, req.Release, req.MinRunners
		if p := req.Persistence; p != nil && p.Enabled {
			plan.Persistence = &kubecontroller.InstallPersistence{StorageClass: p.StorageClass, Size: p.Size,
				ReclaimPolicy: p.ReclaimPolicy}
		}
		plan.Nodes = req.DedicatedNodes.installNodes()
	}
	return plan.Normalize()
}

// poolInstall renders plan's install block for the credential just minted.
// Over plaintext it carries no command: a controller reaches a hub over HTTPS
// only, so a command naming an http URL would install a pool that comes up
// Invalid.
func (s *Server) poolInstall(r *http.Request, plan kubecontroller.InstallPlan, credential string) poolInstallView {
	v := poolInstallView{Chart: plan.Chart, Release: plan.Release, Namespace: plan.Namespace,
		CredentialSecret: plan.CredentialSecret, HubURL: plan.HubURL, Pin: plan.HubCAPin, ImageTag: plan.ImageTag}
	if !s.requestIsTLS(r) {
		v.Unavailable = "The executor controller reaches a hub over HTTPS only, and this page was served over plain " +
			"HTTP, so there is no URL to give it. Serve the hub over TLS (ui.tls, or a proxy that sets " +
			"X-Forwarded-Proto: https), then mint a credential for this pool there: cloop executor pool " +
			"rotate-credential " + plan.PoolName + "."
		return v
	}
	v.Command = plan.Script(credential)
	if _, note := kubecontroller.ControllerImageTag(hubVersion()); note != "" {
		v.Notes = append(v.Notes, note)
	}
	if plan.HubCAPin == "" {
		v.Notes = append(v.Notes, "This hub has no certificate of its own to pin (ui.tls), so the controller trusts "+
			"whatever certificate the system store accepts for "+plan.HubURL+".")
	}
	if n := plan.Nodes; n != nil {
		switch {
		case n.Provisioner == kubecontroller.ProvisionerStatic:
			v.Notes = append(v.Notes, "The pool's nodes are the ones you label and taint cloop.io/pool=<the pool's ID> "+
				"(and cloop.io/customer=<the customer's ID>, NoSchedule): the controller starts no runner until one is.")
		case n.Azure.Auth == kubecontroller.AzureAuthManagedIdentity:
			v.Notes = append(v.Notes, "A managed identity is reachable from every Pod on a node that holds it: give it "+
				"to nodes no runner runs on, and add --set networkPolicy.enabled=true so runners cannot reach the "+
				"instance metadata service.")
		default:
			v.Notes = append(v.Notes, "The controller signs in to Azure with workload identity: the cluster needs the "+
				"workload identity add-on, and the identity "+identityName(n.Azure.ClientID)+" a federated credential "+
				"for the controller's ServiceAccount and, on the cluster, a role with the agent pool read, write, delete "+
				"and deleteMachines actions (the controller guide's AKS section has it).")
		}
	}
	v.Notes = append(v.Notes,
		"helm fetches the chart from this hub over HTTPS: a hub whose certificate the machine running helm does not "+
			"trust needs --ca-file <the CA's PEM> on helm install, and --set-file pool.hubCABundle=<the same file> for "+
			"the controller.",
		"Give the controller a namespace of its own: the commands hold it to the restricted Pod Security profile, "+
			"and one controller serves one namespace.")
	return v
}

// identityName names an Azure identity by its client ID in a note.
func identityName(clientID string) string {
	if clientID == "" {
		return "the webhook's default"
	}
	return clientID
}

// handleExecutorPoolCreate serves POST /api/executor-pools.
func (s *Server) handleExecutorPoolCreate(w http.ResponseWriter, r *http.Request) {
	if !s.requireExecutorAdmin(w, r) {
		return
	}
	var req poolCreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// Everything that could refuse is checked before anything is created: a
	// pool whose access list could not be written would be open to everyone.
	spec := req.Spec.Normalize()
	if err := spec.Validate(); err != nil {
		writePoolErr(w, err)
		return
	}
	if err := validPoolAudience(req.Audience); err != nil {
		jsonErr(w, err.Error(), http.StatusBadRequest)
		return
	}
	// A pool made for a customer (Task 20530) is a hub administrator's to
	// make: who keeps customers decides what each of them owns.
	var owner customer.Customer
	var customers *customer.Store
	if strings.TrimSpace(req.Customer) != "" {
		store, ok := s.customersManageable(w, r)
		if !ok {
			return
		}
		c, found := store.Get(strings.TrimSpace(req.Customer))
		if !found {
			jsonErr(w, "there is no customer "+strings.TrimSpace(req.Customer)+" on this hub", http.StatusNotFound)
			return
		}
		if c.Status == customer.StatusClosed {
			jsonErr(w, c.Label()+" is closed and takes on nothing new", http.StatusConflict)
			return
		}
		owner, customers = c, store
	}
	var plan kubecontroller.InstallPlan
	if req.Credential || req.Kubernetes != nil {
		// The install names the customer the pool is made for, if any.
		plan = s.poolInstallPlan(r, spec, owner.ID, req.Kubernetes)
		// Over plain HTTP there is no install to show (poolInstall), but
		// nodes asked for wrongly are still refused before anything is made.
		check := plan.Nodes.Validate
		if s.requestIsTLS(r) {
			check = plan.Validate
		}
		if err := check(); err != nil {
			jsonErr(w, "the controller's install: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	store, ok := s.poolStoreFor(w)
	if !ok {
		return
	}
	audience := make([]executorpool.AudienceEntry, 0, len(req.Audience))
	for _, a := range req.Audience {
		audience = append(audience, executorpool.AudienceEntry{Kind: a.Kind, Value: a.Value})
	}
	// One transaction: the pool, its access list, its credential and — for a
	// customer's pool — its owner exist together or not at all. A controller
	// never holds a credential for a pool of nobody's, whose runners it would
	// place on nodes every customer shares, and a refusal takes no name.
	actor := s.auditActor(r)
	var (
		made executorpool.Created
		err  error
	)
	if owner.ID == "" {
		made, err = store.CreateWith(req.Spec, actor, audience, req.Credential)
	} else {
		var a statedb.CustomerAssignment
		made, a, err = store.CreateFor(req.Spec, actor, audience, req.Credential, owner.ID,
			s.customerAudit(r, auditaction.ActionCustomerAssign, nil))
		if err == nil {
			if rerr := customers.Refresh(); rerr != nil {
				s.log().Warn("executor_pool", 0, "the customers could not be re-read after a pool was made for one",
					map[string]interface{}{"pool": made.Pool.ID, "error": rerr.Error()})
			}
			s.announceCustomersChange(a.CustomerID)
			s.afterCustomerAssignment(a)
			s.billingChanged(owner.ID)
		}
	}
	if err != nil {
		if errors.Is(err, statedb.ErrCustomerNotFound) || errors.Is(err, statedb.ErrCustomerClosed) ||
			errors.Is(err, statedb.ErrCustomerBoundary) {
			writeCustomerError(w, err)
			return
		}
		writePoolErr(w, err)
		return
	}
	p := made.Pool
	resp := map[string]any{"ok": true}
	if made.Credential != nil {
		resp["credential"], resp["token"] = *made.Credential, made.Token
		resp["install"] = s.poolInstall(r, plan, made.Token)
		resp["notice"] = "This credential is shown once and cannot be recovered — only its hash is stored. It lets " +
			"a controller start this pool's runners until it or the pool is revoked; keep it in the controller's " +
			"Secret, as the commands below do."
	}
	if len(req.Audience) > 0 {
		s.broadcastAuditAppend("executor_pool.audience")
	}
	if req.Credential {
		s.broadcastAuditAppend("executor_pool.credential_mint")
	}
	s.broadcastAuditAppend("executor_pool.create")
	s.poolChanged(p.ID)
	if fresh, err := store.Get(p.ID); err == nil {
		p = fresh
	}
	resp["pool"] = s.newPoolView(store, p, false)
	if entries, err := store.Audience(p.ID); err == nil {
		if entries == nil {
			entries = []statedb.ExecutorAudienceEntry{}
		}
		resp["audience"] = entries
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSONStatus(w, http.StatusCreated, resp)
}

// poolCordonRequest is the body of a cordon, optional.
type poolCordonRequest struct {
	Reason string `json:"reason,omitempty"`
}

// handleExecutorPoolCordon serves POST /api/executor-pools/{id}/cordon.
func (s *Server) handleExecutorPoolCordon(w http.ResponseWriter, r *http.Request) {
	s.setPoolCordon(w, r, true)
}

// handleExecutorPoolUncordon serves POST /api/executor-pools/{id}/uncordon.
func (s *Server) handleExecutorPoolUncordon(w http.ResponseWriter, r *http.Request) {
	s.setPoolCordon(w, r, false)
}

func (s *Server) setPoolCordon(w http.ResponseWriter, r *http.Request, cordon bool) {
	store, p, ok := s.poolFromPath(w, r)
	if !ok {
		return
	}
	var req poolCordonRequest
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	next, changed, err := store.Cordon(p.ID, cordon, s.auditActor(r), req.Reason)
	if err != nil {
		writePoolErr(w, err)
		return
	}
	if changed {
		s.broadcastAuditAppend("executor_pool.cordon")
		// The runs waiting for it say so, and the feeds and dispatchers of
		// every member hear of it: a controller stops starting runners at once.
		s.refreshQueuedReasons(store, next)
		s.poolChanged(p.ID)
		if p.CustomerID != "" {
			s.billingChanged(p.CustomerID) // its pools are on its Billing tab (Task 20530)
		}
	}
	jsonOK(w, map[string]any{"ok": true, "changed": changed, "pool": s.newPoolView(store, next, false)})
}

// isPublicChart reports whether r is for the executor controller chart: the
// first kind of servedBeforeAuth entry, a file compiled into the binary and
// identical on every hub of the same build, holding nothing of any tenant's.
// It has to be: `helm install <URL>` sends no credential the hub accepts.
func isPublicChart(r *http.Request) bool {
	return r.URL.Path == kubecontroller.ChartArchivePath && (r.Method == http.MethodGet || r.Method == http.MethodHead)
}

// handleExecutorControllerChart serves the chart archive.
func (s *Server) handleExecutorControllerChart(w http.ResponseWriter, r *http.Request) {
	body, sum, err := helm.ExecutorControllerChart()
	if err != nil {
		jsonErr(w, "the executor controller chart could not be packed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	etag := `"` + sum[:32] + `"`
	h := w.Header()
	h.Set("Content-Type", "application/gzip")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", `attachment; filename="`+helm.ExecutorControllerChartName+`.tgz"`)
	h.Set("Cache-Control", "no-cache")
	h.Set("ETag", etag)
	if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Length", fmt.Sprint(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

// noteControllerIdentity records the build and protocol a controller names
// itself with on this request, when they differ from what its credential's
// row holds.
func (s *Server) noteControllerIdentity(store *executorpool.Store, r *http.Request, cred executorpool.Credential) {
	version := executorpool.ParseControllerUserAgent(r.Header.Get("User-Agent"))
	protocol := executorpool.ParseControllerProtocol(r.Header.Get(executorpool.ControllerProtocolHeader))
	if version == cred.ControllerVersion && protocol == cred.ControllerProtocol {
		return
	}
	if err := store.NoteController(cred.ID, version, protocol); err != nil {
		return
	}
	// A controller that changed build is worth a look in the pool list and
	// the hub's health report.
	s.notePoolDashboard(cred.PoolID)
}

// executorPoolRunnerView is the pool an executor is a runner of.
type executorPoolRunnerView struct {
	PoolID   string `json:"pool_id"`
	PoolName string `json:"pool_name"`
	Runner   string `json:"runner"`
	State    string `json:"state"`
}

// applyPoolRunners marks the executors that are a pool's runners: remote
// agents the pool store knows as one. A store that cannot be read marks none,
// and the cards are drawn as ordinary devices.
func (s *Server) applyPoolRunners(views []executorView) []executorView {
	var store *executorpool.Store
	names := map[string]string{}
	for i := range views {
		v := &views[i]
		if v.Kind != executor.KindRemoteAgent {
			continue
		}
		if store == nil {
			st, err := s.poolStore()
			if err != nil {
				return views
			}
			store = st
		}
		r, err := store.RunnerByExecutor(v.ID)
		if err != nil {
			continue
		}
		if _, ok := names[r.PoolID]; !ok {
			if p, err := store.Get(r.PoolID); err == nil {
				names[r.PoolID] = p.Name
			}
		}
		v.PoolRunner = &executorPoolRunnerView{PoolID: r.PoolID, PoolName: names[r.PoolID], Runner: r.Name, State: r.State}
	}
	return views
}

// ── telling dashboards ──────────────────────────────────────────────────────

// poolDashboardDelay coalesces a burst of pool changes — a controller
// scaling up mints, enrolls and hands out runners within a second — into one
// notice to the dashboards.
var poolDashboardDelay = 2 * time.Second

// poolDashboard holds the pending notices.
type poolDashboard struct {
	mu      sync.Mutex
	pending map[string]bool
	timer   *time.Timer
	// closed is set at shutdown: nothing is scheduled after it.
	closed bool
	// notify, when set, is told instead of the dashboards; tests set it.
	notify func(poolID string)
}

// notePoolDashboard tells every hub member's open dashboards, within
// poolDashboardDelay, that poolID changed: the Executors tab redraws its pool
// list from the API. The notice is the fleet's executor_update, which those
// dashboards already follow, with the pool's binding as its executor.
func (s *Server) notePoolDashboard(poolID string) {
	if strings.TrimSpace(poolID) == "" {
		return
	}
	d := &s.poolDash
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if d.pending == nil {
		d.pending = map[string]bool{}
	}
	d.pending[poolID] = true
	if d.timer != nil {
		return
	}
	d.timer = time.AfterFunc(poolDashboardDelay, func() {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return
		}
		ids := make([]string, 0, len(d.pending))
		for id := range d.pending {
			ids = append(ids, id)
		}
		d.pending, d.timer = nil, nil
		notify := d.notify
		d.mu.Unlock()
		for _, id := range ids {
			if notify != nil {
				notify(id)
				continue
			}
			s.broadcastExecutorUpdate("pool", "pool:"+id)
		}
	})
}

// stopPoolDashboard drops pending notices at shutdown.
func (s *Server) stopPoolDashboard() {
	d := &s.poolDash
	d.mu.Lock()
	if d.timer != nil {
		d.timer.Stop()
	}
	d.pending, d.timer, d.closed = nil, nil, true
	d.mu.Unlock()
}
