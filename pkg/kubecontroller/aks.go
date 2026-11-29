package kubecontroller

// aks.go is the aks node provisioner (Task 20525): one AKS agent pool per
// customer pool, managed through the Azure Resource Manager REST API directly
// — no Azure SDK, as the controller has no client-go either.
//
//	GET    …/managedClusters/{cluster}/agentPools/{name}                 read
//	PUT    …/managedClusters/{cluster}/agentPools/{name}                 create, grow, relabel
//	POST   …/managedClusters/{cluster}/agentPools/{name}/deleteMachines  remove idle nodes
//	DELETE …/managedClusters/{cluster}/agentPools/{name}                 delete
//	GET    …/managedClusters/{cluster}/agentPools                        the sweep
//
// An agent pool is created User mode, Linux, on virtual machine scale sets,
// with the cluster autoscaler off: the controller sizes it from the pool's
// demand feed, and shrinks it by deleting the nodes that held no runner for
// the node scale-down delay (deleteMachines), so it never asks Azure to pick
// which node goes — the one Azure picks could be holding a run. Its nodes are
// labelled and tainted cloop.io/customer and cloop.io/pool (nodeLabels and
// nodeTaints), and it is tagged cloop-customer, cloop-pool and cloop-hub —
// tags AKS puts on the scale set, which is what Cost Management attributes a
// node's cost by — and cloop-namespace and cloop-executorpool, which say whose
// it is: the provisioner changes and deletes only an agent pool whose tags say
// it is the asking ExecutorPool's.
//
// An update is a read-modify-write of the agent pool as Azure returned it,
// guarded by its eTag, so a property set by hand or by a newer AKS is never
// dropped. While Azure is working on an agent pool (any provisioning state
// but Succeeded, Failed or Canceled), nothing else is asked of it. What
// cannot change in place — the VM size, the zones, the customer — is reported
// as a mismatch, and the reconcile replaces the agent pool once no runner
// stands on it.
//
// The identity the controller runs as needs, on the managed cluster, exactly:
//
//	Microsoft.ContainerService/managedClusters/agentPools/read
//	Microsoft.ContainerService/managedClusters/agentPools/write
//	Microsoft.ContainerService/managedClusters/agentPools/delete
//	Microsoft.ContainerService/managedClusters/agentPools/deleteMachines/action
//
// (docs/guides/kubernetes-executor-controller.md has the role definition).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/redact"
)

// DefaultAKSAPIVersion is the Microsoft.ContainerService API version the
// provisioner speaks: a stable one with agent pool tags, node taints and
// deleteMachines.
const DefaultAKSAPIVersion = "2024-09-01"

// AKS provisioner bounds and timing.
var (
	// aksReadCache is how long an agent pool read is reused before it is
	// read again; a write drops it at once.
	aksReadCache = 15 * time.Second
	// maxARMResponse bounds what is read of one ARM answer.
	maxARMResponse int64 = 8 << 20
	// armCallTimeout bounds one ARM request.
	armCallTimeout = 60 * time.Second
	// aksFailedRetry is how often an agent pool Azure reports Failed is
	// asked again.
	aksFailedRetry = 5 * time.Minute
)

var (
	// azureSubscription is a subscription ID, a GUID.
	azureSubscription = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// azureResourceGroup is a resource group's name.
	azureResourceGroup = regexp.MustCompile(`^[-\w._()]{1,90}$`)
	// aksClusterName is a managed cluster's name.
	aksClusterName = regexp.MustCompile(`^[A-Za-z0-9][-_A-Za-z0-9]{0,62}$`)
	// aksAPIVersion is an api-version.
	aksAPIVersion = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}(-preview)?$`)
	// aksOSSKU is an agent pool OS SKU.
	aksOSSKU = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)
)

// AKSConfig configures the aks node provisioner.
type AKSConfig struct {
	// SubscriptionID, ResourceGroup and Cluster name the managed cluster.
	SubscriptionID string
	ResourceGroup  string
	Cluster        string
	// APIVersion is DefaultAKSAPIVersion when empty.
	APIVersion string
	// Endpoint is Azure Resource Manager, DefaultARMEndpoint when empty.
	Endpoint string
	// OSSKU is the agent pools' OS SKU (Ubuntu, AzureLinux); empty leaves it
	// to AKS.
	OSSKU string
	// Credential supplies ARM tokens.
	Credential AzureCredential
	// HTTPClient replaces the client ARM is called with, for tests.
	HTTPClient *http.Client
	// Now replaces the clock, for tests.
	Now func() time.Time
}

// ARMError is an answer from Azure Resource Manager that is not a success.
type ARMError struct {
	Status  int
	Code    string
	Message string
}

func (e *ARMError) Error() string {
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	if e.Code != "" {
		return fmt.Sprintf("Azure answered %d (%s): %s", e.Status, e.Code, msg)
	}
	return fmt.Sprintf("Azure answered %d: %s", e.Status, msg)
}

// busy reports whether Azure refused because an operation on the resource is
// in progress, or because what was read is out of date.
func (e *ARMError) busy() bool {
	return e.Status == http.StatusConflict || e.Status == http.StatusPreconditionFailed
}

// aksProvisioner is the aks NodeProvisioner.
type aksProvisioner struct {
	cfg    AKSConfig
	base   string
	client *http.Client
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]aksCached
	// retried is when each agent pool in the Failed state was last asked
	// again.
	retried map[string]time.Time
}

type aksCached struct {
	pool  *armAgentPool
	found bool
	at    time.Time
}

// armAgentPool is an agent pool as ARM returns it. Its properties stay a map,
// so a write sends back what it read, unknown properties and all.
type armAgentPool struct {
	ID         string         `json:"id,omitempty"`
	Name       string         `json:"name,omitempty"`
	Properties map[string]any `json:"properties"`
}

// NewAKSProvisioner returns the aks provisioner cfg describes.
func NewAKSProvisioner(cfg AKSConfig) (NodeProvisioner, error) {
	cfg.SubscriptionID = strings.TrimSpace(cfg.SubscriptionID)
	cfg.ResourceGroup = strings.TrimSpace(cfg.ResourceGroup)
	cfg.Cluster = strings.TrimSpace(cfg.Cluster)
	cfg.APIVersion = firstNonEmpty(cfg.APIVersion, DefaultAKSAPIVersion)
	cfg.Endpoint = strings.TrimRight(firstNonEmpty(cfg.Endpoint, DefaultARMEndpoint), "/")
	cfg.OSSKU = strings.TrimSpace(cfg.OSSKU)
	var problems []string
	if !azureSubscription.MatchString(cfg.SubscriptionID) {
		problems = append(problems, fmt.Sprintf("the subscription %q is not a subscription ID (a GUID)", cfg.SubscriptionID))
	}
	if !azureResourceGroup.MatchString(cfg.ResourceGroup) {
		problems = append(problems, fmt.Sprintf("%q is not a resource group's name", cfg.ResourceGroup))
	}
	if !aksClusterName.MatchString(cfg.Cluster) {
		problems = append(problems, fmt.Sprintf("%q is not an AKS cluster's name", cfg.Cluster))
	}
	if !aksAPIVersion.MatchString(cfg.APIVersion) {
		problems = append(problems, fmt.Sprintf("%q is not an api-version", cfg.APIVersion))
	}
	if cfg.OSSKU != "" && !aksOSSKU.MatchString(cfg.OSSKU) {
		problems = append(problems, fmt.Sprintf("%q is not an OS SKU", cfg.OSSKU))
	}
	if u, err := url.Parse(cfg.Endpoint); err != nil || u.Scheme != "https" || u.Host == "" {
		problems = append(problems, fmt.Sprintf("the ARM endpoint %q is not an https URL", cfg.Endpoint))
	}
	if cfg.Credential == nil {
		problems = append(problems, "no Azure credential")
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("kubecontroller: the aks node provisioner: %s", strings.Join(problems, "; "))
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: armCallTimeout}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	base := cfg.Endpoint + "/subscriptions/" + url.PathEscape(cfg.SubscriptionID) + "/resourceGroups/" +
		url.PathEscape(cfg.ResourceGroup) + "/providers/Microsoft.ContainerService/managedClusters/" +
		url.PathEscape(cfg.Cluster) + "/agentPools"
	return &aksProvisioner{cfg: cfg, base: base, client: client, now: now, cache: map[string]aksCached{},
		retried: map[string]time.Time{}}, nil
}

func (p *aksProvisioner) Name() string { return ProvisionerAKS }
func (p *aksProvisioner) Scales() bool { return true }

// do sends one ARM request, decoding a success into out and anything else
// into an *ARMError.
func (p *aksProvisioner) do(ctx context.Context, method, rawURL string, headers map[string]string, in, out any) (int, error) {
	token, err := p.cfg.Credential.Token(ctx)
	if err != nil {
		return 0, fmt.Errorf("authenticate to Azure (%s): %w", p.cfg.Credential.Kind(), err)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, err
	}
	if u.Query().Get("api-version") == "" {
		q := u.Query()
		q.Set("api-version", p.cfg.APIVersion)
		u.RawQuery = q.Encode()
	}
	if !strings.HasPrefix(u.String(), p.cfg.Endpoint+"/") {
		// A nextLink pointing anywhere else is not followed with the token.
		return 0, fmt.Errorf("Azure named %s, which is not under %s", u.Host, p.cfg.Endpoint)
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(ctx, armCallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("reach Azure Resource Manager: %w", scrubErr(err, token))
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxARMResponse))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("read Azure's answer: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		ae := &ARMError{Status: resp.StatusCode}
		var e struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && (e.Error.Code != "" || e.Error.Message != "") {
			ae.Code, ae.Message = e.Error.Code, e.Error.Message
		} else {
			ae.Message = firstLine(string(raw))
		}
		ae.Message = redact.Scrub(strings.ReplaceAll(ae.Message, token, "[REDACTED]"))
		return resp.StatusCode, ae
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode Azure's answer: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// get reads agent pool name, reusing a recent read.
func (p *aksProvisioner) get(ctx context.Context, name string) (*armAgentPool, bool, error) {
	p.mu.Lock()
	c, ok := p.cache[name]
	p.mu.Unlock()
	if ok && p.now().Sub(c.at) < aksReadCache {
		return c.pool, c.found, nil
	}
	var ap armAgentPool
	_, err := p.do(ctx, http.MethodGet, p.base+"/"+url.PathEscape(name), nil, nil, &ap)
	var ae *ARMError
	switch {
	case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		p.remember(name, nil, false)
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	if ap.Properties == nil {
		ap.Properties = map[string]any{}
	}
	p.remember(name, &ap, true)
	return &ap, true, nil
}

func (p *aksProvisioner) remember(name string, ap *armAgentPool, found bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cache[name] = aksCached{pool: ap, found: found, at: p.now()}
}

func (p *aksProvisioner) forget(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.cache, name)
}

// Agent pool properties as they are read.
func propString(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func propInt(m map[string]any, k string) int {
	switch v := m[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}

func propStrings(m map[string]any, k string) []string {
	raw, _ := m[k].([]any)
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func propMap(m map[string]any, k string) map[string]string {
	raw, _ := m[k].(map[string]any)
	out := make(map[string]string, len(raw))
	for key, v := range raw {
		if s, ok := v.(string); ok {
			out[key] = s
		}
	}
	return out
}

// settled reports whether Azure has finished with an agent pool.
func settled(state string) bool {
	switch strings.ToLower(state) {
	case "", "succeeded", "failed", "canceled", "cancelled":
		return true
	}
	return false
}

// stateOf is what an agent pool read says.
func stateOf(name string, ap *armAgentPool) NodeGroupState {
	if ap == nil {
		return NodeGroupState{Name: name}
	}
	props := ap.Properties
	st := NodeGroupState{Name: name, Exists: true, Count: propInt(props, "count"), VMSize: propString(props, "vmSize"),
		Zones: propStrings(props, "availabilityZones"), Tags: propMap(props, "tags"), ID: ap.ID,
		ProvisioningState: propString(props, "provisioningState")}
	st.Busy = !settled(st.ProvisioningState)
	return st
}

// mismatch says what of an agent pool cannot become what g asks in place.
func mismatch(st NodeGroupState, g NodeGroup) string {
	var out []string
	if g.VMSize != "" && !strings.EqualFold(st.VMSize, g.VMSize) {
		out = append(out, fmt.Sprintf("its VM size is %s, not %s", st.VMSize, g.VMSize))
	}
	if !sameZones(st.Zones, g.Zones) {
		out = append(out, fmt.Sprintf("its zones are %v, not %v", st.Zones, g.Zones))
	}
	if want := g.Tags()[TagCustomer]; st.Tags[TagCustomer] != want {
		out = append(out, fmt.Sprintf("it was made for customer %s, and the pool is %s's now", st.Tags[TagCustomer], want))
	}
	return strings.Join(out, "; ")
}

// readOnlyProps are agent pool properties ARM reports and a write may not
// send back.
var readOnlyProps = []string{"provisioningState", "nodeImageVersion", "currentOrchestratorVersion", "eTag", "status"}

// Ensure implements NodeProvisioner.
func (p *aksProvisioner) Ensure(ctx context.Context, g NodeGroup) (NodeGroupState, error) {
	ap, found, err := p.get(ctx, g.Name)
	if err != nil {
		return NodeGroupState{Name: g.Name}, err
	}
	if !found {
		if g.Count <= 0 {
			return NodeGroupState{Name: g.Name}, nil
		}
		return p.create(ctx, g)
	}
	st := stateOf(g.Name, ap)
	if !ownedBy(st.Tags, g) {
		return st, fmt.Errorf("%w: agent pool %s is tagged %s=%q, %s=%q, %s=%q", errNotOurs, g.Name,
			TagPool, st.Tags[TagPool], TagNamespace, st.Tags[TagNamespace], TagExecutorPool, st.Tags[TagExecutorPool])
	}
	if m := mismatch(st, g); m != "" {
		st.Mismatch = m
		return st, nil
	}
	if st.Busy {
		return st, nil
	}
	failed := strings.EqualFold(st.ProvisioningState, "Failed")
	if failed {
		// Azure gave up on the last change — a quota, a capacity shortage.
		// Nothing about the agent pool says so to anybody waiting for it, so
		// it is asked again every so often, and the pool says why meanwhile.
		p.mu.Lock()
		last := p.retried[g.Name]
		due := p.now().Sub(last) >= aksFailedRetry
		if due {
			p.retried[g.Name] = p.now()
		}
		p.mu.Unlock()
		if !due {
			return st, fmt.Errorf("%w: Azure reports agent pool %s as Failed; it is asked again at %s", errNodeGroupFailed,
				g.Name, last.Add(aksFailedRetry).UTC().Format(time.RFC3339))
		}
	}
	props := ap.Properties
	labels, taints, tags := propMap(props, "nodeLabels"), propStrings(props, "nodeTaints"), propMap(props, "tags")
	wantLabels, wantTaints, wantTags := merged(labels, g.Labels()), mergedTaints(taints, g.Taints()), merged(tags, g.Tags())
	count := max(st.Count, g.Count)
	autoscaled, _ := props["enableAutoScaling"].(bool)
	if count == st.Count && sameMap(labels, wantLabels) && sameStrings(taints, wantTaints) && sameMap(tags, wantTags) &&
		!autoscaled && !failed {
		return st, nil
	}
	next := map[string]any{}
	for k, v := range props {
		next[k] = v
	}
	for _, k := range readOnlyProps {
		delete(next, k)
	}
	next["count"] = count
	next["nodeLabels"] = wantLabels
	next["nodeTaints"] = wantTaints
	next["tags"] = wantTags
	next["enableAutoScaling"] = false
	delete(next, "minCount")
	delete(next, "maxCount")
	headers := map[string]string{}
	if etag := propString(props, "eTag"); etag != "" {
		headers["If-Match"] = etag
	}
	out, err := p.put(ctx, g.Name, next, headers)
	if err != nil {
		// The agent pool was read and is ours: what failed is the change,
		// and the caller still knows whose its nodes are.
		return st, err
	}
	if out.Busy && out.Tags == nil {
		// Azure is busy with another operation: the agent pool is as read.
		busy := st
		busy.Busy, busy.ProvisioningState = true, out.ProvisioningState
		out = busy
	}
	if failed {
		err = fmt.Errorf("%w: Azure reported agent pool %s as Failed; it was asked again", errNodeGroupFailed, g.Name)
	}
	return out, err
}

// create creates g's agent pool.
func (p *aksProvisioner) create(ctx context.Context, g NodeGroup) (NodeGroupState, error) {
	props := map[string]any{
		"count":             g.Count,
		"vmSize":            g.VMSize,
		"mode":              "User",
		"osType":            "Linux",
		"type":              "VirtualMachineScaleSets",
		"enableAutoScaling": false,
		"nodeLabels":        g.Labels(),
		"nodeTaints":        g.Taints(),
		"tags":              g.Tags(),
	}
	if len(g.Zones) > 0 {
		props["availabilityZones"] = g.Zones
	}
	if p.cfg.OSSKU != "" {
		props["osSKU"] = p.cfg.OSSKU
	}
	// If-None-Match: never over an agent pool someone made in between.
	return p.put(ctx, g.Name, props, map[string]string{"If-None-Match": "*"})
}

// put writes an agent pool's properties; an operation already in progress,
// or a version out of date, comes back as a busy state for the next pass.
func (p *aksProvisioner) put(ctx context.Context, name string, props map[string]any, headers map[string]string) (NodeGroupState, error) {
	var out armAgentPool
	_, err := p.do(ctx, http.MethodPut, p.base+"/"+url.PathEscape(name), headers, armAgentPool{Properties: props}, &out)
	p.forget(name)
	var ae *ARMError
	switch {
	case errors.As(err, &ae) && ae.busy():
		return NodeGroupState{Name: name, Exists: true, Busy: true, ProvisioningState: "Updating"}, nil
	case err != nil:
		return NodeGroupState{Name: name}, err
	}
	if out.Properties == nil {
		out.Properties = props
	}
	st := stateOf(name, &out)
	if st.ProvisioningState == "" {
		st.ProvisioningState, st.Busy = "Updating", true
	}
	return st, nil
}

// Shrink implements NodeProvisioner: Azure deletes exactly the named
// machines, and the agent pool's count with them.
func (p *aksProvisioner) Shrink(ctx context.Context, g NodeGroup, nodes []string) error {
	if len(nodes) == 0 {
		return nil
	}
	ap, found, err := p.get(ctx, g.Name)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if st := stateOf(g.Name, ap); !ownedBy(st.Tags, g) {
		return fmt.Errorf("%w: agent pool %s", errNotOurs, g.Name)
	}
	_, err = p.do(ctx, http.MethodPost, p.base+"/"+url.PathEscape(g.Name)+"/deleteMachines", nil,
		map[string]any{"machineNames": nodes}, nil)
	p.forget(g.Name)
	return err
}

// Delete implements NodeProvisioner.
func (p *aksProvisioner) Delete(ctx context.Context, g NodeGroup) error {
	p.forget(g.Name)
	ap, found, err := p.get(ctx, g.Name)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	st := stateOf(g.Name, ap)
	if !ownedBy(st.Tags, g) {
		return fmt.Errorf("%w: agent pool %s is tagged %s=%q, %s=%q", errNotOurs, g.Name, TagPool, st.Tags[TagPool],
			TagExecutorPool, st.Tags[TagExecutorPool])
	}
	if strings.EqualFold(st.ProvisioningState, "Deleting") {
		return nil
	}
	_, err = p.do(ctx, http.MethodDelete, p.base+"/"+url.PathEscape(g.Name), nil, nil, nil)
	p.forget(g.Name)
	var ae *ARMError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return nil
	}
	return err
}

// List implements NodeProvisioner.
func (p *aksProvisioner) List(ctx context.Context, namespace string) ([]NodeGroupState, error) {
	var out []NodeGroupState
	next := p.base
	for pages := 0; next != "" && pages < 50; pages++ {
		var page struct {
			Value    []armAgentPool `json:"value"`
			NextLink string         `json:"nextLink"`
		}
		if _, err := p.do(ctx, http.MethodGet, next, nil, nil, &page); err != nil {
			return nil, err
		}
		for i := range page.Value {
			ap := page.Value[i]
			if ap.Properties == nil {
				continue
			}
			st := stateOf(ap.Name, &ap)
			if st.Tags[TagPool] == "" || st.Tags[TagExecutorPool] == "" {
				continue
			}
			if namespace != "" && st.Tags[TagNamespace] != namespace {
				continue
			}
			out = append(out, st)
		}
		next = page.NextLink
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// merged is have with want's keys set.
func merged(have, want map[string]string) map[string]string {
	out := make(map[string]string, len(have)+len(want))
	for k, v := range have {
		out[k] = v
	}
	for k, v := range want {
		out[k] = v
	}
	return out
}

// mergedTaints is have with each of want's taints in place of any taint of
// the same key.
func mergedTaints(have, want []string) []string {
	keys := map[string]bool{}
	for _, t := range want {
		k, _, _ := strings.Cut(t, "=")
		keys[k] = true
	}
	var out []string
	for _, t := range have {
		k, _, _ := strings.Cut(t, "=")
		k, _, _ = strings.Cut(k, ":")
		if !keys[k] {
			out = append(out, t)
		}
	}
	out = append(out, want...)
	sort.Strings(out)
	return out
}

func sameMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func sameStrings(a, b []string) bool {
	x, y := append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}
