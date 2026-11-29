package executorpool

// nodes.go: customer-dedicated nodes as the hub sees them (Task 20525).
//
// A pool owned by a customer can ask its Kubernetes executor controller for
// nodes of its own — an AKS agent pool, or nodes an operator labelled — that
// no other customer's runner can be placed on. The hub's part is small and
// deliberate:
//
//   - it says whose the pool is. Each snapshot carries the pool's customer and
//     the hub's ID (Snapshot.Owner), and the controller labels, taints and
//     tags the nodes with those — the hub's word, never what an ExecutorPool
//     object claims, so an object naming another customer cannot borrow that
//     customer's nodes;
//   - it keeps the record of the nodes. The controller reports each node of
//     the pool over the pool's credential: when it was created, became ready
//     and went, its VM size, region and cloud resource ID. The hub stores them
//     against the customer that owns the pool, read from its own row — a
//     report never names the customer — so the hub knows which nodes belonged
//     to which customer, and for how long.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

// PoolOwner is whose a pool is, as its controller is told (Snapshot.Owner).
type PoolOwner struct {
	// Customer is the customer that owns the pool, "" for none.
	Customer string `json:"customer"`
	// Hub is the control plane's ID (Store.HubID): what tells one hub's
	// nodes from another's where several share a cloud subscription.
	Hub string `json:"hub"`
}

// hubIDMeta is the hub meta key the control plane's ID is kept under.
const hubIDMeta = "executor_pools.hub_id"

// hubIDPattern is what a hub ID is: what a cloud tag value and a Kubernetes
// label value may both hold.
var hubIDPattern = regexp.MustCompile(`^hub-[0-9a-f]{16}$`)

// HubID returns the control plane's ID, "hub-" and 16 hex digits, minted the
// first time any member asks and the same for every member after that.
func (s *Store) HubID() (string, error) {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()
	if s.hubID != "" {
		return s.hubID, nil
	}
	have, ok, err := s.db.HubMeta(hubIDMeta)
	if err != nil {
		return "", fmt.Errorf("executorpool: read the hub's id: %w", err)
	}
	if !ok || !hubIDPattern.MatchString(have) {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", fmt.Errorf("executorpool: mint the hub's id: %w", err)
		}
		// The first member to write it wins; every member reads that one.
		have, err = s.db.SetHubMetaIfAbsent(hubIDMeta, "hub-"+hex.EncodeToString(b[:]))
		if err != nil {
			return "", fmt.Errorf("executorpool: record the hub's id: %w", err)
		}
		if !hubIDPattern.MatchString(have) {
			return "", fmt.Errorf("executorpool: the hub's recorded id %q is not one this hub mints", have)
		}
	}
	s.hubID = have
	return have, nil
}

// NodeReport is a pool controller's report of its pool's dedicated nodes
// (POST /api/pool-controller/nodes).
type NodeReport struct {
	// Nodes are the nodes the report is about: live ones, and ones the
	// controller saw go, with the time they went.
	Nodes []ReportedNode `json:"nodes"`
	// Complete says Nodes lists every live node of the pool, so a node the
	// hub has recorded live that it leaves out has gone since it was last
	// seen.
	Complete bool `json:"complete"`
}

// ReportedNode is one node as its controller reports it.
type ReportedNode struct {
	// UID is the node object's metadata.uid; Name its name.
	UID  string `json:"uid"`
	Name string `json:"name"`
	// Provisioner made the node: aks, or static for nodes an operator
	// labelled. NodePool is its agent pool (or group).
	Provisioner string `json:"provisioner,omitempty"`
	NodePool    string `json:"node_pool,omitempty"`
	// VMSize, Region and Zone are what and where it is; ResourceID the
	// cloud's ID of the machine (for AKS, the scale set instance's Azure
	// resource ID).
	VMSize     string `json:"vm_size,omitempty"`
	Region     string `json:"region,omitempty"`
	Zone       string `json:"zone,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
	// CreatedAt is when the node object was created, ReadyAt when it first
	// reported Ready (zero while it has not), DeletedAt when it went (zero
	// while it is live).
	CreatedAt time.Time `json:"created_at"`
	ReadyAt   time.Time `json:"ready_at,omitzero"`
	DeletedAt time.Time `json:"deleted_at,omitzero"`
}

// Bounds on a node report.
const (
	// MaxReportedNodes caps one report: a pool's nodes number its runners at
	// most, and a pool has MaxRunnersCeiling of those.
	MaxReportedNodes = MaxRunnersCeiling
	// nodeClockSkew is how far into the future a reported time may be.
	nodeClockSkew = 5 * time.Minute
	// maxNodeResourceID bounds a cloud resource ID.
	maxNodeResourceID = 1024
)

var (
	// nodeWord is what a node's descriptive fields may hold: a VM size, a
	// region, a zone, an agent pool's name.
	nodeWord = regexp.MustCompile(`^[A-Za-z0-9][-A-Za-z0-9_.]{0,127}$`)
	// nodeName is a node's name: an RFC 1123 subdomain.
	nodeName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	// nodeUID is an object UID.
	nodeUID = regexp.MustCompile(`^[A-Za-z0-9][-A-Za-z0-9]{0,63}$`)
	// nodeProvisioner names who made a node.
	nodeProvisioner = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// earliestNode is before any node a hub could be told about.
	earliestNode = time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC)
)

// Validate reports the first problem with a report received at now, nil when
// there is none. Nothing about a report is trusted beyond what it may say:
// its strings are bounded words, its times lie between 2015 and now (with
// some skew), and a node goes after it was created.
func (r NodeReport) Validate(now time.Time) error {
	if len(r.Nodes) > MaxReportedNodes {
		return fmt.Errorf("%w: a report names at most %d nodes", ErrInvalidSpec, MaxReportedNodes)
	}
	latest := now.Add(nodeClockSkew)
	seen := map[string]bool{}
	for i, n := range r.Nodes {
		at := fmt.Sprintf("nodes[%d]", i)
		switch {
		case !nodeUID.MatchString(n.UID):
			return fmt.Errorf("%w: %s.uid is not an object uid", ErrInvalidSpec, at)
		case seen[n.UID]:
			return fmt.Errorf("%w: node %s is reported twice", ErrInvalidSpec, n.UID)
		case len(n.Name) > 253 || !nodeName.MatchString(n.Name):
			return fmt.Errorf("%w: %s.name is not a node name", ErrInvalidSpec, at)
		case n.Provisioner != "" && !nodeProvisioner.MatchString(n.Provisioner):
			return fmt.Errorf("%w: %s.provisioner is not a provisioner's name", ErrInvalidSpec, at)
		case len(n.ResourceID) > maxNodeResourceID || strings.IndexFunc(n.ResourceID, func(c rune) bool {
			return c <= ' ' || c == 0x7f
		}) >= 0:
			return fmt.Errorf("%w: %s.resource_id is not a resource id", ErrInvalidSpec, at)
		}
		seen[n.UID] = true
		for field, v := range map[string]string{"node_pool": n.NodePool, "vm_size": n.VMSize, "region": n.Region,
			"zone": n.Zone} {
			if v != "" && !nodeWord.MatchString(v) {
				return fmt.Errorf("%w: %s.%s is not a word of letters, digits, '-', '_' and '.'", ErrInvalidSpec, at, field)
			}
		}
		switch {
		case n.CreatedAt.IsZero() || n.CreatedAt.Before(earliestNode) || n.CreatedAt.After(latest):
			return fmt.Errorf("%w: %s.created_at is not a time a node could have been created", ErrInvalidSpec, at)
		case !n.ReadyAt.IsZero() && (n.ReadyAt.Before(n.CreatedAt.Add(-nodeClockSkew)) || n.ReadyAt.After(latest)):
			return fmt.Errorf("%w: %s.ready_at is not after it was created and before now", ErrInvalidSpec, at)
		case !n.DeletedAt.IsZero() && (n.DeletedAt.Before(n.CreatedAt) || n.DeletedAt.After(latest)):
			return fmt.Errorf("%w: %s.deleted_at is not after it was created and before now", ErrInvalidSpec, at)
		}
	}
	return nil
}

// rows are the report's nodes as statedb records them.
func (r NodeReport) rows() []statedb.PoolNodeRow {
	out := make([]statedb.PoolNodeRow, 0, len(r.Nodes))
	for _, n := range r.Nodes {
		out = append(out, statedb.PoolNodeRow{NodeUID: n.UID, NodeName: n.Name, Provisioner: n.Provisioner,
			NodePool: n.NodePool, VMSize: n.VMSize, Region: n.Region, Zone: n.Zone, ResourceID: n.ResourceID,
			CreatedAt: n.CreatedAt.UTC(), ReadyAt: utcOrZero(n.ReadyAt), DeletedAt: utcOrZero(n.DeletedAt)})
	}
	return out
}

func utcOrZero(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.UTC()
}

// RecordNodes records a report from one of pool's controller credentials.
// The nodes are the customer's that owns the pool when they are recorded,
// read from the pool's row in the recording transaction — never from the
// report.
func (s *Store) RecordNodes(poolID, credentialID string, rep NodeReport) (statedb.PoolNodeChanges, error) {
	now := s.now().UTC()
	if err := rep.Validate(now); err != nil {
		return statedb.PoolNodeChanges{}, err
	}
	return s.db.RecordPoolNodes(statedb.PoolNodeReport{PoolID: poolID, CredentialID: credentialID,
		Nodes: rep.rows(), Complete: rep.Complete, At: now})
}

// Nodes returns the record of a pool's nodes, newest first; only the live
// ones with liveOnly.
func (s *Store) Nodes(poolID string, liveOnly bool) ([]statedb.PoolNodeRow, error) {
	return s.db.ListNodeLifecycle(statedb.NodeLifecycleFilter{PoolID: poolID, LiveOnly: liveOnly})
}
