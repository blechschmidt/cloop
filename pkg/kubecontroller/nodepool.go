package kubecontroller

// nodepool.go is how the controller gets a pool's dedicated nodes (Task
// 20525): the NodeProvisioner interface, the node group one pool asks for,
// and the static provisioner, for nodes an operator labels and taints.
//
// A provisioner keeps one node group per hub pool, named after the hub pool
// (nodeGroupName), labelled and tainted cloop.io/customer and cloop.io/pool,
// and tagged with the customer, the pool, the hub and the ExecutorPool that
// keeps it. It only ever changes or deletes a group whose tags say it is that
// ExecutorPool's: a group of the same name that is somebody else's — another
// controller's, or one made by hand — is an error it reports and leaves
// alone. The aks provisioner (aks.go) creates and scales AKS agent pools; the
// static one makes nothing and leaves every node to the operator, which is
// also how dedicated nodes are tested on a cluster with no cloud.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
)

// Node provisioner names, as --node-provisioner takes them.
const (
	ProvisionerAKS    = "aks"
	ProvisionerStatic = "static"
)

// NodeProvisioner keeps dedicated node groups.
type NodeProvisioner interface {
	// Name is the provisioner's: aks or static.
	Name() string
	// Scales reports whether the provisioner adds and removes nodes; a
	// static one leaves them to the operator.
	Scales() bool
	// Ensure makes group g exist with at least g.Count nodes, the labels,
	// taints and tags it asks for, and returns what it found. It creates the
	// group when it is missing and g.Count is above zero, and grows it; it
	// never shrinks it — Shrink removes nodes that hold nothing, by name.
	// When the group exists with what cannot change in place (its VM size,
	// its zones, its customer), it changes nothing and says so in
	// NodeGroupState.Mismatch.
	Ensure(ctx context.Context, g NodeGroup) (NodeGroupState, error)
	// Shrink removes the named nodes from g.
	Shrink(ctx context.Context, g NodeGroup, nodes []string) error
	// Delete deletes g, if it is this controller's; a group already gone is
	// no error.
	Delete(ctx context.Context, g NodeGroup) error
	// List returns the groups whose tags say a controller serving namespace
	// keeps them ("" for every namespace), for the sweep.
	List(ctx context.Context, namespace string) ([]NodeGroupState, error)
}

// NodeGroup is the node group one pool asks for.
type NodeGroup struct {
	// Name is the group's name: the AKS agent pool's.
	Name string
	// PoolID, Customer and Hub are the hub's word: the hub pool, the
	// customer that owns it ("" for none) and the hub's ID.
	PoolID   string
	Customer string
	Hub      string
	// Namespace and ExecutorPool name the object that keeps the group.
	Namespace    string
	ExecutorPool string
	// VMSize and Zones are what the group's nodes are and where.
	VMSize string
	Zones  []string
	// Count is how many nodes the pool wants now.
	Count int
}

// Labels are the group's node labels.
func (g NodeGroup) Labels() map[string]string {
	return placement{dedicated: true, poolID: g.PoolID, customer: g.Customer}.nodeLabels()
}

// Taints are the group's node taints, key=value:NoSchedule, sorted.
func (g NodeGroup) Taints() []string {
	tols := placement{dedicated: true, poolID: g.PoolID, customer: g.Customer}.taints()
	out := make([]string, 0, len(tols))
	for _, t := range tols {
		out = append(out, t.Key+"="+t.Value+":"+t.Effect)
	}
	return out
}

// Tags are the group's cloud tags: what attributes its cost, and what says
// whose it is.
func (g NodeGroup) Tags() map[string]string {
	customer := g.Customer
	if customer == "" {
		customer = TagCustomerProvider
	}
	return map[string]string{TagCustomer: customer, TagPool: g.PoolID, TagHub: g.Hub,
		TagNamespace: g.Namespace, TagExecutorPool: g.ExecutorPool}
}

// NodeGroupState is a group as the provisioner found it.
type NodeGroupState struct {
	Name   string
	Exists bool
	// Count is the group's node count, as the cloud has it.
	Count int
	// ProvisioningState is the cloud's word: Creating, Scaling, Updating,
	// Deleting, Succeeded, Failed.
	ProvisioningState string
	// Busy says an operation on the group is in progress: nothing else is
	// asked of it until it ends.
	Busy bool
	// Mismatch says why the group cannot be what is asked of it in place —
	// another VM size, other zones, another customer — "" when it can.
	Mismatch string
	// VMSize, Zones and Tags are what it is.
	VMSize string
	Zones  []string
	Tags   map[string]string
	// ID is the cloud's ID of the group.
	ID string
}

// errNotOurs is a group of the asked name whose tags say it is not the
// asking ExecutorPool's.
var errNotOurs = errors.New("the node pool is not this ExecutorPool's")

// errNodeGroupFailed is a group that is the asking ExecutorPool's, whose
// cloud reports it failed: its ownership was confirmed, its nodes are not
// coming.
var errNodeGroupFailed = errors.New("the node pool failed")

// ownedBy reports whether tags say g's ExecutorPool keeps the group.
func ownedBy(tags map[string]string, g NodeGroup) bool {
	return tags[TagPool] == g.PoolID && tags[TagNamespace] == g.Namespace && tags[TagExecutorPool] == g.ExecutorPool &&
		tags[TagPool] != ""
}

// nodeGroupName is the node group of hub pool poolID: "cp" and ten hex digits
// of its digest — an AKS Linux agent pool name, which is at most twelve
// lowercase letters and digits and starts with a letter.
func nodeGroupName(poolID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(poolID)))
	return "cp" + hex.EncodeToString(sum[:])[:10]
}

// sameZones reports whether two zone lists hold the same zones.
func sameZones(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// staticProvisioner keeps nothing: the operator labels and taints the
// nodes (cloop.io/customer and cloop.io/pool, as a group's Labels and Taints
// say), and the controller only places the pool's runners there and records
// the nodes' lifecycle.
type staticProvisioner struct{}

// NewStaticProvisioner returns the provisioner for nodes an operator labels.
func NewStaticProvisioner() NodeProvisioner { return staticProvisioner{} }

func (staticProvisioner) Name() string { return ProvisionerStatic }
func (staticProvisioner) Scales() bool { return false }
func (staticProvisioner) Ensure(_ context.Context, g NodeGroup) (NodeGroupState, error) {
	return NodeGroupState{Name: g.Name, Exists: true}, nil
}
func (staticProvisioner) Shrink(context.Context, NodeGroup, []string) error { return nil }
func (staticProvisioner) Delete(context.Context, NodeGroup) error           { return nil }
func (staticProvisioner) List(context.Context, string) ([]NodeGroupState, error) {
	return nil, nil
}
