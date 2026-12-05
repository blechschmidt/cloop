// Package customer is the hub's customer accounts (Task 20522): a tenant above
// the people, teams, projects and executor pools a hub already knows about,
// for a hub one service provider runs for several organisations.
//
// It follows the split pkg/hubteam uses: pkg/statedb owns the tables and their
// transactions, and this package owns what a customer means, normalisation,
// the status a customer moves through, and the cache that makes asking "which
// customers is this person in, and who owns that project" affordable on every
// authorization decision. Who may reach what is decided by
// authz.CustomerAllows, from the authz.Tenancy this package works out.
//
// # A hub with no customers
//
// Behaves exactly as it did before customers existed: Any reports false, every
// Tenancy is the zero value, and authz.CustomerAllows says yes to everything.
// The boundary appears with the first customer and never goes away again —
// closing a customer keeps what it owned out of everybody else's reach.
//
// # Who belongs to a customer
//
// The union of three sets, compared exactly the way pkg/hubteam compares a
// team's:
//
//   - the people added to it by name (customer_members), in the namespace
//     project owners and members use — a lowercased email, or "sub:<subject>" —
//     each as customer.admin or customer.member;
//   - when it follows an identity-provider group (IdPGroup), everyone whose ID
//     token carries that group claim value, as customer.member;
//   - when it follows a provisioned group (SCIMGroup), everyone the identity
//     provider placed in that group over SCIM, as customer.member.
//
// # Statuses
//
// active ⇄ suspended → closed. A suspended customer's projects start no new
// run, and its people reach none of its resources until it is resumed; a
// closed customer is never reopened. Only the hub's administrators move a
// customer (user.manage, behind a recent sign-in on a hub with single
// sign-on); pkg/ui and the CLI enforce that, this package does not know who is
// asking.
//
// # Freshness and failure
//
// As pkg/hubteam: reads come from a snapshot refreshed every TTL, a write
// through a Store is in force in this process when it returns, a refresh that
// fails keeps serving the last good snapshot, and every reload that finds the
// customers or what they own changed is reported to the OnChange callback —
// which is how a hub closes the streams of the people a suspension shut out.
package customer

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/projectmember"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Statuses a customer moves through.
const (
	StatusActive    = statedb.CustomerStatusActive
	StatusSuspended = statedb.CustomerStatusSuspended
	StatusClosed    = statedb.CustomerStatusClosed
)

// Roles a person holds on a customer.
const (
	// RoleAdmin is a customer's administrator: a member who may also see the
	// customer's account — its status, billing contact and people.
	RoleAdmin = statedb.CustomerRoleAdmin
	// RoleMember belongs to the customer: they reach what it owns, as far as
	// their role on each resource lets them, and nothing any other customer
	// or the hub's operator owns.
	RoleMember = statedb.CustomerRoleMember
)

// The kinds of resource a customer owns.
const (
	ResourceProject  = statedb.CustomerResourceProject
	ResourceExecutor = statedb.CustomerResourceExecutor
	ResourcePool     = statedb.CustomerResourcePool
	ResourceTeam     = statedb.CustomerResourceTeam
)

// IDPrefix starts every customer ID.
const IDPrefix = "cus_"

// DefaultTTL bounds how long a change written by another process takes to
// reach this one's decisions.
const DefaultTTL = 10 * time.Second

// Bounds on what a customer stores.
const (
	MaxSlugLen           = 63
	MaxNameLen           = 100
	MaxBillingContactLen = 320
	MaxGroupLen          = 256
	MaxReasonLen         = 500
)

// ErrNotFound reports a customer that does not exist.
var ErrNotFound = statedb.ErrCustomerNotFound

// ErrTransition reports a status move a customer cannot make.
var ErrTransition = errors.New("customer: that status change is not possible")

// Customer is one customer as the rest of the hub sees it.
type Customer struct {
	ID              string    `json:"id"`
	Slug            string    `json:"slug"`
	Name            string    `json:"name"`
	Status          string    `json:"status"`
	BillingContact  string    `json:"billing_contact,omitempty"`
	IdPGroup        string    `json:"idp_group,omitempty"`
	SCIMGroup       string    `json:"scim_group,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	CreatedBy       string    `json:"created_by,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
	UpdatedBy       string    `json:"updated_by,omitempty"`
	StatusChangedAt time.Time `json:"status_changed_at,omitzero"`
	StatusChangedBy string    `json:"status_changed_by,omitempty"`
	StatusReason    string    `json:"status_reason,omitempty"`
	ClosedAt        time.Time `json:"closed_at,omitzero"`
	// Members are the people added by name, ordered by identity.
	Members []Member `json:"members"`
	// Held are the people its administrators took off it (Task 20523),
	// ordered by identity: until a hub administrator lets them go they stand
	// inside the customer boundary and reach nothing.
	Held []Departure `json:"held,omitempty"`
}

// Departure is somebody a customer's administrator took off the customer.
type Departure struct {
	IdentityKey string    `json:"identity"`
	DepartedAt  time.Time `json:"departed_at"`
	DepartedBy  string    `json:"departed_by,omitempty"`
}

// Active reports whether the customer is active.
func (c Customer) Active() bool { return c.Status == StatusActive }

// Label is how the customer is shown: its name, or its slug.
func (c Customer) Label() string {
	if strings.TrimSpace(c.Name) != "" {
		return c.Name
	}
	return c.Slug
}

// Member is one person added to a customer by name.
type Member struct {
	IdentityKey string    `json:"identity"`
	Role        string    `json:"role"`
	AddedAt     time.Time `json:"added_at"`
	AddedBy     string    `json:"added_by,omitempty"`
}

// Facts are what a membership decision needs to know about a person.
type Facts struct {
	// Key is the person's member key (projectmember.KeyFor). Empty for no
	// person, who belongs to no customer.
	Key string
	// Groups are the group claim values their ID token carried.
	Groups []string
	// SCIMGroups are the groups the provisioning directory places them in.
	SCIMGroups []string
}

// Membership is one customer a person belongs to, and how.
type Membership struct {
	CustomerID string `json:"customer_id"`
	Slug       string `json:"slug"`
	Status     string `json:"status"`
	Role       string `json:"role"`
	// Via is "name", "idp_group" or "scim_group".
	Via string `json:"via"`
}

// Change is what a reload found different.
type Change struct {
	// Customers are the IDs whose status, groups or named people changed, or
	// that were created.
	Customers []string
	// Ownership reports that some project, executor, pool or team changed
	// hands.
	Ownership bool
}

// Empty reports whether nothing changed.
func (c Change) Empty() bool { return len(c.Customers) == 0 && !c.Ownership }

// Audit builds the audit events committed together with a change.
type Audit = statedb.CustomerAudit

// Store reads customers through a TTL cache.
type Store struct {
	db       *statedb.DB
	ttl      time.Duration
	now      func() time.Time
	onError  func(error)
	onChange func(Change)

	refreshMu sync.Mutex
	snap      atomic.Pointer[snapshot]
	stale     atomic.Bool
}

type snapshot struct {
	at        time.Time
	customers []Customer // ordered by slug
	byID      map[string]int
	bySlug    map[string]int
	// byKey maps a named member to their memberships.
	byKey map[string][]Membership
	// linked lists the customers that follow a group.
	linked []int
	scim   bool
	// held are the people a customer's administrator took off a customer:
	// confined, acting in no customer, until a hub administrator lets them go.
	held map[string]bool
	// own is who owns what; empty on a hub with no customers.
	own statedb.CustomerOwnership
}

// Option configures a Store.
type Option func(*Store)

// WithTTL overrides the refresh interval; non-positive values are ignored.
func WithTTL(d time.Duration) Option {
	return func(s *Store) {
		if d > 0 {
			s.ttl = d
		}
	}
}

// WithErrorHandler installs a sink for failed refreshes and skipped rows.
func WithErrorHandler(fn func(error)) Option { return func(s *Store) { s.onError = fn } }

// WithOnChange installs the callback a reload calls, on its own goroutine,
// when the customers or what they own changed.
func WithOnChange(fn func(Change)) Option { return func(s *Store) { s.onChange = fn } }

// WithClock injects a clock, for tests.
func WithClock(now func() time.Time) Option {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// New adapts the hub's control-plane database and performs the first load.
// The database must be the hub's own: a tenant able to write the file holding
// these tables could make itself a member of any customer.
func New(db *statedb.DB, opts ...Option) (*Store, error) {
	if db == nil {
		return nil, errors.New("customer: nil database")
	}
	s := &Store{db: db, ttl: DefaultTTL, now: time.Now}
	for _, opt := range opts {
		opt(s)
	}
	next, err := s.load()
	if err != nil {
		return nil, err
	}
	s.snap.Store(next)
	return s, nil
}

// DB returns the database the store reads.
func (s *Store) DB() *statedb.DB {
	if s == nil {
		return nil
	}
	return s.db
}

// Invalidate makes the next read reload.
func (s *Store) Invalidate() {
	if s != nil {
		s.stale.Store(true)
	}
}

// Refresh reloads now and reports a failure.
func (s *Store) Refresh() error {
	if s == nil {
		return nil
	}
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	return s.reloadLocked()
}

func (s *Store) current() *snapshot {
	if snap := s.snap.Load(); s.fresh(snap) {
		return snap
	}
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if snap := s.snap.Load(); s.fresh(snap) {
		return snap
	}
	_ = s.reloadLocked()
	return s.snap.Load()
}

func (s *Store) fresh(snap *snapshot) bool {
	return !s.stale.Load() && s.now().Sub(snap.at) < s.ttl
}

func (s *Store) reloadLocked() error {
	s.stale.Store(false)
	next, err := s.load()
	old := s.snap.Load()
	if err != nil {
		// Keep enforcing the last known set: failing open here would hand a
		// suspended customer's resources back, or open every customer's to
		// everyone, exactly when the database is unhealthy.
		stamped := *old
		stamped.at = s.now()
		s.snap.Store(&stamped)
		s.report(err)
		return err
	}
	s.snap.Store(next)
	if change := diff(old, next); !change.Empty() && s.onChange != nil {
		fn := s.onChange
		go func() {
			defer func() {
				if r := recover(); r != nil {
					s.report(fmt.Errorf("customer: change callback panicked: %v", r))
				}
			}()
			fn(change)
		}()
	}
	return nil
}

func (s *Store) report(err error) {
	if s.onError != nil && err != nil {
		s.onError(err)
	}
}

func (s *Store) load() (*snapshot, error) {
	rows, err := s.db.ListCustomers()
	if err != nil {
		return nil, fmt.Errorf("customer: load customers: %w", err)
	}
	var members []statedb.CustomerMemberRow
	var departures []statedb.CustomerDepartureRow
	own := statedb.CustomerOwnership{}
	if len(rows) > 0 {
		if members, err = s.db.ListCustomerMembers(); err != nil {
			return nil, fmt.Errorf("customer: load customer members: %w", err)
		}
		if departures, err = s.db.ListCustomerDepartures(); err != nil {
			return nil, fmt.Errorf("customer: load the people held at the boundary: %w", err)
		}
		if own, err = s.db.CustomerOwnershipAll(); err != nil {
			return nil, fmt.Errorf("customer: load what customers own: %w", err)
		}
	}
	byCustomer := make(map[string][]statedb.CustomerMemberRow, len(rows))
	for _, m := range members {
		byCustomer[m.CustomerID] = append(byCustomer[m.CustomerID], m)
	}
	heldBy := make(map[string][]Departure, len(rows))
	for _, d := range departures {
		key := projectmember.NormalizeKey(d.IdentityKey)
		if key == "" {
			continue
		}
		heldBy[d.CustomerID] = append(heldBy[d.CustomerID], Departure{IdentityKey: key, DepartedAt: d.DepartedAt, DepartedBy: d.DepartedBy})
	}
	customers := make([]Customer, 0, len(rows))
	for _, row := range rows {
		if !strings.HasPrefix(row.ID, IDPrefix) {
			s.report(fmt.Errorf("customer: skipping customer %q: not a customer id", row.ID))
			continue
		}
		c := fromRow(row, byCustomer[row.ID])
		c.Held = heldBy[row.ID]
		sort.Slice(c.Held, func(i, j int) bool { return c.Held[i].IdentityKey < c.Held[j].IdentityKey })
		customers = append(customers, c)
	}
	return newSnapshot(customers, own, s.now()), nil
}

func newSnapshot(customers []Customer, own statedb.CustomerOwnership, at time.Time) *snapshot {
	sort.Slice(customers, func(i, j int) bool { return customers[i].Slug < customers[j].Slug })
	snap := &snapshot{at: at, customers: customers, byID: make(map[string]int, len(customers)),
		bySlug: make(map[string]int, len(customers)), byKey: map[string][]Membership{}, own: own, held: map[string]bool{}}
	for i, c := range customers {
		snap.byID[c.ID], snap.bySlug[c.Slug] = i, i
		for _, d := range c.Held {
			snap.held[d.IdentityKey] = true
		}
		for _, m := range c.Members {
			snap.byKey[m.IdentityKey] = append(snap.byKey[m.IdentityKey],
				Membership{CustomerID: c.ID, Slug: c.Slug, Status: c.Status, Role: m.Role, Via: "name"})
		}
		if c.IdPGroup != "" || c.SCIMGroup != "" {
			snap.linked = append(snap.linked, i)
		}
		if c.SCIMGroup != "" {
			snap.scim = true
		}
	}
	return snap
}

func fromRow(row statedb.CustomerRow, members []statedb.CustomerMemberRow) Customer {
	c := Customer{
		ID: row.ID, Slug: row.Slug, Name: row.Name, Status: row.Status, BillingContact: row.BillingContact,
		IdPGroup: row.IdPGroup, SCIMGroup: row.SCIMGroup, CreatedAt: row.CreatedAt, CreatedBy: row.CreatedBy,
		UpdatedAt: row.UpdatedAt, UpdatedBy: row.UpdatedBy, StatusChangedAt: row.StatusChangedAt,
		StatusChangedBy: row.StatusChangedBy, StatusReason: row.StatusReason, ClosedAt: row.ClosedAt,
		Members: make([]Member, 0, len(members)),
	}
	switch c.Status {
	case StatusActive, StatusSuspended, StatusClosed:
	default:
		// A status this binary does not know reaches nothing: treat it as
		// suspended rather than guess it active.
		c.Status = StatusSuspended
	}
	for _, m := range members {
		key := projectmember.NormalizeKey(m.IdentityKey)
		if key == "" {
			continue
		}
		role := m.Role
		if role != RoleAdmin {
			role = RoleMember
		}
		c.Members = append(c.Members, Member{IdentityKey: key, Role: role, AddedAt: m.AddedAt, AddedBy: m.AddedBy})
	}
	sort.Slice(c.Members, func(i, j int) bool { return c.Members[i].IdentityKey < c.Members[j].IdentityKey })
	return c
}

// diff reports what a reload changed that decides access: a customer's
// status, the groups it follows, its named people or their roles, a customer
// appearing or disappearing, and any owner changing. Display-only fields are
// not access changes and are not reported.
func diff(old, next *snapshot) Change {
	changed := map[string]bool{}
	sig := func(c Customer) string {
		var b strings.Builder
		b.WriteString(c.Status + "\x00" + c.IdPGroup + "\x00" + c.SCIMGroup + "\x00")
		for _, m := range c.Members {
			b.WriteString(m.IdentityKey + "=" + m.Role + "\x00")
		}
		for _, d := range c.Held {
			b.WriteString("held:" + d.IdentityKey + "\x00")
		}
		return b.String()
	}
	if old != nil {
		for _, c := range old.customers {
			i, ok := next.byID[c.ID]
			if !ok || sig(next.customers[i]) != sig(c) {
				changed[c.ID] = true
			}
		}
	}
	for _, c := range next.customers {
		if old == nil {
			changed[c.ID] = true
			continue
		}
		if _, ok := old.byID[c.ID]; !ok {
			changed[c.ID] = true
		}
	}
	out := make([]string, 0, len(changed))
	for id := range changed {
		out = append(out, id)
	}
	sort.Strings(out)
	ownership := old == nil || !sameOwnership(old.own, next.own)
	if old == nil && len(next.customers) == 0 {
		ownership = false
	}
	return Change{Customers: out, Ownership: ownership}
}

func sameOwnership(a, b statedb.CustomerOwnership) bool {
	return sameMap(a.Projects, b.Projects) && sameMap(a.Executors, b.Executors) &&
		sameMap(a.Pools, b.Pools) && sameMap(a.Teams, b.Teams)
}

func sameMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// ── reads ────────────────────────────────────────────────────────────────────

// Any reports whether the hub has any customer — whether the boundary exists
// at all. A nil Store has none.
func (s *Store) Any() bool { return s != nil && len(s.current().customers) > 0 }

// All returns every customer, ordered by slug.
func (s *Store) All() []Customer {
	if s == nil {
		return nil
	}
	snap := s.current()
	out := make([]Customer, len(snap.customers))
	for i, c := range snap.customers {
		out[i] = cloneCustomer(c)
	}
	return out
}

// Get returns the customer with an ID or a slug.
func (s *Store) Get(idOrSlug string) (Customer, bool) {
	if s == nil {
		return Customer{}, false
	}
	key := strings.TrimSpace(idOrSlug)
	snap := s.current()
	if i, ok := snap.byID[key]; ok {
		return cloneCustomer(snap.customers[i]), true
	}
	if i, ok := snap.bySlug[NormalizeSlug(key)]; ok {
		return cloneCustomer(snap.customers[i]), true
	}
	return Customer{}, false
}

// FollowsIdPGroups reports whether any customer takes members from an
// identity provider's group claim: whether a person's customers can depend on
// groups only their own sign-in carries.
func (s *Store) FollowsIdPGroups() bool {
	if s == nil {
		return false
	}
	snap := s.current()
	for _, i := range snap.linked {
		if snap.customers[i].IdPGroup != "" {
			return true
		}
	}
	return false
}

// NeedsDirectory reports whether any customer follows a provisioned group,
// i.e. whether a decision has to ask the SCIM directory for a person's groups.
func (s *Store) NeedsDirectory() bool { return s != nil && s.current().scim }

// MembershipsOf returns every customer f belongs to, in any status, ordered by
// slug; a person on one by name and through a group is listed once, at the
// stronger role.
func (s *Store) MembershipsOf(f Facts) []Membership {
	if s == nil {
		return nil
	}
	key := projectmember.NormalizeKey(f.Key)
	if key == "" || strings.HasPrefix(key, statedb.TeamKeyPrefix) {
		return nil
	}
	snap := s.current()
	found := map[string]Membership{}
	for _, m := range snap.byKey[key] {
		found[m.CustomerID] = m
	}
	for _, i := range snap.linked {
		c := snap.customers[i]
		if _, named := found[c.ID]; named {
			continue
		}
		switch {
		case c.IdPGroup != "" && authz.ClaimValueIn(f.Groups, c.IdPGroup):
			found[c.ID] = Membership{CustomerID: c.ID, Slug: c.Slug, Status: c.Status, Role: RoleMember, Via: "idp_group"}
		case c.SCIMGroup != "" && authz.ClaimValueIn(f.SCIMGroups, c.SCIMGroup):
			found[c.ID] = Membership{CustomerID: c.ID, Slug: c.Slug, Status: c.Status, Role: RoleMember, Via: "scim_group"}
		}
	}
	out := make([]Membership, 0, len(found))
	for _, m := range found {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out
}

// TenancyOf works out where a person stands at the boundary. operator marks a
// caller the boundary never holds — a person named in oidc.admin_emails, or no
// person at all. Whether somebody who belongs to no customer administers the
// whole hub through the role policy is pkg/ui's to add (authz.Tenancy.HubWide);
// a person who belongs to a customer never does.
func (s *Store) TenancyOf(f Facts, operator bool) authz.Tenancy {
	if !s.Any() {
		return authz.Tenancy{}
	}
	t := authz.Tenancy{Active: true}
	if operator {
		t.HubWide = true
		return t
	}
	ms := s.MembershipsOf(f)
	if len(ms) == 0 {
		// Taken off a customer by its administrator (Task 20523): held at the
		// boundary, acting in no customer, until a hub administrator lets
		// them go — never handed what the role policy gives people in none.
		if key := projectmember.NormalizeKey(f.Key); key != "" && s.current().held[key] {
			t.Confined, t.Customers = true, map[string]bool{}
		}
		return t
	}
	t.Confined = true
	t.Customers = make(map[string]bool, len(ms))
	for _, m := range ms {
		if m.Status == StatusActive {
			t.Customers[m.CustomerID] = true
		}
	}
	return t
}

// ProjectOwner returns the customer that owns the project at path — a
// feature's and a worktree's is its project's — or "".
func (s *Store) ProjectOwner(path string) string {
	if s == nil {
		return ""
	}
	return s.current().own.Projects[statedb.OwnerProjectPath(path)]
}

// PoolOwner returns the customer that owns an executor pool, or "".
func (s *Store) PoolOwner(id string) string {
	if s == nil {
		return ""
	}
	return s.current().own.Pools[strings.TrimSpace(id)]
}

// TeamOwner returns the customer that owns a team, or "". The built-in team
// of every signed-in identity belongs to no customer.
func (s *Store) TeamOwner(slug string) string {
	if s == nil {
		return ""
	}
	return s.current().own.Teams[strings.ToLower(strings.TrimSpace(slug))]
}

// ExecutorOwner returns the customer that owns an executor, read from the
// database rather than the snapshot: a pool's runners come and go faster than
// a snapshot is refreshed, and a virtual executor's or runner's owner is its
// device's or pool's.
func (s *Store) ExecutorOwner(id string) (string, error) {
	if s == nil || strings.TrimSpace(id) == "" {
		return "", nil
	}
	return s.db.ExecutorCustomer(id)
}

// Owned lists what a customer owns, by kind, each sorted.
func (s *Store) Owned(customerID string) map[string][]string {
	out := map[string][]string{ResourceProject: {}, ResourceExecutor: {}, ResourcePool: {}, ResourceTeam: {}}
	if s == nil {
		return out
	}
	own := s.current().own
	for kind, m := range map[string]map[string]string{ResourceProject: own.Projects,
		ResourceExecutor: own.Executors, ResourcePool: own.Pools, ResourceTeam: own.Teams} {
		for id, c := range m {
			if c == customerID {
				out[kind] = append(out[kind], id)
			}
		}
		sort.Strings(out[kind])
	}
	return out
}

// ── writes ───────────────────────────────────────────────────────────────────

// Create stores a new, active customer. It is in force in this process when it
// returns.
func (s *Store) Create(c Customer, audit Audit) (Customer, error) {
	row, err := validate(c)
	if err != nil {
		return Customer{}, err
	}
	if row.ID = strings.TrimSpace(c.ID); row.ID == "" {
		if row.ID, err = NewID(); err != nil {
			return Customer{}, err
		}
	} else if !strings.HasPrefix(row.ID, IDPrefix) {
		return Customer{}, fmt.Errorf("customer: an id starts with %q", IDPrefix)
	}
	row.CreatedBy = strings.TrimSpace(c.CreatedBy)
	row.CreatedAt = s.now()
	stored, err := s.db.CreateCustomer(row, audit)
	if err != nil {
		return Customer{}, fmt.Errorf("customer: create %s: %w", row.Slug, err)
	}
	s.afterWrite()
	if out, ok := s.Get(stored.ID); ok {
		return out, nil
	}
	return fromRow(stored, nil), nil
}

// Update replaces a customer's name, billing contact and group links,
// returning it as stored and as it was.
func (s *Store) Update(c Customer, audit Audit) (Customer, Customer, error) {
	existing, ok := s.Get(c.ID)
	if !ok {
		return Customer{}, Customer{}, fmt.Errorf("customer: %w: %s", ErrNotFound, c.ID)
	}
	c.Slug = existing.Slug
	row, err := validate(c)
	if err != nil {
		return Customer{}, Customer{}, err
	}
	row.ID = existing.ID
	row.UpdatedBy = strings.TrimSpace(c.UpdatedBy)
	row.UpdatedAt = s.now()
	stored, prev, err := s.db.UpdateCustomer(row, audit)
	if err != nil {
		return Customer{}, Customer{}, fmt.Errorf("customer: update %s: %w", existing.Slug, err)
	}
	s.afterWrite()
	out, ok := s.Get(stored.ID)
	if !ok {
		out = fromRow(stored, nil)
	}
	return out, fromRow(prev, nil), nil
}

// Transitions maps each status move a customer can make to the status it
// leaves from: suspend an active customer, resume a suspended one, close
// either.
var transitions = map[string]map[string]string{
	"suspend": {StatusActive: StatusSuspended},
	"resume":  {StatusSuspended: StatusActive},
	"close":   {StatusActive: StatusClosed, StatusSuspended: StatusClosed},
}

// Move applies one of "suspend", "resume" or "close" to a customer, returning
// it as stored and as it was. A move its status does not allow is an error
// wrapping ErrTransition.
func (s *Store) Move(idOrSlug, verb, by, reason string, audit Audit) (Customer, Customer, error) {
	c, ok := s.Get(idOrSlug)
	if !ok {
		return Customer{}, Customer{}, fmt.Errorf("customer: %w: %s", ErrNotFound, idOrSlug)
	}
	moves, known := transitions[verb]
	if !known {
		return Customer{}, Customer{}, fmt.Errorf("customer: %q is not suspend, resume or close", verb)
	}
	to, ok := moves[c.Status]
	if !ok {
		return Customer{}, Customer{}, fmt.Errorf("%w: %s is %s, and only %s can %s", ErrTransition, c.Slug, c.Status, fromStatuses(moves), verb)
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > MaxReasonLen {
		return Customer{}, Customer{}, fmt.Errorf("customer: a reason is at most %d characters", MaxReasonLen)
	}
	next, prev, err := s.db.SetCustomerStatus(c.ID, to, strings.TrimSpace(by), reason, s.now(), audit)
	if err != nil {
		return Customer{}, Customer{}, fmt.Errorf("customer: %s %s: %w", verb, c.Slug, err)
	}
	s.afterWrite()
	out, ok := s.Get(next.ID)
	if !ok {
		out = fromRow(next, nil)
	}
	return out, fromRow(prev, nil), nil
}

func fromStatuses(moves map[string]string) string {
	var from []string
	for st := range moves {
		from = append(from, "a "+st+" customer")
	}
	sort.Strings(from)
	return strings.Join(from, " or ")
}

// PutMember names a person on a customer at role, returning the member as
// stored and the one replaced (nil for a new member).
func (s *Store) PutMember(idOrSlug, identityKey, role, by string, audit Audit) (Member, *Member, error) {
	c, ok := s.Get(idOrSlug)
	if !ok {
		return Member{}, nil, fmt.Errorf("customer: %w: %s", ErrNotFound, idOrSlug)
	}
	key, err := ParseMemberKey(identityKey)
	if err != nil {
		return Member{}, nil, err
	}
	if role, err = ParseRole(role); err != nil {
		return Member{}, nil, err
	}
	row, prev, err := s.db.PutCustomerMember(statedb.CustomerMemberRow{
		CustomerID: c.ID, IdentityKey: key, Role: role, AddedAt: s.now(), AddedBy: strings.TrimSpace(by),
	}, audit)
	if err != nil {
		return Member{}, nil, fmt.Errorf("customer: add %s to %s: %w", key, c.Slug, err)
	}
	s.afterWrite()
	out := Member{IdentityKey: row.IdentityKey, Role: row.Role, AddedAt: row.AddedAt, AddedBy: row.AddedBy}
	if prev == nil {
		return out, nil, nil
	}
	return out, &Member{IdentityKey: prev.IdentityKey, Role: prev.Role, AddedAt: prev.AddedAt, AddedBy: prev.AddedBy}, nil
}

// RemoveMember takes a person off a customer by name, returning the row
// removed or nil.
func (s *Store) RemoveMember(idOrSlug, identityKey string, audit Audit) (*Member, error) {
	c, ok := s.Get(idOrSlug)
	if !ok {
		return nil, fmt.Errorf("customer: %w: %s", ErrNotFound, idOrSlug)
	}
	key := projectmember.NormalizeKey(identityKey)
	if key == "" {
		return nil, errors.New("customer: an identity is required")
	}
	row, err := s.db.RemoveCustomerMember(c.ID, key, audit)
	if err != nil {
		return nil, fmt.Errorf("customer: remove %s from %s: %w", key, c.Slug, err)
	}
	s.afterWrite()
	if row == nil {
		return nil, nil
	}
	return &Member{IdentityKey: row.IdentityKey, Role: row.Role, AddedAt: row.AddedAt, AddedBy: row.AddedBy}, nil
}

// Assign makes a customer — an ID or slug, or "" for none — the owner of a
// resource, and returns what changed. statedb refuses a move that would leave
// a project paired with another customer's executor, pool, team or project,
// and names each pairing.
func (s *Store) Assign(kind, resource, idOrSlug, by string, audit Audit) (statedb.CustomerAssignment, error) {
	customerID := ""
	if strings.TrimSpace(idOrSlug) != "" {
		c, ok := s.Get(idOrSlug)
		if !ok {
			return statedb.CustomerAssignment{}, fmt.Errorf("customer: %w: %s", ErrNotFound, idOrSlug)
		}
		customerID = c.ID
	}
	switch kind {
	case ResourceProject, ResourceExecutor, ResourcePool, ResourceTeam:
	default:
		return statedb.CustomerAssignment{}, fmt.Errorf("customer: a customer owns projects, executors, pools and teams, not %q", kind)
	}
	if kind == ResourceTeam {
		resource = strings.ToLower(strings.TrimSpace(resource))
	}
	a, err := s.db.AssignCustomer(kind, resource, customerID, strings.TrimSpace(by), s.now(), audit)
	if err != nil {
		return statedb.CustomerAssignment{}, fmt.Errorf("customer: assign %s %s: %w", kind, resource, err)
	}
	s.afterWrite()
	return a, nil
}

// afterWrite reloads after a write this process committed, so the write is in
// force when the call returns. A reload that fails leaves the snapshot to be
// re-read at the next opportunity; the write itself already committed.
func (s *Store) afterWrite() {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if err := s.reloadLocked(); err != nil {
		s.stale.Store(true)
	}
}

func cloneCustomer(c Customer) Customer {
	c.Members = append([]Member{}, c.Members...)
	if c.Held != nil {
		c.Held = append([]Departure{}, c.Held...)
	}
	return c
}

// Held reports whether the person with member key is held at the boundary:
// taken off a customer by its administrator and not let go since.
func (s *Store) Held(key string) bool {
	if s == nil {
		return false
	}
	key = projectmember.NormalizeKey(key)
	return key != "" && s.current().held[key]
}

// Depart takes a person off a customer as one of its administrators does
// (Task 20523): their named membership goes, and they are held at the
// boundary — confined, reaching nothing — until a hub administrator lets them
// go, so the removal cannot hand them what the role policy gives people in no
// customer. A person not named on it is refused with an error wrapping
// ErrMemberNotFound. In force in this process when it returns.
func (s *Store) Depart(idOrSlug, identityKey, by string, audit Audit) (Member, error) {
	c, ok := s.Get(idOrSlug)
	if !ok {
		return Member{}, fmt.Errorf("customer: %w: %s", ErrNotFound, idOrSlug)
	}
	key := projectmember.NormalizeKey(identityKey)
	if key == "" {
		return Member{}, errors.New("customer: an identity is required")
	}
	row, err := s.db.DepartCustomerMember(c.ID, key, strings.TrimSpace(by), s.now(), audit)
	if err != nil {
		return Member{}, fmt.Errorf("customer: take %s off %s: %w", key, c.Slug, err)
	}
	s.afterWrite()
	return Member{IdentityKey: row.IdentityKey, Role: row.Role, AddedAt: row.AddedAt, AddedBy: row.AddedBy}, nil
}

// Release lets go somebody a customer's administrator took off the customer,
// reporting whether they were held there. A hub administrator's decision.
func (s *Store) Release(idOrSlug, identityKey string, audit Audit) (bool, error) {
	c, ok := s.Get(idOrSlug)
	if !ok {
		return false, fmt.Errorf("customer: %w: %s", ErrNotFound, idOrSlug)
	}
	key := projectmember.NormalizeKey(identityKey)
	if key == "" {
		return false, errors.New("customer: an identity is required")
	}
	row, err := s.db.ReleaseCustomerDeparture(c.ID, key, audit)
	if err != nil {
		return false, fmt.Errorf("customer: let %s go from %s: %w", key, c.Slug, err)
	}
	s.afterWrite()
	return row != nil, nil
}

// ── names ────────────────────────────────────────────────────────────────────

// NewID mints a customer ID.
func NewID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("customer: mint an id: %w", err)
	}
	return IDPrefix + hex.EncodeToString(b[:]), nil
}

// NormalizeSlug lowercases and trims a slug without judging it.
func NormalizeSlug(slug string) string { return strings.ToLower(strings.TrimSpace(slug)) }

// ParseSlug normalises a slug and refuses one that is not lowercase letters,
// digits, "-", "_" and ".", starting with a letter or digit, at most
// MaxSlugLen characters, or that is spelled like a customer ID.
func ParseSlug(raw string) (string, error) {
	slug := NormalizeSlug(raw)
	switch {
	case slug == "":
		return "", errors.New("customer: a customer slug is required — lowercase letters, digits, '-', '_' and '.'")
	case len(slug) > MaxSlugLen:
		return "", fmt.Errorf("customer: a customer slug is at most %d characters", MaxSlugLen)
	case !statedb.ValidTeamSlug(slug):
		return "", fmt.Errorf("customer: %q is not a valid customer slug — use lowercase letters, digits, '-', '_' and '.', starting with a letter or digit", raw)
	case strings.HasPrefix(slug, IDPrefix):
		return "", fmt.Errorf("customer: a slug may not start with %q, which customer ids do", IDPrefix)
	case slug == "none" || slug == "-":
		return "", fmt.Errorf("customer: %q means no customer and cannot name one", slug)
	}
	return slug, nil
}

// ParseRole normalises a customer role: customer.admin or customer.member
// ("admin" and "member" are accepted). An empty role is customer.member.
func ParseRole(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "member", RoleMember:
		return RoleMember, nil
	case "admin", RoleAdmin:
		return RoleAdmin, nil
	}
	return "", fmt.Errorf("customer: %q is not a customer role — use %s or %s", raw, RoleAdmin, RoleMember)
}

// ParseMemberKey normalises the identity of a person added to a customer: an
// email or "sub:<subject>", exactly what a project membership names.
func ParseMemberKey(raw string) (string, error) {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), statedb.TeamKeyPrefix) {
		return "", errors.New("customer: a customer's member is a person, not a team")
	}
	key, err := projectmember.ParseKey(raw)
	if err != nil {
		return "", errors.New(strings.Replace(err.Error(), "projectmember:", "customer:", 1))
	}
	return key, nil
}

// validate checks the editable fields and builds the row they make.
func validate(c Customer) (statedb.CustomerRow, error) {
	slug, err := ParseSlug(c.Slug)
	if err != nil {
		return statedb.CustomerRow{}, err
	}
	name := strings.TrimSpace(c.Name)
	if name == "" {
		name = slug
	}
	billing := strings.TrimSpace(c.BillingContact)
	idp := authz.NormalizeClaimValue(c.IdPGroup)
	scim := strings.TrimSpace(c.SCIMGroup)
	switch {
	case len(name) > MaxNameLen:
		return statedb.CustomerRow{}, fmt.Errorf("customer: a customer name is at most %d characters", MaxNameLen)
	case len(billing) > MaxBillingContactLen:
		return statedb.CustomerRow{}, fmt.Errorf("customer: a billing contact is at most %d characters", MaxBillingContactLen)
	case len(idp) > MaxGroupLen || len(scim) > MaxGroupLen:
		return statedb.CustomerRow{}, fmt.Errorf("customer: a group name is at most %d characters", MaxGroupLen)
	}
	for _, v := range []string{name, billing, idp, scim} {
		for _, r := range v {
			if unicode.IsControl(r) {
				return statedb.CustomerRow{}, errors.New("customer: names, contacts and groups may not contain control characters")
			}
		}
	}
	return statedb.CustomerRow{Slug: slug, Name: name, BillingContact: billing, IdPGroup: idp, SCIMGroup: scim}, nil
}
