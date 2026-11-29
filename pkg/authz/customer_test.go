package authz

import "testing"

// The customer boundary (Task 20522): one predicate, deny by default across
// customers once a hub has any.
func TestCustomerAllows(t *testing.T) {
	acme := map[string]bool{"cus_acme": true}
	cases := []struct {
		name  string
		t     Tenancy
		owner string
		want  bool
	}{
		// A hub with no customers: no boundary at all, whoever asks.
		{"no customers, unowned", Tenancy{}, "", true},
		{"no customers, a stray owner", Tenancy{}, "cus_acme", true},
		{"no customers, even a confined shape", Tenancy{Confined: true}, "cus_acme", true},

		// The hub's administrators and every caller that is no person.
		{"hub-wide, another customer's", Tenancy{Active: true, HubWide: true}, "cus_bolt", true},
		{"hub-wide, unowned", Tenancy{Active: true, HubWide: true}, "", true},

		// A customer's person reaches their customer's, and nothing else.
		{"confined, own customer", Tenancy{Active: true, Confined: true, Customers: acme}, "cus_acme", true},
		{"confined, another customer", Tenancy{Active: true, Confined: true, Customers: acme}, "cus_bolt", false},
		{"confined, the operator's own", Tenancy{Active: true, Confined: true, Customers: acme}, "", false},
		{"confined to a suspended customer only", Tenancy{Active: true, Confined: true, Customers: nil}, "cus_acme", false},
		{"confined, a nil set reaches nothing", Tenancy{Active: true, Confined: true}, "", false},
		{"confined, in two customers", Tenancy{Active: true, Confined: true,
			Customers: map[string]bool{"cus_acme": true, "cus_bolt": true}}, "cus_bolt", true},
		{"confined, a false entry is no membership", Tenancy{Active: true, Confined: true,
			Customers: map[string]bool{"cus_bolt": false}}, "cus_bolt", false},

		// Somebody in no customer: the operator's own resources only.
		{"in no customer, unowned", Tenancy{Active: true}, "", true},
		{"in no customer, a customer's", Tenancy{Active: true}, "cus_acme", false},
		{"in no customer, a stray set is ignored", Tenancy{Active: true, Customers: acme}, "cus_acme", false},
	}
	for _, c := range cases {
		if got := CustomerAllows(c.t, c.owner); got != c.want {
			t.Errorf("%s: CustomerAllows(%+v, %q) = %v, want %v", c.name, c.t, c.owner, got, c.want)
		}
	}
}

// A confined admin administers nothing of the hub: the ceiling keeps what
// working inside a customer takes and drops the rest, whatever the role.
func TestCustomerCeiling(t *testing.T) {
	admin := FromRoles([]Role{RoleAdmin}, SourceBinding, "carol", GlobalScope)
	capped := CustomerCeiling(admin)
	for _, p := range []Permission{PermProjectRead, PermProjectWrite, PermRunStart, PermRunStop, PermTaskMutate,
		PermExecutorRead, PermViewPrefs, PermSecretOwn} {
		if !capped.Allows(p) {
			t.Errorf("the ceiling dropped %s", p)
		}
	}
	for _, p := range []Permission{PermUserManage, PermConfigWrite, PermAuditRead, PermTokenAdmin, PermSessionAdmin,
		PermExecutorManage, PermSecretGrant, PermSecretRevoke, PermSecretRequest, PermKnowledgeAdmin,
		PermProjectShare, PermProjectReaders, PermSandboxAttach, PermSandboxAttachWrite} {
		if capped.Allows(p) {
			t.Errorf("the ceiling kept %s", p)
		}
	}
	if capped.Role != RoleMaintainer || capped.Source != SourceBinding || capped.SubjectLabel != "carol" {
		t.Errorf("capped decision = %+v", capped)
	}
	// Never a grant: a viewer stays a viewer.
	viewer := CustomerCeiling(FromRoles([]Role{RoleViewer}, SourceBinding, "dan", GlobalScope))
	if viewer.Allows(PermProjectWrite) || !viewer.Allows(PermProjectRead) || viewer.Role != RoleViewer {
		t.Errorf("a viewer under the ceiling = %+v", viewer.Permissions())
	}
	// The allow-all a hub without a role policy gives is capped too.
	open := CustomerCeiling(AllowAll(SourceAuthzDisabled, "erin"))
	if open.Allows(PermUserManage) || !open.Allows(PermRunStart) {
		t.Errorf("allow-all under the ceiling = %+v", open.Permissions())
	}
	if none := CustomerCeiling(Deny(SourceDefaultRole, "x", GlobalScope)); len(none.Permissions()) != 0 || none.Role != RoleNone {
		t.Errorf("a deny under the ceiling = %+v", none)
	}
}

// On their own customer's project a confined caller keeps what their role
// gives them there, but never the organisation's shared credentials.
func TestCustomerProjectCeiling(t *testing.T) {
	scope := Scope{Project: "web", ProjectPath: "/srv/web"}
	admin := CustomerProjectCeiling(FromRoles([]Role{RoleAdmin}, SourceProjectOwner, "ada", scope))
	for _, p := range []Permission{PermProjectRead, PermProjectWrite, PermProjectShare, PermProjectReaders, PermRunStart,
		PermExecutorManage, PermConfigWrite, PermSandboxAttach, PermSecretOwn} {
		if !admin.Allows(p) {
			t.Errorf("the project ceiling dropped %s", p)
		}
	}
	for _, p := range []Permission{PermSecretGrant, PermSecretRevoke, PermSecretRequest} {
		if admin.Allows(p) {
			t.Errorf("the project ceiling kept %s", p)
		}
	}
	if open := CustomerProjectCeiling(AllowAll(SourceAuthzDisabled, "ada")); open.Allows(PermSecretGrant) || !open.Allows(PermRunStart) {
		t.Errorf("allow-all under the project ceiling = %v", open.Permissions())
	}
}
