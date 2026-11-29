package cmd

// `cloop customer` — customer accounts (Task 20522), for an administrator on
// the hub host.
//
// A customer is the tenant above the hub's people, teams, projects and
// executor pools: once a hub has one, a person who belongs to a customer
// reaches that customer's resources and nothing else, and what a customer owns
// is out of everybody else's reach but the hub administrators'.
//
// The dashboard's /api/customers routes take user.manage, a hub administrator
// and a recent sign-in. This command is the operator's: it writes the hub's
// control-plane database directly, like `cloop hub team`, so whoever can run it
// can already write that database and it checks no role. Every change commits
// together with its audit row (customer.*, via "cli", with the operator's
// --reason) and is then announced on the hub cluster's bus, so running hub
// processes apply it — and close the streams and terminals it shut somebody out
// of — within a poll.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/ui"
)

var customerCmd = &cobra.Command{
	Use:   "customer",
	Short: "Keep the hub's customer accounts: the tenants above people, teams, projects and pools",
	Long: `A customer is a tenant above the hub's people, teams, projects, executors and
executor pools, for a hub one provider runs for several organisations. Once the hub has
a customer, a person who belongs to one reaches that customer's resources and nothing
else — not another customer's, and not the ones no customer owns — whatever role they
hold; what a customer owns is out of everybody else's reach but the hub administrators'.

A person belongs to a customer when they are added to it by name ("member add"), when
their ID token carries the group it follows (--idp-group), or when the identity
provider provisioned them into its SCIM group (--scim-group).

  cloop customer list
  cloop customer show acme
  cloop customer create acme --name "Acme Corp" --billing-contact ap@acme.example \
      --idp-group acme-users --reason "contract signed"
  cloop customer member add acme alice@acme.example --role customer.admin --reason "..."
  cloop customer assign acme --project /srv/projects/acme-web --reason "..."
  cloop customer assign acme --pool <pool-id> --reason "..."
  cloop customer assign none --executor <executor-id> --reason "..."
  cloop customer suspend acme --reason "invoice overdue"
  cloop customer resume acme --reason "paid"
  cloop customer close acme --yes --reason "contract ended"

Suspending a customer stops new runs of its projects and closes its people's open
dashboards and terminals into what it owns until it is resumed; closing is for good.
Run it from the hub's directory, or pass --workdir.`,
}

func openCustomerStore(cmd *cobra.Command) (*customer.Store, *statedb.DB, func(), error) {
	workdir, _ := cmd.Flags().GetString("workdir")
	db, closer, err := openHubDB(workdir)
	if err != nil {
		return nil, nil, nil, err
	}
	store, err := customer.New(db.AsControlPlane())
	if err != nil {
		closer()
		return nil, nil, nil, err
	}
	return store, db, closer, nil
}

// cliCustomerAudit builds the audit rows a CLI customer change commits with.
func cliCustomerAudit(action auditaction.Action, reason string) customer.Audit {
	actor := operatorActor()
	return ui.CustomerAuditRows(actor, "cli", action, map[string]any{"reason": reason, "os_user": actor})
}

// announceCustomers tells running hub processes to apply a customer change
// now. A failure only delays it to their next refresh, so it is a warning.
func announceCustomers(db *statedb.DB, id string) {
	if err := ui.AnnounceCustomersChange(db, cliOrigin(), id); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not notify running hubs (%v); they apply the change within %s\n",
			err, customer.DefaultTTL)
		return
	}
	color.New(color.Faint).Println("Running hub processes apply this at once, and close the streams it shut anybody out of.")
}

// plainCustomerError words a refused customer change for whoever typed the
// command.
func plainCustomerError(err error) error {
	var be *statedb.CustomerBoundaryError
	switch {
	case errors.As(err, &be):
		lines := make([]string, 0, len(be.Pairings)+1)
		lines = append(lines, "refused: that would join two customers —")
		for _, p := range be.Pairings {
			lines = append(lines, "  "+p.String())
		}
		lines = append(lines, "move or unbind those first, or assign the other side to the same customer")
		return errors.New(strings.Join(lines, "\n"))
	case errors.Is(err, statedb.ErrCustomerExists):
		return errors.New("a customer with that slug already exists")
	case errors.Is(err, customer.ErrNotFound):
		return errors.New("there is no such customer on this hub")
	}
	msg := err.Error()
	for _, prefix := range []string{"customer: ", "statedb: "} {
		msg = strings.ReplaceAll(msg, prefix, "")
	}
	return errors.New(msg)
}

func customerFollows(c customer.Customer) string {
	var parts []string
	if c.IdPGroup != "" {
		parts = append(parts, "group "+c.IdPGroup)
	}
	if c.SCIMGroup != "" {
		parts = append(parts, "scim "+c.SCIMGroup)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

var customerListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the hub's customers",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		asJSON, _ := cmd.Flags().GetBool("json")
		store, _, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		all := store.All()
		if asJSON {
			type row struct {
				customer.Customer
				Owns map[string][]string `json:"owns"`
			}
			out := make([]row, 0, len(all))
			for _, c := range all {
				out = append(out, row{Customer: c, Owns: store.Owned(c.ID)})
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"customers": out})
		}
		if len(all) == 0 {
			fmt.Println("This hub has no customers: no customer boundary is in force.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "SLUG\tNAME\tSTATUS\tBY NAME\tFOLLOWS\tPROJECTS\tEXECUTORS\tPOOLS\tTEAMS")
		for _, c := range all {
			owns := store.Owned(c.ID)
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%d\t%d\t%d\t%d\n", c.Slug, truncateField(c.Label(), 30), c.Status,
				len(c.Members), customerFollows(c), len(owns[customer.ResourceProject]), len(owns[customer.ResourceExecutor]),
				len(owns[customer.ResourcePool]), len(owns[customer.ResourceTeam]))
		}
		return w.Flush()
	},
}

var customerShowCmd = &cobra.Command{
	Use:   "show <customer>",
	Short: "Show a customer: its status, people, groups and what it owns",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		asJSON, _ := cmd.Flags().GetBool("json")
		store, _, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		c, ok := store.Get(args[0])
		if !ok {
			return fmt.Errorf("there is no customer %s on this hub", strings.TrimSpace(args[0]))
		}
		owns := store.Owned(c.ID)
		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"customer": c, "owns": owns})
		}
		fmt.Printf("%s (%s, %s)\n", c.Label(), c.Slug, c.ID)
		fmt.Printf("  status: %s", c.Status)
		if !c.StatusChangedAt.IsZero() {
			fmt.Printf(" since %s by %s", c.StatusChangedAt.Local().Format("2006-01-02 15:04"), c.StatusChangedBy)
			if c.StatusReason != "" {
				fmt.Printf(" (%s)", c.StatusReason)
			}
		}
		fmt.Println()
		if c.BillingContact != "" {
			fmt.Printf("  billing contact: %s\n", c.BillingContact)
		}
		fmt.Printf("  follows: %s\n", customerFollows(c))
		fmt.Printf("  by name (%d):\n", len(c.Members))
		for _, m := range c.Members {
			fmt.Printf("    %s  %s, added %s by %s\n", m.IdentityKey, m.Role, m.AddedAt.Local().Format("2006-01-02 15:04"), m.AddedBy)
		}
		for _, kind := range []string{customer.ResourceProject, customer.ResourceExecutor, customer.ResourcePool, customer.ResourceTeam} {
			fmt.Printf("  %ss (%d):\n", kind, len(owns[kind]))
			for _, id := range owns[kind] {
				fmt.Printf("    %s\n", id)
			}
		}
		return nil
	},
}

var customerCreateCmd = &cobra.Command{
	Use:   "create <slug>",
	Short: "Create a customer",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, err := requireReason(mustString(cmd, "reason"))
		if err != nil {
			return err
		}
		warnIfNoSingleSignOn(mustString(cmd, "workdir"))
		store, db, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		first := !store.Any()
		c, err := store.Create(customer.Customer{
			Slug: args[0], Name: mustString(cmd, "name"), BillingContact: mustString(cmd, "billing-contact"),
			IdPGroup: mustString(cmd, "idp-group"), SCIMGroup: mustString(cmd, "scim-group"), CreatedBy: operatorActor(),
		}, cliCustomerAudit(auditaction.ActionCustomerCreate, reason))
		if err != nil {
			return plainCustomerError(err)
		}
		color.New(color.FgGreen).Printf("Created customer %s (%s, %s).\n", c.Slug, c.Label(), c.ID)
		if first {
			fmt.Println("This is the hub's first customer: the customer boundary is now in force. People who belong to a")
			fmt.Println("customer reach only what it owns; resources no customer owns stay with the people in none.")
		}
		announceCustomers(db, c.ID)
		return nil
	},
}

var customerUpdateCmd = &cobra.Command{
	Use:   "update <customer>",
	Short: "Rename a customer, change its billing contact, or the groups it follows",
	Long: `Change a customer's name, billing contact or the groups it follows. A flag left out
keeps its value; an empty one (--idp-group "") clears a link. Relinking changes who
belongs to the customer.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, err := requireReason(mustString(cmd, "reason"))
		if err != nil {
			return err
		}
		store, db, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		c, ok := store.Get(args[0])
		if !ok {
			return fmt.Errorf("there is no customer %s on this hub", strings.TrimSpace(args[0]))
		}
		for flag, field := range map[string]*string{"name": &c.Name, "billing-contact": &c.BillingContact,
			"idp-group": &c.IdPGroup, "scim-group": &c.SCIMGroup} {
			if cmd.Flags().Changed(flag) {
				*field = mustString(cmd, flag)
			}
		}
		c.UpdatedBy = operatorActor()
		stored, _, err := store.Update(c, cliCustomerAudit(auditaction.ActionCustomerUpdate, reason))
		if err != nil {
			return plainCustomerError(err)
		}
		color.New(color.FgGreen).Printf("Updated customer %s: follows %s.\n", stored.Slug, customerFollows(stored))
		announceCustomers(db, stored.ID)
		return nil
	},
}

// customerMoveCmd builds suspend, resume and close.
func customerMoveCmd(verb, short string, action auditaction.Action) *cobra.Command {
	return &cobra.Command{
		Use:   verb + " <customer>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reason, err := requireReason(mustString(cmd, "reason"))
			if err != nil {
				return err
			}
			if verb == "close" {
				if yes, _ := cmd.Flags().GetBool("yes"); !yes {
					return errors.New("closing a customer is for good — it is never reopened. Pass --yes to close it")
				}
			}
			store, db, closer, err := openCustomerStore(cmd)
			if err != nil {
				return err
			}
			defer closer()
			moved, _, err := store.Move(args[0], verb, operatorActor(), reason, cliCustomerAudit(action, reason))
			if err != nil {
				return plainCustomerError(err)
			}
			color.New(color.FgGreen).Printf("Customer %s is %s.\n", moved.Slug, moved.Status)
			switch verb {
			case "suspend":
				fmt.Println("Its projects start no new run, and its people reach none of what it owns, until it is resumed.")
			case "close":
				fmt.Println("What it owns stays out of everybody's reach but the hub administrators', until assigned elsewhere.")
			}
			announceCustomers(db, moved.ID)
			return nil
		},
	}
}

var (
	customerSuspendCmd = customerMoveCmd("suspend", "Suspend a customer: its projects start no new run, its people reach nothing of it",
		auditaction.ActionCustomerSuspend)
	customerResumeCmd = customerMoveCmd("resume", "Resume a suspended customer", auditaction.ActionCustomerResume)
	customerCloseCmd  = customerMoveCmd("close", "Close a customer for good", auditaction.ActionCustomerClose)
)

var customerAssignCmd = &cobra.Command{
	Use:   "assign <customer|none> (--project <path|name> | --executor <id> | --pool <id> | --team <slug>)",
	Short: "Move a project, executor, executor pool or team to a customer, or off one",
	Long: `Make a customer the owner of one project, executor, executor pool or team, or — with
"none" — of none. A pool's runners and a device's virtual executors belong to their
pool's and their device's customer, and a project's features to their project's.

Refused, naming each pairing, when the move would leave a project bound to another
customer's executor or pool, shared with another customer's team, or on the readers
list of another customer's project. Nothing is assigned to a closed customer.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, err := requireReason(mustString(cmd, "reason"))
		if err != nil {
			return err
		}
		kind, resource, err := assignTarget(cmd)
		if err != nil {
			return err
		}
		store, db, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		who := strings.TrimSpace(args[0])
		if strings.EqualFold(who, "none") || who == "-" {
			who = ""
		}
		if kind == customer.ResourceProject {
			if resource, err = registeredProject(resource, mustString(cmd, "workdir")); err != nil {
				return err
			}
		}
		a, err := store.Assign(kind, resource, who, operatorActor(), cliCustomerAudit(auditaction.ActionCustomerAssign, reason))
		if err != nil {
			return plainCustomerError(err)
		}
		label := func(id string) string {
			if id == "" {
				return "no customer"
			}
			if c, ok := store.Get(id); ok {
				return c.Slug
			}
			return id
		}
		if a.PrevCustomerID == a.CustomerID {
			fmt.Printf("%s %s already belongs to %s.\n", a.Kind, a.ID, label(a.CustomerID))
			return nil
		}
		color.New(color.FgGreen).Printf("%s %s now belongs to %s (was %s).\n", a.Kind, a.ID, label(a.CustomerID), label(a.PrevCustomerID))
		announceCustomers(db, a.CustomerID)
		return nil
	},
}

// assignTarget reads which one resource `customer assign` names.
func assignTarget(cmd *cobra.Command) (string, string, error) {
	var kind, resource string
	for _, f := range []struct{ flag, kind string }{{"project", customer.ResourceProject},
		{"executor", customer.ResourceExecutor}, {"pool", customer.ResourcePool}, {"team", customer.ResourceTeam}} {
		v := strings.TrimSpace(mustString(cmd, f.flag))
		if v == "" {
			continue
		}
		if kind != "" {
			return "", "", errors.New("name one resource: --project, --executor, --pool or --team")
		}
		kind, resource = f.kind, v
	}
	if kind == "" {
		return "", "", errors.New("name the resource to assign: --project <path|name>, --executor <id>, --pool <id> or --team <slug>")
	}
	return kind, resource, nil
}

// registeredProject resolves a project the hub lists — by its path or its
// registry name — to its path. The hub's own directory counts too.
func registeredProject(raw, workdir string) (string, error) {
	entries, err := multiui.Load()
	if err != nil {
		return "", fmt.Errorf("read the project registry: %w", err)
	}
	abs, absErr := filepath.Abs(raw)
	var byName []string
	for _, e := range entries {
		if e.IsFeature() {
			continue
		}
		if absErr == nil && e.Path == abs {
			return e.Path, nil
		}
		if e.Name == raw {
			byName = append(byName, e.Path)
		}
	}
	switch len(byName) {
	case 1:
		return byName[0], nil
	case 0:
	default:
		return "", fmt.Errorf("%d projects are called %s — name one by its path", len(byName), raw)
	}
	if hub := strings.TrimSpace(workdir); absErr == nil {
		if hub == "" {
			hub, _ = os.Getwd()
		}
		if h, err := filepath.Abs(hub); err == nil && h == abs {
			return abs, nil
		}
	}
	return "", fmt.Errorf("there is no project %s on this hub — name a registered project (not a feature) by its path or name", raw)
}

var customerMemberCmd = &cobra.Command{
	Use:   "member",
	Short: "Add people to a customer by name, or take them off",
}

var customerMemberAddCmd = &cobra.Command{
	Use:   "add <customer> <identity>",
	Short: "Add a person to a customer by name, or change their role on it",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, err := requireReason(mustString(cmd, "reason"))
		if err != nil {
			return err
		}
		store, db, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		m, prev, err := store.PutMember(args[0], args[1], mustString(cmd, "role"), operatorActor(),
			cliCustomerAudit(auditaction.ActionCustomerMemberAdd, reason))
		if err != nil {
			return plainCustomerError(err)
		}
		c, _ := store.Get(args[0])
		switch {
		case prev != nil && prev.Role == m.Role:
			fmt.Printf("%s is already in %s, as %s.\n", m.IdentityKey, c.Slug, m.Role)
			return nil
		case prev != nil:
			color.New(color.FgGreen).Printf("%s is now %s of %s (was %s).\n", m.IdentityKey, m.Role, c.Slug, prev.Role)
		default:
			color.New(color.FgGreen).Printf("Added %s to %s as %s.\n", m.IdentityKey, c.Slug, m.Role)
		}
		announceCustomers(db, c.ID)
		return nil
	},
}

var customerMemberRemoveCmd = &cobra.Command{
	Use:   "remove <customer> <identity>",
	Short: "Take a person off a customer by name",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, err := requireReason(mustString(cmd, "reason"))
		if err != nil {
			return err
		}
		store, db, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		removed, err := store.RemoveMember(args[0], args[1], cliCustomerAudit(auditaction.ActionCustomerMemberRemove, reason))
		if err != nil {
			return plainCustomerError(err)
		}
		c, _ := store.Get(args[0])
		if removed == nil {
			// Somebody one of its administrators took off it is held at the
			// boundary (Task 20523); the operator's removal lets them go.
			released, err := store.Release(args[0], args[1], cliCustomerAudit(auditaction.ActionCustomerMemberRelease, reason))
			if err != nil {
				return plainCustomerError(err)
			}
			if !released {
				return fmt.Errorf("%s is not in %s by name", strings.TrimSpace(args[1]), c.Slug)
			}
			color.New(color.FgGreen).Printf("Let %s go: no longer held at %s's boundary.\n", strings.TrimSpace(args[1]), c.Slug)
			announceCustomers(db, c.ID)
			return nil
		}
		color.New(color.FgGreen).Printf("Removed %s from %s.\n", removed.IdentityKey, c.Slug)
		if c.IdPGroup != "" || c.SCIMGroup != "" {
			fmt.Printf("They stay in it while the customer follows %s and they are in that group.\n", customerFollows(c))
		}
		announceCustomers(db, c.ID)
		return nil
	},
}

// registerCustomerFlags declares the flags of one customer subcommand; tests
// register them on a fresh command.
func registerCustomerFlags(c *cobra.Command, kind string) {
	c.Flags().String("workdir", "", "hub directory holding .cloop/state.db (default: current directory)")
	switch kind {
	case "list", "show":
		c.Flags().Bool("json", false, "emit JSON for scripting")
		return
	case "create", "update":
		c.Flags().String("name", "", "how the customer is shown (default: its slug)")
		c.Flags().String("billing-contact", "", "who receives the invoices")
		c.Flags().String("idp-group", "", "everyone whose ID token carries this group claim value belongs to the customer")
		c.Flags().String("scim-group", "", "everyone provisioned into this SCIM group belongs to the customer")
	case "close":
		c.Flags().Bool("yes", false, "confirm: a closed customer is never reopened")
	case "assign":
		c.Flags().String("project", "", "a project, by its path or registry name")
		c.Flags().String("executor", "", "an executor, by its id")
		c.Flags().String("pool", "", "an executor pool, by its id")
		c.Flags().String("team", "", "a team, by its slug")
	case "member add":
		c.Flags().String("role", customer.RoleMember, "customer.admin or customer.member")
	}
	c.Flags().String("reason", "", "why (required; recorded in the audit trail)")
}

func init() {
	for c, kind := range map[*cobra.Command]string{
		customerListCmd: "list", customerShowCmd: "show", customerCreateCmd: "create", customerUpdateCmd: "update",
		customerSuspendCmd: "suspend", customerResumeCmd: "resume", customerCloseCmd: "close",
		customerAssignCmd: "assign", customerMemberAddCmd: "member add", customerMemberRemoveCmd: "member remove",
	} {
		registerCustomerFlags(c, kind)
	}
	customerMemberCmd.AddCommand(customerMemberAddCmd, customerMemberRemoveCmd)
	customerCmd.AddCommand(customerListCmd, customerShowCmd, customerCreateCmd, customerUpdateCmd,
		customerSuspendCmd, customerResumeCmd, customerCloseCmd, customerAssignCmd, customerMemberCmd)
	rootCmd.AddCommand(customerCmd)
}
