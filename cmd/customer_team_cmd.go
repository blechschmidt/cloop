package cmd

// `cloop customer team …` and the people commands beside `cloop customer
// member add|remove` (Task 20523): what a customer's administrators do from
// Settings → Customer — its teams, the projects each is shared with, its
// people and their invitations — for an operator on the hub host.
//
// Like the rest of `cloop customer` these write the hub's control-plane
// database directly, so whoever can run them can already write it and they
// check no role. Each change commits with the audit rows the dashboard's
// routes write (via "cli", with the operator's --reason) and is announced on
// the hub cluster's bus, so running hub processes apply it — and close the
// streams it shut anybody out of — within a poll.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/hubteam"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/projectmember"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/ui"
)

var customerTeamCmd = &cobra.Command{
	Use:   "team",
	Short: "Keep a customer's teams and the projects each is shared with",
	Long: `A customer's teams hold its own people and are shared only with its own projects.
"everyone" names the customer's built-in team of everyone in it. A customer's
administrators keep the same teams from Settings → Customer.

  cloop customer team list acme
  cloop customer team create acme payments --name "Payments" --reason "..."
  cloop customer team add acme payments bob@acme.example --reason "..."
  cloop customer team share acme payments /srv/projects/acme-web --role operator --reason "..."
  cloop customer team share acme everyone acme-web --role viewer --reason "..."
  cloop customer team unshare acme payments acme-web --reason "..."
  cloop customer team delete acme payments --reason "..."`,
}

// customerTeamContext opens both stores and resolves the customer.
type customerTeamContext struct {
	db        *statedb.DB
	customers *customer.Store
	teams     *hubteam.Store
	c         customer.Customer
	closer    func()
}

func openCustomerTeams(cmd *cobra.Command, idOrSlug string) (*customerTeamContext, error) {
	store, db, closer, err := openCustomerStore(cmd)
	if err != nil {
		return nil, err
	}
	c, ok := store.Get(idOrSlug)
	if !ok {
		closer()
		return nil, fmt.Errorf("there is no customer %s on this hub", strings.TrimSpace(idOrSlug))
	}
	teams, err := hubteam.New(db.AsControlPlane())
	if err != nil {
		closer()
		return nil, err
	}
	return &customerTeamContext{db: db, customers: store, teams: teams, c: c, closer: closer}, nil
}

// team resolves one of the customer's own teams; with builtin, "everyone" and
// the customer's id name its team of everyone in it.
func (x *customerTeamContext) team(slug string, builtin bool) (hubteam.Team, error) {
	slug = hubteam.NormalizeSlug(slug)
	if slug == hubteam.Everyone || slug == x.c.ID {
		if !builtin {
			return hubteam.Team{}, fmt.Errorf("everyone in %s is its built-in team: it cannot be changed, deleted or given members", x.c.Slug)
		}
		return hubteam.CustomerTeam(x.c.ID, x.c.Label()), nil
	}
	t, ok := x.teams.Get(slug)
	if !ok || t.CustomerID != x.c.ID {
		// Named without the customer's prefix its teams are created under.
		if full, err := ui.CustomerTeamSlug(x.c, slug); err == nil {
			if prefixed, okp := x.teams.Get(full); okp && prefixed.CustomerID == x.c.ID {
				return prefixed, nil
			}
		}
		return hubteam.Team{}, fmt.Errorf("%s has no team %s", x.c.Slug, slug)
	}
	return t, nil
}

// project resolves one of the customer's own registered projects.
func (x *customerTeamContext) project(raw, workdir string) (hubProject, error) {
	path, err := registeredProject(raw, workdir)
	if err != nil {
		return hubProject{}, err
	}
	if owner := x.customers.ProjectOwner(path); owner != x.c.ID {
		return hubProject{}, fmt.Errorf("%s is not %s's project: a customer's team is shared only with its own projects", path, x.c.Slug)
	}
	name := path
	if entries, err := multiui.Load(); err == nil {
		for _, e := range entries {
			if e.Path == path {
				name = e.Name
			}
		}
	}
	return hubProject{Name: name, Path: path}, nil
}

func announceTeam(db *statedb.DB, slug string) {
	if err := ui.AnnounceTeamsChange(db, cliOrigin(), slug); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not notify running hubs (%v); they apply the change within %s\n",
			err, hubteam.DefaultTTL)
	}
}

func cliCustomerTeamAudit(c customer.Customer, action auditaction.Action, reason string) hubteam.Audit {
	actor := operatorActor()
	return ui.TeamAuditRows(actor, "cli", action, map[string]any{"customer": c.ID, "reason": reason, "os_user": actor})
}

var customerTeamListCmd = &cobra.Command{
	Use:   "list <customer>",
	Short: "List a customer's teams, its built-in team first, with the projects each is shared with",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		x, err := openCustomerTeams(cmd, args[0])
		if err != nil {
			return err
		}
		defer x.closer()
		shares, err := teamShares(x.db)
		if err != nil {
			return err
		}
		teams := []hubteam.Team{hubteam.CustomerTeam(x.c.ID, x.c.Label())}
		for _, t := range x.teams.All() {
			if t.CustomerID == x.c.ID {
				teams = append(teams, t)
			}
		}
		if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
			type row struct {
				hubteam.Team
				Builtin  bool                   `json:"builtin,omitempty"`
				Projects []projectmember.Member `json:"projects"`
			}
			out := make([]row, 0, len(teams))
			for _, t := range teams {
				out = append(out, row{Team: t, Builtin: t.Builtin(), Projects: nonNilMembers(shares[t.Slug])})
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"customer": x.c.ID, "teams": out})
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "SLUG\tNAME\tBY NAME\tFOLLOWS\tSHARED WITH")
		for _, t := range teams {
			byName, follows := fmt.Sprint(len(t.Members)), teamFollows(t)
			slug := t.Slug
			if t.Builtin() {
				byName, follows, slug = "-", "everyone in "+x.c.Slug, "everyone"
			}
			var with []string
			for _, m := range shares[t.Slug] {
				with = append(with, m.ProjectPath+" ("+string(m.Role)+")")
			}
			sort.Strings(with)
			if len(with) == 0 {
				with = []string{"-"}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", slug, truncateField(t.Label(), 30), byName, follows, strings.Join(with, ", "))
		}
		return w.Flush()
	},
}

var customerTeamCreateCmd = &cobra.Command{
	Use:   "create <customer> <slug>",
	Short: "Create a team the customer owns",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, err := requireReason(mustString(cmd, "reason"))
		if err != nil {
			return err
		}
		x, err := openCustomerTeams(cmd, args[0])
		if err != nil {
			return err
		}
		defer x.closer()
		if hubteam.NormalizeSlug(args[1]) == hubteam.Everyone {
			return fmt.Errorf("everyone names %s's built-in team of everyone in it: give the team another name", x.c.Slug)
		}
		slug, err := ui.CustomerTeamSlug(x.c, args[1])
		if err != nil {
			return plainTeamError(err)
		}
		t, err := x.teams.Create(hubteam.Team{Slug: slug, Name: mustString(cmd, "name"), Description: mustString(cmd, "description"),
			IdPGroup: mustString(cmd, "idp-group"), SCIMGroup: mustString(cmd, "scim-group"), CreatedBy: operatorActor(), CustomerID: x.c.ID},
			cliCustomerTeamAudit(x.c, auditaction.ActionTeamCreate, reason))
		if err != nil {
			return plainTeamError(err)
		}
		color.New(color.FgGreen).Printf("Created team %s (%s) for %s.\n", t.Slug, t.Label(), x.c.Slug)
		announceTeam(x.db, t.Slug)
		announceCustomers(x.db, x.c.ID)
		return nil
	},
}

var customerTeamUpdateCmd = &cobra.Command{
	Use:   "update <customer> <slug>",
	Short: "Rename one of a customer's teams, or change the groups it follows",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, err := requireReason(mustString(cmd, "reason"))
		if err != nil {
			return err
		}
		x, err := openCustomerTeams(cmd, args[0])
		if err != nil {
			return err
		}
		defer x.closer()
		t, err := x.team(args[1], false)
		if err != nil {
			return err
		}
		for flag, field := range map[string]*string{"name": &t.Name, "description": &t.Description,
			"idp-group": &t.IdPGroup, "scim-group": &t.SCIMGroup} {
			if cmd.Flags().Changed(flag) {
				*field = mustString(cmd, flag)
			}
		}
		t.UpdatedBy = operatorActor()
		stored, _, err := x.teams.Update(t, cliCustomerTeamAudit(x.c, auditaction.ActionTeamUpdate, reason))
		if err != nil {
			return plainTeamError(err)
		}
		color.New(color.FgGreen).Printf("Updated team %s: %s, follows %s.\n", stored.Slug, stored.Label(), teamFollows(stored))
		announceTeam(x.db, stored.Slug)
		return nil
	},
}

var customerTeamDeleteCmd = &cobra.Command{
	Use:   "delete <customer> <slug>",
	Short: "Delete one of a customer's teams, and every project share naming it",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, err := requireReason(mustString(cmd, "reason"))
		if err != nil {
			return err
		}
		x, err := openCustomerTeams(cmd, args[0])
		if err != nil {
			return err
		}
		defer x.closer()
		t, err := x.team(args[1], false)
		if err != nil {
			return err
		}
		_, shares, err := x.teams.Delete(t.Slug, cliCustomerTeamAudit(x.c, auditaction.ActionTeamDelete, reason))
		if err != nil {
			return plainTeamError(err)
		}
		color.New(color.FgGreen).Printf("Deleted team %s; %d project share(s) ended with it.\n", t.Slug, len(shares))
		for _, sh := range shares {
			announceMembershipChange(x.db, sh.ProjectPath)
		}
		announceTeam(x.db, t.Slug)
		announceCustomers(x.db, x.c.ID)
		return nil
	},
}

// customerTeamMemberCmd builds add and remove.
func customerTeamMemberCmd(add bool) *cobra.Command {
	use, short := "add <customer> <slug> <identity>", "Put a person in the customer on one of its teams"
	if !add {
		use, short = "remove <customer> <slug> <identity>", "Take a person off one of a customer's teams"
	}
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			reason, err := requireReason(mustString(cmd, "reason"))
			if err != nil {
				return err
			}
			x, err := openCustomerTeams(cmd, args[0])
			if err != nil {
				return err
			}
			defer x.closer()
			t, err := x.team(args[1], false)
			if err != nil {
				return err
			}
			if !add {
				removed, err := x.teams.RemoveMember(t.Slug, args[2], cliCustomerTeamAudit(x.c, auditaction.ActionTeamMemberRemove, reason))
				if err != nil {
					return plainTeamError(err)
				}
				if removed == nil {
					return fmt.Errorf("%s is not on %s by name", strings.TrimSpace(args[2]), t.Slug)
				}
				color.New(color.FgGreen).Printf("Took %s off %s.\n", removed.IdentityKey, t.Slug)
				announceTeam(x.db, t.Slug)
				return nil
			}
			key, err := hubteam.ParseMemberKey(args[2])
			if err != nil {
				return plainTeamError(err)
			}
			if !inCustomerByName(x.c, key) && x.c.IdPGroup == "" && x.c.SCIMGroup == "" {
				return fmt.Errorf("%s is not in %s: a customer's teams hold its own people — add or invite them to the customer first", key, x.c.Slug)
			}
			m, existed, err := x.teams.AddMember(t.Slug, key, operatorActor(), cliCustomerTeamAudit(x.c, auditaction.ActionTeamMemberAdd, reason))
			if err != nil {
				return plainTeamError(err)
			}
			if existed {
				fmt.Printf("%s is already on %s.\n", m.IdentityKey, t.Slug)
				return nil
			}
			color.New(color.FgGreen).Printf("Put %s on %s.\n", m.IdentityKey, t.Slug)
			announceTeam(x.db, t.Slug)
			return nil
		},
	}
}

func inCustomerByName(c customer.Customer, key string) bool {
	for _, m := range c.Members {
		if m.IdentityKey == key {
			return true
		}
	}
	return false
}

// customerTeamShareCmd builds share and unshare.
func customerTeamShareCmd(share bool) *cobra.Command {
	use, short := "share <customer> <slug|everyone> <project>", "Share one of the customer's projects with one of its teams, at a role"
	if !share {
		use, short = "unshare <customer> <slug|everyone> <project>", "Stop sharing one of the customer's projects with a team"
	}
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			reason, err := requireReason(mustString(cmd, "reason"))
			if err != nil {
				return err
			}
			x, err := openCustomerTeams(cmd, args[0])
			if err != nil {
				return err
			}
			defer x.closer()
			t, err := x.team(args[1], true)
			if err != nil {
				return err
			}
			p, err := x.project(args[2], mustString(cmd, "workdir"))
			if err != nil {
				return err
			}
			members, err := projectmember.New(x.db)
			if err != nil {
				return err
			}
			key := hubteam.ShareKey(t.Slug)
			if !share {
				removed, err := members.Revoke(p.Path, key, customerShareCLIAudit(x.c, p, reason, auditaction.ActionProjectMemberRevoke))
				if err != nil {
					return err
				}
				if removed == nil {
					return fmt.Errorf("%s is not shared with %s", p.Path, t.Label())
				}
				color.New(color.FgGreen).Printf("Stopped sharing %s with %s.\n", p.Name, t.Label())
				announceMembershipChange(x.db, p.Path)
				return nil
			}
			role, err := projectmember.ParseGrantableRole(mustString(cmd, "role"))
			if err != nil {
				return errors.New(strings.TrimPrefix(err.Error(), "projectmember: "))
			}
			stored, prev, err := members.Grant(projectmember.Member{ProjectPath: p.Path, IdentityKey: key, Role: role,
				GrantedBy: operatorActor()}, customerShareCLIAudit(x.c, p, reason, ""))
			if err != nil {
				return plainCustomerError(err)
			}
			if prev != nil && prev.Role != stored.Role {
				color.New(color.FgGreen).Printf("%s is now shared with %s as %s (was %s).\n", p.Name, t.Label(), stored.Role, prev.Role)
			} else {
				color.New(color.FgGreen).Printf("Shared %s with %s as %s.\n", p.Name, t.Label(), stored.Role)
			}
			announceMembershipChange(x.db, p.Path)
			return nil
		},
	}
}

// customerShareCLIAudit is cliMemberAudit for a share made from a customer's
// side: the same project_member rows, naming the customer.
func customerShareCLIAudit(c customer.Customer, p hubProject, reason string, force auditaction.Action) projectmember.Audit {
	inner := cliMemberAudit(p, reason, force)
	return func(prev, next *projectmember.Member) ([]*statedb.AuditEvent, error) {
		evs, err := inner(prev, next)
		for _, ev := range evs {
			var payload map[string]any
			if json.Unmarshal([]byte(ev.Payload), &payload) == nil {
				payload["customer"] = c.ID
				if b, err := json.Marshal(payload); err == nil {
					ev.Payload = string(b)
				}
			}
		}
		return evs, err
	}
}

// ── people ───────────────────────────────────────────────────────────────────

var customerMemberListCmd = &cobra.Command{
	Use:   "list <customer>",
	Short: "List the people in a customer by name, and the groups it follows",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store, _, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		c, ok := store.Get(args[0])
		if !ok {
			return fmt.Errorf("there is no customer %s on this hub", strings.TrimSpace(args[0]))
		}
		if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"customer": c.ID, "members": c.Members, "held": c.Held,
				"idp_group": c.IdPGroup, "scim_group": c.SCIMGroup})
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "IDENTITY\tROLE\tADDED\tBY")
		for _, m := range c.Members {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", m.IdentityKey, m.Role, m.AddedAt.Local().Format("2006-01-02 15:04"), m.AddedBy)
		}
		if err := w.Flush(); err != nil {
			return err
		}
		if f := customerFollows(c); f != "-" {
			fmt.Printf("Also in it, as members: everyone in %s.\n", f)
		}
		for _, h := range c.Held {
			fmt.Printf("Held: %s, taken off by %s on %s; reaches nothing until let go (cloop customer member remove %s %s).\n",
				h.IdentityKey, h.DepartedBy, h.DepartedAt.Local().Format("2006-01-02"), c.Slug, h.IdentityKey)
		}
		return nil
	},
}

var customerMemberInviteCmd = &cobra.Command{
	Use:   "invite <customer> <email>",
	Short: "Invite a person into a customer by email, and print the link to send them",
	Long: `Create an invitation and print its link. The person joins when they open the link and sign
in through the hub's identity provider as that address. The link works once, for that
address, until it expires (--expires, 1h to 30 days, default 7 days); the hub keeps only
a SHA-256 of the token in it, so it is printed here and never again. A new invitation to
the same address replaces any it has pending.`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, err := requireReason(mustString(cmd, "reason"))
		if err != nil {
			return err
		}
		expires, err := parseInvitationExpiry(mustString(cmd, "expires"))
		if err != nil {
			return err
		}
		store, _, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		actor := operatorActor()
		inv, token, superseded, err := store.Invite(args[0], args[1], mustString(cmd, "role"), expires, actor, "",
			ui.CustomerInvitationAuditRows(actor, "cli", auditaction.ActionCustomerInvitationCreate,
				map[string]any{"reason": reason, "os_user": actor}))
		if err != nil {
			return plainCustomerError(err)
		}
		c, _ := store.Get(inv.CustomerID)
		color.New(color.FgGreen).Printf("Invited %s into %s as %s, until %s.\n", inv.Email, c.Slug, inv.Role,
			inv.ExpiresAt.Local().Format("2006-01-02 15:04"))
		if len(superseded) > 0 {
			fmt.Printf("It replaces %d pending invitation(s) to the same address, whose links no longer work.\n", len(superseded))
		}
		fmt.Println("Send them this link (shown once; it works once, for that address):")
		fmt.Println()
		fmt.Println("  " + invitationLink(mustString(cmd, "hub-url"), mustString(cmd, "workdir"), token))
		fmt.Println()
		return nil
	},
}

// parseInvitationExpiry reads --expires: a Go duration, or whole days as "7d".
func parseInvitationExpiry(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	if days, ok := strings.CutSuffix(raw, "d"); ok {
		var n int
		if _, err := fmt.Sscanf(days, "%d", &n); err != nil || n <= 0 || fmt.Sprint(n) != days {
			return 0, fmt.Errorf("--expires %q: give a number of days like 7d, or a duration like 48h", raw)
		}
		return customer.ClampInvitationTTL(time.Duration(n) * 24 * time.Hour)
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("--expires %q: give a number of days like 7d, or a duration like 48h", raw)
	}
	return customer.ClampInvitationTTL(d)
}

// invitationLink is the link to send: the hub's public address — --hub-url,
// else ui.external_url, else the origin of ui.oidc.redirect_url — and the
// token in its fragment. Without an address it is a path to append to one.
func invitationLink(hubURL, workdir, token string) string {
	base := strings.TrimRight(strings.TrimSpace(hubURL), "/")
	if base == "" {
		dir := strings.TrimSpace(workdir)
		if dir == "" {
			dir, _ = os.Getwd()
		}
		if cfg, err := config.Load(dir); err == nil && cfg != nil {
			if public, _ := cfg.UI.PublicURL(); public != "" {
				if u, err := url.Parse(public); err == nil && u.Scheme != "" && u.Host != "" {
					base = u.Scheme + "://" + u.Host
				}
			}
		}
	}
	if base == "" {
		return "<your hub's address>/invite#" + token
	}
	return base + "/invite#" + token
}

var customerMemberInvitationsCmd = &cobra.Command{
	Use:   "invitations <customer>",
	Short: "List a customer's invitations, newest first",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store, _, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		list, err := store.Invitations(args[0], 0)
		if err != nil {
			return plainCustomerError(err)
		}
		if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"invitations": list})
		}
		if len(list) == 0 {
			fmt.Println("No invitations.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tEMAIL\tROLE\tSTATUS\tEXPIRES\tBY")
		for _, inv := range list {
			status := inv.Status
			if inv.Status == customer.InvitationAccepted {
				status += " " + inv.AcceptedAt.Local().Format("2006-01-02")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", inv.ID, inv.Email, inv.Role, status,
				inv.ExpiresAt.Local().Format("2006-01-02 15:04"), inv.CreatedBy)
		}
		return w.Flush()
	},
}

var customerMemberUninviteCmd = &cobra.Command{
	Use:   "uninvite <customer> <invitation-id>",
	Short: "Withdraw a pending invitation: its link stops working",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, err := requireReason(mustString(cmd, "reason"))
		if err != nil {
			return err
		}
		store, _, closer, err := openCustomerStore(cmd)
		if err != nil {
			return err
		}
		defer closer()
		actor := operatorActor()
		inv, changed, err := store.RevokeInvitation(args[0], args[1], actor,
			ui.CustomerInvitationAuditRows(actor, "cli", auditaction.ActionCustomerInvitationRevoke,
				map[string]any{"reason": reason, "os_user": actor}))
		if err != nil {
			return plainCustomerError(err)
		}
		if !changed {
			fmt.Printf("Invitation %s was withdrawn already.\n", inv.ID)
			return nil
		}
		color.New(color.FgGreen).Printf("Withdrew the invitation of %s (%s).\n", inv.Email, inv.ID)
		return nil
	},
}

// registerCustomerTeamFlags declares the flags of one subcommand of this file.
func registerCustomerTeamFlags(c *cobra.Command, kind string) {
	c.Flags().String("workdir", "", "hub directory holding .cloop/state.db (default: current directory)")
	switch kind {
	case "list":
		c.Flags().Bool("json", false, "emit JSON for scripting")
		return
	case "create", "update":
		c.Flags().String("name", "", "how the team is shown (default: its slug)")
		c.Flags().String("description", "", "what the team is for")
		c.Flags().String("idp-group", "", "everyone whose ID token carries this group claim value is on the team")
		c.Flags().String("scim-group", "", "everyone provisioned into this SCIM group is on the team")
	case "share":
		c.Flags().String("role", "viewer", "the role the team holds on the project: viewer, operator, maintainer or admin")
	case "invite":
		c.Flags().String("role", customer.RoleMember, "customer.admin or customer.member")
		c.Flags().String("expires", "7d", "how long the link works: days like 7d, or a duration like 48h (1h to 30d)")
		c.Flags().String("hub-url", "", "the hub's public address for the link (default: ui.external_url, else the sign-in callback's)")
	}
	c.Flags().String("reason", "", "why (required; recorded in the audit trail)")
}

func init() {
	for c, kind := range map[*cobra.Command]string{
		customerTeamListCmd: "list", customerTeamCreateCmd: "create", customerTeamUpdateCmd: "update",
		customerTeamDeleteCmd: "delete", customerMemberListCmd: "list", customerMemberInviteCmd: "invite",
		customerMemberInvitationsCmd: "list", customerMemberUninviteCmd: "uninvite",
	} {
		registerCustomerTeamFlags(c, kind)
	}
	teamAdd, teamRemove := customerTeamMemberCmd(true), customerTeamMemberCmd(false)
	share, unshare := customerTeamShareCmd(true), customerTeamShareCmd(false)
	for c, kind := range map[*cobra.Command]string{teamAdd: "add", teamRemove: "remove", share: "share", unshare: "unshare"} {
		registerCustomerTeamFlags(c, kind)
	}
	customerTeamCmd.AddCommand(customerTeamListCmd, customerTeamCreateCmd, customerTeamUpdateCmd, customerTeamDeleteCmd,
		teamAdd, teamRemove, share, unshare)
	customerMemberCmd.AddCommand(customerMemberListCmd, customerMemberInviteCmd, customerMemberInvitationsCmd, customerMemberUninviteCmd)
	customerCmd.AddCommand(customerTeamCmd)
}
