package cmd

// `cloop customer billing show|connect|invoices|markup|usage` and `cloop
// customer nodes` (Task 20530): what the dashboard's Billing tab shows and
// does, for an administrator on the hub's host.
//
// Like the rest of `cloop customer`, these read and write the hub's control
// plane directly: whoever can run them can already read that database, so they
// check no role and stand for a hub administrator. show, usage and nodes read
// the same figures the dashboard does, from the same functions. connect and
// invoices ask the billing system, with the hub's own credentials from its
// secret store. markup writes the hub's configuration — its overlay with
// --port — and records its audit row. Running hubs are told of every change at
// once, and push it to the dashboards that show it.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/cloudcost"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/customerbudget"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/ui"
)

var customerBillingCmd = &cobra.Command{
	Use:   "billing",
	Short: "Show what a customer spends, link it to Stripe or PayPal, list its invoices",
	Long: `A customer's billing as the dashboard's Billing tab shows it: this month's spend
split into models, the hub's own executor time (with storage and egress) and the
cloud cost of the customer's own nodes — as the hub estimated it, and as the cloud
billed it — against its budget, with how it is billed and its pools.

  cloop customer billing show acme
  cloop customer billing usage acme --from 2026-11-01 --to 2026-11-30 --csv > acme.csv
  cloop customer billing connect acme --provider stripe
  cloop customer billing connect acme --provider paypal --provider-customer-id ACME-REF
  cloop customer billing invoices acme
  cloop customer billing markup acme 12.5 --reason "contract"

Run it from the hub's directory, or pass --workdir; --port names the hub whose
configuration (its billing settings, its overlay) applies.`,
}

// billingCLIConfig is the hub's configuration, overlay included.
func billingCLIConfig(cmd *cobra.Command) (string, int, *config.Config, error) {
	workdir, _ := cmd.Flags().GetString("workdir")
	if workdir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", 0, nil, fmt.Errorf("resolve working directory: %w", err)
		}
		workdir = wd
	}
	port, _ := cmd.Flags().GetInt("port")
	cfg, _, err := config.LoadUIInstance(workdir, port)
	if err != nil {
		return "", 0, nil, fmt.Errorf("load the hub configuration: %w", err)
	}
	return workdir, port, cfg, nil
}

// customerFor finds the customer an argument names, by ID or slug.
func customerFor(cmd *cobra.Command, arg string) (customer.Customer, *statedb.DB, func(), error) {
	store, db, closer, err := openCustomerStore(cmd)
	if err != nil {
		return customer.Customer{}, nil, nil, err
	}
	c, ok := store.Get(arg)
	if !ok {
		closer()
		return customer.Customer{}, nil, nil, fmt.Errorf("there is no customer %s on this hub", strings.TrimSpace(arg))
	}
	return c, db, closer, nil
}

// usd renders a dollar amount for a terminal.
func usd(v float64) string { return "$" + strconv.FormatFloat(v, 'f', 2, 64) }

// cloudMoney renders amounts in several currencies.
func cloudMoney(list []cloudcost.Money) string {
	if len(list) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(list))
	for _, m := range list {
		parts = append(parts, fmt.Sprintf("%s %.2f", m.Currency, m.Amount))
	}
	return strings.Join(parts, " + ")
}

var customerBillingShowCmd = &cobra.Command{
	Use:   "show <customer>",
	Short: "Show a customer's month so far: spend, budget, billing account, pools and alerts",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		asJSON, _ := cmd.Flags().GetBool("json")
		_, _, cfg, err := billingCLIConfig(cmd)
		if err != nil {
			return err
		}
		c, db, closer, err := customerFor(cmd, args[0])
		if err != nil {
			return err
		}
		defer closer()
		ov, err := ui.BillingSummaries(db, ui.BillingSummaryQuery{CustomerID: c.ID, Now: time.Now(), Config: cfg,
			Rates: cliRates(cfg)})
		if err != nil {
			return err
		}
		if len(ov.Customers) != 1 {
			return fmt.Errorf("there is no customer %s on this hub", c.Slug)
		}
		sum := ov.Customers[0]
		if asJSON {
			return printJSON(map[string]any{"period": ov.Period, "from": ov.From, "to": ov.To,
				"hub_currency": ov.HubCurrency, "summary": sum})
		}
		printBillingSummary(ov, sum)
		return nil
	},
}

// cliRates is the hub's billing currency and its rate.
func cliRates(cfg *config.Config) customerbudget.Rates {
	return customerbudget.Rates{Currency: cfg.Billing.CurrencyCode(), USDRate: cfg.Billing.RateFromUSD()}
}

func printBillingSummary(ov ui.BillingOverview, sum ui.BillingCustomerSummary) {
	cu, s := sum.Customer, sum.Spend
	fmt.Printf("%s (%s) — %s, month to date (%s to %s UTC)\n", cu.Name, cu.Slug, ov.Period,
		ov.From.Format("2006-01-02"), ov.To.Format("2006-01-02 15:04"))
	if cu.Status != customer.StatusActive {
		color.New(color.FgYellow).Printf("  The customer is %s.\n", cu.Status)
	}
	fmt.Println()
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "  Total\t%s\n", usd(s.TotalUSD))
	fmt.Fprintf(tw, "  Models\t%s\t%.0f tokens\n", usd(s.ModelUSD), s.ModelTokens)
	fmt.Fprintf(tw, "  Executor time\t%s\twith storage and egress\n", usd(s.RuntimeUSD))
	fmt.Fprintf(tw, "  Cloud, estimated\t%s\t%.1f node-hours the cloud has not billed yet\n", usd(s.CloudEstimatedUSD), s.NodeHours)
	fmt.Fprintf(tw, "  Cloud, billed\t%s\t%s", usd(s.CloudActualUSD), cloudMoney(s.CloudActual))
	if len(s.CloudMarkup) > 0 {
		fmt.Fprintf(tw, " + markup %s", cloudMoney(s.CloudMarkup))
	}
	fmt.Fprintln(tw)
	_ = tw.Flush()
	fmt.Println()
	b := sum.Budget
	switch {
	case len(b.Caps) == 0:
		fmt.Println("  Budget: none")
	default:
		fmt.Printf("  Budget (%s, %s):\n", strings.ToUpper(b.Currency), b.Mode)
		for _, c := range b.Caps {
			stops := "alerts only"
			if c.Stops {
				stops = "stops runs"
			}
			fmt.Printf("    %-8s %s %.2f of %.2f (%.0f%%, %s)\n", c.Scope, c.Source, c.Spent, c.Cap, c.Percent, stops)
		}
	}
	if b.Hold != nil {
		color.New(color.FgRed).Printf("  Its runs are held: %s\n", b.Hold.Detail)
	}
	for _, a := range sum.Alerts {
		when := "pending"
		if !a.AlertedAt.IsZero() {
			when = "alerted " + a.AlertedAt.Local().Format("2006-01-02 15:04")
		}
		fmt.Printf("  Alert: %d%% of the %s cap (%s) — %s\n", a.Threshold, a.Scope, a.Source, when)
	}
	if a := sum.Account; a != nil {
		state := a.State
		if a.Linked {
			state = "linked, " + orDash(a.Status)
		}
		fmt.Printf("  Billed through %s (%s)", a.Provider, state)
		if a.ProviderCustomerID != "" {
			fmt.Printf(" as %s", a.ProviderCustomerID)
		}
		fmt.Println()
	} else {
		fmt.Println("  Not billed through a billing system")
	}
	if st := b.Billing.Status; st != "" && st != "active" {
		color.New(color.FgYellow).Printf("  Billing status: %s\n", st)
	}
	if sum.MarkupPercent > 0 {
		fmt.Printf("  Markup on its cloud cost: %g%%\n", sum.MarkupPercent)
	}
	for _, p := range sum.Pools {
		fmt.Printf("  Pool %s (%s): %d node(s) up, %d ready\n", p.Name, p.Binding, p.Nodes, p.Ready)
	}
	for _, p := range sum.Problems {
		color.New(color.FgYellow).Printf("  Not read: %s\n", p)
	}
}

var customerBillingUsageCmd = &cobra.Command{
	Use:   "usage <customer>",
	Short: "Show a customer's spend over a period: by day, project and pool, and its cloud cost per node",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		asJSON, _ := cmd.Flags().GetBool("json")
		asCSV, _ := cmd.Flags().GetBool("csv")
		fromDay, _ := cmd.Flags().GetString("from")
		toDay, _ := cmd.Flags().GetString("to")
		c, db, closer, err := customerFor(cmd, args[0])
		if err != nil {
			return err
		}
		defer closer()
		from, to, err := ui.BillingPeriodOf(fromDay, toDay, time.Now())
		if err != nil {
			return errors.New(strings.TrimPrefix(err.Error(), "billing: "))
		}
		u, err := ui.BillingUsageFor(db, ui.BillingUsageQuery{CustomerID: c.ID, From: from, To: to, Now: time.Now(),
			Ledger: asJSON || asCSV, AllPools: true})
		if err != nil {
			return err
		}
		switch {
		case asCSV:
			out, err := ui.BillingCSV(u)
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(out)
			return err
		case asJSON:
			return printJSON(u)
		}
		fmt.Printf("%s (%s), %s to %s UTC: %s\n\n", u.Customer.Name, u.Customer.Slug, u.From.Format("2006-01-02"),
			u.To.AddDate(0, 0, -1).Format("2006-01-02"), usd(u.Totals.TotalUSD))
		tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  DAY\tTOTAL\tMODELS\tEXECUTOR TIME\tCLOUD EST.\tCLOUD BILLED")
		for _, d := range u.Days {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n", d.Day.Format("2006-01-02"), usd(d.Spend.TotalUSD), usd(d.Spend.ModelUSD),
				usd(d.Spend.RuntimeUSD), usd(d.Spend.CloudEstimatedUSD), usd(d.Spend.CloudActualUSD+d.Spend.CloudMarkupUSD))
		}
		_ = tw.Flush()
		for _, part := range []struct {
			title string
			list  []ui.BillingSlice
		}{{"By project", u.Projects}, {"By pool", u.Pools}} {
			if len(part.list) == 0 {
				continue
			}
			fmt.Printf("\n%s:\n", part.title)
			tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
			for _, x := range part.list {
				fmt.Fprintf(tw, "  %s\t%s\t%s\n", x.Name, usd(x.Spend.TotalUSD), x.Key)
			}
			_ = tw.Flush()
		}
		if len(u.Nodes) > 0 {
			fmt.Println()
			printBillingNodes(u.Nodes)
		}
		return nil
	},
}

var customerBillingConnectCmd = &cobra.Command{
	Use:   "connect <customer>",
	Short: "Bill a customer through Stripe or PayPal: make its account there, or link one that exists",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		workdir, port, _, err := billingCLIConfig(cmd)
		if err != nil {
			return err
		}
		c, _, closer, err := customerFor(cmd, args[0])
		if err != nil {
			return err
		}
		closer()
		provider, _ := cmd.Flags().GetString("provider")
		ref, _ := cmd.Flags().GetString("provider-customer-id")
		fromRaw, _ := cmd.Flags().GetString("report-from")
		var from time.Time
		if strings.TrimSpace(fromRaw) != "" {
			if from, err = time.Parse(time.RFC3339, strings.TrimSpace(fromRaw)); err != nil {
				return errors.New("--report-from is not an RFC 3339 time, such as 2026-11-01T00:00:00Z")
			}
		}
		a, err := ui.LinkCustomerBilling(context.Background(), ui.HostBillingLink{WorkDir: workdir, Port: port,
			CustomerID: c.ID, Provider: provider, Ref: ref, ReportFrom: from, By: operatorActor()})
		if err != nil && !a.Linked() && a.State == "" {
			return errors.New(ui.BillingErrorText(err))
		}
		switch {
		case a.Linked():
			color.New(color.FgGreen).Printf("%s is billed through %s as %s.\n", c.Label(), a.Provider, a.ProviderCustomerID)
		default:
			fmt.Printf("%s's link to %s is %s: the hub's next billing pass completes it.\n", c.Label(), a.Provider, a.State)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: %s\n", ui.BillingErrorText(err))
		}
		return nil
	},
}

var customerBillingInvoicesCmd = &cobra.Command{
	Use:   "invoices <customer>",
	Short: "List a customer's invoices at its billing system, with links to their pages",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		asJSON, _ := cmd.Flags().GetBool("json")
		limit, _ := cmd.Flags().GetInt("limit")
		workdir, port, _, err := billingCLIConfig(cmd)
		if err != nil {
			return err
		}
		c, _, closer, err := customerFor(cmd, args[0])
		if err != nil {
			return err
		}
		closer()
		invs, err := ui.CustomerInvoices(context.Background(), workdir, port, c.ID, limit)
		if err != nil {
			return errors.New(ui.BillingErrorText(err))
		}
		if asJSON {
			return printJSON(map[string]any{"invoices": invs})
		}
		if len(invs) == 0 {
			fmt.Printf("%s has no invoices yet.\n", c.Label())
			return nil
		}
		printInvoices(invs)
		return nil
	},
}

func printInvoices(invs []billing.Invoice) {
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "INVOICE\tSTATUS\tPERIOD\tTOTAL\tDUE\tPAGE")
	for _, inv := range invs {
		period := inv.Created.Format("2006-01-02")
		if !inv.PeriodStart.IsZero() {
			period = inv.PeriodStart.Format("2006-01-02") + " to " + inv.PeriodEnd.Format("2006-01-02")
		}
		due := "-"
		if !inv.DueDate.IsZero() {
			due = inv.DueDate.Format("2006-01-02")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s %.2f\t%s\t%s\n", orDash(firstOf(inv.Number, inv.ID)), inv.Status, period,
			strings.ToUpper(inv.Currency), float64(inv.Total)/100, due, orDash(inv.HostedURL))
	}
	_ = tw.Flush()
}

func firstOf(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

var customerBillingMarkupCmd = &cobra.Command{
	Use:   "markup <customer> <percent>",
	Short: "Set the markup charged on a customer's cloud cost; 0 removes it",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, _ := cmd.Flags().GetString("reason")
		if strings.TrimSpace(reason) == "" {
			return errors.New("--reason is required: it is recorded in the audit trail")
		}
		pct, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(args[1]), "%"), 64)
		if err != nil {
			return fmt.Errorf("%q is not a per cent", args[1])
		}
		workdir, port, _, err := billingCLIConfig(cmd)
		if err != nil {
			return err
		}
		c, db, closer, err := customerFor(cmd, args[0])
		if err != nil {
			return err
		}
		defer closer()
		ch, err := ui.SetCustomerMarkup(workdir, port, statedb.CustomerRow{ID: c.ID, Slug: c.Slug, Name: c.Name}, pct)
		if err != nil {
			return err
		}
		actor := operatorActor()
		if err := db.AppendAuditEvents([]*statedb.AuditEvent{{Actor: actor, EventType: string(auditaction.ActionCustomerMarkupSet),
			EntityType: "customer", EntityID: c.ID, Payload: statedb.MarshalAuditPayload(map[string]any{
				"customer": c.ID, "slug": c.Slug, "percent": ch.Percent, "previous": ch.Previous, "keys": ch.Keys,
				"via": "cli", "reason": strings.TrimSpace(reason), "os_user": actor})}}); err != nil {
			return fmt.Errorf("the markup is set in %s, but its audit row was not written: %w", ch.File, err)
		}
		if err := ui.AnnounceBillingChange(db, cliOrigin(), c.ID); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not notify running hubs (%v)\n", err)
		}
		if ch.Percent == 0 {
			fmt.Printf("%s is charged no markup on its cloud cost (was %g%%). Written to %s.\n", c.Label(), ch.Previous, ch.File)
		} else {
			fmt.Printf("%s is charged %g%% on its cloud cost (was %g%%). Written to %s.\n", c.Label(), ch.Percent, ch.Previous, ch.File)
		}
		color.New(color.Faint).Println("The cloud's next sync charges it on the days it bills from then.")
		return nil
	},
}

var customerNodesCmd = &cobra.Command{
	Use:   "nodes <customer>",
	Short: "List a customer's executor pools and their dedicated nodes, with the cloud's references",
	Long: `List a customer's executor pools, the dedicated nodes their controllers report,
and each node's hours and estimated cost this month, with the node's Azure
resource ID. --all lists the nodes that went this month as well as the ones up.

  cloop customer nodes acme
  cloop customer nodes acme --all --json`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		asJSON, _ := cmd.Flags().GetBool("json")
		all, _ := cmd.Flags().GetBool("all")
		_, _, cfg, err := billingCLIConfig(cmd)
		if err != nil {
			return err
		}
		c, db, closer, err := customerFor(cmd, args[0])
		if err != nil {
			return err
		}
		defer closer()
		now := time.Now()
		ov, err := ui.BillingSummaries(db, ui.BillingSummaryQuery{CustomerID: c.ID, Now: now, Config: cfg, Rates: cliRates(cfg)})
		if err != nil {
			return err
		}
		from, to, err := ui.BillingPeriodOf("", "", now)
		if err != nil {
			return err
		}
		u, err := ui.BillingUsageFor(db, ui.BillingUsageQuery{CustomerID: c.ID, From: from, To: to, Now: now, AllPools: true})
		if err != nil {
			return err
		}
		nodes := u.Nodes
		if !all {
			live := nodes[:0:0]
			for _, n := range nodes {
				if n.Live {
					live = append(live, n)
				}
			}
			nodes = live
		}
		var pools []ui.BillingPool
		if len(ov.Customers) == 1 {
			pools = ov.Customers[0].Pools
		}
		if asJSON {
			return printJSON(map[string]any{"customer": u.Customer, "pools": pools, "nodes": nodes, "more_nodes": u.MoreNodes})
		}
		if len(pools) == 0 {
			fmt.Printf("%s has no executor pool.\n", c.Label())
		}
		for _, p := range pools {
			fmt.Printf("Pool %s (%s): %d node(s) up, %d ready", p.Name, p.Binding, p.Nodes, p.Ready)
			if len(p.VMSizes) > 0 {
				fmt.Printf(", %s", strings.Join(p.VMSizes, ", "))
			}
			if p.Provisioner != "" {
				fmt.Printf(" (%s)", p.Provisioner)
			}
			fmt.Println()
		}
		if len(nodes) == 0 {
			fmt.Println("No dedicated node is up.")
			return nil
		}
		fmt.Println()
		printBillingNodes(nodes)
		return nil
	},
}

func printBillingNodes(nodes []ui.BillingNode) {
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].Live && !nodes[j].Live })
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NODE\tPOOL\tSIZE\tREGION\tUP\tHOURS\tESTIMATED\tAZURE RESOURCE")
	for _, n := range nodes {
		up := "-"
		if !n.CreatedAt.IsZero() {
			up = n.CreatedAt.Local().Format("2006-01-02 15:04")
		}
		if !n.Live {
			up += " (gone)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%.1f\t%s\t%s\n", orDash(n.NodeName), orDash(firstOf(n.PoolName, n.PoolID)),
			orDash(n.VMSize), orDash(strings.Trim(n.Region+" "+n.Zone, " ")), up, n.Hours, usd(n.EstimatedUSD), orDash(n.ResourceID))
	}
	_ = tw.Flush()
}

// registerCustomerBillingFlags declares the flags of one billing subcommand;
// tests register them on a fresh command.
func registerCustomerBillingFlags(c *cobra.Command, kind string) {
	c.Flags().String("workdir", "", "hub directory holding .cloop/state.db (default: current directory)")
	c.Flags().Int("port", 0, "the hub's port, whose .cloop/config.ui-<port>.yaml overlay applies")
	switch kind {
	case "show", "invoices", "nodes", "usage":
		c.Flags().Bool("json", false, "emit JSON for scripting")
	}
	switch kind {
	case "usage":
		c.Flags().String("from", "", "the period's first day, 2006-01-02 (default: the first of this month)")
		c.Flags().String("to", "", "the period's last day, 2006-01-02 (default: today)")
		c.Flags().Bool("csv", false, "emit every day's ledger totals as CSV, as the dashboard's export does")
	case "connect":
		c.Flags().String("provider", "", "stripe or paypal (default: the hub's billing.provider)")
		c.Flags().String("provider-customer-id", "",
			"link an account that exists instead of making one: a Stripe customer (cus_…) or a PayPal invoice reference")
		c.Flags().String("report-from", "", "the first hour whose usage is reported, RFC 3339 (default: now)")
	case "invoices":
		c.Flags().Int("limit", 24, "how many invoices, 1-100")
	case "markup":
		c.Flags().String("reason", "", "why (required; recorded in the audit trail)")
	case "nodes":
		c.Flags().Bool("all", false, "list the nodes that went this month too")
	}
}

func init() {
	for c, kind := range map[*cobra.Command]string{
		customerBillingShowCmd: "show", customerBillingUsageCmd: "usage", customerBillingConnectCmd: "connect",
		customerBillingInvoicesCmd: "invoices", customerBillingMarkupCmd: "markup", customerNodesCmd: "nodes",
	} {
		registerCustomerBillingFlags(c, kind)
	}
	customerBillingCmd.AddCommand(customerBillingShowCmd, customerBillingUsageCmd, customerBillingConnectCmd,
		customerBillingInvoicesCmd, customerBillingMarkupCmd)
	customerCmd.AddCommand(customerBillingCmd, customerNodesCmd)
}
