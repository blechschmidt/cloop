package cmd

// `cloop cost cloud sync|report` — the cloud's bill for customer-dedicated
// nodes, passed through to the customers (Task 20526).
//
// The hub's cluster leader estimates the dedicated nodes' hours as they run and
// once a day replaces the estimates with the cloud's billed figures
// (pkg/cloudcost). `sync` does both now, from this terminal; `report` reads
// what is recorded. Like `cloop usage report`, both work on the hub's
// control-plane database directly, so they are for an administrator on the hub
// host. `sync` signs in to the cloud with the hub's own credential, opened from
// the hub's secret store with the hub's root key: run it where the hub runs.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/cloudcost"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

var costCloudCmd = &cobra.Command{
	Use:   "cloud",
	Short: "Pass the cloud's bill for customers' dedicated nodes through to them",
	Long: `With cloud_cost configured, the hub records what the cloud bills for executor
pools' dedicated nodes in each customer's usage: an estimate of each node-hour as
the nodes run, priced from the cloud's public price list, replaced once a day by
what the cloud actually billed, attributed by the cloop-customer and cloop-pool
tags and checked against the hub's own record of each pool. Cost no customer can
be attributed is the provider's overhead, reported and never spread.

  cloop cost cloud sync                  # estimate and sync now
  cloop cost cloud sync --dry-run        # read and attribute the billed cost, write nothing
  cloop cost cloud report --customer acme --from 2026-11-01 --to 2026-12-01

Run it from the hub's directory, or pass --workdir.`,
}

var costCloudSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Estimate the dedicated nodes' new hours and sync the cloud's billed cost now",
	Long: `Estimate the hours the dedicated nodes ran that are not estimated yet, then ask the
cloud what it billed and record it, replacing the estimates of the days its figures
cover. The hub's cluster leader does both on its own (estimates every quarter hour,
the sync once cloud_cost.sync_interval has passed); this runs them now, which is
safe beside the leader: each day and each hour is recorded once whoever records it.

The sync asks about the last cloud_cost.requery_days days again (default 3), since
the cloud's figures arrive late and are revised; --days asks about more.
--dry-run reads and attributes the billed cost and prints it, and writes nothing.`,
	Args: cobra.NoArgs,
	RunE: runCostCloudSync,
}

var costCloudReportCmd = &cobra.Command{
	Use:   "report",
	Short: "Show each customer's cloud cost: billed, markup and estimated, and the provider's overhead",
	Long: `Show each customer's cloud cost over a period: what the cloud billed, the markup
charged on it (a line of its own), the estimate of the days the cloud has not billed
yet, and each day's status — estimated, billed and still revisable, or billed. Last,
the provider's overhead: the cost no customer could be attributed, by reason and with
its largest lines.

--from and --to take a date (midnight UTC) and are read to whole days. --from defaults
to the start of this month, --to to the end of today. --customer takes a customer's
slug or ID, "provider" for the pools no customer owns, or "provider-overhead".`,
	Args: cobra.NoArgs,
	RunE: runCostCloudReport,
}

func init() {
	registerCostCloudFlags(costCloudSyncCmd, "sync")
	registerCostCloudFlags(costCloudReportCmd, "report")
	costCloudCmd.AddCommand(costCloudSyncCmd, costCloudReportCmd)
	costCmd.AddCommand(costCloudCmd)
}

// registerCostCloudFlags gives c the flags of `cloop cost cloud <kind>`.
func registerCostCloudFlags(c *cobra.Command, kind string) {
	c.Flags().String("workdir", "", "hub directory holding .cloop/state.db (default: current directory)")
	c.Flags().Int("port", defaultUIPort, "read the configuration of the hub on this port, merging its "+
		".cloop/config.ui-<port>.yaml overlay as `cloop ui --port` does; 0 reads config.yaml alone")
	c.Flags().Bool("json", false, "emit JSON for scripting")
	switch kind {
	case "sync":
		c.Flags().Int("days", 0, "ask about this many past days (default: the window the sync works out)")
		c.Flags().Bool("dry-run", false, "read and attribute the billed cost, and write nothing")
	case "report":
		c.Flags().String("customer", "", `a customer's slug or ID, "provider" or "provider-overhead" (default: all)`)
		c.Flags().String("from", "", "start of the period, a date (default: the start of this month, UTC)")
		c.Flags().String("to", "", "end of the period, exclusive, a date (default: the end of today, UTC)")
		c.Flags().Int("lines", 20, "how many of the overhead's largest lines to list")
	}
}

// costCloudConfig loads the hub's cloud_cost section, and says why it is off.
func costCloudConfig(cmd *cobra.Command) (string, *config.Config, error) {
	workdir, _ := cmd.Flags().GetString("workdir")
	if workdir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", nil, fmt.Errorf("resolve working directory: %w", err)
		}
		workdir = wd
	}
	port, _ := cmd.Flags().GetInt("port")
	cfg, _, err := config.LoadUIInstance(workdir, port)
	if err != nil {
		return "", nil, fmt.Errorf("load the hub configuration: %w", err)
	}
	return workdir, cfg, nil
}

// costCloudOff explains a cloud_cost section that is off.
func costCloudOff(cfg *config.Config) error {
	for _, r := range cfg.LoadRepairs() {
		if r.SwitchedOff == "cloud_cost" {
			return fmt.Errorf("cloud_cost in %s was %s", r.File, r.Detail)
		}
	}
	return errors.New("cloud_cost names no provider in this hub's configuration; see docs/guides/cloud-costs.md")
}

func runCostCloudSync(cmd *cobra.Command, _ []string) error {
	workdir, cfg, err := costCloudConfig(cmd)
	if err != nil {
		return err
	}
	if !cfg.CloudCost.Enabled() {
		return costCloudOff(cfg)
	}
	db, closer, err := openHubDB(workdir)
	if err != nil {
		return err
	}
	defer closer()
	// The client secret is opened from the hub's secret store when the
	// sign-in needs it, and only then.
	var broker *secretbroker.Broker
	var brokerCloser func()
	defer func() {
		if brokerCloser != nil {
			brokerCloser()
		}
	}()
	secret := func(ref string) ([]byte, error) {
		if broker == nil {
			b, c, err := openHubBroker(workdir)
			if err != nil {
				return nil, err
			}
			broker, brokerCloser = b, c
		}
		return broker.HubCredential(ref)
	}
	provider, err := cloudcost.FromConfig(cfg.CloudCost, secret, cloudcost.AzureConfig{})
	if err != nil {
		return err
	}
	settings, problems, err := cloudcost.SettingsFromConfig(db, cfg.CloudCost)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	engine := cloudcost.NewEngine(db, provider, costCloudBy(), settings)
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	days, _ := cmd.Flags().GetInt("days")
	asJSON, _ := cmd.Flags().GetBool("json")
	out := struct {
		Estimate *cloudcost.EstimateResult `json:"estimate,omitempty"`
		Sync     cloudcost.SyncResult      `json:"sync"`
		Warnings []string                  `json:"warnings,omitempty"`
	}{}
	if len(problems) > 0 {
		out.Warnings = append(out.Warnings, "cloud_cost.markup_percent: "+strings.Join(problems, "; ")+
			"; no markup is charged there")
	}
	if !dryRun && cfg.CloudCost.EstimatesOn() {
		est, err := engine.Estimate(ctx)
		out.Estimate = &est
		if err != nil {
			out.Warnings = append(out.Warnings, "estimating: "+err.Error())
		}
	}
	res, syncErr := engine.Sync(ctx, cloudcost.SyncOptions{Days: days, DryRun: dryRun})
	out.Sync = res
	if asJSON {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return err
		}
	} else {
		printCloudSync(cmd, out.Estimate, res, out.Warnings)
	}
	return syncErr
}

// costCloudBy names this terminal in what it records.
func costCloudBy() string {
	host, _ := os.Hostname()
	return fmt.Sprintf("cli %s pid %d", host, os.Getpid())
}

// printCloudSync renders a sync for a terminal.
func printCloudSync(cmd *cobra.Command, est *cloudcost.EstimateResult, res cloudcost.SyncResult, warnings []string) {
	out := cmd.OutOrStdout()
	bold := color.New(color.Bold)
	faint := color.New(color.Faint)
	for _, w := range warnings {
		_, _ = color.New(color.FgYellow).Fprintf(out, "warning: %s\n", w)
	}
	if est != nil {
		fmt.Fprintf(out, "Estimated %.1f node-hour(s) of %d node(s) (%d event(s) written)", est.Hours, est.Nodes, est.Recorded)
		if est.Unpriced > 0 {
			fmt.Fprintf(out, ", %.1f with no published price", est.Unpriced)
		}
		if est.Billed > 0 {
			fmt.Fprintf(out, "; %.1f left out, their days billed already", est.Billed)
		}
		fmt.Fprintln(out)
		if len(est.Waiting) > 0 {
			_, _ = faint.Fprintf(out, "  waiting for the price of: %s\n", strings.Join(est.Waiting, ", "))
		}
	}
	verb := "Synced"
	if res.DryRun {
		verb = "Read (dry run, nothing written)"
	}
	_, _ = bold.Fprintf(out, "%s %s %s, %s to %s: %d billed line(s)\n", verb, res.Provider, res.Scope,
		res.From.Format("2006-01-02"), res.To.AddDate(0, 0, -1).Format("2006-01-02"), res.Lines)
	for _, n := range res.Notes {
		_, _ = faint.Fprintf(out, "  (%s)\n", n)
	}
	if res.Throttled > 0 {
		_, _ = faint.Fprintf(out, "  the cloud asked the hub to wait %d time(s)\n", res.Throttled)
	}
	if !res.DryRun {
		fmt.Fprintf(out, "  %d estimate(s) replaced, %d figure(s) posted, %d withdrawn\n", res.Reversed, res.Posted, res.Withdrawn)
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, d := range res.Days {
		state := "not billed yet"
		if d.Covered {
			state = "billed"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%d line(s)\t", d.Day.Format("2006-01-02"), state, d.Lines)
		var parts []string
		for _, f := range d.Customers {
			who := f.CustomerID
			if f.Kind == metering.KindCloudCostMarkup {
				who += " markup"
			}
			parts = append(parts, who+" "+cloudcost.FormatMoney(f.Currency, f.Amount))
		}
		fmt.Fprintf(tw, "%s\n", strings.Join(parts, ", "))
	}
	_ = tw.Flush()
	if len(res.Unattributed) > 0 {
		var parts []string
		for _, cur := range sortedMoneyKeys(res.Unattributed) {
			parts = append(parts, cloudcost.FormatMoney(cur, res.Unattributed[cur]))
		}
		fmt.Fprintf(out, "  attributed to no customer (provider overhead): %s\n", strings.Join(parts, ", "))
	}
}

// sortedMoneyKeys returns m's currencies in order.
func sortedMoneyKeys(m map[string]float64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// costCloudCustomer resolves --customer to the id the record keeps.
func costCloudCustomer(db *statedb.DB, v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" || v == metering.ProviderBucket || v == metering.OverheadBucket {
		return v, nil
	}
	rows, err := db.ListCustomers()
	if err != nil {
		return "", fmt.Errorf("read the hub's customers: %w", err)
	}
	for _, c := range rows {
		if c.ID == v || strings.EqualFold(c.Slug, v) {
			return c.ID, nil
		}
	}
	return "", fmt.Errorf("no customer %q on this hub (see `cloop customer list`; \"provider\" is the pools no "+
		"customer owns, \"provider-overhead\" the cost attributed to nobody)", v)
}

func runCostCloudReport(cmd *cobra.Command, _ []string) error {
	workdir, cfg, err := costCloudConfig(cmd)
	if err != nil {
		return err
	}
	db, closer, err := openHubDB(workdir)
	if err != nil {
		return err
	}
	defer closer()
	customerFlag, _ := cmd.Flags().GetString("customer")
	customer, err := costCloudCustomer(db, customerFlag)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	from := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	to := now.Truncate(24*time.Hour).AddDate(0, 0, 1)
	if v, _ := cmd.Flags().GetString("from"); strings.TrimSpace(v) != "" {
		if from, err = parseUsageTime("from", v); err != nil {
			return err
		}
	}
	if v, _ := cmd.Flags().GetString("to"); strings.TrimSpace(v) != "" {
		if to, err = parseUsageTime("to", v); err != nil {
			return err
		}
	}
	if !to.After(from) {
		return fmt.Errorf("--to (%s) must be after --from (%s)", to.Format("2006-01-02"), from.Format("2006-01-02"))
	}
	lines, _ := cmd.Flags().GetInt("lines")
	provider := cfg.CloudCost.ProviderName()
	rep, err := cloudcost.BuildReport(db, cloudcost.ReportQuery{Provider: provider, CustomerID: customer, From: from,
		To: to, RequeryDays: cfg.CloudCost.EffectiveRequeryDays(), MaxLines: lines}, now)
	if err != nil {
		return err
	}
	if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	printCloudReport(cmd, rep, cfg.CloudCost.Enabled())
	return nil
}

// moneyList renders amounts in their currencies, with the cloud's USD figure
// for those not in USD.
func moneyList(ms []cloudcost.Money) string {
	if len(ms) == 0 {
		return "none"
	}
	var parts []string
	for _, m := range ms {
		s := cloudcost.FormatMoney(m.Currency, m.Amount)
		if m.Currency != metering.UnitUSD && m.USDKnown {
			s += " (" + cloudcost.FormatMoney(metering.UnitUSD, m.USD) + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

// printCloudReport renders rep for a terminal.
func printCloudReport(cmd *cobra.Command, rep cloudcost.Report, enabled bool) {
	out := cmd.OutOrStdout()
	bold := color.New(color.Bold)
	faint := color.New(color.Faint)
	_, _ = bold.Fprintf(out, "Cloud cost (%s) from %s to %s UTC\n", rep.Provider, rep.From.Format("2006-01-02"),
		rep.To.AddDate(0, 0, -1).Format("2006-01-02"))
	if !enabled {
		_, _ = faint.Fprintln(out, "  (cloud_cost is off on this hub: what is shown was recorded while it was on)")
	}
	for _, s := range rep.Syncs {
		age := time.Duration(s.Age * float64(time.Second)).Round(time.Minute)
		switch {
		case s.LastSuccessAt.IsZero():
			_, _ = faint.Fprintf(out, "  %s: no sync has succeeded yet", s.Scope)
		default:
			_, _ = faint.Fprintf(out, "  %s: last synced %s (%s ago)", s.Scope, s.LastSuccessAt.Format("2006-01-02 15:04"), age)
		}
		if s.LastError != "" && s.LastAttemptAt.After(s.LastSuccessAt) {
			_, _ = faint.Fprintf(out, "; the last attempt failed: %s", s.LastError)
		}
		fmt.Fprintln(out)
	}
	if len(rep.Customers) == 0 && (rep.Overhead == nil || len(rep.Overhead.Billed) == 0) {
		fmt.Fprintln(out, "\nNo cloud cost recorded in this period.")
		return
	}
	for _, c := range rep.Customers {
		fmt.Fprintln(out)
		title := c.Slug
		if title == "" {
			title = c.CustomerID
		}
		if c.Name != "" && c.Name != title {
			title += " (" + c.Name + ")"
		}
		_, _ = bold.Fprintf(out, "%s", title)
		if c.CustomerID != metering.ProviderBucket && c.CustomerID != metering.OverheadBucket {
			_, _ = faint.Fprintf(out, "  %s", c.CustomerID)
		}
		fmt.Fprintln(out)
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, "  billed by the cloud\t%s\n", moneyList(c.Billed))
		if len(c.Markup) > 0 {
			label := "markup"
			if c.MarkupPercent > 0 {
				label = fmt.Sprintf("markup %g%%", c.MarkupPercent)
			}
			fmt.Fprintf(tw, "  %s (a line of its own)\t%s\n", label, moneyList(c.Markup))
		}
		if c.Estimated.NodeHours > 0 {
			fmt.Fprintf(tw, "  estimated, not billed yet\t%.1f node-h  %s\n", c.Estimated.NodeHours,
				cloudcost.FormatMoney(metering.UnitUSD, c.Estimated.USD))
		}
		if c.Replaced.NodeHours > 0 {
			fmt.Fprintf(tw, "  estimate the bill replaced\t%.1f node-h  %s\n", c.Replaced.NodeHours,
				cloudcost.FormatMoney(metering.UnitUSD, c.Replaced.USD))
		}
		_ = tw.Flush()
		if len(c.Days) > 0 {
			tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			for _, d := range c.Days {
				status := map[string]string{cloudcost.DayEstimated: "estimated", cloudcost.DayBilled: "billed",
					cloudcost.DayBilledRevisable: "billed, may change"}[d.Status]
				figure := moneyList(d.Billed)
				estimate := fmt.Sprintf("%.1f node-h  %s", d.Estimated.NodeHours,
					cloudcost.FormatMoney(metering.UnitUSD, d.Estimated.USD))
				switch {
				case d.Status == cloudcost.DayEstimated:
					figure = estimate
				case d.Estimated.NodeHours > 0:
					figure += "  + estimated " + estimate
				}
				extra := ""
				if len(d.Markup) > 0 {
					extra = "  + markup " + moneyList(d.Markup)
				}
				fmt.Fprintf(tw, "    %s\t%s\t%s%s\n", d.Day.Format("2006-01-02"), status, figure, extra)
			}
			_ = tw.Flush()
		}
	}
	if o := rep.Overhead; o != nil && (len(o.Billed) > 0 || len(o.Lines) > 0) {
		fmt.Fprintln(out)
		_, _ = bold.Fprintf(out, "Provider overhead (attributed to no customer)  %s\n", moneyList(o.Billed))
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, r := range o.ByReason {
			fmt.Fprintf(tw, "  %s\t%s\t%d line(s)\n", r.Reason, moneyList(r.Billed), r.Lines)
		}
		_ = tw.Flush()
		if len(o.Lines) > 0 {
			_, _ = faint.Fprintln(out, "  largest lines:")
			tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			for _, l := range o.Lines {
				fmt.Fprintf(tw, "    %s\t%s\t%s\t%s\n", l.Day.Format("2006-01-02"), cloudcost.FormatMoney(l.Currency, l.Cost),
					l.Reason, l.ResourceID)
			}
			_ = tw.Flush()
			if o.MoreLines > 0 {
				_, _ = faint.Fprintf(out, "  … and %d more (--lines, or --json)\n", o.MoreLines)
			}
		}
	}
}
