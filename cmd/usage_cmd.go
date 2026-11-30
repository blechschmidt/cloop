package cmd

// `cloop usage report` — what each customer used, from the hub's usage ledger
// (Task 20524).
//
// The hub records every customer's model spend, executor time, storage and
// egress as it observes them (pkg/metering). This command reads the ledger in
// the hub's control-plane database directly, like `cloop customer`, so it is
// for an administrator on the hub host: whoever can run it can already read
// that database.

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/cloudcost"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/janitor"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

var usageCmd = &cobra.Command{
	Use:   "usage",
	Short: "Report what each customer used: model spend, executor time, storage and egress",
	Long: `The hub records what each customer used as it happens: model spend at the model
relay, the CI relay and from each run's cost rows, executor time from each run's dispatch
to its end, the capacity of executor pools' volumes by the hour, and the bytes runs move
through the egress proxy. Usage of a project, pool or CI rule that no customer owns is
recorded under "provider".

  cloop usage report
  cloop usage report --customer acme --from 2026-11-01 --to 2026-12-01
  cloop usage report --customer provider --json

Run it from the hub's directory, or pass --workdir.`,
}

var usageReportCmd = &cobra.Command{
	Use:   "report",
	Short: "Show each customer's usage over a period, per kind and per project",
	Long: `Show each customer's usage over a period: the total of each kind of usage, its
price as the hub recorded it, and the same per project.

--from and --to take a date (2026-11-01, midnight UTC) or an RFC 3339 time, and are
read to whole hours. --from defaults to the start of this month and --to to now.
--customer takes a customer's slug or id, "provider" for the usage no customer owns, or
"provider-overhead" for cloud cost attributed to nobody; without it every customer is
shown.`,
	Args: cobra.NoArgs,
	RunE: runUsageReport,
}

func init() {
	usageReportCmd.Flags().String("workdir", "", "hub directory holding .cloop/state.db (default: current directory)")
	usageReportCmd.Flags().String("customer", "", `a customer's slug or id, or "provider" (default: every customer)`)
	usageReportCmd.Flags().String("from", "", "start of the period: a date or an RFC 3339 time (default: the start of this month, UTC)")
	usageReportCmd.Flags().String("to", "", "end of the period, exclusive: a date or an RFC 3339 time (default: now)")
	usageReportCmd.Flags().Bool("json", false, "emit JSON for scripting")
	usageCmd.AddCommand(usageReportCmd)
	rootCmd.AddCommand(usageCmd)
}

// parseUsageTime reads a --from or --to value: a date, midnight UTC, or an
// RFC 3339 time.
func parseUsageTime(flag, v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if t, err := time.Parse("2006-01-02", v); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("--%s %q is neither a date (2006-01-02) nor an RFC 3339 time", flag, v)
}

// usageCustomerID resolves --customer to the id the ledger records.
func usageCustomerID(db *statedb.DB, v string) (string, error) {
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
	return "", fmt.Errorf("no customer %q on this hub (see `cloop customer list`; \"provider\" is the usage no customer owns)", v)
}

func runUsageReport(cmd *cobra.Command, _ []string) error {
	workdir, _ := cmd.Flags().GetString("workdir")
	db, closer, err := openHubDB(workdir)
	if err != nil {
		return err
	}
	defer closer()
	customerFlag, _ := cmd.Flags().GetString("customer")
	customerID, err := usageCustomerID(db, customerFlag)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	from := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	to := now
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
		return fmt.Errorf("--to (%s) must be after --from (%s)", to.Format(time.RFC3339), from.Format(time.RFC3339))
	}
	// The hourly rollups are kept as the janitor keeps them; a period
	// reaching past that is read in whole days there.
	dir := workdir
	if dir == "" {
		dir, _ = os.Getwd()
	}
	cfg, _ := config.Load(dir)
	pol := janitor.PolicyFromConfig(cfg)
	rep, err := metering.BuildReport(db, metering.Query{CustomerID: customerID, From: from, To: to,
		HourlyMaxAge: pol.UsageHourlyMaxAge}, now)
	if err != nil {
		return err
	}
	if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	printUsageReport(cmd, rep)
	return nil
}

// printUsageReport renders rep for a terminal.
func printUsageReport(cmd *cobra.Command, rep metering.Report) {
	out := cmd.OutOrStdout()
	bold := color.New(color.Bold)
	faint := color.New(color.Faint)
	_, _ = bold.Fprintf(out, "Usage from %s to %s UTC\n", rep.From.Format("2006-01-02 15:04"), rep.To.Format("2006-01-02 15:04"))
	for _, n := range rep.Notes {
		_, _ = faint.Fprintf(out, "  (%s)\n", n)
	}
	if len(rep.Customers) == 0 {
		fmt.Fprintln(out, "\nNo usage recorded in this period.")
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
		if c.CustomerID != metering.ProviderBucket {
			_, _ = faint.Fprintf(out, "  %s", c.CustomerID)
		}
		fmt.Fprintf(out, "  %s\n", usageUSD(c.AmountUSD))
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, k := range c.Usage {
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", k.Kind, usageQuantity(k.Unit, k.Quantity), usagePriced(k))
		}
		_ = tw.Flush()
		if len(c.Projects) > 1 || (len(c.Projects) == 1 && c.Projects[0].Project != "") {
			_, _ = faint.Fprintln(out, "  by project:")
			tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			for _, p := range c.Projects {
				name := p.Project
				if name == "" {
					name = "(no project)"
				}
				fmt.Fprintf(tw, "    %s\t%s\n", name, usageUSD(p.AmountUSD))
			}
			_ = tw.Flush()
		}
	}
	fmt.Fprintln(out)
	_, _ = bold.Fprintf(out, "Total %s\n", usageUSD(rep.AmountUSD))
}

// usageUSD renders an amount.
func usageUSD(v float64) string {
	if v != 0 && v < 0.01 && v > -0.01 {
		return fmt.Sprintf("$%.4f", v)
	}
	return fmt.Sprintf("$%.2f", v)
}

// usagePriced renders a kind's amount, or nothing for one with no price or
// whose quantity is the amount itself.
func usagePriced(k metering.KindUsage) string {
	if k.AmountUSD == 0 || k.Kind == metering.KindModelCostUSD || (metering.InCurrency(k.Kind) && k.Unit == metering.UnitUSD) {
		return ""
	}
	return usageUSD(k.AmountUSD)
}

// usageQuantity renders a quantity in its unit.
func usageQuantity(unit string, q float64) string {
	switch unit {
	case metering.UnitUSD:
		return usageUSD(q)
	case metering.UnitTokens:
		return fmt.Sprintf("%s tokens", usageThousands(int64(q+0.5)))
	case metering.UnitSeconds:
		if q >= 3600 {
			return fmt.Sprintf("%.1f h", q/3600)
		}
		if q >= 60 {
			return fmt.Sprintf("%.1f min", q/60)
		}
		return fmt.Sprintf("%.0f s", q)
	case metering.UnitGBHours:
		return fmt.Sprintf("%.2f GiB-h", q)
	case metering.UnitNodeHours:
		return fmt.Sprintf("%.1f node-h", q)
	case metering.UnitBytes:
		const k = 1024.0
		switch {
		case q >= k*k*k:
			return fmt.Sprintf("%.2f GiB", q/(k*k*k))
		case q >= k*k:
			return fmt.Sprintf("%.1f MiB", q/(k*k))
		case q >= k:
			return fmt.Sprintf("%.1f KiB", q/k)
		}
		return fmt.Sprintf("%.0f B", q)
	}
	if metering.IsCurrencyUnit(unit) {
		return cloudcost.FormatMoney(unit, q)
	}
	return fmt.Sprintf("%g %s", q, unit)
}

// usageThousands renders n with thousands separators.
func usageThousands(n int64) string {
	s := fmt.Sprint(n)
	if n < 0 {
		return "-" + usageThousands(-n)
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}
