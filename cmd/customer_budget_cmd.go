package cmd

// `cloop customer budget show|set` — a customer's monthly budget, prepaid
// credit and billing status (Task 20527), for an administrator on the hub host.
//
// Like the rest of `cloop customer`, this writes the hub's control-plane
// database directly: whoever can run it can already write that database, so
// it checks no role and stands for a hub administrator. Every change commits
// with its audit row (customer.budget.*, customer.credit.grant,
// customer.billing.set; via "cli", with the operator's --reason) and is then
// announced on the hub cluster's bus, so running hubs re-evaluate the
// customer at once.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/customerbudget"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/ui"
)

var customerBudgetCmd = &cobra.Command{
	Use:   "budget",
	Short: "Keep a customer's monthly budget, prepaid credit and billing status",
	Long: `A customer's budget is a set of monthly caps in the hub's billing currency, one per
scope: model (model spend), compute (the hub's own executor time, storage and
egress), cloud (the cloud's bill for the customer's dedicated nodes, passed
through) and total. In hard_stop mode a reached cap holds the customer's runs:
new ones are refused, running ones stop at their next task boundary, and its
executor pools start no runner and grow no node. In allow_overage mode the caps
only alert. Alerts go out once per threshold (50, 80 and 100 per cent by
default), cap and month, through the approvals notifier's webhooks.

Prepaid credit is drawn down by every spend from the first grant on, and holds
the customer's runs once used up. A billing status of past_due or suspended
holds them too. A hold of reached caps alone lifts when the month ends, and the
hub resumes the runs it paused then; the others lift when the credit is added
or the account is settled.

Months are calendar months in UTC. Cloud spend is estimated until the cloud's
billing reports the day, about a day later, so a cap is approximate by up to a
day of cloud spend.

  cloop customer budget show acme
  cloop customer budget set acme --total 5000 --model 3000 --mode hard_stop --reason "contract"
  cloop customer budget set acme --thresholds 50,80,95,100 --reason "..."
  cloop customer budget set acme --clear model --reason "..."
  cloop customer budget set acme --credit-add 1000 --credit-note "PO 4711" --reason "..."
  cloop customer budget set acme --billing-status past_due --reason "invoice 2026-11 overdue"
  cloop customer budget set acme --internal --model 2000 --reason "on behalf of acme's admin"

Run it from the hub's directory, or pass --workdir; --port names the hub whose
configuration (billing.currency) applies.`,
}

// budgetCLIRates reads the hub's billing currency, overlay included.
func budgetCLIRates(cmd *cobra.Command) (customerbudget.Rates, error) {
	workdir, _ := cmd.Flags().GetString("workdir")
	if workdir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return customerbudget.Rates{}, fmt.Errorf("resolve working directory: %w", err)
		}
		workdir = wd
	}
	port, _ := cmd.Flags().GetInt("port")
	cfg, _, err := config.LoadUIInstance(workdir, port)
	if err != nil {
		return customerbudget.Rates{}, fmt.Errorf("load the hub configuration: %w", err)
	}
	return customerbudget.Rates{Currency: cfg.Billing.CurrencyCode(), USDRate: cfg.Billing.RateFromUSD()}, nil
}

var customerBudgetShowCmd = &cobra.Command{
	Use:   "show <customer>",
	Short: "Show a customer's budget, this month's spend, its credit, billing status and hold",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		asJSON, _ := cmd.Flags().GetBool("json")
		rates, err := budgetCLIRates(cmd)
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
		st, err := customerbudget.Read(db, c.ID, c.Slug, rates, time.Now())
		if err != nil {
			return err
		}
		grants, err := db.ListCustomerCreditGrants(c.ID)
		if err != nil {
			return err
		}
		recorded, held, err := db.GetCustomerBudgetHold(c.ID)
		if err != nil {
			return err
		}
		if asJSON {
			out := map[string]any{"customer": map[string]string{"id": c.ID, "slug": c.Slug, "name": c.Label()},
				"status": st, "hub_currency": rates.HubCurrency()}
			list := make([]customerbudget.CreditGrant, 0, len(grants))
			for _, g := range grants {
				list = append(list, customerbudget.GrantFromRow(g))
			}
			out["credit_grants"] = list
			if row, found, err := db.GetCustomerBudget(c.ID); err == nil && found {
				out["budget"] = customerbudget.BudgetFromRow(row)
			}
			if held {
				out["recorded_hold"] = recorded
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		}
		printCustomerBudget(c, st, grants)
		return nil
	},
}

// printCustomerBudget renders a customer's budget for a terminal.
func printCustomerBudget(c customer.Customer, st customerbudget.Status, grants []statedb.CustomerCreditGrantRow) {
	cur := strings.ToUpper(st.Currency)
	fmt.Printf("%s (%s) — budget period %s (%s to %s UTC)\n", c.Label(), c.Slug, st.Period,
		st.PeriodStart.Format("2006-01-02"), st.PeriodEnd.Format("2006-01-02"))
	switch {
	case st.Hold != nil:
		color.New(color.FgRed).Printf("  HELD (%s): %s\n", st.Hold.Code, st.Hold.Detail)
	default:
		color.New(color.FgGreen).Println("  not held: its runs may start")
	}
	fmt.Printf("  billing status: %s", st.Billing.Status)
	if st.Billing.Reason != "" {
		fmt.Printf(" (%s)", st.Billing.Reason)
	}
	if !st.Billing.ChangedAt.IsZero() {
		fmt.Printf(", since %s by %s", st.Billing.ChangedAt.Local().Format("2006-01-02 15:04"), st.Billing.ChangedBy)
	}
	fmt.Println()
	if !st.HasBudget {
		fmt.Println("  no budget: nothing caps its spend")
	} else {
		fmt.Printf("  mode: %s; alert thresholds: %s; currency: %s\n", st.Mode, joinInts(st.Thresholds, "%"), cur)
	}
	fmt.Printf("  spent this month: total %s, model %s, compute %s, cloud %s %s\n",
		customerbudget.Amount(st.Spend[customerbudget.ScopeTotal]), customerbudget.Amount(st.Spend[customerbudget.ScopeModel]),
		customerbudget.Amount(st.Spend[customerbudget.ScopeCompute]), customerbudget.Amount(st.Spend[customerbudget.ScopeCloud]), cur)
	for _, cs := range st.Caps {
		mark := ""
		switch {
		case cs.Reached && cs.Stops:
			mark = "  REACHED — holds runs"
		case cs.Reached:
			mark = "  reached — overage allowed"
		}
		fmt.Printf("    %-8s %-8s cap %s, spent %s (%.1f%%)%s\n", cs.Source, cs.Scope, customerbudget.Money(cs.Cap, cur),
			customerbudget.Amount(cs.Spent), cs.Percent, mark)
	}
	if st.Credit != nil {
		fmt.Printf("  prepaid credit: %s granted, %s used, %s left since %s%s\n", customerbudget.Money(st.Credit.Granted, cur),
			customerbudget.Amount(st.Credit.Used), customerbudget.Amount(st.Credit.Remaining),
			st.Credit.Since.Format("2006-01-02"), map[bool]string{true: "  USED UP — holds runs", false: ""}[st.Credit.Exhausted])
		for _, g := range grants {
			fmt.Printf("    #%d %s %s by %s %s\n", g.ID, g.GrantedAt.Local().Format("2006-01-02 15:04"),
				customerbudget.Money(g.Amount, g.Currency), g.GrantedBy, g.Note)
		}
	}
	for _, u := range st.Unconverted {
		color.New(color.FgYellow).Printf("  left out: %s billed in %s, which the hub cannot convert into %s\n",
			customerbudget.Amount(u.Amount), strings.ToUpper(u.Currency), cur)
	}
	if st.Problem != "" {
		color.New(color.FgYellow).Printf("  problem: %s\n", st.Problem)
	}
	color.New(color.Faint).Printf("  %s\n", st.Note)
}

func joinInts(v []int, suffix string) string {
	if len(v) == 0 {
		return "none"
	}
	parts := make([]string, len(v))
	for i, n := range v {
		parts[i] = strconv.Itoa(n) + suffix
	}
	return strings.Join(parts, ", ")
}

// parseThresholds reads "50,80,100".
func parseThresholds(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "none" {
		return []int{}, nil
	}
	var out []int
	for _, part := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(part), "%"))
		if err != nil {
			return nil, fmt.Errorf("--thresholds: %q is not a whole percentage", part)
		}
		out = append(out, n)
	}
	return customerbudget.NormalizeThresholds(out)
}

var customerBudgetSetCmd = &cobra.Command{
	Use:   "set <customer>",
	Short: "Set a customer's caps, mode, thresholds, credit or billing status",
	Long: `Change what the flags name and keep the rest. --total, --model, --compute and
--cloud set monthly caps in the hub's billing currency; --clear drops caps by scope
(comma-separated, or "all"). With --internal they are the customer's own caps,
which may not be above the provider's. --credit-add grants prepaid credit (a
negative amount corrects an earlier grant). --billing-status records the billing
account's status: active, past_due or suspended.`,
	Args: cobra.ExactArgs(1),
	RunE: runCustomerBudgetSet,
}

func runCustomerBudgetSet(cmd *cobra.Command, args []string) error {
	reason, err := requireReason(mustString(cmd, "reason"))
	if err != nil {
		return err
	}
	rates, err := budgetCLIRates(cmd)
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
	internal, _ := cmd.Flags().GetBool("internal")
	actor := operatorActor()
	extra := map[string]any{"reason": reason, "os_user": actor}
	// changed is a write made; acted a flag that asked for one, which may
	// have found nothing to change.
	changed, acted := false, false

	// Caps: the provider's, or with --internal the customer's own.
	capFlags := map[customerbudget.Scope]string{customerbudget.ScopeTotal: "total", customerbudget.ScopeModel: "model",
		customerbudget.ScopeCompute: "compute", customerbudget.ScopeCloud: "cloud"}
	clear := map[customerbudget.Scope]bool{}
	if v := strings.TrimSpace(mustString(cmd, "clear")); v != "" {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "all" {
				for _, sc := range customerbudget.Scopes() {
					clear[sc] = true
				}
				continue
			}
			sc, err := customerbudget.ParseScope(part)
			if err != nil {
				return fmt.Errorf("--clear: %w", err)
			}
			clear[sc] = true
		}
	}
	capsTouched := len(clear) > 0
	setCaps := customerbudget.Caps{}
	for sc, flag := range capFlags {
		if cmd.Flags().Changed(flag) {
			v, _ := cmd.Flags().GetFloat64(flag)
			setCaps[sc] = v
			capsTouched = true
		}
	}
	providerTouched := cmd.Flags().Changed("mode") || cmd.Flags().Changed("thresholds") || cmd.Flags().Changed("currency")
	if internal && providerTouched {
		return errors.New("--internal sets the customer's own caps only: --mode, --thresholds and --currency are the provider's")
	}

	row, found, err := db.GetCustomerBudget(c.ID)
	if err != nil {
		return err
	}
	if capsTouched && internal {
		currency, provider, own := rates.HubCurrency(), customerbudget.Caps{}, customerbudget.Caps{}
		if found {
			b := customerbudget.BudgetFromRow(row)
			currency, provider, own = b.Currency, b.Caps, b.InternalCaps
		}
		for sc := range clear {
			delete(own, sc)
		}
		for sc, v := range setCaps {
			own[sc] = v
		}
		if err := customerbudget.CheckInternal(provider, own); err != nil {
			return plainBudgetError(err)
		}
		stored := map[string]float64{}
		for k, v := range own {
			stored[string(k)] = v
		}
		if _, _, err := db.PutCustomerInternalCaps(c.ID, currency, stored, actor, time.Now(),
			ui.BudgetAuditRows(actor, "cli", auditaction.ActionCustomerBudgetInternalSet, extra)); err != nil {
			return plainBudgetError(err)
		}
		changed = true
		color.New(color.FgGreen).Printf("Set %s's own caps.\n", c.Slug)
	}
	if (capsTouched && !internal) || providerTouched {
		b := customerbudget.Budget{CustomerID: c.ID, Currency: rates.HubCurrency(), Mode: customerbudget.ModeHardStop,
			Caps: customerbudget.Caps{}, Thresholds: append([]int(nil), customerbudget.DefaultThresholds...)}
		if found {
			b = customerbudget.BudgetFromRow(row)
		}
		if cmd.Flags().Changed("currency") {
			cur, err := customerbudget.NormalizeCurrency(mustString(cmd, "currency"))
			if err != nil {
				return plainBudgetError(err)
			}
			if cur != rates.HubCurrency() && cur != "usd" {
				return fmt.Errorf("a budget is kept in the hub's billing currency (%s) or in USD; set billing.currency "+
					"to keep budgets in %s", strings.ToUpper(rates.HubCurrency()), strings.ToUpper(cur))
			}
			b.Currency = cur
		}
		if cmd.Flags().Changed("mode") {
			mode, err := customerbudget.ParseMode(mustString(cmd, "mode"))
			if err != nil {
				return plainBudgetError(err)
			}
			b.Mode = mode
		}
		if cmd.Flags().Changed("thresholds") {
			t, err := parseThresholds(mustString(cmd, "thresholds"))
			if err != nil {
				return plainBudgetError(err)
			}
			b.Thresholds = t
		}
		if !internal {
			for sc := range clear {
				delete(b.Caps, sc)
			}
			for sc, v := range setCaps {
				b.Caps[sc] = v
			}
		}
		if err := b.Validate(); err != nil {
			return plainBudgetError(err)
		}
		b.UpdatedBy = actor
		if _, _, err := db.PutCustomerBudget(customerbudget.RowFromBudget(b), time.Now(),
			ui.BudgetAuditRows(actor, "cli", auditaction.ActionCustomerBudgetSet, extra)); err != nil {
			return plainBudgetError(err)
		}
		changed = true
		color.New(color.FgGreen).Printf("Set %s's budget: %s, caps %s.\n", c.Slug, b.Mode, describeCaps(b.Caps, b.Currency))
	}
	if cmd.Flags().Changed("credit-add") {
		amount, _ := cmd.Flags().GetFloat64("credit-add")
		currency := rates.HubCurrency()
		if row, found, err := db.GetCustomerBudget(c.ID); err == nil && found {
			currency = row.Currency
		}
		g, err := db.AddCustomerCredit(statedb.CustomerCreditGrantRow{CustomerID: c.ID, Amount: amount,
			Currency: currency, Note: mustString(cmd, "credit-note"), GrantedBy: actor},
			ui.BudgetAuditRows(actor, "cli", auditaction.ActionCustomerCreditGrant, extra))
		if err != nil {
			return plainBudgetError(err)
		}
		changed = true
		color.New(color.FgGreen).Printf("Granted %s credit of %s (grant #%d).\n", c.Slug,
			customerbudget.Money(g.Amount, g.Currency), g.ID)
	}
	if cmd.Flags().Changed("billing-status") {
		status := strings.ToLower(strings.TrimSpace(mustString(cmd, "billing-status")))
		if !quota.ValidBillingStatus(status) {
			return fmt.Errorf("--billing-status must be one of %s", strings.Join(quota.BillingStatuses(), ", "))
		}
		_, prev, moved, err := db.SetCustomerBilling(statedb.CustomerBillingRow{CustomerID: c.ID, Status: status,
			Reason: reason, Source: "cli", ChangedBy: actor},
			ui.BudgetAuditRows(actor, "cli", auditaction.ActionCustomerBillingSet, extra))
		if err != nil {
			return plainBudgetError(err)
		}
		acted = true
		if moved {
			changed = true
			color.New(color.FgGreen).Printf("%s's billing status is %s (was %s).\n", c.Slug, status, prev.Status)
		} else {
			fmt.Printf("%s's billing status is already %s.\n", c.Slug, status)
		}
	}
	if !changed && !acted {
		return errors.New("nothing to set: name a cap, --clear, --mode, --thresholds, --currency, --credit-add or --billing-status")
	}
	if !changed {
		return nil
	}
	if err := ui.AnnounceBudgetChange(db, cliOrigin(), c.ID); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not notify running hubs (%v); they re-evaluate the customer within a minute\n", err)
	} else {
		color.New(color.Faint).Println("Running hub processes re-evaluate the customer at once.")
	}
	st, err := customerbudget.Read(db, c.ID, c.Slug, rates, time.Now())
	if err == nil && st.Hold != nil {
		color.New(color.FgYellow).Printf("Its runs are held now: %s\n", st.Hold.Detail)
	}
	return nil
}

// describeCaps renders caps as "total 5000.00 USD, model 3000.00 USD", or
// "none".
func describeCaps(caps customerbudget.Caps, currency string) string {
	if len(caps) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(caps))
	for k := range caps {
		keys = append(keys, string(k))
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+" "+customerbudget.Money(caps[customerbudget.Scope(k)], currency))
	}
	return strings.Join(parts, ", ")
}

// plainBudgetError words a refused budget change for whoever typed the
// command.
func plainBudgetError(err error) error {
	msg := err.Error()
	for _, prefix := range []string{"customerbudget: ", "statedb: "} {
		msg = strings.ReplaceAll(msg, prefix, "")
	}
	return errors.New(msg)
}

// registerCustomerBudgetFlags declares the flags of `budget show` or `budget
// set`; tests register them on a fresh command.
func registerCustomerBudgetFlags(c *cobra.Command, kind string) {
	c.Flags().String("workdir", "", "hub directory holding .cloop/state.db (default: current directory)")
	c.Flags().Int("port", defaultUIPort, "read the configuration of the hub on this port, merging its "+
		".cloop/config.ui-<port>.yaml overlay as `cloop ui --port` does; 0 reads config.yaml alone")
	if kind == "show" {
		c.Flags().Bool("json", false, "emit JSON for scripting")
		return
	}
	f := c.Flags()
	f.Float64("total", 0, "monthly cap on all spend")
	f.Float64("model", 0, "monthly cap on model spend")
	f.Float64("compute", 0, "monthly cap on the hub's executor time, storage and egress")
	f.Float64("cloud", 0, "monthly cap on the cloud's bill for the customer's dedicated nodes")
	f.String("clear", "", "drop caps by scope: total, model, compute, cloud (comma-separated), or all")
	f.Bool("internal", false, "the caps are the customer's own, at or below the provider's")
	f.String("mode", "", "hard_stop (a reached cap holds runs) or allow_overage (caps only alert)")
	f.String("thresholds", "", "alert thresholds in per cent, comma-separated (default 50,80,100); none for no alerts")
	f.String("currency", "", "the budget's currency: the hub's billing currency (default) or usd")
	f.Float64("credit-add", 0, "grant prepaid credit in the budget's currency; negative corrects an earlier grant")
	f.String("credit-note", "", "a note on the credit grant, such as a purchase order")
	f.String("billing-status", "", "the billing account's status: active, past_due or suspended")
	f.String("reason", "", "why (required; recorded in the audit trail)")
}

func init() {
	registerCustomerBudgetFlags(customerBudgetShowCmd, "show")
	registerCustomerBudgetFlags(customerBudgetSetCmd, "set")
	customerBudgetCmd.AddCommand(customerBudgetShowCmd, customerBudgetSetCmd)
	customerCmd.AddCommand(customerBudgetCmd)
}
