package ui

// billing_dashboard.go: the routes of the dashboard's Billing tab (Task 20530).
//
//	GET  /api/billing/overview                 a hub administrator: every customer's month so far, the provider's
//	                                           own spend and the cloud cost no customer could be given
//	GET  /api/customers/{id}/billing/summary   the customer's month so far
//	GET  /api/customers/{id}/billing/usage     the customer's spend over a period: by day, project and pool, and
//	                                           its cloud cost per node, with the cloud's references
//	GET  /api/customers/{id}/billing/export    the same as a CSV or JSON download
//	PUT  /api/customers/{id}/markup            a hub administrator sets the markup on the customer's cloud cost
//
// A hub administrator sees every customer; a customer's administrators, from a
// signed-in session, their own customer and nothing of any other's; its other
// people none of it. Every route about one customer is scoped to it, so the
// customer boundary answers 404 for a customer outside the caller's tenancy
// before the permission is even asked: a member of one customer cannot learn
// that another exists. What the tab shows is pushed to it as it changes
// (billing_push.go): nothing here is polled.

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func (s *Server) billingDashboardRoutes() []routeSpec {
	const (
		userMgmt  = authz.PermUserManage
		viewPrefs = authz.PermViewPrefs
	)
	return []routeSpec{
		{Pattern: "GET /api/billing/overview", Handler: s.handleBillingOverview, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "GET /api/customers/{id}/billing/summary", Handler: s.handleCustomerBillingSummary, Perm: viewPrefs, Scope: scopeCustomer},
		{Pattern: "GET /api/customers/{id}/billing/usage", Handler: s.handleCustomerBillingUsage, Perm: viewPrefs, Scope: scopeCustomer},
		{Pattern: "GET /api/customers/{id}/billing/export", Handler: s.handleCustomerBillingExport, Perm: viewPrefs, Scope: scopeCustomer},
		{Pattern: "PUT /api/customers/{id}/markup", Handler: s.handleCustomerMarkup, Perm: userMgmt, Scope: scopeCustomer, Sudo: sudoWrites},
	}
}

// billingSummaryQuery is a summary read as this hub sees it now.
func (s *Server) billingSummaryQuery(customerID string) BillingSummaryQuery {
	q := BillingSummaryQuery{CustomerID: customerID, Now: s.clock(), Rates: s.billingRates()}
	if cfg, err := s.loadHubConfig(); err == nil {
		q.Config = cfg
	}
	return q
}

// handleBillingOverview serves GET /api/billing/overview.
func (s *Server) handleBillingOverview(w http.ResponseWriter, r *http.Request) {
	if !s.billingAdmin(w, r) {
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	v, err := BillingSummaries(db, s.billingSummaryQuery(""))
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the customers' spend cannot be read: "+
			strings.TrimPrefix(err.Error(), "billing: ")))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, v)
}

// customerBillingSummaryView is GET /api/customers/{id}/billing/summary.
type customerBillingSummaryView struct {
	BillingCustomerSummary
	Period      string    `json:"period"`
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	HubCurrency string    `json:"hub_currency"`
	// Manager is who is asking: "hub" or "customer".
	Manager string `json:"manager"`
}

// customerBillingSummary reads c's summary for m.
func (s *Server) customerBillingSummary(c customer.Customer, m customerManager) (customerBillingSummaryView, error) {
	db, err := s.controlPlaneDB()
	if err != nil {
		return customerBillingSummaryView{}, err
	}
	defer db.Close()
	ov, err := BillingSummaries(db, s.billingSummaryQuery(c.ID))
	if err != nil {
		return customerBillingSummaryView{}, err
	}
	if len(ov.Customers) != 1 {
		return customerBillingSummaryView{}, fmt.Errorf("%w: %s", statedb.ErrCustomerNotFound, c.ID)
	}
	return customerBillingSummaryView{BillingCustomerSummary: ov.Customers[0], Period: ov.Period, From: ov.From,
		To: ov.To, HubCurrency: ov.HubCurrency, Manager: m.kind()}, nil
}

// handleCustomerBillingSummary serves GET /api/customers/{id}/billing/summary.
func (s *Server) handleCustomerBillingSummary(w http.ResponseWriter, r *http.Request) {
	c, m, ok := s.customerAdminAccess(w, r, false, "billing", "")
	if !ok {
		return
	}
	v, err := s.customerBillingSummary(c, m)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the customer's spend cannot be read: "+
			strings.TrimPrefix(err.Error(), "billing: ")))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, v)
}

// customerBillingUsage reads the usage the request asks for, answering the
// request itself when it cannot.
func (s *Server) customerBillingUsage(w http.ResponseWriter, r *http.Request, ledger bool) (customer.Customer, BillingUsage, bool) {
	c, m, ok := s.customerAdminAccess(w, r, false, "billing", "")
	if !ok {
		return c, BillingUsage{}, false
	}
	from, to, err := BillingPeriodOf(r.URL.Query().Get("from"), r.URL.Query().Get("to"), s.clock())
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, strings.TrimPrefix(err.Error(), "billing: ")))
		return c, BillingUsage{}, false
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return c, BillingUsage{}, false
	}
	defer db.Close()
	// The usage names projects by their hub paths. A project this customer
	// no longer owns is shown by its path's last element only: its name now
	// is its new owner's to know (a hub administrator sees every name).
	names := map[string]string{}
	for _, e := range s.allProjectEntries() {
		if m.hub || s.projectCustomer(e.Path) == c.ID {
			names[e.Path] = e.Name
		}
	}
	u, err := BillingUsageFor(db, BillingUsageQuery{CustomerID: c.ID, From: from, To: to, Now: s.clock(),
		Ledger: ledger, AllPools: m.hub, ProjectName: func(path string) string {
			if n := strings.TrimSpace(names[path]); n != "" {
				return n
			}
			return lastPathElement(path)
		}})
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the customer's usage cannot be read: "+
			strings.TrimPrefix(err.Error(), "billing: ")))
		return c, BillingUsage{}, false
	}
	return c, u, true
}

// lastPathElement is a path's last element, the path itself when it has none.
func lastPathElement(p string) string {
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 && i < len(p)-1 {
		return p[i+1:]
	}
	if p == "" {
		return "/"
	}
	return p
}

// handleCustomerBillingUsage serves GET /api/customers/{id}/billing/usage.
func (s *Server) handleCustomerBillingUsage(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.customerBillingUsage(w, r, false)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, u)
}

// handleCustomerBillingExport serves GET /api/customers/{id}/billing/export:
// the usage of the period as a download — a CSV of every day's ledger totals
// by project, executor and kind, or the whole of it as JSON, those lines
// included.
func (s *Server) handleCustomerBillingExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	switch format {
	case "", "csv":
		format = "csv"
	case "json":
	default:
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "format must be csv or json"))
		return
	}
	c, u, ok := s.customerBillingUsage(w, r, true)
	if !ok {
		return
	}
	name := fmt.Sprintf("cloop-billing-%s-%s-%s.%s", exportFileWord(c.Slug), u.From.Format("2006-01-02"),
		u.To.AddDate(0, 0, -1).Format("2006-01-02"), format)
	var body []byte
	contentType := "application/json"
	if format == "csv" {
		var err error
		if body, err = BillingCSV(u); err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInternal, "the export could not be written"))
			return
		}
		contentType = "text/csv; charset=utf-8"
	} else {
		var err error
		if body, err = json.MarshalIndent(u, "", "  "); err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInternal, "the export could not be written"))
			return
		}
		body = append(body, '\n')
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// exportFileWord keeps a slug to what a file name may hold.
func exportFileWord(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "customer"
	}
	return b.String()
}

// BillingCSV is the CSV a usage export downloads: one line per day, project,
// executor, kind and unit, with its quantity and amount.
//
// A project's name is whatever somebody called it, and a spreadsheet reads a
// cell that starts with =, +, -, @, a tab or a carriage return as a formula:
// such a text cell is prefixed with a quote, so it is shown, never run.
// Numbers are written by the hub and are left as they are.
func BillingCSV(u BillingUsage) ([]byte, error) {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	text := func(v string) string {
		if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
			return "'" + v
		}
		return v
	}
	num := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	if err := cw.Write([]string{"day", "customer", "project", "executor", "pool", "kind", "unit", "quantity",
		"amount_usd"}); err != nil {
		return nil, err
	}
	for _, l := range u.Ledger {
		if err := cw.Write([]string{l.Day.Format("2006-01-02"), text(u.Customer.Slug), text(l.Project),
			text(l.Executor), text(l.Pool), text(l.Kind), text(l.Unit), num(l.Quantity), num(l.AmountUSD)}); err != nil {
			return nil, err
		}
	}
	cw.Flush()
	return buf.Bytes(), cw.Error()
}

// ── markup ────────────────────────────────────────────────────────────────────

// customerMarkupRequest is the body of PUT /api/customers/{id}/markup.
type customerMarkupRequest struct {
	// Percent is the markup charged on the customer's billed cloud cost, in
	// per cent; 0 removes it.
	Percent *float64 `json:"percent"`
	Reason  string   `json:"reason"`
}

// MarkupChange is what SetCustomerMarkup did.
type MarkupChange struct {
	Percent  float64  `json:"percent"`
	Previous float64  `json:"previous"`
	Keys     []string `json:"keys"`
	// File is the configuration file written.
	File string `json:"file"`
}

// ErrMarkup is a markup the hub refuses.
var ErrMarkup = errors.New("markup")

// SetCustomerMarkup sets the markup charged on c's cloud cost in the
// configuration of the hub serving workDir on port (its overlay, when it has
// one), for `cloop customer billing markup`: what a hub's PUT
// /api/customers/{id}/markup does, without a hub in the process.
func SetCustomerMarkup(workDir string, port int, c statedb.CustomerRow, percent float64) (MarkupChange, error) {
	// The hubs serving workDir take this file lock before they write their
	// configuration: a setting saved on one of them meanwhile is not lost to
	// this write, nor this write to it.
	hubConfigMu.LockDir(workDir)
	defer hubConfigMu.Unlock()
	return (&Server{WorkDir: workDir, Port: port}).setCustomerMarkup(c, percent)
}

// setCustomerMarkup sets the markup charged on c's cloud cost: every key of
// cloud_cost.markup_percent naming c — by ID or slug — takes it, so two keys
// never disagree and charge c nothing (cloudcost.ResolveMarkup). The caller
// holds hubConfigMu.
//
// With an overlay, the hub's markup is config.yaml's map with the overlay's
// merged over it a key at a time: the overlay is written the keys naming c
// alone, so every other customer's markup stays where it is stated. A key
// config.yaml states cannot be removed from the overlay, so removing the
// markup sets every key naming c to 0 rather than dropping it.
func (s *Server) setCustomerMarkup(c statedb.CustomerRow, percent float64) (MarkupChange, error) {
	if math.IsNaN(percent) || math.IsInf(percent, 0) || percent < 0 || percent > config.CloudCostMarkupUpper {
		return MarkupChange{}, fmt.Errorf("%w: %v is outside 0-%d per cent", ErrMarkup, percent, config.CloudCostMarkupUpper)
	}
	percent = math.Round(percent*1e4) / 1e4
	names := []string{c.ID, c.Slug}
	ch := MarkupChange{Percent: percent}
	save, err := s.beginHubSettingsSave()
	if err != nil {
		return ch, err
	}
	prev := save.Config.CloudCost.MarkupPercent
	for k, v := range prev {
		for _, n := range names {
			if strings.EqualFold(strings.TrimSpace(k), n) && v > ch.Previous {
				ch.Previous = v
			}
		}
	}
	var keep map[string]bool
	if save.overlay != "" {
		keep = map[string]bool{}
		for k := range prev {
			keep[k] = true
		}
	}
	next := config.SetMarkupFor(prev, names, percent, keep)
	cc := save.Config.CloudCost
	cc.MarkupPercent = next
	if err := config.ValidateCloudCost(cc); err != nil {
		return ch, fmt.Errorf("%w: %v", ErrMarkup, err)
	}
	for k := range next {
		for _, n := range names {
			if strings.EqualFold(strings.TrimSpace(k), n) {
				ch.Keys = append(ch.Keys, k)
			}
		}
	}
	sort.Strings(ch.Keys)
	save.Config.CloudCost.MarkupPercent = next
	ch.File = save.overlay
	if ch.File == "" {
		ch.File = config.ConfigPath(save.dir)
	}
	mine := make(map[string]float64, len(ch.Keys))
	for _, k := range ch.Keys {
		mine[k] = next[k]
	}
	if err := save.commit(func(overlay string) error { return config.SaveUIInstanceMarkupKeys(overlay, mine) }); err != nil {
		return ch, fmt.Errorf("save the hub's configuration: %w", err)
	}
	return ch, nil
}

// handleCustomerMarkup serves PUT /api/customers/{id}/markup.
func (s *Server) handleCustomerMarkup(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	c, ok := s.customerAt(w, r, store)
	if !ok {
		return
	}
	var req customerMarkupRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes, Strict: true}) {
		return
	}
	if req.Percent == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "percent is required: 0 removes the markup"))
		return
	}
	if len(req.Reason) > 500 {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "the reason is longer than 500 characters"))
		return
	}
	row := statedb.CustomerRow{ID: c.ID, Slug: c.Slug, Name: c.Name}
	hubConfigMu.Lock()
	ch, err := s.setCustomerMarkup(row, *req.Percent)
	hubConfigMu.Unlock()
	if err != nil {
		if errors.Is(err, ErrMarkup) {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
			return
		}
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, err.Error()))
		return
	}
	s.emitAudit(&statedb.AuditEvent{Actor: s.auditActor(r), EventType: string(auditaction.ActionCustomerMarkupSet),
		EntityType: "customer", EntityID: c.ID, Payload: statedb.MarshalAuditPayload(map[string]any{
			"customer": c.ID, "slug": c.Slug, "percent": ch.Percent, "previous": ch.Previous, "keys": ch.Keys,
			"via": "api", "reason": strings.TrimSpace(req.Reason)})})
	s.billingChanged(c.ID)
	jsonOK(w, map[string]any{"customer": customerViewOf(c, false, nil, ""), "percent": ch.Percent,
		"previous": ch.Previous})
}

// ── who sees the tab ──────────────────────────────────────────────────────────

// billingViewFor is what /api/me tells the dashboard of the Billing tab: "hub"
// for a hub administrator, on a hub with single sign-on or with customers;
// "customer" for an administrator of an active customer, from a signed-in
// session; "" for everybody else, who is not shown the tab.
func (s *Server) billingViewFor(r *http.Request) string {
	store := s.customerStore()
	if s.callerAdministersCustomers(r) {
		if s.oidcEnabled() || (store != nil && len(store.All()) > 0) {
			return "hub"
		}
		return ""
	}
	if store == nil || s.callerSubject(r) == nil {
		return ""
	}
	who := s.recipientIdentity(r)
	if who == nil {
		return ""
	}
	if len(s.customerAdminOf(who, store)) > 0 {
		return "customer"
	}
	return ""
}

// customerAdminOf lists the active customers who is an administrator of, by
// ID: the people customerAdminAccess admits to a customer's billing besides
// the hub's administrators.
func (s *Server) customerAdminOf(who *oidcauth.Identity, store *customer.Store) []string {
	if who == nil || store == nil {
		return nil
	}
	f := customer.Facts{Key: identityMemberKey(who), Groups: who.Groups}
	if store.NeedsDirectory() {
		f.SCIMGroups = s.Authz.DirectoryGroups(subjectFromIdentity(who))
	}
	var out []string
	for _, m := range store.MembershipsOf(f) {
		if m.Role != customer.RoleAdmin {
			continue
		}
		if c, ok := store.Get(m.CustomerID); ok && c.Active() {
			out = append(out, c.ID)
		}
	}
	sort.Strings(out)
	return out
}
