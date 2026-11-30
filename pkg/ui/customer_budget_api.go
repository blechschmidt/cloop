package ui

// customer_budget_api.go: the routes that keep a customer's budget, credit and
// billing status (Task 20527).
//
//	GET    /api/customers/{id}/budget            the budget, this period's spend, credit, billing, hold
//	PUT    /api/customers/{id}/budget            a hub administrator sets the provider's caps, mode, thresholds
//	DELETE /api/customers/{id}/budget            a hub administrator clears the provider's caps
//	PUT    /api/customers/{id}/budget/internal   a customer's administrator sets caps of its own, at or below
//	POST   /api/customers/{id}/credit            a hub administrator grants prepaid credit (or corrects a grant)
//	PUT    /api/customers/{id}/billing           a hub administrator records the billing status
//
// Only a hub administrator, from a recent sign-in on a hub with single sign-on,
// sets the provider's half. A customer's own administrators see it, and set
// caps of their own that are never above it; nobody else in the customer sees
// anything, and the boundary answers 404 for a customer outside the caller's
// tenancy before these handlers run — the writes only a hub administrator
// makes included (Task 20530), so a member of one customer cannot tell from a
// 403 that another customer exists.

import (
	"errors"
	"net/http"
	"strings"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/customerbudget"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func (s *Server) customerBudgetRoutes() []routeSpec {
	const (
		userMgmt  = authz.PermUserManage
		viewPrefs = authz.PermViewPrefs
	)
	return []routeSpec{
		{Pattern: "GET /api/customers/{id}/budget", Handler: s.handleCustomerBudget, Perm: viewPrefs, Scope: scopeCustomer},
		{Pattern: "PUT /api/customers/{id}/budget", Handler: s.handleCustomerBudgetSet, Perm: userMgmt, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "DELETE /api/customers/{id}/budget", Handler: s.handleCustomerBudgetClear, Perm: userMgmt, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "PUT /api/customers/{id}/budget/internal", Handler: s.handleCustomerBudgetInternal, Perm: viewPrefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "POST /api/customers/{id}/credit", Handler: s.handleCustomerCredit, Perm: userMgmt, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "PUT /api/customers/{id}/billing", Handler: s.handleCustomerBilling, Perm: userMgmt, Scope: scopeCustomer, Sudo: sudoWrites},
	}
}

// customerBudgetView is a customer's budget as the API shows it.
type customerBudgetView struct {
	Customer customerView `json:"customer"`
	// Budget is the stored budget, nil for none.
	Budget *customerbudget.Budget `json:"budget"`
	// Status is the budget evaluated now: spend, caps, thresholds crossed,
	// credit, billing and the hold.
	Status       customerbudget.Status          `json:"status"`
	CreditGrants []customerbudget.CreditGrant   `json:"credit_grants"`
	HubCurrency  string                         `json:"hub_currency"`
	Scopes       []customerbudget.Scope         `json:"scopes"`
	Modes        []customerbudget.Mode          `json:"modes"`
	Billing      []string                       `json:"billing_statuses"`
	Hold         *statedb.CustomerBudgetHoldRow `json:"recorded_hold,omitempty"`
	// Manager is who is asking: "hub" or "customer"; MaySet and
	// MaySetInternal what they may change.
	Manager        string `json:"manager"`
	MaySet         bool   `json:"may_set"`
	MaySetInternal bool   `json:"may_set_internal"`
}

// customerBudgetAccess resolves {id} for a budget route and says who is
// asking: a hub administrator, or one of the customer's administrators from a
// signed-in session. Anybody else in the customer gets 403, and a customer
// that does not exist 404. write refuses a customer's administrator of a
// customer that is not active, whose caps cannot change until it is resumed.
func (s *Server) customerBudgetAccess(w http.ResponseWriter, r *http.Request, write bool) (customer.Customer, customerManager, bool) {
	return s.customerAdminAccess(w, r, write, "budget", "its own caps cannot change")
}

// customerAdminAccess is customerBudgetAccess for a route about what (its
// "budget", its "billing"); refused is what a customer that is not active
// cannot do until a hub administrator resumes it.
func (s *Server) customerAdminAccess(w http.ResponseWriter, r *http.Request, write bool, what, refused string) (customer.Customer, customerManager, bool) {
	store := s.customerStore()
	if store == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "this hub has no customer store open"))
		return customer.Customer{}, customerManager{}, false
	}
	c, found := store.Get(r.PathValue("id"))
	if !found {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "there is no such customer"))
		return customer.Customer{}, customerManager{}, false
	}
	key := s.callerMemberKey(r)
	if s.callerAdministersCustomers(r) {
		return c, customerManager{hub: true, key: key}, true
	}
	role := ""
	if who := s.recipientIdentity(r); who != nil {
		f := customer.Facts{Key: identityMemberKey(who), Groups: who.Groups}
		if store.NeedsDirectory() {
			f.SCIMGroups = s.Authz.DirectoryGroups(subjectFromIdentity(who))
		}
		for _, m := range store.MembershipsOf(f) {
			if m.CustomerID == c.ID {
				role = m.Role
			}
		}
	}
	switch {
	case role == "":
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "there is no such customer"))
		return customer.Customer{}, customerManager{}, false
	case role != customer.RoleAdmin:
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"only "+c.Label()+"'s administrators (customer.admin) and the hub's see its "+what))
		return customer.Customer{}, customerManager{}, false
	case s.callerSubject(r) == nil:
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"a customer's administrators see its "+what+" from a signed-in session: an API token carries roles, "+
				"and being "+c.Label()+"'s administrator is not one"))
		return customer.Customer{}, customerManager{}, false
	case write && !c.Active():
		writeJSONStatus(w, http.StatusConflict, map[string]any{
			"error": c.Label() + " is " + c.Status + ": " + refused + " until a hub administrator resumes it",
			"code":  "customer_" + c.Status})
		return customer.Customer{}, customerManager{}, false
	}
	return c, customerManager{key: key}, true
}

// budgetView builds the GET answer for c.
func (s *Server) budgetView(db *statedb.DB, c customer.Customer, m customerManager) (customerBudgetView, error) {
	v := customerBudgetView{Customer: customerViewOf(c, false, nil, ""), HubCurrency: s.billingRates().HubCurrency(),
		Scopes: customerbudget.Scopes(), Modes: []customerbudget.Mode{customerbudget.ModeHardStop,
			customerbudget.ModeAllowOverage}, Billing: quota.BillingStatuses(), Manager: m.kind(),
		MaySet: m.hub, MaySetInternal: true, CreditGrants: []customerbudget.CreditGrant{}}
	row, found, err := db.GetCustomerBudget(c.ID)
	if err != nil {
		return v, err
	}
	if found {
		b := customerbudget.BudgetFromRow(row)
		v.Budget = &b
	}
	grants, err := db.ListCustomerCreditGrants(c.ID)
	if err != nil {
		return v, err
	}
	for _, g := range grants {
		v.CreditGrants = append(v.CreditGrants, customerbudget.GrantFromRow(g))
	}
	if v.Status, err = s.budgetStatus(db, c.ID, c.Slug); err != nil {
		return v, err
	}
	if h, held, err := db.GetCustomerBudgetHold(c.ID); err == nil && held {
		v.Hold = &h
	}
	return v, nil
}

// writeBudgetView answers with c's budget as it is now.
func (s *Server) writeBudgetView(w http.ResponseWriter, c customer.Customer, m customerManager) {
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	v, err := s.budgetView(db, c, m)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the customer's budget could not be read: "+
			strings.TrimPrefix(err.Error(), "customerbudget: ")))
		return
	}
	jsonOK(w, v)
}

// handleCustomerBudget serves GET /api/customers/{id}/budget.
func (s *Server) handleCustomerBudget(w http.ResponseWriter, r *http.Request) {
	c, m, ok := s.customerBudgetAccess(w, r, false)
	if !ok {
		return
	}
	s.writeBudgetView(w, c, m)
}

// customerBudgetRequest is the body of PUT /api/customers/{id}/budget. A
// field left out keeps what the budget has — or, for a new budget, the
// default: the hub's billing currency, hard_stop, 50/80/100 per cent, no caps.
// Caps given replace the provider's caps whole.
type customerBudgetRequest struct {
	Currency   *string             `json:"currency"`
	Mode       *string             `json:"mode"`
	Caps       *map[string]float64 `json:"caps"`
	Thresholds *[]int              `json:"thresholds"`
	Reason     string              `json:"reason"`
}

// budgetCaps reads a caps object from a request.
func budgetCaps(in map[string]float64) (customerbudget.Caps, error) {
	out := customerbudget.Caps{}
	for k, v := range in {
		sc, err := customerbudget.ParseScope(k)
		if err != nil {
			return nil, err
		}
		out[sc] = v
	}
	if err := customerbudget.ValidateCaps(out); err != nil {
		return nil, err
	}
	return out, nil
}

// budgetCurrency is the currency a new budget is in: the hub's billing
// currency, or USD, which the ledger prices in.
func (s *Server) budgetCurrency(requested *string) (string, error) {
	hub := s.billingRates().HubCurrency()
	if requested == nil || strings.TrimSpace(*requested) == "" {
		return hub, nil
	}
	c, err := customerbudget.NormalizeCurrency(*requested)
	if err != nil {
		return "", err
	}
	if c != hub && c != "usd" {
		return "", errors.New("customerbudget: a budget is kept in the hub's billing currency (" + strings.ToUpper(hub) +
			") or in USD, which the usage ledger prices in; set billing.currency to keep budgets in " +
			strings.ToUpper(c))
	}
	return c, nil
}

// handleCustomerBudgetSet serves PUT /api/customers/{id}/budget.
func (s *Server) handleCustomerBudgetSet(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	c, ok := s.customerAt(w, r, store)
	if !ok {
		return
	}
	var req customerBudgetRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	b, err := mergeBudgetRequest(db, c.ID, req, s.budgetCurrency)
	if err != nil {
		writeBudgetError(w, err)
		return
	}
	b.UpdatedBy = s.auditActor(r)
	if _, _, err := db.PutCustomerBudget(customerbudget.RowFromBudget(b), s.clock(),
		BudgetAuditRows(s.auditActor(r), "api", auditaction.ActionCustomerBudgetSet, map[string]any{"reason": req.Reason})); err != nil {
		writeBudgetError(w, err)
		return
	}
	s.nudgeBudgetWatch()
	s.writeBudgetView(w, c, customerManager{hub: true, key: s.callerMemberKey(r)})
}

// mergeBudgetRequest is the budget req makes of the one customerID has.
func mergeBudgetRequest(db *statedb.DB, customerID string, req customerBudgetRequest,
	currency func(*string) (string, error)) (customerbudget.Budget, error) {
	row, found, err := db.GetCustomerBudget(customerID)
	if err != nil {
		return customerbudget.Budget{}, err
	}
	b := customerbudget.Budget{CustomerID: customerID, Mode: customerbudget.ModeHardStop, Caps: customerbudget.Caps{},
		Thresholds: append([]int(nil), customerbudget.DefaultThresholds...)}
	if found {
		b = customerbudget.BudgetFromRow(row)
	}
	if !found || req.Currency != nil {
		c, err := currency(req.Currency)
		if err != nil {
			return b, err
		}
		b.Currency = c
	}
	if req.Mode != nil {
		mode, err := customerbudget.ParseMode(*req.Mode)
		if err != nil {
			return b, err
		}
		b.Mode = mode
	}
	if req.Caps != nil {
		caps, err := budgetCaps(*req.Caps)
		if err != nil {
			return b, err
		}
		b.Caps = caps
	}
	if req.Thresholds != nil {
		t, err := customerbudget.NormalizeThresholds(*req.Thresholds)
		if err != nil {
			return b, err
		}
		b.Thresholds = t
	}
	return b, b.Validate()
}

// handleCustomerBudgetClear serves DELETE /api/customers/{id}/budget: the
// provider's caps go, everything else stays — the customer's own caps, its
// credit, the mode and the thresholds.
func (s *Server) handleCustomerBudgetClear(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	c, ok := s.customerAt(w, r, store)
	if !ok {
		return
	}
	var req customerReasonRequest
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	row, found, err := db.GetCustomerBudget(c.ID)
	if err != nil {
		writeBudgetError(w, err)
		return
	}
	if found && len(row.Caps) > 0 {
		row.Caps, row.UpdatedBy = map[string]float64{}, s.auditActor(r)
		if _, _, err := db.PutCustomerBudget(row, s.clock(), BudgetAuditRows(s.auditActor(r), "api",
			auditaction.ActionCustomerBudgetSet, map[string]any{"reason": req.Reason})); err != nil {
			writeBudgetError(w, err)
			return
		}
		s.nudgeBudgetWatch()
	}
	s.writeBudgetView(w, c, customerManager{hub: true, key: s.callerMemberKey(r)})
}

// customerInternalCapsRequest is the body of PUT
// /api/customers/{id}/budget/internal: the customer's own caps, whole.
type customerInternalCapsRequest struct {
	Caps   map[string]float64 `json:"caps"`
	Reason string             `json:"reason"`
}

// handleCustomerBudgetInternal serves PUT /api/customers/{id}/budget/internal.
func (s *Server) handleCustomerBudgetInternal(w http.ResponseWriter, r *http.Request) {
	c, m, ok := s.customerBudgetAccess(w, r, true)
	if !ok {
		return
	}
	var req customerInternalCapsRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	caps, err := budgetCaps(req.Caps)
	if err != nil {
		writeBudgetError(w, err)
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	currency := s.billingRates().HubCurrency()
	provider := customerbudget.Caps{}
	if row, found, err := db.GetCustomerBudget(c.ID); err != nil {
		writeBudgetError(w, err)
		return
	} else if found {
		b := customerbudget.BudgetFromRow(row)
		currency, provider = b.Currency, b.Caps
	}
	if err := customerbudget.CheckInternal(provider, caps); err != nil {
		writeBudgetError(w, err)
		return
	}
	stored := map[string]float64{}
	for k, v := range caps {
		stored[string(k)] = v
	}
	if _, _, err := db.PutCustomerInternalCaps(c.ID, currency, stored, s.auditActor(r), s.clock(),
		BudgetAuditRows(s.auditActor(r), "api", auditaction.ActionCustomerBudgetInternalSet,
			map[string]any{"reason": req.Reason})); err != nil {
		writeBudgetError(w, err)
		return
	}
	s.nudgeBudgetWatch()
	s.writeBudgetView(w, c, m)
}

// customerCreditRequest is the body of POST /api/customers/{id}/credit.
type customerCreditRequest struct {
	Amount float64 `json:"amount"`
	Note   string  `json:"note"`
	Reason string  `json:"reason"`
}

// handleCustomerCredit serves POST /api/customers/{id}/credit.
func (s *Server) handleCustomerCredit(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	c, ok := s.customerAt(w, r, store)
	if !ok {
		return
	}
	var req customerCreditRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	if len(req.Note) > 500 {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "a credit grant's note is at most 500 bytes"))
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	currency := s.billingRates().HubCurrency()
	if row, found, err := db.GetCustomerBudget(c.ID); err != nil {
		writeBudgetError(w, err)
		return
	} else if found {
		currency = row.Currency
	}
	if _, err := db.AddCustomerCredit(statedb.CustomerCreditGrantRow{CustomerID: c.ID, Amount: req.Amount,
		Currency: currency, Note: req.Note, GrantedAt: s.clock(), GrantedBy: s.auditActor(r)},
		BudgetAuditRows(s.auditActor(r), "api", auditaction.ActionCustomerCreditGrant,
			map[string]any{"reason": req.Reason})); err != nil {
		writeBudgetError(w, err)
		return
	}
	s.nudgeBudgetWatch()
	s.writeBudgetView(w, c, customerManager{hub: true, key: s.callerMemberKey(r)})
}

// customerBillingRequest is the body of PUT /api/customers/{id}/billing.
type customerBillingRequest struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// handleCustomerBilling serves PUT /api/customers/{id}/billing.
func (s *Server) handleCustomerBilling(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	c, ok := s.customerAt(w, r, store)
	if !ok {
		return
	}
	var req customerBillingRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	if !quota.ValidBillingStatus(status) {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"status must be one of "+strings.Join(quota.BillingStatuses(), ", ")))
		return
	}
	if len(req.Reason) > 500 {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "a reason is at most 500 bytes"))
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is not available"))
		return
	}
	defer db.Close()
	if _, _, changed, err := db.SetCustomerBilling(statedb.CustomerBillingRow{CustomerID: c.ID, Status: status,
		Reason: req.Reason, Source: "api", ChangedAt: s.clock(), ChangedBy: s.auditActor(r)},
		BudgetAuditRows(s.auditActor(r), "api", auditaction.ActionCustomerBillingSet, nil)); err != nil {
		writeBudgetError(w, err)
		return
	} else if changed {
		s.nudgeBudgetWatch()
	}
	s.writeBudgetView(w, c, customerManager{hub: true, key: s.callerMemberKey(r)})
}

// writeBudgetError reports a refused or failed budget write.
func writeBudgetError(w http.ResponseWriter, err error) {
	msg := err.Error()
	for _, prefix := range []string{"customerbudget: ", "statedb: "} {
		msg = strings.ReplaceAll(msg, prefix, "")
	}
	switch {
	case errors.Is(err, statedb.ErrCustomerNotFound):
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, msg))
	case errors.Is(err, statedb.ErrCustomerClosed), errors.Is(err, statedb.ErrCustomerBudgetCurrency):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, msg))
	case errors.Is(err, statedb.ErrDBLocked):
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, msg))
	default:
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, msg))
	}
}

// BudgetAuditRows builds the audit rows a budget write commits with: the
// action, the actor and how it was made ("api" or "cli"), and what the change
// did. Exported for `cloop customer budget`.
func BudgetAuditRows(actor, via string, action auditaction.Action, extra map[string]any) statedb.CustomerBudgetAudit {
	return func(c statedb.CustomerBudgetChange) ([]*statedb.AuditEvent, error) {
		payload := map[string]any{"via": via, "customer": c.Customer.ID, "slug": c.Customer.Slug}
		for k, v := range extra {
			if s, ok := v.(string); ok && s == "" {
				continue
			}
			payload[k] = v
		}
		switch {
		case c.Grant != nil:
			payload["amount"], payload["currency"], payload["grant"] = c.Grant.Amount, c.Grant.Currency, c.Grant.ID
			if c.Grant.Note != "" {
				payload["note"] = c.Grant.Note
			}
		case c.BillingNext != nil:
			payload["status"], payload["source"] = c.BillingNext.Status, c.BillingNext.Source
			if c.BillingNext.Reason != "" {
				payload["reason"] = c.BillingNext.Reason
			}
			prev := statedb.CustomerBillingActive
			if c.BillingPrev != nil {
				prev = c.BillingPrev.Status
			}
			payload["previous_status"] = prev
		case c.BudgetNext != nil:
			b := c.BudgetNext
			payload["currency"], payload["mode"], payload["caps"] = b.Currency, b.Mode, b.Caps
			payload["thresholds"], payload["internal_caps"] = b.Thresholds, b.InternalCaps
			if p := c.BudgetPrev; p != nil {
				payload["previous"] = map[string]any{"currency": p.Currency, "mode": p.Mode, "caps": p.Caps,
					"thresholds": p.Thresholds, "internal_caps": p.InternalCaps}
			}
		}
		return []*statedb.AuditEvent{{Actor: actor, EventType: string(action), EntityType: "customer",
			EntityID: c.Customer.ID, Payload: statedb.MarshalAuditPayload(payload)}}, nil
	}
}
