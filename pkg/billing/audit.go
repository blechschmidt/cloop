package billing

// audit.go: the audit rows every billing state change commits with. None
// carries a credential, a hosted page's address or a card detail.

import (
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func auditRow(actor string, action auditaction.Action, entityType, entityID string, payload map[string]any) *statedb.AuditEvent {
	if actor == "" {
		actor = "system"
	}
	for k, v := range payload {
		if s, ok := v.(string); ok && s == "" {
			delete(payload, k)
		}
	}
	return &statedb.AuditEvent{Actor: actor, EventType: string(action), EntityType: entityType, EntityID: entityID,
		Payload: statedb.MarshalAuditPayload(payload)}
}

// linkAudit records a link asked for, and one done.
func (e *Engine) linkAudit(actor, via string, existing bool) statedb.BillingAudit {
	return func(c statedb.BillingChange) ([]*statedb.AuditEvent, error) {
		next := c.AccountNext
		if next == nil {
			return nil, nil
		}
		payload := map[string]any{"via": via, "provider": next.Provider, "customer": c.Customer.ID,
			"slug": c.Customer.Slug, "state": next.State, "link_gen": next.LinkGen, "existing": existing}
		if !next.ReportFrom.IsZero() {
			payload["report_from"] = next.ReportFrom.UTC().Format(time.RFC3339)
		}
		if next.ProviderCustomerID != "" {
			payload["provider_customer"] = next.ProviderCustomerID
		}
		if p := c.AccountPrev; p != nil && p.Provider != next.Provider {
			payload["previous_provider"] = p.Provider
		}
		return []*statedb.AuditEvent{auditRow(actor, auditaction.ActionBillingAccountLink, "customer", c.Customer.ID,
			payload)}, nil
	}
}

// unlinkAudit records a customer no longer billed.
func unlinkAudit(actor, via string) statedb.BillingAudit {
	return func(c statedb.BillingChange) ([]*statedb.AuditEvent, error) {
		prev := c.AccountPrev
		if prev == nil {
			return nil, nil
		}
		return []*statedb.AuditEvent{auditRow(actor, auditaction.ActionBillingAccountUnlink, "customer", c.Customer.ID,
			map[string]any{"via": via, "provider": prev.Provider, "customer": c.Customer.ID, "slug": c.Customer.Slug,
				"provider_customer": prev.ProviderCustomerID, "previous_status": prev.Status})}, nil
	}
}

// statusAudit records the billing system's word on an account changing, and
// the customer's billing status for cost control with it.
func (e *Engine) statusAudit() statedb.BillingAudit {
	return func(c statedb.BillingChange) ([]*statedb.AuditEvent, error) {
		next, prev := c.AccountNext, c.AccountPrev
		if next == nil || prev == nil {
			return nil, nil
		}
		rows := []*statedb.AuditEvent{auditRow(e.actor(), auditaction.ActionBillingStatusChange, "customer",
			c.Customer.ID, map[string]any{"via": "billing", "provider": next.Provider, "customer": c.Customer.ID,
				"slug": c.Customer.Slug, "status": next.Status, "previous_status": prev.Status,
				"subscription": next.SubscriptionID, "detail": next.StatusDetail})}
		if b := c.BillingNext; b != nil {
			previous := statedb.CustomerBillingActive
			if c.BillingPrev != nil {
				previous = c.BillingPrev.Status
			}
			// The row an administrator's own change writes, in the same
			// shape: who set it is the billing system.
			rows = append(rows, auditRow(e.actor(), auditaction.ActionCustomerBillingSet, "customer", c.Customer.ID,
				map[string]any{"via": next.Provider, "customer": c.Customer.ID, "slug": c.Customer.Slug,
					"status": b.Status, "source": b.Source, "reason": b.Reason, "previous_status": previous}))
		}
		return rows, nil
	}
}

// syncAudit records a pass-through item invoiced, an invoice sent, and a row
// unconfirmed.
func (e *Engine) syncAudit() statedb.BillingAudit {
	return func(c statedb.BillingChange) ([]*statedb.AuditEvent, error) {
		r := c.Sync
		if r == nil {
			return nil, nil
		}
		switch {
		case r.State == statedb.BillingSyncUnconfirmed:
			payload := map[string]any{"provider": r.Provider, "customer": r.CustomerID, "slug": c.Customer.Slug,
				"key": r.Key, "kind": r.Kind, "attempts": r.Attempts, "error": r.LastError}
			if !r.UncertainSince.IsZero() {
				payload["uncertain_since"] = r.UncertainSince.UTC().Format(time.RFC3339)
			}
			return []*statedb.AuditEvent{auditRow("system", auditaction.ActionBillingJournalUnconfirmed, "billing",
				r.Key, payload)}, nil
		case r.State == statedb.BillingSyncSent && r.Kind == statedb.BillingSyncInvoice:
			spec, err := DecodeInvoice(r.Request)
			if err != nil {
				return nil, nil
			}
			return []*statedb.AuditEvent{auditRow("system", auditaction.ActionBillingInvoiceSend, "customer",
				r.CustomerID, map[string]any{"provider": r.Provider, "customer": r.CustomerID, "slug": c.Customer.Slug,
					"key": r.Key, "number": spec.Number, "from": spec.Period.Start.UTC().Format(time.RFC3339),
					"to": spec.Period.End.UTC().Format(time.RFC3339), "amount": FromMinor(spec.TotalMinor(), spec.Currency),
					"currency": spec.Currency, "lines": len(spec.Lines), "credit": FromMinor(spec.CreditMinor, spec.Currency),
					"provider_ref": r.ProviderRef})}, nil
		case r.State == statedb.BillingSyncSent && r.Kind == statedb.BillingSyncPassThrough:
			it, err := DecodePassThrough(r.Request)
			if err != nil {
				return nil, nil
			}
			return []*statedb.AuditEvent{auditRow("system", auditaction.ActionBillingPassThroughInvoice, "customer",
				r.CustomerID, map[string]any{"provider": r.Provider, "customer": r.CustomerID, "slug": c.Customer.Slug,
					"key": r.Key, "amount": FromMinor(it.AmountMinor, it.Currency), "currency": it.Currency,
					"day": r.PeriodStart.UTC().Format("2006-01-02"), "pool": it.Metadata["cloop_pool"],
					"kind": it.Metadata["cloop_kind"], "revision": r.Revision, "provider_ref": r.ProviderRef})}, nil
		}
		return nil, nil
	}
}

// resolveAudit records a person settling a row.
func (e *Engine) resolveAudit(actor, via, action string) statedb.BillingAudit {
	return func(c statedb.BillingChange) ([]*statedb.AuditEvent, error) {
		r := c.Sync
		if r == nil {
			return nil, nil
		}
		return []*statedb.AuditEvent{auditRow(actor, auditaction.ActionBillingJournalResolve, "billing", r.Key,
			map[string]any{"via": via, "provider": r.Provider, "customer": r.CustomerID, "slug": c.Customer.Slug,
				"key": r.Key, "kind": r.Kind, "action": action, "state": r.State, "provider_ref": r.ProviderRef})}, nil
	}
}

// auditUsage records, per customer, the usage a pass reported: one row
// however many meter events it took.
func (e *Engine) auditUsage(sent map[string][]statedb.BillingSyncRow) {
	if len(sent) == 0 {
		return
	}
	customers := make([]string, 0, len(sent))
	for c := range sent {
		customers = append(customers, c)
	}
	sort.Strings(customers)
	var rows []*statedb.AuditEvent
	for _, customer := range customers {
		lines := sent[customer]
		kinds := map[string]float64{}
		var from, to time.Time
		keys := make([]string, 0, len(lines))
		for _, l := range lines {
			kinds[l.Subject] += l.Quantity
			if from.IsZero() || l.PeriodStart.Before(from) {
				from = l.PeriodStart
			}
			if l.PeriodEnd.After(to) {
				to = l.PeriodEnd
			}
			if len(keys) < 20 {
				keys = append(keys, l.Key)
			}
		}
		payload := map[string]any{"provider": e.name(), "customer": customer, "lines": len(lines), "kinds": kinds,
			"from": from.UTC().Format(time.RFC3339), "to": to.UTC().Format(time.RFC3339), "keys": keys}
		if c, err := e.db.GetCustomer(customer); err == nil {
			payload["slug"] = c.Slug
		}
		rows = append(rows, auditRow("system", auditaction.ActionBillingUsageReport, "customer", customer, payload))
	}
	// Best effort: the journal is the record of what was sent; this row only
	// summarises it, and a failure to write it is recorded as an audit gap
	// by the store.
	_ = e.db.AppendAuditEvents(rows)
}

// SessionAuditRow is the row a hosted page opened for a customer commits:
// who opened which kind, never its address.
func SessionAuditRow(actor, via, provider, kind string, c statedb.CustomerRow, remote string) *statedb.AuditEvent {
	return auditRow(actor, auditaction.ActionBillingSessionOpen, "customer", c.ID, map[string]any{
		"via": via, "provider": provider, "customer": c.ID, "slug": c.Slug, "kind": kind,
		"remote": strings.TrimSpace(remote)})
}
