package paypal

// invoice.go: customers, the invoices the hub makes, and an account's
// standing read from them.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Bounds PayPal sets on an invoice's fields.
const (
	maxReference = 120
	maxNumber    = 25
	maxBusiness  = 300
	maxNote      = 4000
	maxMemo      = 500
	maxItems     = 100
)

// ── customers ───────────────────────────────────────────────────────────────

// refPrefix begins the reference the hub puts on a customer's invoices and
// subscriptions: PayPal has no customer object, and the reference is what
// says whose an invoice is.
const refPrefix = "cloop-"

// CustomerRef is the reference of the hub customer customerID at PayPal.
func CustomerRef(customerID string) string { return refPrefix + strings.TrimSpace(customerID) }

// refOK reports whether s may be a customer's reference: printable ASCII, no
// longer than an invoice's reference, and nothing PayPal's search could read
// otherwise.
func refOK(s string) bool {
	if s == "" || len(s) > maxReference {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// CheckCustomer refuses a customer PayPal cannot bill: one with no billing
// contact to send its invoices to, or an existing reference that cannot be
// one.
func (p *Provider) CheckCustomer(spec billing.CustomerSpec) error {
	if ref := strings.TrimSpace(spec.ExistingRef); ref != "" && !refOK(ref) {
		return fmt.Errorf("%w: the reference to link is not one PayPal keeps on an invoice: up to 120 printable "+
			"characters, no spaces", billing.ErrCannotBill)
	}
	if addr, err := mail.ParseAddress(strings.TrimSpace(spec.Email)); err != nil || addr.Address == "" ||
		len(addr.Address) > 254 {
		return fmt.Errorf("%w: PayPal sends a customer's invoices to its billing contact, and %s has no email "+
			"address there: set one first (cloop customer update --billing-contact)", billing.ErrCannotBill, spec.Slug)
	}
	return nil
}

// EnsureCustomer returns the reference the customer's invoices and
// subscriptions carry: the existing one spec names, or the hub's own for the
// customer. PayPal keeps no customers, so nothing is asked of it.
func (p *Provider) EnsureCustomer(_ context.Context, spec billing.CustomerSpec) (string, error) {
	if ref := strings.TrimSpace(spec.ExistingRef); ref != "" {
		if !refOK(ref) {
			return "", &billing.Error{Provider: Name, Op: "link customer", Message: "the reference to link is not one " +
				"PayPal keeps on an invoice"}
		}
		return ref, nil
	}
	ref := CustomerRef(spec.CustomerID)
	if !refOK(ref) {
		return "", &billing.Error{Provider: Name, Op: "link customer", Message: "the customer's ID makes no reference " +
			"PayPal keeps"}
	}
	return ref, nil
}

// ── invoices ────────────────────────────────────────────────────────────────

type invoiceItem struct {
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	Quantity      string `json:"quantity"`
	UnitAmount    money  `json:"unit_amount"`
	UnitOfMeasure string `json:"unit_of_measure,omitempty"`
}

type paymentTerm struct {
	TermType string `json:"term_type,omitempty"`
	DueDate  string `json:"due_date,omitempty"`
}

type invoiceDetail struct {
	InvoiceNumber string      `json:"invoice_number,omitempty"`
	Reference     string      `json:"reference,omitempty"`
	InvoiceDate   string      `json:"invoice_date,omitempty"`
	CurrencyCode  string      `json:"currency_code"`
	Note          string      `json:"note,omitempty"`
	Memo          string      `json:"memo,omitempty"`
	PaymentTerm   paymentTerm `json:"payment_term"`
	Metadata      *struct {
		CreateTime       string `json:"create_time,omitempty"`
		RecipientViewURL string `json:"recipient_view_url,omitempty"`
		InvoicerViewURL  string `json:"invoicer_view_url,omitempty"`
	} `json:"metadata,omitempty"`
}

type billingInfo struct {
	EmailAddress string `json:"email_address,omitempty"`
	BusinessName string `json:"business_name,omitempty"`
}

type recipient struct {
	BillingInfo billingInfo `json:"billing_info"`
}

type invoiceDiscount struct {
	InvoiceDiscount struct {
		Amount money `json:"amount"`
	} `json:"invoice_discount"`
}

type invoiceAmount struct {
	CurrencyCode string `json:"currency_code,omitempty"`
	Value        string `json:"value,omitempty"`
	Breakdown    *struct {
		Discount *invoiceDiscount `json:"discount,omitempty"`
	} `json:"breakdown,omitempty"`
}

type invoiceConfiguration struct {
	AllowTip       bool `json:"allow_tip"`
	PartialPayment struct {
		AllowPartialPayment bool `json:"allow_partial_payment"`
	} `json:"partial_payment"`
	TaxInclusive bool `json:"tax_inclusive"`
}

// invoiceRequest is the body of a draft invoice.
type invoiceRequest struct {
	Detail            invoiceDetail        `json:"detail"`
	PrimaryRecipients []recipient          `json:"primary_recipients"`
	Items             []invoiceItem        `json:"items"`
	Amount            *invoiceAmount       `json:"amount,omitempty"`
	Configuration     invoiceConfiguration `json:"configuration"`
}

// invoiceObject is an invoice as PayPal answers it.
type invoiceObject struct {
	ID                string        `json:"id"`
	Status            string        `json:"status"`
	Detail            invoiceDetail `json:"detail"`
	PrimaryRecipients []recipient   `json:"primary_recipients"`
	Amount            money         `json:"amount"`
	DueAmount         *money        `json:"due_amount"`
	Payments          *struct {
		PaidAmount *money `json:"paid_amount"`
	} `json:"payments"`
	// Href is the link a creation answers with when it does not answer
	// with the invoice.
	Href string `json:"href"`
}

// invoiceStatuses PayPal has sent the customer, in whatever state they are
// now: anything but a draft or one scheduled for later.
var sentStatuses = map[string]bool{
	"SENT": true, "UNPAID": true, "PARTIALLY_PAID": true, "PAID": true, "MARKED_AS_PAID": true, "PAYMENT_PENDING": true,
	"CANCELLED": true, "REFUNDED": true, "PARTIALLY_REFUNDED": true, "MARKED_AS_REFUNDED": true,
}

// outstandingStatuses are those of an invoice the customer still owes.
var outstandingStatuses = []string{"SENT", "UNPAID", "PARTIALLY_PAID"}

// invoiceBody renders spec as PayPal's draft invoice.
func (p *Provider) invoiceBody(spec billing.InvoiceSpec) invoiceRequest {
	cur := strings.ToUpper(spec.Currency)
	note := "Usage of cloop for " + spec.Period.Label() + "."
	if spec.Closing {
		note = "Usage of cloop up to " + spec.Period.End.UTC().Format("2006-01-02 15:04") + " UTC, when this " +
			"account stopped being billed through PayPal."
	}
	if p.note != "" {
		note += "\n\n" + p.note
	}
	if spec.CreditNote != "" {
		note += "\n\n" + spec.CreditNote
	}
	req := invoiceRequest{
		Detail: invoiceDetail{InvoiceNumber: spec.Number, Reference: spec.CustomerRef,
			InvoiceDate: spec.Date.UTC().Format("2006-01-02"), CurrencyCode: cur, Note: truncate(note, maxNote),
			Memo:        truncate("cloop billing journal "+spec.Key, maxMemo),
			PaymentTerm: paymentTerm{TermType: p.term}},
		PrimaryRecipients: []recipient{{BillingInfo: billingInfo{EmailAddress: spec.Email,
			BusinessName: truncate(firstNonEmpty(spec.Name, spec.Slug), maxBusiness)}}},
	}
	for _, l := range spec.Lines {
		req.Items = append(req.Items, invoiceItem{Name: truncate(l.Name, 200), Description: truncate(l.Description, 1000),
			Quantity: "1", UnitAmount: moneyOf(l.AmountMinor, spec.Currency), UnitOfMeasure: "AMOUNT"})
	}
	if spec.CreditMinor > 0 {
		d := &invoiceDiscount{}
		d.InvoiceDiscount.Amount = moneyOf(spec.CreditMinor, spec.Currency)
		req.Amount = &invoiceAmount{Breakdown: &struct {
			Discount *invoiceDiscount `json:"discount,omitempty"`
		}{Discount: d}}
	}
	return req
}

// checkSpec refuses an invoice PayPal would refuse, before it is asked.
func checkSpec(spec billing.InvoiceSpec) error {
	refuse := func(msg string) error {
		return &billing.Error{Provider: Name, Op: "create invoice", Message: msg}
	}
	switch {
	case spec.Number == "" || len(spec.Number) > maxNumber:
		return refuse(fmt.Sprintf("the invoice number %q is not 1 to %d characters", spec.Number, maxNumber))
	case !refOK(spec.CustomerRef):
		return refuse("the customer's reference is not one PayPal keeps")
	case !Currencies[strings.ToLower(spec.Currency)]:
		return refuse("PayPal takes no invoice in " + strings.ToUpper(spec.Currency))
	case len(spec.Lines) == 0:
		return refuse("the invoice has no lines")
	case len(spec.Lines) > maxItems:
		return refuse(fmt.Sprintf("the invoice has %d lines, more than the %d PayPal takes", len(spec.Lines), maxItems))
	case spec.TotalMinor() <= 0:
		return refuse("the invoice's total is nothing")
	}
	if _, err := mail.ParseAddress(spec.Email); err != nil {
		return refuse("the invoice goes to no email address")
	}
	for _, l := range spec.Lines {
		if l.AmountMinor <= 0 {
			return refuse("a line of the invoice bills nothing")
		}
	}
	return nil
}

// CreateInvoice makes spec's invoice and sends it, or — when PayPal has an
// invoice under its number already, made by an earlier attempt — sends that
// one if it is a draft, and makes no other.
func (p *Provider) CreateInvoice(ctx context.Context, spec billing.InvoiceSpec) (string, error) {
	if err := checkSpec(spec); err != nil {
		return "", err
	}
	inv, found, err := p.findByNumber(ctx, spec.Number)
	if err != nil {
		return "", err
	}
	if !found {
		var created invoiceObject
		err := p.call(ctx, request{op: "create invoice", method: http.MethodPost, path: "/v2/invoicing/invoices",
			body: p.invoiceBody(spec), requestID: requestID(spec.IdempotencyKey, "create"), prefer: true}, &created)
		switch {
		case isDuplicateNumber(err):
			// Made since it was looked for: by this request, answered and
			// lost, or another process's.
			if inv, found, err = p.findByNumber(ctx, spec.Number); err != nil {
				return "", err
			}
			if !found {
				return "", &billing.Error{Provider: Name, Op: "create invoice", Message: "PayPal has an invoice " +
					"numbered " + spec.Number + " and does not find it yet", Retry: true}
			}
		case err != nil:
			return "", err
		default:
			inv = created
			if inv.ID == "" {
				inv.ID = idFromHref(created.Href)
			}
			if inv.ID == "" {
				return "", &billing.Error{Provider: Name, Op: "create invoice", Message: "the answer names no invoice",
					Retry: true, Uncertain: true}
			}
			if inv.Status == "" {
				inv.Status = "DRAFT"
			}
		}
	}
	if found && !sameInvoice(inv, spec) {
		// The number is the hub's, and the invoice under it is not this one:
		// nothing sent under the number can be trusted to be this request.
		return "", &billing.Error{Provider: Name, Op: "create invoice", StatusCode: http.StatusConflict,
			Message: "PayPal's invoice " + inv.ID + " numbered " + spec.Number + " is not this one: it is for " +
				"reference " + inv.Detail.Reference + " in " + inv.Detail.CurrencyCode, KeyConflict: true}
	}
	switch {
	case sentStatuses[inv.Status], inv.Status == "SCHEDULED":
		return inv.ID, nil
	case inv.Status != "DRAFT":
		return "", &billing.Error{Provider: Name, Op: "send invoice", Message: "PayPal's invoice " + inv.ID + " is " +
			inv.Status + ", neither a draft to send nor one sent", Retry: true}
	}
	if err := p.send(ctx, inv.ID, spec.IdempotencyKey); err != nil {
		return "", err
	}
	return inv.ID, nil
}

// send sends a draft invoice to its recipient. An answer PayPal refuses
// because the invoice is sent already is read back: sent is what was asked.
func (p *Provider) send(ctx context.Context, id, idempotencyKey string) error {
	body := map[string]any{"send_to_invoicer": false, "send_to_recipient": true}
	err := p.call(ctx, request{op: "send invoice", method: http.MethodPost,
		path: "/v2/invoicing/invoices/" + url.PathEscape(id) + "/send", body: body,
		requestID: requestID(idempotencyKey, "send")}, nil)
	if err == nil {
		return nil
	}
	be, ok := billing.AsError(err)
	if !ok || be.Retry || be.Auth || be.StatusCode == http.StatusNotFound {
		return err
	}
	var inv invoiceObject
	if gerr := p.call(ctx, request{op: "read invoice", method: http.MethodGet,
		path: "/v2/invoicing/invoices/" + url.PathEscape(id)}, &inv); gerr == nil && sentStatuses[inv.Status] {
		return nil
	}
	return err
}

// sameInvoice reports whether inv, found under spec's number, is the invoice
// spec makes: for its customer, in its currency.
func sameInvoice(inv invoiceObject, spec billing.InvoiceSpec) bool {
	return inv.Detail.Reference == spec.CustomerRef && strings.EqualFold(inv.Detail.CurrencyCode, spec.Currency)
}

// isDuplicateNumber reports whether err is PayPal refusing an invoice number
// it has: DUPLICATE_INVOICE_NUMBER, or a refusal naming the field.
func isDuplicateNumber(err error) bool {
	be, ok := billing.AsError(err)
	if !ok || be.Retry || be.Auth || be.StatusCode < 400 || be.StatusCode > 499 {
		return false
	}
	return be.Code == "DUPLICATE_INVOICE_NUMBER" || strings.Contains(be.Message, "DUPLICATE_INVOICE_NUMBER") ||
		strings.Contains(be.Message, "/detail/invoice_number")
}

func idFromHref(href string) string {
	u, err := url.Parse(strings.TrimSpace(href))
	if err != nil || u.Path == "" {
		return ""
	}
	return path.Base(u.Path)
}

// searchQuery is the body of an invoice search.
type searchQuery struct {
	InvoiceNumber string   `json:"invoice_number,omitempty"`
	Reference     string   `json:"reference,omitempty"`
	Status        []string `json:"status,omitempty"`
}

type searchPage struct {
	Items      []invoiceObject `json:"items"`
	TotalItems int             `json:"total_items"`
	TotalPages int             `json:"total_pages"`
}

// search returns the invoices q finds, up to pages pages of size.
func (p *Provider) search(ctx context.Context, op string, q searchQuery, size, pages int) ([]invoiceObject, error) {
	var out []invoiceObject
	for page := 1; page <= pages; page++ {
		query := url.Values{}
		query.Set("page", fmt.Sprint(page))
		query.Set("page_size", fmt.Sprint(size))
		query.Set("total_required", "true")
		var res searchPage
		if err := p.call(ctx, request{op: op, method: http.MethodPost, path: "/v2/invoicing/search-invoices",
			query: query, body: q}, &res); err != nil {
			return nil, err
		}
		out = append(out, res.Items...)
		if len(res.Items) < size || (res.TotalPages > 0 && page >= res.TotalPages) {
			return out, nil
		}
	}
	return out, nil
}

// findByNumber returns PayPal's invoice numbered number.
func (p *Provider) findByNumber(ctx context.Context, number string) (invoiceObject, bool, error) {
	found, err := p.search(ctx, "find invoice", searchQuery{InvoiceNumber: number}, 10, 1)
	if err != nil {
		return invoiceObject{}, false, err
	}
	for _, inv := range found {
		if inv.Detail.InvoiceNumber == number && inv.ID != "" {
			return inv, true, nil
		}
	}
	return invoiceObject{}, false, nil
}

// Reconcile looks for what a journal row asked for: an invoice by its number,
// found when PayPal has it and it is no draft — a draft is sent by sending the
// row again, which finds it. A customer row asks PayPal nothing, and is
// always there.
func (p *Provider) Reconcile(ctx context.Context, kind, req string, _ time.Time) (string, bool, error) {
	switch kind {
	case statedb.BillingSyncInvoice:
		spec, err := billing.DecodeInvoice(req)
		if err != nil {
			return "", false, err
		}
		inv, found, err := p.findByNumber(ctx, spec.Number)
		if err != nil || !found {
			return "", false, err
		}
		if !sameInvoice(inv, spec) {
			return "", false, fmt.Errorf("%w: PayPal's invoice numbered %s is another customer's", billing.ErrCannotReconcile,
				spec.Number)
		}
		return inv.ID, sentStatuses[inv.Status] || inv.Status == "SCHEDULED", nil
	case statedb.BillingSyncCustomer:
		spec, err := billing.DecodeCustomer(req)
		if err != nil {
			return "", false, err
		}
		ref, err := p.EnsureCustomer(ctx, spec)
		return ref, err == nil, err
	}
	return "", false, fmt.Errorf("%w: PayPal is sent invoices, not %s rows", billing.ErrCannotReconcile, kind)
}

// ListInvoices returns up to limit (1–100) of the customer's invoices, newest
// first.
func (p *Provider) ListInvoices(ctx context.Context, customerRef string, limit int) ([]billing.Invoice, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	found, err := p.search(ctx, "list invoices", searchQuery{Reference: customerRef}, 100, 1)
	if err != nil {
		return nil, err
	}
	var out []billing.Invoice
	for _, inv := range found {
		if inv.Detail.Reference != customerRef {
			continue // the search matched more than the reference
		}
		out = append(out, p.invoiceOf(inv))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// invoiceOf reads PayPal's invoice into billing's.
func (p *Provider) invoiceOf(inv invoiceObject) billing.Invoice {
	cur := strings.ToLower(firstNonEmpty(inv.Amount.CurrencyCode, inv.Detail.CurrencyCode))
	out := billing.Invoice{ID: inv.ID, Number: inv.Detail.InvoiceNumber, Status: strings.ToLower(inv.Status),
		Currency: cur, DueDate: p.dueDate(inv)}
	if total, ok := minorOf(inv.Amount); ok {
		out.Total, out.AmountDue = total, total
	}
	if inv.DueAmount != nil {
		if due, ok := minorOf(*inv.DueAmount); ok {
			out.AmountRemaining = due
		}
	} else if !paidStatus(inv.Status) {
		out.AmountRemaining = out.Total
	}
	if inv.Payments != nil && inv.Payments.PaidAmount != nil {
		if paid, ok := minorOf(*inv.Payments.PaidAmount); ok {
			out.AmountPaid = paid
		}
	} else if paidStatus(inv.Status) {
		out.AmountPaid = out.Total
	}
	if md := inv.Detail.Metadata; md != nil {
		if t, err := time.Parse(time.RFC3339, md.CreateTime); err == nil {
			out.Created = t.UTC()
		}
		if sentStatuses[inv.Status] {
			out.HostedURL = md.RecipientViewURL
		}
	}
	if out.Created.IsZero() {
		if t, err := time.Parse("2006-01-02", inv.Detail.InvoiceDate); err == nil {
			out.Created = t.UTC()
		}
	}
	return out
}

func paidStatus(s string) bool {
	switch s {
	case "PAID", "MARKED_AS_PAID", "REFUNDED", "PARTIALLY_REFUNDED", "MARKED_AS_REFUNDED":
		return true
	}
	return false
}

// dueDate is when inv is due: the date PayPal states, or its date plus the
// days its term gives.
func (p *Provider) dueDate(inv invoiceObject) time.Time {
	if t, err := time.Parse("2006-01-02", inv.Detail.PaymentTerm.DueDate); err == nil {
		return t.UTC()
	}
	date, err := time.Parse("2006-01-02", inv.Detail.InvoiceDate)
	if err != nil {
		return time.Time{}
	}
	days, ok := PaymentTerms[inv.Detail.PaymentTerm.TermType]
	if !ok {
		days = p.termDays
	}
	return date.UTC().AddDate(0, 0, days)
}

// ── standing ────────────────────────────────────────────────────────────────

// AccountStatus reads the customer's standing: from its invoices — past due
// while one is unpaid past its due date, unpaid once one has been for
// SuspendAfter, active otherwise — and, with a base plan, from its
// subscription; the worse of the two stands.
func (p *Provider) AccountStatus(ctx context.Context, q billing.AccountQuery) (billing.AccountState, error) {
	ref := strings.TrimSpace(q.CustomerRef)
	if ref == "" {
		return billing.AccountState{}, errors.New("paypal: no customer to read")
	}
	open, err := p.search(ctx, "list unpaid invoices", searchQuery{Reference: ref, Status: outstandingStatuses}, 100,
		maxSearchPages)
	if err != nil {
		return billing.AccountState{}, err
	}
	now := p.now().UTC()
	st := billing.AccountState{Status: billing.StatusActive, Detail: "no invoice is overdue"}
	var worst time.Duration
	for _, inv := range open {
		if inv.Detail.Reference != ref {
			continue
		}
		due := p.dueDate(inv)
		if due.IsZero() || !now.After(due.Add(24*time.Hour)) {
			continue // due by the end of its due date
		}
		late := now.Sub(due)
		if late <= worst {
			continue
		}
		worst = late
		owed := ""
		if inv.DueAmount != nil {
			if m, ok := minorOf(*inv.DueAmount); ok {
				owed = " (" + billing.FormatMinor(m, inv.DueAmount.CurrencyCode) + " owed)"
			}
		}
		days := int(late / (24 * time.Hour))
		st.Detail = fmt.Sprintf("invoice %s%s is %d days overdue", firstNonEmpty(inv.Detail.InvoiceNumber, inv.ID), owed,
			days)
		st.Status = billing.StatusPastDue
		if late >= p.suspendAfter {
			st.Status = billing.StatusUnpaid
		}
	}
	if p.planID == "" {
		return st, nil
	}
	sub, err := p.subscriptionStanding(ctx, ref, q.SubscriptionID, q.Hint)
	if err != nil {
		return billing.AccountState{}, err
	}
	out := st
	if sub.Status != "" && billing.Worse(st.Status, sub.Status) == sub.Status && sub.Status != st.Status {
		out.Status, out.Detail = sub.Status, sub.Detail
	} else if sub.Detail != "" {
		out.Detail = st.Detail + "; " + sub.Detail
	}
	out.SubscriptionID = sub.SubscriptionID
	return out, nil
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
