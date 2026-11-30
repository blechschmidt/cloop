package cloudcost

// azure.go: Azure's bill, through two of its REST APIs — no Azure SDK.
//
//	GET  https://prices.azure.com/api/retail/prices?$filter=…     public prices, no sign-in
//	POST https://management.azure.com/{scope}/providers/
//	         Microsoft.CostManagement/query?api-version=…          billed cost, signed in
//
// Prices. A VM size's pay-as-you-go price in a region is the Consumption price
// of the Virtual Machines meter for it whose product is not Windows and whose
// SKU is neither Spot nor Low Priority, priced by the hour, for the first unit —
// the price an AKS Linux node is billed at without a reservation or savings
// plan. Read in USD, the currency Microsoft prices Azure in; its other
// currencies are conversions "for reference".
//
// Billed cost. The Query API reports a scope's cost by day and by up to two
// groupings, so the hub asks twice for the same days — once grouped by resource
// ID and the cloop-customer tag, once by resource ID and the cloop-pool tag —
// and joins the two answers on day and resource. Both carry the cost aggregated
// as Cost (in the billing currency, with a Currency column) and, where the
// account reports it, CostUSD; a scope whose account refuses CostUSD is asked
// again without it, and its amounts are recorded with no USD equivalent. A page
// that names a nextLink is followed with the same body, to the same host only,
// since the request carries the hub's token. Pages are bounded, and so is each
// answer.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// Azure API bounds.
const (
	// maxCostPages bounds the pages one query follows.
	maxCostPages = 200
	// maxPricePages bounds the pages one price lookup follows.
	maxPricePages = 20
	// maxCostAnswer and maxPriceAnswer bound one page.
	maxCostAnswer  = 32 << 20
	maxPriceAnswer = 8 << 20
)

// AzureConfig is how to reach an Azure account's prices and bill.
type AzureConfig struct {
	// Scope is the Cost Management scope: a subscription, a resource group in
	// one, a management group or a billing account.
	Scope string
	// Auth is ClientSecretAuth or WorkloadIdentityAuth; nil reads no billed
	// cost (prices need no sign-in).
	Auth any
	// ARMEndpoint, AuthorityHost and PricesEndpoint default to Azure's
	// public cloud.
	ARMEndpoint, AuthorityHost, PricesEndpoint string
	// APIVersion is the Microsoft.CostManagement version.
	APIVersion string
	// CostType is ActualCost or AmortizedCost.
	CostType string
	// CustomerTag and PoolTag are the tags attributing cost; cloop-customer
	// and cloop-pool by default.
	CustomerTag, PoolTag string
	// HTTPClient replaces the client; MaxWait the longest wait a throttled
	// call honours; Sleep and Now, for tests.
	HTTPClient *http.Client
	MaxWait    time.Duration
	Sleep      func(ctx context.Context, d time.Duration) error
	Now        func() time.Time
}

// Azure is the azure Provider.
type Azure struct {
	scope       string
	arm         *url.URL
	prices      *url.URL
	apiVersion  string
	costType    string
	customerTag string
	poolTag     string
	tokens      TokenSource
	// authErr is why the sign-in could not be made: Costs answers with it,
	// so a sync records it, while prices — which need no sign-in — go on.
	authErr error
	req     *requester

	mu    sync.Mutex
	noUSD bool
}

// NewAzure returns the provider cfg describes.
func NewAzure(cfg AzureConfig) (*Azure, error) {
	scope := strings.TrimRight(strings.ToLower(strings.TrimSpace(cfg.Scope)), "/")
	if !strings.HasPrefix(scope, "/subscriptions/") && !strings.HasPrefix(scope, "/providers/") {
		return nil, fmt.Errorf("cloudcost: %q is not a Cost Management scope", cfg.Scope)
	}
	arm, err := parseEndpoint(firstNonEmpty(cfg.ARMEndpoint, "https://management.azure.com"))
	if err != nil {
		return nil, fmt.Errorf("cloudcost: the Resource Manager endpoint: %w", err)
	}
	prices, err := parseEndpoint(firstNonEmpty(cfg.PricesEndpoint, "https://prices.azure.com/api/retail/prices"))
	if err != nil {
		return nil, fmt.Errorf("cloudcost: the Retail Prices endpoint: %w", err)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	a := &Azure{scope: scope, arm: arm, prices: prices,
		apiVersion:  firstNonEmpty(cfg.APIVersion, "2025-03-01"),
		costType:    firstNonEmpty(cfg.CostType, "ActualCost"),
		customerTag: firstNonEmpty(cfg.CustomerTag, TagCustomer),
		poolTag:     firstNonEmpty(cfg.PoolTag, TagPool),
		req:         &requester{client: client, provider: "azure", sleep: cfg.Sleep, maxWait: cfg.MaxWait, now: now},
	}
	if cfg.Auth != nil {
		a.tokens, a.authErr = newTokenSource(cfg.Auth, strings.TrimRight(arm.String(), "/"),
			firstNonEmpty(cfg.AuthorityHost, defaultAuthority), a.req)
	}
	return a, nil
}

// parseEndpoint reads an endpoint URL.
func parseEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("%q is not an http(s) URL", raw)
	}
	return u, nil
}

// Name is the provider's.
func (a *Azure) Name() string { return "azure" }

// Scope is the Cost Management scope, normalized.
func (a *Azure) Scope() string { return a.scope }

// Covers reports whether the resource's cost is in the scope's: a resource
// inside a subscription or resource group scope, or any resource for a
// management group or billing account, which the hub cannot place.
func (a *Azure) Covers(resourceID string) bool {
	id := NormalizeResourceID(resourceID)
	if !strings.HasPrefix(id, "/subscriptions/") {
		return false
	}
	if strings.HasPrefix(a.scope, "/subscriptions/") {
		return within(a.scope, id)
	}
	return true
}

// ── prices ────────────────────────────────────────────────────────────────────

// currencyCode is an ISO 4217 code, lower-cased.
var currencyCode = regexp.MustCompile(`^[a-z]{3}$`)

// priceNameRE bounds what goes into a price filter: Azure's region and VM size
// names, and nothing that could close the filter's quotes.
var priceNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,80}$`)

// retailItem is one price the Retail Prices API lists.
type retailItem struct {
	CurrencyCode         string  `json:"currencyCode"`
	TierMinimumUnits     float64 `json:"tierMinimumUnits"`
	RetailPrice          float64 `json:"retailPrice"`
	UnitPrice            float64 `json:"unitPrice"`
	ArmRegionName        string  `json:"armRegionName"`
	EffectiveStartDate   string  `json:"effectiveStartDate"`
	MeterName            string  `json:"meterName"`
	ProductName          string  `json:"productName"`
	SkuName              string  `json:"skuName"`
	ServiceName          string  `json:"serviceName"`
	UnitOfMeasure        string  `json:"unitOfMeasure"`
	Type                 string  `json:"type"`
	IsPrimaryMeterRegion *bool   `json:"isPrimaryMeterRegion"`
	ArmSkuName           string  `json:"armSkuName"`
}

// odataEscape escapes a filter for a query string, spaces as %20.
func odataEscape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// Price returns the pay-as-you-go Linux price of an hour of vmSize in region.
func (a *Azure) Price(ctx context.Context, region, vmSize string) (Price, error) {
	region, vmSize = strings.ToLower(strings.TrimSpace(region)), strings.TrimSpace(vmSize)
	if !priceNameRE.MatchString(region) || !priceNameRE.MatchString(vmSize) {
		return Price{}, fmt.Errorf("%w: %q in %q is not a VM size and region the price list names", ErrNoPrice, vmSize, region)
	}
	filter := fmt.Sprintf("serviceName eq 'Virtual Machines' and armRegionName eq '%s' and armSkuName eq '%s' and "+
		"priceType eq 'Consumption'", region, vmSize)
	next := a.prices.String() + "?$filter=" + odataEscape(filter)
	now := a.req.now()
	var best *retailItem
	var bestAt time.Time
	for page := 0; next != ""; page++ {
		if page >= maxPricePages {
			return Price{}, fmt.Errorf("cloudcost: the price list of %s in %s runs past %d pages", vmSize, region, maxPricePages)
		}
		target, err := a.samePlace(a.prices, next)
		if err != nil {
			return Price{}, fmt.Errorf("cloudcost: the price list's next page: %w", err)
		}
		ans, _, err := a.req.do(ctx, hubmetrics.CloudCostAPIRetailPrices, maxPriceAnswer, func() (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err == nil {
				req.Header.Set("Accept", "application/json")
			}
			return req, err
		})
		if err != nil {
			return Price{}, err
		}
		if ans.status != http.StatusOK {
			return Price{}, fmt.Errorf("cloudcost: the Retail Prices API answered %d: %s", ans.status,
				redact.Scrub(firstLine(string(ans.body))))
		}
		var doc struct {
			Items        []retailItem `json:"Items"`
			NextPageLink string       `json:"NextPageLink"`
		}
		if err := json.Unmarshal(ans.body, &doc); err != nil {
			return Price{}, fmt.Errorf("cloudcost: the Retail Prices API's answer is not a price list: %w", err)
		}
		for i := range doc.Items {
			it := doc.Items[i]
			if !linuxPayAsYouGo(it, region, vmSize) {
				continue
			}
			at := parseAzureTime(it.EffectiveStartDate)
			if !at.IsZero() && at.After(now) {
				continue // announced, not in force yet
			}
			switch {
			case best == nil, at.After(bestAt), at.Equal(bestAt) && it.RetailPrice < best.RetailPrice:
				cp := it
				best, bestAt = &cp, at
			}
		}
		next = strings.TrimSpace(doc.NextPageLink)
	}
	if best == nil {
		return Price{}, fmt.Errorf("%w (%s in %s)", ErrNoPrice, vmSize, region)
	}
	return Price{USDPerHour: best.RetailPrice, Meter: best.MeterName, Product: best.ProductName, EffectiveAt: bestAt}, nil
}

// linuxPayAsYouGo reports whether it is the pay-as-you-go Linux price of an
// hour of vmSize in region.
func linuxPayAsYouGo(it retailItem, region, vmSize string) bool {
	lower := func(s string) string { return strings.ToLower(s) }
	switch {
	case !strings.EqualFold(it.Type, "Consumption"),
		!strings.EqualFold(it.CurrencyCode, "USD"),
		!strings.EqualFold(it.ServiceName, "Virtual Machines"),
		!strings.EqualFold(it.ArmSkuName, vmSize),
		!strings.EqualFold(it.ArmRegionName, region),
		!strings.EqualFold(strings.TrimSpace(it.UnitOfMeasure), "1 Hour"),
		it.TierMinimumUnits != 0,
		it.IsPrimaryMeterRegion != nil && !*it.IsPrimaryMeterRegion,
		strings.Contains(lower(it.ProductName), "windows"),
		strings.Contains(lower(it.SkuName), "spot"), strings.Contains(lower(it.MeterName), "spot"),
		strings.Contains(lower(it.SkuName), "low priority"), strings.Contains(lower(it.MeterName), "low priority"),
		math.IsNaN(it.RetailPrice), math.IsInf(it.RetailPrice, 0), it.RetailPrice < 0:
		return false
	}
	return true
}

// parseAzureTime reads the times Azure's APIs write.
func parseAzureTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// samePlace returns next if it is on base's scheme and host: a next page is
// fetched only from where the first one came, as a cost query's carries the
// hub's token.
func (a *Azure) samePlace(base *url.URL, next string) (string, error) {
	u, err := url.Parse(next)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(u.Scheme, base.Scheme) || hostKey(u) != hostKey(base) {
		return "", fmt.Errorf("%s is not on %s", u.Redacted(), base.Host)
	}
	return u.String(), nil
}

// hostKey is a URL's host and port, the scheme's default port written out:
// the Retail Prices API names its next page https://prices.azure.com:443/….
func hostKey(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

// ── billed cost ───────────────────────────────────────────────────────────────

// queryRow is one row of a cost query, read by its columns' names.
type queryRow struct {
	day           time.Time
	resource, tag string
	currency      string
	cost, costUSD float64
	usdKnown      bool
}

// errNoUSDColumn is a scope whose account reports no CostUSD.
var errNoUSDColumn = errors.New("cloudcost: the scope reports no CostUSD")

// Costs returns what Azure billed in the scope on each UTC day in [from, to).
func (a *Azure) Costs(ctx context.Context, from, to time.Time) (Costs, error) {
	from, to = day(from), day(to)
	if !to.After(from) {
		return Costs{}, nil
	}
	if a.authErr != nil {
		return Costs{}, fmt.Errorf("cloudcost: the billed cost cannot be read: %w", a.authErr)
	}
	if a.tokens == nil {
		return Costs{}, errors.New("cloudcost: no Azure sign-in is configured, so the billed cost cannot be read")
	}
	var out Costs
	byCustomer, err := a.queryTag(ctx, from, to, a.customerTag, &out)
	if err != nil {
		return out, err
	}
	byPool, err := a.queryTag(ctx, from, to, a.poolTag, &out)
	if err != nil {
		return out, err
	}
	out.Lines = joinTags(byCustomer, byPool)
	return out, nil
}

// queryTag asks for the cost of each resource on each day, grouped by tag.
func (a *Azure) queryTag(ctx context.Context, from, to time.Time, tag string, out *Costs) ([]queryRow, error) {
	a.mu.Lock()
	noUSD := a.noUSD
	a.mu.Unlock()
	rows, err := a.query(ctx, from, to, tag, !noUSD, out)
	if errors.Is(err, errNoUSDColumn) {
		a.mu.Lock()
		a.noUSD = true
		a.mu.Unlock()
		out.Notes = append(out.Notes, "the scope's account reports no CostUSD, so the billed amounts are recorded "+
			"in their currency with no USD equivalent")
		rows, err = a.query(ctx, from, to, tag, false, out)
	}
	return rows, err
}

// query runs one cost query over [from, to), grouped by resource and tag,
// following its pages.
func (a *Azure) query(ctx context.Context, from, to time.Time, tag string, withUSD bool, out *Costs) ([]queryRow, error) {
	aggregation := map[string]any{"totalCost": map[string]string{"name": "Cost", "function": "Sum"}}
	if withUSD {
		aggregation["totalCostUSD"] = map[string]string{"name": "CostUSD", "function": "Sum"}
	}
	body, err := json.Marshal(map[string]any{
		"type":      a.costType,
		"timeframe": "Custom",
		// The period's end is the last second of its last day: Cost
		// Management reads it inclusively.
		"timePeriod": map[string]string{"from": from.Format("2006-01-02T15:04:05Z"),
			"to": to.Add(-time.Second).Format("2006-01-02T15:04:05Z")},
		"dataset": map[string]any{
			"granularity": "Daily",
			"aggregation": aggregation,
			"grouping": []map[string]string{
				{"type": "Dimension", "name": "ResourceId"},
				{"type": "TagKey", "name": tag},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	first := *a.arm
	first.Path = strings.TrimRight(first.Path, "/") + a.scope + "/providers/Microsoft.CostManagement/query"
	first.RawQuery = "api-version=" + url.QueryEscape(a.apiVersion)
	next := first.String()
	var rows []queryRow
	retried401 := false
	for page := 0; next != ""; page++ {
		if page >= maxCostPages {
			return nil, fmt.Errorf("cloudcost: the cost query of %s runs past %d pages", a.scope, maxCostPages)
		}
		target, err := a.samePlace(a.arm, next)
		if err != nil {
			return nil, fmt.Errorf("cloudcost: the cost query's next page: %w", err)
		}
		token, err := a.tokens.Token(ctx)
		if err != nil {
			return nil, err
		}
		ans, throttled, err := a.req.do(ctx, hubmetrics.CloudCostAPICostQuery, maxCostAnswer, func() (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			return req, nil
		})
		out.Throttled += throttled
		if err != nil {
			return nil, err
		}
		switch {
		case ans.status == http.StatusUnauthorized && !retried401:
			// A token Entra ID has since revoked: sign in once more.
			if t, ok := a.tokens.(*entraToken); ok {
				t.forget()
			}
			retried401 = true
			page--
			continue
		case ans.status == http.StatusBadRequest && withUSD && strings.Contains(strings.ToLower(string(ans.body)), "costusd"):
			return nil, errNoUSDColumn
		case ans.status != http.StatusOK:
			return nil, fmt.Errorf("cloudcost: Cost Management answered %d for %s: %s", ans.status, a.scope,
				redact.Scrub(azureError(ans.body)))
		}
		out.Pages++
		pageRows, nextLink, err := parseQueryPage(ans.body, tag)
		if err != nil {
			return nil, err
		}
		for _, r := range pageRows {
			if !r.day.Before(from) && r.day.Before(to) {
				rows = append(rows, r)
			}
		}
		next = nextLink
	}
	return rows, nil
}

// forget drops the cached token.
func (t *entraToken) forget() {
	t.mu.Lock()
	t.token, t.expires = "", time.Time{}
	t.mu.Unlock()
}

// azureError is the message of an ARM error answer.
func azureError(body []byte) string {
	var doc struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &doc) == nil && (doc.Error.Code != "" || doc.Error.Message != "") {
		return firstLine(strings.TrimSpace(doc.Error.Code + ": " + doc.Error.Message))
	}
	return firstLine(string(body))
}

// parseQueryPage reads one page of a cost query grouped by resource and tag.
func parseQueryPage(body []byte, tag string) ([]queryRow, string, error) {
	var doc struct {
		Properties struct {
			NextLink *string `json:"nextLink"`
			Columns  []struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"columns"`
			Rows [][]json.RawMessage `json:"rows"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, "", fmt.Errorf("cloudcost: Cost Management's answer is not a query result: %w", err)
	}
	col := map[string]int{}
	for i, c := range doc.Properties.Columns {
		col[strings.ToLower(c.Name)] = i
	}
	pick := func(names ...string) int {
		for _, n := range names {
			if i, ok := col[strings.ToLower(n)]; ok {
				return i
			}
		}
		return -1
	}
	costCol, usdCol := pick("Cost", "PreTaxCost"), pick("CostUSD", "PreTaxCostUSD")
	dateCol, resCol := pick("UsageDate", "Date"), pick("ResourceId")
	curCol := pick("Currency", "BillingCurrency", "BillingCurrencyCode")
	// A tag grouping comes back as a TagKey and a TagValue column; a column
	// named after the tag itself is read the same way.
	keyCol, valCol := pick("TagKey"), pick("TagValue")
	namedCol := pick(tag)
	switch {
	case len(doc.Properties.Rows) == 0:
		// An empty page names no columns it needs.
	case costCol < 0 || dateCol < 0 || resCol < 0:
		return nil, "", errors.New("cloudcost: Cost Management's answer has no Cost, UsageDate or ResourceId column")
	case curCol < 0:
		return nil, "", errors.New("cloudcost: Cost Management's answer names no currency; its amounts are not " +
			"recorded in a currency guessed")
	case valCol < 0 && namedCol < 0:
		return nil, "", fmt.Errorf("cloudcost: Cost Management's answer has no column for the %s tag", tag)
	}
	var out []queryRow
	for _, raw := range doc.Properties.Rows {
		cell := func(i int) json.RawMessage {
			if i < 0 || i >= len(raw) {
				return nil
			}
			return raw[i]
		}
		cost, ok := jsonNumber(cell(costCol))
		if !ok {
			return nil, "", errors.New("cloudcost: a row of Cost Management's answer has no cost")
		}
		d, ok := usageDate(cell(dateCol))
		if !ok {
			return nil, "", errors.New("cloudcost: a row of Cost Management's answer has no date it can read")
		}
		r := queryRow{day: d, cost: cost, resource: NormalizeResourceID(jsonString(cell(resCol))),
			currency: strings.ToLower(strings.TrimSpace(jsonString(cell(curCol))))}
		if usdCol >= 0 {
			r.costUSD, r.usdKnown = jsonNumber(cell(usdCol))
		}
		if valCol >= 0 {
			key := strings.TrimSpace(jsonString(cell(keyCol)))
			if keyCol < 0 || key == "" || strings.EqualFold(key, tag) {
				r.tag = strings.TrimSpace(jsonString(cell(valCol)))
			}
		} else {
			r.tag = strings.TrimSpace(jsonString(cell(namedCol)))
		}
		if !currencyCode.MatchString(r.currency) {
			if cost == 0 {
				continue // nothing billed, in no currency: nothing to record
			}
			return nil, "", fmt.Errorf("cloudcost: a row of Cost Management's answer names currency %q", jsonString(cell(curCol)))
		}
		out = append(out, r)
	}
	next := ""
	if doc.Properties.NextLink != nil {
		next = strings.TrimSpace(*doc.Properties.NextLink)
	}
	return out, next, nil
}

// jsonNumber reads a number cell, written as a number or a string.
func jsonNumber(raw json.RawMessage) (float64, bool) {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" || s == "null" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

// jsonString reads a string cell; "" for null.
func jsonString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

// usageDate reads a UsageDate cell: a number 20261128, or a time.
func usageDate(raw json.RawMessage) (time.Time, bool) {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if len(s) == 8 {
		if t, err := time.Parse("20060102", s); err == nil {
			return t.UTC(), true
		}
	}
	if t := parseAzureTime(s); !t.IsZero() {
		return day(t), true
	}
	return time.Time{}, false
}

// joinKey is a resource's cost on one day in one currency.
type joinKey struct {
	day      time.Time
	resource string
	currency string
}

// joinTags pairs the customer-tagged and pool-tagged answers: one line per
// resource, day, currency and pair of tag values. A resource carrying one
// value of a tag on a day takes the other answer's split; one carrying
// several of both, which no answer pairs, is a line of its own nobody is
// attributed.
func joinTags(byCustomer, byPool []queryRow) []CostLine {
	type part struct {
		tag           string
		cost, costUSD float64
		usdKnown      bool
	}
	group := func(rows []queryRow) (map[joinKey][]part, []joinKey) {
		m := map[joinKey][]part{}
		var order []joinKey
		for _, r := range rows {
			k := joinKey{r.day, r.resource, r.currency}
			if _, ok := m[k]; !ok {
				order = append(order, k)
			}
			parts := m[k]
			merged := false
			for i := range parts {
				if parts[i].tag == r.tag {
					parts[i].cost += r.cost
					parts[i].costUSD += r.costUSD
					parts[i].usdKnown = parts[i].usdKnown && r.usdKnown
					merged = true
				}
			}
			if !merged {
				parts = append(parts, part{tag: r.tag, cost: r.cost, costUSD: r.costUSD, usdKnown: r.usdKnown})
			}
			m[k] = parts
		}
		return m, order
	}
	cm, corder := group(byCustomer)
	pm, porder := group(byPool)
	// Resources only one answer lists (a page that changed between the two
	// queries) are still billed, from the answer that has them.
	for _, k := range porder {
		if _, ok := cm[k]; !ok {
			corder = append(corder, k)
		}
	}
	var out []CostLine
	for _, k := range corder {
		cs, ps := cm[k], pm[k]
		base := CostLine{Day: k.day, ResourceID: k.resource, Currency: k.currency}
		switch {
		case len(cs) == 0:
			for _, p := range ps {
				l := base
				l.PoolTag, l.Cost, l.CostUSD, l.USDKnown = p.tag, p.cost, p.costUSD, p.usdKnown
				out = append(out, l)
			}
		case len(ps) <= 1:
			pool := ""
			if len(ps) == 1 {
				pool = ps[0].tag
			}
			for _, c := range cs {
				l := base
				l.CustomerTag, l.PoolTag, l.Cost, l.CostUSD, l.USDKnown = c.tag, pool, c.cost, c.costUSD, c.usdKnown
				out = append(out, l)
			}
		case len(cs) == 1:
			for _, p := range ps {
				l := base
				l.CustomerTag, l.PoolTag, l.Cost, l.CostUSD, l.USDKnown = cs[0].tag, p.tag, p.cost, p.costUSD, p.usdKnown
				out = append(out, l)
			}
		default:
			l := base
			l.Ambiguous = true
			var tags []string
			for _, c := range cs {
				l.Cost += c.cost
				l.CostUSD += c.costUSD
				tags = append(tags, c.tag)
			}
			l.USDKnown = cs[0].usdKnown
			for _, c := range cs {
				l.USDKnown = l.USDKnown && c.usdKnown
			}
			sort.Strings(tags)
			l.CustomerTag = strings.Join(tags, ",")
			var pools []string
			for _, p := range ps {
				pools = append(pools, p.tag)
			}
			sort.Strings(pools)
			l.PoolTag = strings.Join(pools, ",")
			out = append(out, l)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.Day.Equal(b.Day) {
			return a.Day.Before(b.Day)
		}
		if a.ResourceID != b.ResourceID {
			return a.ResourceID < b.ResourceID
		}
		if a.CustomerTag != b.CustomerTag {
			return a.CustomerTag < b.CustomerTag
		}
		return a.PoolTag < b.PoolTag
	})
	return out
}
