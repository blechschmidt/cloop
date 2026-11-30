package cloudcost

// A fake of the three Azure endpoints cloudcost talks to — Entra ID's token
// endpoint, Cost Management's Query API and the Retail Prices API — on one TLS
// listener, shaped after Microsoft's documented requests and answers. It
// computes each query's answer from a list of billed resources, the way the
// Query API groups them: by day, resource ID and one tag's value.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fakeTenant   = "11111111-1111-1111-1111-111111111111"
	fakeClientID = "22222222-2222-2222-2222-222222222222"
	fakeSecret   = "Q8x8Q~fake-client-secret-for-tests"
	fakeSub      = "00000000-0000-0000-0000-0000000000aa"
)

// fakeScope is the subscription the fake bills.
var fakeScope = "/subscriptions/" + fakeSub

// billed is one resource's cost on one day.
type billed struct {
	id             string
	day            time.Time
	customer, pool string
	currency       string
	cost, usd      float64
}

// fakeAzure is the fake.
type fakeAzure struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	tokens     int
	issued     string
	assertions []string
	rows       []billed
	pageSize   int
	// throttle answers this many cost queries 429 first, naming the wait
	// in throttleHeader.
	throttle       int
	throttleHeader string
	throttleValue  string
	noUSD          bool
	queries        []fakeQuery
	// nextHost, when set, replaces the host of the nextLinks it hands out.
	nextHost string
	// unauthorized answers this many cost queries 401 first.
	unauthorized int
	// tokenThrottle answers this many sign-ins 429, asking for
	// tokenRetryAfter seconds.
	tokenThrottle   int
	tokenRetryAfter string

	prices        []retailItem
	pricePage     int
	priceCalls    int
	priceThrottle int
	priceFilters  []string
}

// fakeQuery is one cost query the fake was asked.
type fakeQuery struct {
	URL  string
	Body string
	Tag  string
	From string
	To   string
	USD  bool
}

func newFakeAzure(t *testing.T) *fakeAzure {
	t.Helper()
	f := &fakeAzure{t: t, pageSize: 1000, pricePage: 1000}
	mux := http.NewServeMux()
	mux.HandleFunc("/"+fakeTenant+"/oauth2/v2.0/token", f.token)
	mux.HandleFunc("/api/retail/prices", f.retail)
	mux.HandleFunc("/", f.query)
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// config is an AzureConfig reaching the fake, signing in with the client
// secret secret returns.
func (f *fakeAzure) config(secret func() ([]byte, error)) AzureConfig {
	return AzureConfig{Scope: fakeScope, ARMEndpoint: f.srv.URL, AuthorityHost: f.srv.URL + "/",
		PricesEndpoint: f.srv.URL + "/api/retail/prices", HTTPClient: f.srv.Client(),
		Auth: ClientSecretAuth{TenantID: fakeTenant, ClientID: fakeClientID, Secret: secret}}
}

func (f *fakeAzure) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tokenThrottle > 0 {
		f.tokenThrottle--
		w.Header().Set("Retry-After", f.tokenRetryAfter)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	ok := r.PostForm.Get("grant_type") == "client_credentials" && r.PostForm.Get("client_id") == fakeClientID &&
		r.PostForm.Get("scope") == f.srv.URL+"/.default"
	if a := r.PostForm.Get("client_assertion"); a != "" {
		f.assertions = append(f.assertions, a)
		ok = ok && r.PostForm.Get("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	} else {
		ok = ok && r.PostForm.Get("client_secret") == fakeSecret
	}
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}`)
		return
	}
	f.tokens++
	f.issued = fmt.Sprintf("arm-token-%d", f.tokens)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": f.issued})
}

// query is the Query API: POST {scope}/providers/Microsoft.CostManagement/query.
func (f *fakeAzure) query(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/providers/Microsoft.CostManagement/query") {
		http.NotFound(w, r)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+f.issued || f.issued == "" {
		armError(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "The access token is invalid.")
		return
	}
	if f.unauthorized > 0 {
		f.unauthorized--
		armError(w, http.StatusUnauthorized, "ExpiredAuthenticationToken", "The access token expiry has passed.")
		return
	}
	var body struct {
		Type       string            `json:"type"`
		Timeframe  string            `json:"timeframe"`
		TimePeriod map[string]string `json:"timePeriod"`
		Dataset    struct {
			Granularity string `json:"granularity"`
			Aggregation map[string]struct {
				Name     string `json:"name"`
				Function string `json:"function"`
			} `json:"aggregation"`
			Grouping []struct {
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"grouping"`
		} `json:"dataset"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		armError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	if len(body.Dataset.Grouping) > 2 || len(body.Dataset.Aggregation) > 2 {
		armError(w, http.StatusBadRequest, "BadRequest", "Query can have up to 2 group by clauses.")
		return
	}
	if body.Timeframe != "Custom" || body.Dataset.Granularity != "Daily" || len(body.Dataset.Grouping) != 2 ||
		body.Dataset.Grouping[0].Type != "Dimension" || body.Dataset.Grouping[0].Name != "ResourceId" ||
		body.Dataset.Grouping[1].Type != "TagKey" {
		armError(w, http.StatusBadRequest, "BadRequest", "unexpected query shape: "+string(raw))
		return
	}
	withUSD := false
	for _, a := range body.Dataset.Aggregation {
		if a.Name == "CostUSD" {
			withUSD = true
		}
	}
	tag := body.Dataset.Grouping[1].Name
	f.queries = append(f.queries, fakeQuery{URL: r.URL.String(), Body: string(raw), Tag: tag,
		From: body.TimePeriod["from"], To: body.TimePeriod["to"], USD: withUSD})
	if f.throttle > 0 {
		f.throttle--
		w.Header().Set(f.throttleHeader, f.throttleValue)
		armError(w, http.StatusTooManyRequests, "429", "Too many requests. Please retry.")
		return
	}
	if withUSD && f.noUSD {
		armError(w, http.StatusBadRequest, "BadRequest", "Invalid query definition: CostUSD is not supported for this scope.")
		return
	}
	from, err1 := time.Parse(time.RFC3339, body.TimePeriod["from"])
	to, err2 := time.Parse(time.RFC3339, body.TimePeriod["to"])
	if err1 != nil || err2 != nil {
		armError(w, http.StatusBadRequest, "BadRequest", "bad time period")
		return
	}
	type gk struct {
		day      time.Time
		id, val  string
		currency string
	}
	sums := map[gk][2]float64{}
	var keys []gk
	// The scope is the path before /providers/Microsoft.CostManagement:
	// Cost Management reports the resources inside it alone.
	scope := strings.ToLower(strings.TrimSuffix(r.URL.Path, "/providers/Microsoft.CostManagement/query"))
	for _, b := range f.rows {
		if b.day.Before(from.Truncate(24*time.Hour)) || b.day.After(to) {
			continue
		}
		if id := strings.ToLower(b.id); id != scope && !strings.HasPrefix(id, scope+"/") {
			continue
		}
		val := b.customer
		if tag == "cloop-pool" {
			val = b.pool
		}
		k := gk{b.day, strings.ToLower(b.id), val, b.currency}
		if _, ok := sums[k]; !ok {
			keys = append(keys, k)
		}
		s := sums[k]
		s[0] += b.cost
		s[1] += b.usd
		sums[k] = s
	}
	sort.Slice(keys, func(i, j int) bool {
		if !keys[i].day.Equal(keys[j].day) {
			return keys[i].day.Before(keys[j].day)
		}
		if keys[i].id != keys[j].id {
			return keys[i].id < keys[j].id
		}
		return keys[i].val < keys[j].val
	})
	columns := []map[string]string{{"name": "Cost", "type": "Number"}}
	if withUSD {
		columns = append(columns, map[string]string{"name": "CostUSD", "type": "Number"})
	}
	columns = append(columns, map[string]string{"name": "UsageDate", "type": "Number"},
		map[string]string{"name": "ResourceId", "type": "String"}, map[string]string{"name": "TagKey", "type": "String"},
		map[string]string{"name": "TagValue", "type": "String"}, map[string]string{"name": "Currency", "type": "String"})
	var rows [][]any
	for _, k := range keys {
		s := sums[k]
		row := []any{s[0]}
		if withUSD {
			row = append(row, s[1])
		}
		key := ""
		if k.val != "" {
			key = tag
		}
		date, _ := strconv.Atoi(k.day.Format("20060102"))
		row = append(row, date, k.id, key, k.val, strings.ToUpper(k.currency))
		rows = append(rows, row)
	}
	offset := 0
	if v := r.URL.Query().Get("$skiptoken"); v != "" {
		offset, _ = strconv.Atoi(v)
	}
	end := offset + f.pageSize
	var next *string
	if end < len(rows) {
		u := *r.URL
		q := u.Query()
		q.Set("$skiptoken", strconv.Itoa(end))
		u.RawQuery = q.Encode()
		link := f.srv.URL + u.String()
		if f.nextHost != "" {
			link = f.nextHost + u.String()
		}
		next = &link
	} else {
		end = len(rows)
	}
	if offset > len(rows) {
		offset = len(rows)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": r.URL.Path, "name": "q", "type": "Microsoft.CostManagement/query",
		"properties": map[string]any{"nextLink": next, "columns": columns, "rows": rows[offset:end]},
	})
}

func armError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

var filterValue = regexp.MustCompile(`(armRegionName|armSkuName) eq '([^']*)'`)

// retail is the Retail Prices API.
func (f *fakeAzure) retail(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.priceCalls++
	if f.priceThrottle > 0 {
		f.priceThrottle--
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	filter := r.URL.Query().Get("$filter")
	f.priceFilters = append(f.priceFilters, filter)
	want := map[string]string{}
	for _, m := range filterValue.FindAllStringSubmatch(filter, -1) {
		want[m[1]] = m[2]
	}
	var items []retailItem
	for _, it := range f.prices {
		if strings.EqualFold(it.ArmRegionName, want["armRegionName"]) && strings.EqualFold(it.ArmSkuName, want["armSkuName"]) {
			items = append(items, it)
		}
	}
	skip, _ := strconv.Atoi(r.URL.Query().Get("$skip"))
	end := skip + f.pricePage
	next := ""
	if end < len(items) {
		q := url.Values{"$filter": {filter}, "$skip": {strconv.Itoa(end)}}
		next = f.srv.URL + "/api/retail/prices?" + q.Encode()
	} else {
		end = len(items)
	}
	if skip > len(items) {
		skip = len(items)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"BillingCurrency": "USD", "CustomerEntityId": "Default",
		"CustomerEntityType": "Retail", "Items": items[skip:end], "NextPageLink": next, "Count": end - skip})
}

// linuxPrice is the price list's entry for a Linux pay-as-you-go hour.
func linuxPrice(region, sku string, usd float64) retailItem {
	primary := true
	return retailItem{CurrencyCode: "USD", RetailPrice: usd, UnitPrice: usd, ArmRegionName: region,
		EffectiveStartDate: "2024-01-01T00:00:00Z", MeterName: strings.TrimPrefix(sku, "Standard_"),
		ProductName: "Virtual Machines Dsv5 Series", SkuName: strings.TrimPrefix(sku, "Standard_"),
		ServiceName: "Virtual Machines", UnitOfMeasure: "1 Hour", Type: "Consumption", IsPrimaryMeterRegion: &primary,
		ArmSkuName: sku}
}
