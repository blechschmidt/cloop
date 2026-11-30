package config

// cloud_cost: passing a cloud's bill for customer-dedicated nodes through to
// the customers (Task 20526).
//
// A pool can run on nodes of its own (executor pools' dedicatedNodes, Task
// 20525), and the cloud bills the provider for them. With this section the
// hub records that cost per customer in its usage ledger (pkg/cloudcost): an
// estimate of each node-hour as the nodes run, priced from the cloud's public
// price list, and once a day the cloud's own billed figures, which replace the
// estimates of the days they cover.
//
//	cloud_cost:
//	  provider: azure
//	  azure:
//	    scope: /subscriptions/00000000-0000-0000-0000-000000000000
//	    auth: client-secret
//	    tenant_id: 11111111-1111-1111-1111-111111111111
//	    client_id: 22222222-2222-2222-2222-222222222222
//	    client_secret_ref: azure-cost#AZURE_CLIENT_SECRET
//	  markup_percent:
//	    acme: 12.5
//
// Off unless provider is set: the hub then asks prices.azure.com for prices and
// Azure Resource Manager for the billed cost of the scope, and nothing else.
// The rules enforced at load:
//
//   - No credential in the file. A client secret lives in the hub's secret
//     store as a shared env secret, named by client_secret_ref; a secret
//     written here is refused, with the section. Workload identity needs none:
//     the token is the one the hub's Pod is given.
//   - The endpoints are https, never a cloud metadata service.
//
// A section that fails validation is switched off at load and recorded
// (LoadRepair.SwitchedOff), which `cloop hub doctor` reports.
//
// Hub-scope: read by `cloop ui` with its per-instance overlay merged in.

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/blechschmidt/cloop/pkg/cloudmeta"
)

// Cloud cost providers.
const (
	// CloudCostAzure passes Azure's bill through: the Retail Prices API for
	// estimates, the Cost Management Query API for the billed figures.
	CloudCostAzure = "azure"
)

// How the hub authenticates to Azure Resource Manager for Cost Management.
const (
	// CloudCostAuthClientSecret is an Entra application's client secret,
	// held in the secret store.
	CloudCostAuthClientSecret = "client-secret"
	// CloudCostAuthWorkloadIdentity exchanges the federated token the Azure
	// Workload Identity webhook mounts in the hub's Pod.
	CloudCostAuthWorkloadIdentity = "workload-identity"
)

// Cost types the Query API reports.
const (
	// CloudCostActual is what was billed, as invoiced: purchases on the day
	// they were bought.
	CloudCostActual = "ActualCost"
	// CloudCostAmortized spreads reservation and savings plan purchases over
	// the days they cover.
	CloudCostAmortized = "AmortizedCost"
)

// Defaults and bounds for cloud_cost.
const (
	CloudCostARMEndpoint    = "https://management.azure.com"
	CloudCostAuthorityHost  = "https://login.microsoftonline.com/"
	CloudCostPricesEndpoint = "https://prices.azure.com/api/retail/prices"
	// CloudCostAPIVersion is the Microsoft.CostManagement API version the
	// Query API is called at.
	CloudCostAPIVersion = "2025-03-01"

	// The sync interval is at most a day, so the doctor's alarm for a sync
	// older than 48 hours always means syncs that failed, never a schedule.
	CloudCostSyncIntervalDefault = 24 * time.Hour
	CloudCostSyncIntervalLower   = time.Hour
	CloudCostSyncIntervalUpper   = 24 * time.Hour

	// CloudCostRequeryDaysDefault is how many past days each sync asks about
	// again: the cloud's figures for a day arrive late and are revised.
	CloudCostRequeryDaysDefault = 3
	CloudCostRequeryDaysUpper   = 14

	// CloudCostBackfillDaysDefault is how far back the first sync, and a sync
	// after a long gap, asks about.
	CloudCostBackfillDaysDefault = 31
	CloudCostBackfillDaysUpper   = 62

	// CloudCostMarkupUpper bounds a markup percentage.
	CloudCostMarkupUpper = 1000

	cloudCostMaxField = 2048
)

// CloudCostConfig is the cloud_cost section.
type CloudCostConfig struct {
	// Provider turns the pass-through on: azure. Empty is off.
	Provider string `yaml:"provider,omitempty"`

	// Estimates records an estimate of each node-hour until the billed
	// figures arrive. On unless set to false.
	Estimates *bool `yaml:"estimates,omitempty"`

	// Azure is the azure provider's account.
	Azure AzureCostConfig `yaml:"azure,omitempty"`

	// SyncInterval is how often the cluster leader asks for the billed
	// figures, as a Go duration from 1h to 24h; empty is a day. Cost
	// Management asks for no more than one query a day.
	SyncInterval string `yaml:"sync_interval,omitempty"`

	// RequeryDays is how many past days each sync asks about again, 1 to
	// 14; 0 is 3.
	RequeryDays int `yaml:"requery_days,omitempty"`

	// BackfillDays is how far back the first sync, and one after a gap, asks
	// about, 1 to 62; 0 is 31.
	BackfillDays int `yaml:"backfill_days,omitempty"`

	// MarkupPercent is charged on a customer's billed cloud cost, as a line
	// of its own, keyed by the customer's slug or ID. None by default. A
	// customer two keys name at different percentages is charged none.
	MarkupPercent map[string]float64 `yaml:"markup_percent,omitempty"`
}

// AzureCostConfig is cloud_cost.azure.
type AzureCostConfig struct {
	// Scope is the Cost Management scope whose billed cost is read: a
	// subscription (/subscriptions/<id>), a resource group in one
	// (/subscriptions/<id>/resourceGroups/<name>), a management group
	// (/providers/Microsoft.Management/managementGroups/<id>) or a billing
	// account (/providers/Microsoft.Billing/billingAccounts/<id>).
	Scope string `yaml:"scope,omitempty"`

	// Auth is how the hub signs in: client-secret or workload-identity.
	Auth string `yaml:"auth,omitempty"`

	// TenantID is the Entra tenant; for workload identity, AZURE_TENANT_ID
	// when empty.
	TenantID string `yaml:"tenant_id,omitempty"`

	// ClientID is the application (or user-assigned identity) the hub signs
	// in as; for workload identity, AZURE_CLIENT_ID when empty.
	ClientID string `yaml:"client_id,omitempty"`

	// ClientSecretRef names the shared env secret holding the client secret:
	// "name", or "name#KEY" for one key of a secret holding several.
	ClientSecretRef string `yaml:"client_secret_ref,omitempty"`

	// TokenFile is the federated token for workload identity;
	// AZURE_FEDERATED_TOKEN_FILE when empty.
	TokenFile string `yaml:"token_file,omitempty"`

	// ARMEndpoint, AuthorityHost and PricesEndpoint are Azure's public
	// cloud's unless set (a sovereign cloud has its own).
	ARMEndpoint    string `yaml:"arm_endpoint,omitempty"`
	AuthorityHost  string `yaml:"authority_host,omitempty"`
	PricesEndpoint string `yaml:"prices_endpoint,omitempty"`

	// APIVersion is the Microsoft.CostManagement API version; empty is
	// CloudCostAPIVersion.
	APIVersion string `yaml:"api_version,omitempty"`

	// CostType is ActualCost (the default) or AmortizedCost.
	CostType string `yaml:"cost_type,omitempty"`

	// ClientSecret is never read: a secret in the configuration is refused,
	// and the section with it. It exists so that one written here is a load
	// error naming client_secret_ref rather than a field the loader drops in
	// silence.
	ClientSecret string `yaml:"client_secret,omitempty" json:"-"`
}

// ProviderName is the provider, lower-cased; "" while the section is off.
func (c CloudCostConfig) ProviderName() string { return strings.ToLower(strings.TrimSpace(c.Provider)) }

// Enabled reports whether the pass-through is on.
func (c CloudCostConfig) Enabled() bool { return c.ProviderName() != "" }

// EstimatesOn reports whether node-hours are estimated.
func (c CloudCostConfig) EstimatesOn() bool { return c.Estimates == nil || *c.Estimates }

// EffectiveSyncInterval is how often the billed figures are asked for.
func (c CloudCostConfig) EffectiveSyncInterval() time.Duration {
	d, err := parseBoundedDuration(c.SyncInterval, CloudCostSyncIntervalLower, CloudCostSyncIntervalUpper)
	if err != nil || d == 0 {
		return CloudCostSyncIntervalDefault
	}
	return d
}

// EffectiveRequeryDays is how many past days each sync asks about again.
func (c CloudCostConfig) EffectiveRequeryDays() int {
	if c.RequeryDays < 1 || c.RequeryDays > CloudCostRequeryDaysUpper {
		return CloudCostRequeryDaysDefault
	}
	return c.RequeryDays
}

// EffectiveBackfillDays is how far back a first sync asks about.
func (c CloudCostConfig) EffectiveBackfillDays() int {
	if c.BackfillDays < 1 || c.BackfillDays > CloudCostBackfillDaysUpper {
		return CloudCostBackfillDaysDefault
	}
	return c.BackfillDays
}

// NormalizedScope is the scope as cloudcost compares it: lower case, no
// trailing slash.
func (a AzureCostConfig) NormalizedScope() string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(a.Scope)), "/")
}

// AuthMode is how the hub signs in.
func (a AzureCostConfig) AuthMode() string { return strings.ToLower(strings.TrimSpace(a.Auth)) }

// EffectiveARMEndpoint is Resource Manager's base URL.
func (a AzureCostConfig) EffectiveARMEndpoint() string {
	if v := strings.TrimRight(strings.TrimSpace(a.ARMEndpoint), "/"); v != "" {
		return v
	}
	return CloudCostARMEndpoint
}

// EffectiveAuthorityHost is Entra ID's base URL.
func (a AzureCostConfig) EffectiveAuthorityHost() string {
	if v := strings.TrimSpace(a.AuthorityHost); v != "" {
		return v
	}
	return CloudCostAuthorityHost
}

// EffectivePricesEndpoint is the Retail Prices API.
func (a AzureCostConfig) EffectivePricesEndpoint() string {
	if v := strings.TrimSpace(a.PricesEndpoint); v != "" {
		return v
	}
	return CloudCostPricesEndpoint
}

// EffectiveAPIVersion is the Cost Management API version.
func (a AzureCostConfig) EffectiveAPIVersion() string {
	if v := strings.TrimSpace(a.APIVersion); v != "" {
		return v
	}
	return CloudCostAPIVersion
}

// EffectiveCostType is the cost type the Query API reports.
func (a AzureCostConfig) EffectiveCostType() string {
	if strings.EqualFold(strings.TrimSpace(a.CostType), CloudCostAmortized) {
		return CloudCostAmortized
	}
	return CloudCostActual
}

// azureScopeShapes are the scopes Cost Management's Query API answers for
// that cloudcost reads. Lower case, as NormalizedScope is.
var azureScopeShapes = []*regexp.Regexp{
	regexp.MustCompile(`^/subscriptions/[0-9a-f-]{36}$`),
	regexp.MustCompile(`^/subscriptions/[0-9a-f-]{36}/resourcegroups/[a-z0-9._()-]{1,90}$`),
	regexp.MustCompile(`^/providers/microsoft\.management/managementgroups/[a-z0-9._()-]{1,90}$`),
	regexp.MustCompile(`^/providers/microsoft\.billing/billingaccounts/[a-z0-9._:-]{1,128}$`),
}

// azureGUID is a tenant or client ID.
var azureGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// azureTenantDomain is a tenant named by its domain.
var azureTenantDomain = regexp.MustCompile(`^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$`)

// azureAPIVersion is an API version string.
var azureAPIVersion = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}(-preview)?$`)

// ValidateCloudCost is the strict check of cloud_cost, shared by `cloop config
// validate` and the loader. A section that is off is checked for nothing but a
// secret written into it: it asks nothing of anyone, but a secret in the file
// is in every backup and diff of it, on or off.
func ValidateCloudCost(c CloudCostConfig) error {
	if strings.TrimSpace(c.Azure.ClientSecret) != "" {
		return fmt.Errorf("azure.client_secret holds a credential, which never belongs in the configuration: store " +
			"it as a shared env secret (cloop secret mint <name> --kind env) and name that secret in " +
			"azure.client_secret_ref")
	}
	if !c.Enabled() {
		return nil
	}
	if c.ProviderName() != CloudCostAzure {
		return fmt.Errorf("provider %q is not azure, the one cloud whose bill cloop passes through", c.Provider)
	}
	if err := validateAzureCost(c.Azure); err != nil {
		return fmt.Errorf("azure.%w", err)
	}
	if _, err := parseBoundedDuration(c.SyncInterval, CloudCostSyncIntervalLower, CloudCostSyncIntervalUpper); err != nil {
		return fmt.Errorf("sync_interval: %w", err)
	}
	if c.RequeryDays != 0 && (c.RequeryDays < 1 || c.RequeryDays > CloudCostRequeryDaysUpper) {
		return fmt.Errorf("requery_days %d is outside 1-%d (or 0 for %d)", c.RequeryDays, CloudCostRequeryDaysUpper,
			CloudCostRequeryDaysDefault)
	}
	if c.BackfillDays != 0 && (c.BackfillDays < 1 || c.BackfillDays > CloudCostBackfillDaysUpper) {
		return fmt.Errorf("backfill_days %d is outside 1-%d (or 0 for %d)", c.BackfillDays, CloudCostBackfillDaysUpper,
			CloudCostBackfillDaysDefault)
	}
	keys := make([]string, 0, len(c.MarkupPercent))
	for k := range c.MarkupPercent {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := c.MarkupPercent[k]
		if strings.TrimSpace(k) == "" || len(k) > 128 || strings.IndexFunc(k, unicode.IsControl) >= 0 {
			return fmt.Errorf("markup_percent names a customer %q that is no slug or ID", k)
		}
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > CloudCostMarkupUpper {
			return fmt.Errorf("markup_percent.%s is %v, outside 0-%d", k, v, CloudCostMarkupUpper)
		}
	}
	return nil
}

// validateAzureCost checks cloud_cost.azure; errors are relative to it.
func validateAzureCost(a AzureCostConfig) error {
	scope := a.NormalizedScope()
	if scope == "" {
		return fmt.Errorf("scope is required: the subscription (/subscriptions/<id>), resource group, management " +
			"group or billing account whose billed cost is passed through")
	}
	ok := false
	for _, re := range azureScopeShapes {
		if re.MatchString(scope) {
			ok = true
			break
		}
	}
	if !ok {
		return fmt.Errorf("scope %q is not a subscription (/subscriptions/<id>), a resource group in one "+
			"(/subscriptions/<id>/resourceGroups/<name>), a management group "+
			"(/providers/Microsoft.Management/managementGroups/<id>) or a billing account "+
			"(/providers/Microsoft.Billing/billingAccounts/<id>)", a.Scope)
	}
	switch a.AuthMode() {
	case CloudCostAuthClientSecret:
		if !azureGUID.MatchString(strings.TrimSpace(a.TenantID)) && !azureTenantDomain.MatchString(strings.TrimSpace(a.TenantID)) {
			return fmt.Errorf("tenant_id is required for client-secret: the Entra tenant's ID or domain")
		}
		if !azureGUID.MatchString(strings.TrimSpace(a.ClientID)) {
			return fmt.Errorf("client_id is required for client-secret: the application's client ID, a GUID")
		}
		ref := strings.TrimSpace(a.ClientSecretRef)
		if ref == "" {
			return fmt.Errorf("client_secret_ref is required for client-secret: the shared env secret holding the " +
				"client secret (cloop secret mint <name> --kind env)")
		}
		if err := validateSecretRef(ref); err != nil {
			// The value is not quoted: one that is no secret's name may be
			// the secret itself, pasted into the wrong field.
			return fmt.Errorf("client_secret_ref is not a secret's name (letters, digits, '-', '_', '.', optionally " +
				"#KEY); the value is not shown, in case it is the client secret itself — store that with " +
				"`cloop secret mint <name> --kind env` and name the secret here")
		}
	case CloudCostAuthWorkloadIdentity:
		if v := strings.TrimSpace(a.TenantID); v != "" && !azureGUID.MatchString(v) && !azureTenantDomain.MatchString(v) {
			return fmt.Errorf("tenant_id %q is not an Entra tenant's ID or domain", v)
		}
		if v := strings.TrimSpace(a.ClientID); v != "" && !azureGUID.MatchString(v) {
			return fmt.Errorf("client_id %q is not a client ID (a GUID)", v)
		}
		if strings.TrimSpace(a.ClientSecretRef) != "" {
			return fmt.Errorf("client_secret_ref is set, and workload identity uses no client secret: remove it, " +
				"or set auth: client-secret")
		}
		if f := strings.TrimSpace(a.TokenFile); f != "" && (len(f) > cloudCostMaxField || !strings.HasPrefix(f, "/")) {
			return fmt.Errorf("token_file must be an absolute path")
		}
	case "":
		return fmt.Errorf("auth is required: client-secret (an Entra application's secret, held in the secret " +
			"store) or workload-identity (the federated token of the hub's Pod)")
	default:
		return fmt.Errorf("auth %q is not client-secret or workload-identity", a.Auth)
	}
	for _, ep := range []struct{ key, raw string }{
		{"arm_endpoint", a.ARMEndpoint}, {"authority_host", a.AuthorityHost}, {"prices_endpoint", a.PricesEndpoint},
	} {
		if strings.TrimSpace(ep.raw) == "" {
			continue
		}
		if err := validateCloudCostEndpoint(ep.raw); err != nil {
			return fmt.Errorf("%s: %w", ep.key, err)
		}
	}
	if v := strings.TrimSpace(a.APIVersion); v != "" && !azureAPIVersion.MatchString(v) {
		return fmt.Errorf("api_version %q is not an API version such as %s", v, CloudCostAPIVersion)
	}
	if v := strings.TrimSpace(a.CostType); v != "" && !strings.EqualFold(v, CloudCostActual) && !strings.EqualFold(v, CloudCostAmortized) {
		return fmt.Errorf("cost_type %q is not ActualCost or AmortizedCost", v)
	}
	return nil
}

// validateCloudCostEndpoint checks an endpoint the hub sends its token or its
// questions to.
func validateCloudCostEndpoint(raw string) error {
	raw = strings.TrimSpace(raw)
	if len(raw) > cloudCostMaxField || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return fmt.Errorf("not a URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%q is not an absolute https URL", raw)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%q is not https: the hub sends a token there, or reads prices it bills by", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%q carries a user, a query or a fragment; name the endpoint alone", u.Redacted())
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		if svc, ok := cloudmeta.LookupDialed(a); ok {
			return fmt.Errorf("%s is the cloud metadata service %s, which the hub never sends anything to",
				u.Hostname(), svc.Describe())
		}
	}
	return nil
}

// clampCloudCost is Load's repair of cloud_cost: a section that fails
// validation is switched off and recorded, never repaired into an account
// nobody configured. A secret written into it is dropped with it.
func (c *Config) clampCloudCost(path string, warn func(field, msg string)) {
	cc := &c.CloudCost
	err := ValidateCloudCost(*cc)
	if err == nil {
		return
	}
	const key = "cloud_cost"
	detail := "refused at load: " + err.Error() + "; cloud_cost is off"
	warn(key, detail)
	c.loadRepairs = append(c.loadRepairs, LoadRepair{File: path, Field: key, SwitchedOff: key, Detail: detail})
	cc.Provider = ""
	cc.Azure.ClientSecret = ""
}

// SetMarkupFor returns markup with the markup charged on the customer named
// by any of names — its ID and its slug — set to percent: every key that
// names it takes the new value, since two keys naming one customer at
// different percentages charge it none (cloudcost.ResolveMarkup). With no
// key naming it yet, the first name is added. A percent of 0 removes the
// keys, except those in keep, which a file merged underneath still states
// and so are set to 0 instead (Task 20530).
func SetMarkupFor(markup map[string]float64, names []string, percent float64, keep map[string]bool) map[string]float64 {
	out := make(map[string]float64, len(markup)+1)
	named := func(k string) bool {
		k = strings.TrimSpace(k)
		for _, n := range names {
			if n = strings.TrimSpace(n); n != "" && strings.EqualFold(k, n) {
				return true
			}
		}
		return false
	}
	found := false
	for k, v := range markup {
		if !named(k) {
			out[k] = v
			continue
		}
		found = true
		if percent > 0 || keep[k] {
			out[k] = percent
		}
	}
	if !found && percent > 0 && len(names) > 0 && strings.TrimSpace(names[0]) != "" {
		out[strings.TrimSpace(names[0])] = percent
	}
	return out
}

// SaveUIInstanceMarkupKeys sets keys of cloud_cost.markup_percent in an
// overlay file, leaving every other key of the overlay, and of its markup
// map, as it was. The overlay is merged over config.yaml a key at a time, a
// map key by key too: a key the overlay does not state keeps config.yaml's
// value, so setting one customer's markup freezes no other customer's at
// what config.yaml said that day (Task 20530).
func SaveUIInstanceMarkupKeys(path string, set map[string]float64) error {
	if len(set) == 0 {
		return nil
	}
	var doc yaml.Node
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("could not read %s: %w", path, err)
	default:
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("could not parse %s: %w", path, err)
		}
	}
	m := mappingValue(mappingValue(documentRoot(&doc), "cloud_cost"), "markup_percent")
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		// A whole per cent is written as a person would, "10", not as
		// "!!float 10".
		v, tag := strconv.FormatFloat(set[k], 'f', -1, 64), "!!float"
		if !strings.ContainsAny(v, ".") {
			tag = "!!int"
		}
		setMappingValue(m, k, yamlScalar(tag, v))
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("could not encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, out)
}
