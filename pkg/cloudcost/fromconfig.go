package cloudcost

// fromconfig.go: the provider and settings the hub's cloud_cost section
// describes, for the hub's leader and for `cloop cost cloud`.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// FromConfig returns the provider cfg names. secret opens a shared env secret
// the hub presents as itself (secretbroker.HubCredential); it is called only
// when the client-secret sign-in needs a token. opts may set the parts a test
// replaces: the HTTP client, the clock and the waits.
func FromConfig(cfg config.CloudCostConfig, secret func(ref string) ([]byte, error), opts AzureConfig) (Provider, error) {
	if !cfg.Enabled() {
		return nil, errors.New("cloudcost: cloud_cost names no provider")
	}
	if err := config.ValidateCloudCost(cfg); err != nil {
		return nil, fmt.Errorf("cloudcost: cloud_cost: %w", err)
	}
	if cfg.ProviderName() != config.CloudCostAzure {
		return nil, fmt.Errorf("cloudcost: no provider %q", cfg.Provider)
	}
	a := cfg.Azure
	opts.Scope = a.NormalizedScope()
	opts.ARMEndpoint, opts.AuthorityHost = a.EffectiveARMEndpoint(), a.EffectiveAuthorityHost()
	opts.PricesEndpoint, opts.APIVersion, opts.CostType = a.EffectivePricesEndpoint(), a.EffectiveAPIVersion(), a.EffectiveCostType()
	switch a.AuthMode() {
	case config.CloudCostAuthClientSecret:
		if secret == nil {
			return nil, errors.New("cloudcost: no secret store to open the client secret from")
		}
		ref := strings.TrimSpace(a.ClientSecretRef)
		opts.Auth = ClientSecretAuth{TenantID: a.TenantID, ClientID: a.ClientID,
			Secret: func() ([]byte, error) { return secret(ref) }}
	case config.CloudCostAuthWorkloadIdentity:
		wi := WorkloadIdentityAuth{TenantID: a.TenantID, ClientID: a.ClientID, TokenFile: a.TokenFile}
		if ia, ok := opts.Auth.(WorkloadIdentityAuth); ok {
			wi.Getenv = ia.Getenv
		}
		opts.Auth = wi
	}
	return NewAzure(opts)
}

// SettingsFromConfig is the engine's settings as cfg states them, its markup
// keyed by the customers' IDs. problems names the markup keys no markup is
// charged for: those naming no customer of db's, and customers named twice at
// different percentages.
func SettingsFromConfig(db *statedb.DB, cfg config.CloudCostConfig) (s Settings, problems []string, err error) {
	s = Settings{RequeryDays: cfg.EffectiveRequeryDays(), BackfillDays: cfg.EffectiveBackfillDays()}
	s.Markup, problems, err = ResolveMarkup(db, cfg.MarkupPercent)
	return s, problems, err
}
