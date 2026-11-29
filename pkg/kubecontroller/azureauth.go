package kubecontroller

// azureauth.go is how the controller authenticates to Azure Resource Manager
// for the aks node provisioner (Task 20525), with no Azure SDK: an OAuth 2.0
// access token for ARM, from one of two sources.
//
//   - Workload identity, in AKS: the Azure Workload Identity webhook mounts a
//     projected ServiceAccount token in the controller's Pod and names it in
//     AZURE_FEDERATED_TOKEN_FILE, with AZURE_CLIENT_ID, AZURE_TENANT_ID and
//     AZURE_AUTHORITY_HOST. The controller exchanges that token for an ARM
//     token at Microsoft Entra ID (the client-credentials grant with a JWT
//     client assertion). The file is read again for every exchange: the
//     kubelet rotates it.
//   - Managed identity: a user-assigned identity, from the instance metadata
//     service at 169.254.169.254, which answers any process on the VM — so
//     every Pod on a node carrying the identity can ask for its token. Use it
//     only on nodes no runner runs on, with the runners' NetworkPolicy on;
//     workload identity is the one to prefer.
//
// No secret is configured anywhere: the controller holds no Azure credential
// of its own, only a token minted for it, for an hour at most. Tokens are kept
// in memory until five minutes before they lapse, and never logged; an error
// from a token endpoint is passed on scrubbed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/redact"
)

// Azure authentication modes, as --azure-auth takes them.
const (
	AzureAuthAuto             = "auto"
	AzureAuthWorkloadIdentity = "workload-identity"
	AzureAuthManagedIdentity  = "managed-identity"
)

// Azure endpoints.
const (
	// DefaultARMEndpoint is Azure Resource Manager in Azure's public cloud.
	DefaultARMEndpoint = "https://management.azure.com"
	// DefaultAuthorityHost is Microsoft Entra ID in Azure's public cloud.
	DefaultAuthorityHost = "https://login.microsoftonline.com/"
	// defaultIMDSEndpoint is the instance metadata service's token endpoint.
	defaultIMDSEndpoint = "http://169.254.169.254/metadata/identity/oauth2/token"
	// tokenRefreshMargin is how long before a token lapses it is replaced.
	tokenRefreshMargin = 5 * time.Minute
	// maxTokenResponse bounds a token endpoint's answer.
	maxTokenResponse = 1 << 20
)

// AzureCredential supplies access tokens for Azure Resource Manager.
type AzureCredential interface {
	// Token returns a bearer token for ARM.
	Token(ctx context.Context) (string, error)
	// Kind names the source, for logs: workload-identity or managed-identity.
	Kind() string
}

// AzureAuthConfig is how to get the controller's ARM tokens.
type AzureAuthConfig struct {
	// Mode is auto, workload-identity or managed-identity. auto takes
	// workload identity when AZURE_FEDERATED_TOKEN_FILE is set, and the
	// managed identity otherwise.
	Mode string
	// ClientID is the identity's client ID: for workload identity,
	// AZURE_CLIENT_ID when empty; for a managed identity, the user-assigned
	// identity to use, which is required — the node's own identity answers
	// every Pod on the node.
	ClientID string
	// TenantID is the Entra tenant, AZURE_TENANT_ID when empty (workload
	// identity only).
	TenantID string
	// TokenFile is the federated token, AZURE_FEDERATED_TOKEN_FILE when
	// empty (workload identity only).
	TokenFile string
	// AuthorityHost is Entra's, AZURE_AUTHORITY_HOST or the public cloud's.
	AuthorityHost string
	// ARMEndpoint is the Resource Manager the token is for.
	ARMEndpoint string
	// IMDSEndpoint replaces the metadata service's token endpoint, for tests.
	IMDSEndpoint string
	// HTTPClient replaces the client the token endpoints are called with.
	HTTPClient *http.Client
	// Getenv replaces os.Getenv, for tests.
	Getenv func(string) string
	// Now replaces the clock, for tests.
	Now func() time.Time
}

// NewAzureCredential returns the credential cfg describes.
func NewAzureCredential(cfg AzureAuthConfig) (AzureCredential, error) {
	getenv := cfg.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	arm := strings.TrimRight(strings.TrimSpace(cfg.ARMEndpoint), "/")
	if arm == "" {
		arm = DefaultARMEndpoint
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" || mode == AzureAuthAuto {
		mode = AzureAuthManagedIdentity
		if strings.TrimSpace(cfg.TokenFile) != "" || getenv("AZURE_FEDERATED_TOKEN_FILE") != "" {
			mode = AzureAuthWorkloadIdentity
		}
	}
	switch mode {
	case AzureAuthWorkloadIdentity:
		w := &workloadIdentity{clientID: firstNonEmpty(cfg.ClientID, getenv("AZURE_CLIENT_ID")),
			tenantID:  firstNonEmpty(cfg.TenantID, getenv("AZURE_TENANT_ID")),
			tokenFile: firstNonEmpty(cfg.TokenFile, getenv("AZURE_FEDERATED_TOKEN_FILE")),
			authority: firstNonEmpty(cfg.AuthorityHost, getenv("AZURE_AUTHORITY_HOST"), DefaultAuthorityHost),
			scope:     arm + "/.default", client: httpClientOr(cfg.HTTPClient, true)}
		switch {
		case w.clientID == "":
			return nil, errors.New("kubecontroller: workload identity needs a client ID (--azure-client-id or AZURE_CLIENT_ID)")
		case w.tenantID == "":
			return nil, errors.New("kubecontroller: workload identity needs a tenant ID (--azure-tenant-id or AZURE_TENANT_ID)")
		case w.tokenFile == "":
			return nil, errors.New("kubecontroller: workload identity needs the federated token file " +
				"(AZURE_FEDERATED_TOKEN_FILE, which the workload identity webhook sets when the Pod is labelled " +
				"azure.workload.identity/use=true)")
		}
		if !validTenant(w.tenantID) {
			return nil, fmt.Errorf("kubecontroller: %q is not an Entra tenant ID", w.tenantID)
		}
		u, err := url.Parse(w.authority)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("kubecontroller: the authority host %q is not an https URL", w.authority)
		}
		w.cache.now = now
		return w, nil
	case AzureAuthManagedIdentity:
		// A user-assigned identity, named: the node's own identity — AKS's
		// kubelet identity — answers every Pod on the node through the
		// metadata service, runners included, and a role on it is a role
		// every run on those nodes holds.
		if strings.TrimSpace(cfg.ClientID) == "" {
			return nil, errors.New("kubecontroller: a managed identity needs --azure-client-id naming a user-assigned " +
				"identity on nodes no runner runs on; the node's own identity is reachable from every Pod there, " +
				"runners included (workload identity has no such reach)")
		}
		endpoint := firstNonEmpty(cfg.IMDSEndpoint, defaultIMDSEndpoint)
		m := &managedIdentity{clientID: strings.TrimSpace(cfg.ClientID), endpoint: endpoint, resource: arm + "/",
			client: httpClientOr(cfg.HTTPClient, false)}
		m.cache.now = now
		return m, nil
	}
	return nil, fmt.Errorf("kubecontroller: --azure-auth must be auto, %s or %s, not %q", AzureAuthWorkloadIdentity,
		AzureAuthManagedIdentity, cfg.Mode)
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// validTenant reports whether s may be a tenant's path segment: a GUID or a
// domain name.
func validTenant(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// httpClientOr is c, or a client with timeouts; the metadata service is
// reached directly, never through a proxy.
func httpClientOr(c *http.Client, proxied bool) *http.Client {
	if c != nil {
		return c
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	if !proxied {
		t.Proxy = nil
		t.DialContext = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	return &http.Client{Transport: t, Timeout: 30 * time.Second}
}

// tokenCache keeps one token until shortly before it lapses.
type tokenCache struct {
	mu      sync.Mutex
	token   string
	expires time.Time
	now     func() time.Time
}

// get returns the cached token, or fetches one with fetch.
func (c *tokenCache) get(ctx context.Context, fetch func(ctx context.Context) (string, time.Time, error)) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.token != "" && now.Add(tokenRefreshMargin).Before(c.expires) {
		return c.token, nil
	}
	tok, exp, err := fetch(ctx)
	if err != nil {
		return "", err
	}
	c.token, c.expires = tok, exp
	return tok, nil
}

// tokenResponse is what both endpoints answer; the metadata service writes
// its numbers as strings.
type tokenResponse struct {
	AccessToken string          `json:"access_token"`
	ExpiresIn   json.RawMessage `json:"expires_in"`
	ExpiresOn   json.RawMessage `json:"expires_on"`
	TokenType   string          `json:"token_type"`
	Error       string          `json:"error"`
	Description string          `json:"error_description"`
}

// seconds reads a number written as a number or a string.
func seconds(raw json.RawMessage) (int64, bool) {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n > 0
}

// readToken decodes a token endpoint's answer.
func readToken(resp *http.Response, now time.Time, what string) (string, time.Time, error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponse))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%s: read the answer: %w", what, err)
	}
	var tr tokenResponse
	if jerr := json.Unmarshal(raw, &tr); jerr != nil && resp.StatusCode == http.StatusOK {
		return "", time.Time{}, fmt.Errorf("%s: the answer is not a token: %w", what, jerr)
	}
	if resp.StatusCode != http.StatusOK || tr.AccessToken == "" {
		msg := strings.TrimSpace(tr.Error + ": " + tr.Description)
		if tr.Error == "" {
			msg = firstLine(string(raw))
		}
		return "", time.Time{}, fmt.Errorf("%s answered %d: %s", what, resp.StatusCode, redact.Scrub(msg))
	}
	exp := now.Add(time.Hour)
	if n, ok := seconds(tr.ExpiresIn); ok {
		exp = now.Add(time.Duration(n) * time.Second)
	} else if n, ok := seconds(tr.ExpiresOn); ok {
		exp = time.Unix(n, 0)
	}
	return tr.AccessToken, exp, nil
}

// workloadIdentity exchanges the Pod's federated token for ARM tokens.
type workloadIdentity struct {
	clientID, tenantID, tokenFile, authority, scope string
	client                                          *http.Client
	cache                                           tokenCache
}

func (w *workloadIdentity) Kind() string { return AzureAuthWorkloadIdentity }

func (w *workloadIdentity) Token(ctx context.Context) (string, error) {
	return w.cache.get(ctx, w.fetch)
}

func (w *workloadIdentity) fetch(ctx context.Context) (string, time.Time, error) {
	assertion, err := os.ReadFile(w.tokenFile)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("workload identity: read the federated token: %w", err)
	}
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {w.clientID},
		"scope":                 {w.scope},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {strings.TrimSpace(string(assertion))},
	}
	zeroBytes(assertion)
	endpoint := strings.TrimRight(w.authority, "/") + "/" + url.PathEscape(w.tenantID) + "/oauth2/v2.0/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("workload identity: reach Entra ID: %w", err)
	}
	defer resp.Body.Close()
	return readToken(resp, w.cache.now(), "workload identity: Entra ID")
}

// managedIdentity asks the instance metadata service for ARM tokens.
type managedIdentity struct {
	clientID, endpoint, resource string
	client                       *http.Client
	cache                        tokenCache
}

func (m *managedIdentity) Kind() string { return AzureAuthManagedIdentity }

func (m *managedIdentity) Token(ctx context.Context) (string, error) {
	return m.cache.get(ctx, m.fetch)
}

func (m *managedIdentity) fetch(ctx context.Context) (string, time.Time, error) {
	q := url.Values{"api-version": {"2018-02-01"}, "resource": {m.resource}}
	if m.clientID != "" {
		q.Set("client_id", m.clientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.endpoint+"?"+q.Encode(), nil)
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Metadata", "true")
	resp, err := m.client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("managed identity: reach the instance metadata service: %w", err)
	}
	defer resp.Body.Close()
	return readToken(resp, m.cache.now(), "managed identity: the instance metadata service")
}
