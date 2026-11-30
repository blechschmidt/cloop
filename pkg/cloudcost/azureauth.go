package cloudcost

// azureauth.go: how the hub signs in to Azure Resource Manager to read Cost
// Management, with no Azure SDK — an OAuth 2.0 client-credentials grant at
// Microsoft Entra ID, with one of two proofs:
//
//   - a client secret, held in the hub's secret store as a shared env secret
//     and opened only when a token is needed (each hour at most), its bytes
//     zeroed once the request is built; never in the database in plaintext,
//     never in a configuration file;
//   - workload identity: the federated ServiceAccount token the Azure Workload
//     Identity webhook mounts in the hub's Pod, read again for every exchange
//     because the kubelet rotates it.
//
// The identity needs Cost Management Reader on the scope, and nothing else.
// It is not the executor controller's identity (pkg/kubecontroller), which may
// change agent pools and has no reason to read the bill.
//
// Tokens are kept in memory until five minutes before they lapse and never
// logged; an error from Entra ID is passed on scrubbed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/redact"
)

const (
	// tokenRefreshMargin is how long before a token lapses it is replaced.
	tokenRefreshMargin = 5 * time.Minute
	// maxTokenResponse bounds Entra ID's answer.
	maxTokenResponse = 1 << 20
)

// TokenSource supplies bearer tokens for Azure Resource Manager.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// ClientSecretAuth signs in as an Entra application with a client secret.
type ClientSecretAuth struct {
	TenantID, ClientID string
	// Secret opens the client secret; the caller's bytes are zeroed once
	// used. It is called only when a token is needed.
	Secret func() ([]byte, error)
}

// WorkloadIdentityAuth exchanges the Pod's federated token.
type WorkloadIdentityAuth struct {
	// TenantID, ClientID and TokenFile default to AZURE_TENANT_ID,
	// AZURE_CLIENT_ID and AZURE_FEDERATED_TOKEN_FILE.
	TenantID, ClientID, TokenFile string
	// Getenv replaces os.Getenv, for tests.
	Getenv func(string) string
}

// entraToken is a token source over Entra ID's v2.0 token endpoint.
type entraToken struct {
	tenant, clientID string
	endpoint         string
	scope            string
	// proof adds the grant's proof — the secret or the assertion — to the
	// form.
	proof func(form url.Values) (func(), error)
	req   *requester

	mu      sync.Mutex
	token   string
	expires time.Time
}

// newTokenSource returns the token source auth describes, for ARM at arm,
// signing in at authority.
func newTokenSource(auth any, arm, authority string, req *requester) (TokenSource, error) {
	authority = strings.TrimRight(strings.TrimSpace(authority), "/")
	u, err := url.Parse(authority)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("cloudcost: the authority host %q is not a URL", authority)
	}
	scope := strings.TrimRight(arm, "/") + "/.default"
	switch a := auth.(type) {
	case ClientSecretAuth:
		if !validTenant(a.TenantID) || strings.TrimSpace(a.ClientID) == "" || a.Secret == nil {
			return nil, errors.New("cloudcost: client-secret sign-in needs a tenant, a client ID and the secret's reference")
		}
		t := &entraToken{tenant: strings.TrimSpace(a.TenantID), clientID: strings.TrimSpace(a.ClientID), scope: scope,
			req: req}
		t.endpoint = authority + "/" + url.PathEscape(t.tenant) + "/oauth2/v2.0/token"
		t.proof = func(form url.Values) (func(), error) {
			secret, err := a.Secret()
			if err != nil {
				return nil, fmt.Errorf("cloudcost: open the client secret: %w", err)
			}
			form.Set("client_secret", strings.TrimSpace(string(secret)))
			clear(secret)
			return func() { form.Del("client_secret") }, nil
		}
		return t, nil
	case WorkloadIdentityAuth:
		getenv := a.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		tenant := firstNonEmpty(a.TenantID, getenv("AZURE_TENANT_ID"))
		client := firstNonEmpty(a.ClientID, getenv("AZURE_CLIENT_ID"))
		file := firstNonEmpty(a.TokenFile, getenv("AZURE_FEDERATED_TOKEN_FILE"))
		switch {
		case !validTenant(tenant):
			return nil, errors.New("cloudcost: workload identity needs a tenant (cloud_cost.azure.tenant_id or AZURE_TENANT_ID)")
		case client == "":
			return nil, errors.New("cloudcost: workload identity needs a client ID (cloud_cost.azure.client_id or AZURE_CLIENT_ID)")
		case file == "":
			return nil, errors.New("cloudcost: workload identity needs the federated token file (AZURE_FEDERATED_TOKEN_FILE, " +
				"which the workload identity webhook sets when the hub's Pod is labelled azure.workload.identity/use=true)")
		}
		if h := firstNonEmpty(getenv("AZURE_AUTHORITY_HOST")); h != "" && authority == strings.TrimRight(defaultAuthority, "/") {
			authority = strings.TrimRight(h, "/")
		}
		t := &entraToken{tenant: tenant, clientID: client, scope: scope, req: req}
		t.endpoint = authority + "/" + url.PathEscape(tenant) + "/oauth2/v2.0/token"
		t.proof = func(form url.Values) (func(), error) {
			assertion, err := os.ReadFile(file)
			if err != nil {
				return nil, fmt.Errorf("cloudcost: read the federated token: %w", err)
			}
			form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
			form.Set("client_assertion", strings.TrimSpace(string(assertion)))
			clear(assertion)
			return func() { form.Del("client_assertion") }, nil
		}
		return t, nil
	}
	return nil, fmt.Errorf("cloudcost: unknown Azure sign-in %T", auth)
}

// defaultAuthority is Entra ID in Azure's public cloud.
const defaultAuthority = "https://login.microsoftonline.com/"

// Token returns a bearer token for ARM, fetching one when the cached one is
// close to lapsing.
func (t *entraToken) Token(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.req.now()
	if t.token != "" && now.Add(tokenRefreshMargin).Before(t.expires) {
		return t.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {t.clientID}, "scope": {t.scope}}
	forget, err := t.proof(form)
	if err != nil {
		return "", err
	}
	body := form.Encode()
	forget()
	a, _, err := t.req.do(ctx, hubmetrics.CloudCostAPIToken, maxTokenResponse, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	body = ""
	if err != nil {
		var throttled *ThrottledError
		if errors.As(err, &throttled) {
			return "", throttled // names an API and a wait, nothing else
		}
		return "", fmt.Errorf("cloudcost: sign in at Entra ID: %s", redact.Scrub(err.Error()))
	}
	var tr struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		Error       string          `json:"error"`
		Description string          `json:"error_description"`
	}
	jerr := json.Unmarshal(a.body, &tr)
	if a.status != http.StatusOK || tr.AccessToken == "" {
		msg := strings.TrimSpace(tr.Error + ": " + tr.Description)
		if tr.Error == "" {
			msg = firstLine(string(a.body))
		}
		return "", fmt.Errorf("cloudcost: Entra ID answered %d: %s", a.status, redact.Scrub(msg))
	}
	if jerr != nil {
		return "", fmt.Errorf("cloudcost: Entra ID's answer is not a token: %w", jerr)
	}
	exp := now.Add(time.Hour)
	if s := strings.Trim(strings.TrimSpace(string(tr.ExpiresIn)), `"`); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			exp = now.Add(time.Duration(n) * time.Second)
		}
	}
	t.token, t.expires = tr.AccessToken, exp
	return t.token, nil
}

// validTenant reports whether s may be a tenant's path segment: a GUID or a
// domain name.
func validTenant(s string) bool {
	s = strings.TrimSpace(s)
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

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}
