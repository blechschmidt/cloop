package secretbroker

// refreshrotate.go keeps the refresh token an oauth2_refresh_token egress
// credential holds current (Task 20539).
//
// Many identity providers issue a new refresh token with every access token
// and retire the one they were asked with; some revoke every token of the
// client the moment a retired one is used again. The egress proxy obtains
// access tokens with the stored refresh token, so a rotation it kept only in
// its own memory would hand the next hub process — a restart, another member
// of a cluster — a token the provider has already retired. So the proxy
// reports each rotation here, and the new token is sealed into the secret in
// place of the old: under the same id, the same bindings, the same
// associated data, with only that one field changed.
//
// The payload is opened for that and nothing else (useRefreshRotation), and
// only when it still holds the token the endpoint was asked with: a secret
// another process rotated meanwhile, or one that was replaced, is refused
// with ErrSecretChanged, and the newer token stands. Every outcome is a
// secret.renew row; no row carries a token.

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"strings"
)

// RefreshTokenRotation is the egress proxy reporting that a token endpoint
// issued a new refresh token in place of the one an oauth2_refresh_token
// credential holds.
type RefreshTokenRotation struct {
	// SecretID is the credential's secret.
	SecretID string
	// BindingID, ProjectID, RunID and SessionID say on whose behalf the
	// proxy asked the endpoint, for the trail.
	BindingID string
	ProjectID string
	RunID     string
	SessionID string
	// Replaces is the refresh token the proxy found in the secret when it
	// asked the endpoint, and Issued the one the endpoint issued. Plaintext;
	// written nowhere but the sealed payload.
	Replaces string
	Issued   string
}

// RotateRefreshToken seals the refresh token a token endpoint issued into the
// oauth2_refresh_token secret it rotated, in place of req.Replaces. It refuses
// a secret that is not such a credential, a token that is not one, and — with
// ErrSecretChanged — a secret that no longer holds req.Replaces: another
// process stored a newer one, or the secret was replaced.
func (b *Broker) RotateRefreshToken(ctx context.Context, req RefreshTokenRotation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ev := Event{
		Action: ActionRenew, Actor: "egress-proxy", ProjectID: NormalizeProjectID(req.ProjectID), RunID: req.RunID,
		LeaseID: strings.TrimSpace(req.SessionID), BindingID: strings.TrimSpace(req.BindingID),
		Kind: KindEgressCredential,
	}
	s, err := b.store.GetSecret(req.SecretID)
	if err != nil {
		return b.denyf(ev, ErrSecretNotFound, "the secret %s the rotated refresh token belongs to: %v",
			clip(req.SecretID, 64), err)
	}
	ev.SecretID, ev.SecretName, ev.Kind = s.ID, s.Name, s.Kind
	if s.Kind != KindEgressCredential {
		return b.denyf(ev, ErrInvalidKind, "%s is a %s secret, not an %s credential", s.Name, s.Kind, AuthOAuth2RefreshToken)
	}
	if scheme, err := EgressCredentialScheme(s); err != nil {
		return b.denyErr(ev, err)
	} else if scheme != AuthOAuth2RefreshToken {
		return b.denyf(ev, ErrInvalidKind, "%s holds a %s credential, which holds no refresh token", s.Name, scheme)
	}
	if err := checkVisible("the issued refresh token", req.Issued, 1, 16<<10); err != nil {
		return b.denyf(ev, ErrInvalidSecret, "the token endpoint issued a refresh token for %s that cannot be stored: %v",
			s.Name, err)
	}

	plaintext, err := b.openSealed(s, useRefreshRotation)
	if err != nil {
		return b.denyErr(ev, err)
	}
	defer zero(plaintext)
	doc, err := ParseEgressCredential(plaintext, b.now())
	if err != nil {
		return b.denyf(ev, ErrInvalidSecret, "%s: %v", s.Name, err)
	}
	if doc.OAuth2RefreshToken == nil {
		return b.denyf(ev, ErrInvalidKind, "%s holds no refresh token", s.Name)
	}
	stored := doc.OAuth2RefreshToken.RefreshToken
	if subtle.ConstantTimeCompare([]byte(stored), []byte(req.Replaces)) != 1 {
		return b.denyf(ev, ErrSecretChanged,
			"%s holds another refresh token than the one the egress proxy found in it; the stored one is newer", s.Name)
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(req.Issued)) == 1 {
		return nil
	}

	payload, err := replaceRefreshToken(plaintext, req.Issued)
	if err != nil {
		return b.denyf(ev, ErrInvalidSecret, "%s: %v", s.Name, err)
	}
	defer zero(payload)
	if _, err := ParseEgressCredential(payload, b.now()); err != nil {
		return b.denyf(ev, ErrInvalidSecret, "%s with the issued refresh token: %v", s.Name, err)
	}
	env, err := b.seal.SealFor(AADFor(SetSecrets, s.ID), payload)
	if err != nil {
		return b.denyf(ev, ErrSealFailed, "seal %s with the issued refresh token: %v", s.Name, err)
	}
	updated := s.WithEnvelope(env)
	// The value changed, and the dashboard says when (Task 20542).
	updated.Metadata = withEgressChangedAt(s.Metadata, b.now())
	if err := updated.Validate(); err != nil {
		return b.denyf(ev, ErrInvalidSecret, "%v", err)
	}
	// Optimistic, as RenewSecret's: a rotation that raced another one gives
	// way to it.
	if cur, err := b.store.GetSecret(s.ID); err != nil {
		return b.denyf(ev, ErrSecretNotFound, "re-read %s: %v", s.Name, err)
	} else if subtle.ConstantTimeCompare(cur.Sealed, s.Sealed) != 1 {
		return b.denyf(ev, ErrSecretChanged, "%s changed while its refresh token was being replaced", s.Name)
	}
	if err := b.store.PutSecret(updated); err != nil {
		return b.denyf(ev, ErrInvalidSecret, "store %s with the issued refresh token: %v", s.Name, err)
	}
	ev.Decision = DecisionAllow
	ev.Reason = "its token endpoint issued a new refresh token in place of the one the egress proxy used" +
		bindingNote(req.BindingID) + ", and the new one is stored"
	b.emit(ev)
	return nil
}

func bindingNote(id string) string {
	if strings.TrimSpace(id) == "" {
		return ""
	}
	return " for binding " + clip(id, 64)
}

// replaceRefreshToken returns payload with oauth2_refresh_token.refresh_token
// set to issued and every other field as it was.
func replaceRefreshToken(payload []byte, issued string) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, fmt.Errorf("the stored document does not decode")
	}
	defer zeroRaw(doc)
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(doc[string(AuthOAuth2RefreshToken)], &obj); err != nil || obj == nil {
		return nil, fmt.Errorf("the stored document has no %s object", AuthOAuth2RefreshToken)
	}
	defer zeroRaw(obj)
	tok, err := json.Marshal(issued)
	if err != nil {
		return nil, fmt.Errorf("the issued refresh token does not encode")
	}
	zero(obj["refresh_token"])
	obj["refresh_token"] = tok
	inner, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("the document does not encode")
	}
	zero(doc[string(AuthOAuth2RefreshToken)])
	doc[string(AuthOAuth2RefreshToken)] = inner
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("the document does not encode")
	}
	return bytes.TrimSpace(out.Bytes()), nil
}

// zeroRaw overwrites the values of a decoded document.
func zeroRaw(m map[string]json.RawMessage) {
	for _, v := range m {
		zero(v)
	}
}
