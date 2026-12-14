package secretbroker

// The one place a secret's payload is opened (Task 20537).
//
// An egress_credential is presented by the hub's egress proxy on a run's
// behalf and is never delivered to a workload: no grant, lease, environment
// variable, credential file, kubeconfig or Material carries it. That promise
// is only as good as the number of places that could break it, so every path
// in this package that opens a sealed payload — a lease's materials, their
// re-derivation for an adopting hub process, a credential the hub presents as
// itself, an env secret's key preview, a GitHub App's token mint, a renewal —
// opens it through openSealed, and openSealed asks what the opening is for
// before it touches the envelope.
//
// A use other than the proxy's is refused a proxy-only secret, and leaves an
// egress_credential.refuse row behind: something tried to put a credential the
// hub keeps to itself into a workload's hands, which no ordinary path does,
// so the row is worth reading. The proxy's use is refused every other kind,
// so the accessor that serves the proxy cannot become a way to read a GitHub
// token or a kubeconfig either.
//
// tests/arch/proxyonly_test.go holds the package to this: the decryptors are
// reached from openSealed and the sealers' own code and nowhere else,
// openSealed checks the use before it opens, useProxy is named only by the
// proxy's accessor, no payloadUse is made by conversion, and no function that
// takes or returns a Material, a Lease, a Delivery, a Mount, a driver's
// secret file or an executor spec can reach that accessor.

import (
	"fmt"
)

// ErrProxyOnly: a secret the hub's egress proxy presents on a run's behalf was
// asked for by something that would hand it to a workload — a lease, a file,
// an environment variable. Never delivered, whatever asked.
var ErrProxyOnly = fmt.Errorf("%w: this secret is presented by the hub's egress proxy and is never delivered", ErrInvalidKind)

// payloadUse says what a payload is being opened for.
//
// A constant, not a value anybody builds: the use that may open a proxy-only
// secret is one of these names, so no code can make a use of its own that
// claims to be the proxy's, or turn an existing one into it. The zero value
// is no use at all, and opens nothing.
type payloadUse uint8

const (
	useLease payloadUse = iota + 1
	useRederive
	useHubCredential
	useEnvPreview
	useRegistryLogin
	useRenewal
	useAppToken
	useAppDiscovery
	useUpstream
	// useOwnerQuery is the hub asking the service a credential is for about
	// that credential, for its owner: an OpenRouter key's credit and rate
	// limit, and the model catalog (Task 20551). The answer goes to the
	// owner's dashboard; the credential goes nowhere but the service.
	useOwnerQuery

	// useProxy is the egress proxy presenting a proxy-only credential on a
	// run's behalf. Named in ProxyCredential, and by admits and String, and
	// nowhere else.
	useProxy

	// useRefreshRotation is the egress proxy's token endpoint issuing a new
	// refresh token in place of the one an oauth2_refresh_token credential
	// holds (Task 20539): the payload is opened to check it still holds the
	// one the endpoint was asked with, and sealed again with the new one.
	// Named in RotateRefreshToken, and by admits and String, and nowhere else.
	useRefreshRotation
)

// String completes "opened for …" in a refusal.
func (u payloadUse) String() string {
	switch u {
	case useLease:
		return "a lease, which delivers it to a workload"
	case useRederive:
		return "re-deriving what a lease delivered to a workload"
	case useHubCredential:
		return "a credential the hub presents as itself"
	case useEnvPreview:
		return "listing an env secret's keys"
	case useRegistryLogin:
		return "the hub's own registry login"
	case useRenewal:
		return "renewing the secret in place"
	case useAppToken:
		return "minting a GitHub App installation token"
	case useAppDiscovery:
		return "listing a GitHub App's installations"
	case useUpstream:
		return "a guard presenting a lease's credential upstream"
	case useOwnerQuery:
		return "asking the service it is for about it, for its owner"
	case useProxy:
		return "the egress proxy"
	case useRefreshRotation:
		return "keeping the refresh token the egress proxy uses current"
	}
	return "nothing anybody declared"
}

// admits reports whether a secret of kind k may be opened for u.
func (u payloadUse) admits(k Kind) error {
	switch {
	case u == 0 || u > useRefreshRotation:
		return fmt.Errorf("%w: a payload is opened for a declared use, and this is none", ErrInvalidKind)
	case k.ProxyOnly() && u != useProxy && u != useRefreshRotation:
		return fmt.Errorf("%w: %s secrets are presented by the hub's egress proxy on a run's behalf, never opened for %s",
			ErrProxyOnly, k, u)
	case (u == useProxy || u == useRefreshRotation) && !k.ProxyOnly():
		return fmt.Errorf("%w: the egress proxy presents only %s secrets, and this is a %s secret",
			ErrInvalidKind, KindEgressCredential, k)
	}
	return nil
}

// openSealed opens a secret's sealed payload for use, after checking that use
// may have it. The caller owns the returned bytes and zeroes them.
func (b *Broker) openSealed(s Secret, use payloadUse) ([]byte, error) {
	if err := use.admits(s.Kind); err != nil {
		if s.Kind.ProxyOnly() {
			b.emit(Event{
				Action: ActionEgressCredentialRefuse, Decision: DecisionDeny,
				SecretID: s.ID, SecretName: s.Name, Kind: s.Kind, Reason: err.Error(),
			})
		}
		return nil, err
	}
	plaintext, err := b.seal.OpenEnvelope(AADFor(SetSecrets, s.ID), s.Envelope())
	if err != nil {
		// Both sentinels are chained. Callers that only know about
		// ErrSealFailed keep matching, while an operator-facing path can ask
		// specifically whether the key was *retired* — which is the
		// difference between "re-mint this credential" and "fix your
		// passphrase". The keyring's message names no credential material,
		// only key IDs, so it is safe to carry through verbatim.
		return nil, fmt.Errorf("%w: open payload for %s: %w", ErrSealFailed, s.Name, err)
	}
	return plaintext, nil
}
