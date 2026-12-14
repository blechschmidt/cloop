package secretbroker

// openrouterkey.go: the openrouter_api_key kind's payload (Task 20550).

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// openRouterKeyPrefix starts every key OpenRouter issues ("sk-or-v1-…"); the
// version after it is left open, so a key of a later version is not refused.
const openRouterKeyPrefix = "sk-or-"

// maxOpenRouterKeyLen bounds the payload. A key is 73 characters today.
const maxOpenRouterKeyLen = 256

// ValidateOpenRouterKey checks an openrouter_api_key secret's payload: one
// OpenRouter key, with nothing else around it but surrounding space. The
// message never quotes the payload, which is a credential, or a credential
// pasted into the wrong place.
func ValidateOpenRouterKey(payload []byte) error {
	key := strings.TrimSpace(string(payload))
	switch {
	case key == "":
		return errors.New("an openrouter_api_key secret holds an OpenRouter API key, and this one is empty")
	case len(key) > maxOpenRouterKeyLen:
		return fmt.Errorf("an OpenRouter API key is under %d characters, and this payload is %d",
			maxOpenRouterKeyLen, len(key))
	case !strings.HasPrefix(key, openRouterKeyPrefix):
		return fmt.Errorf("an OpenRouter API key starts %q (sk-or-v1-…), and this one does not; create one at "+
			"https://openrouter.ai/settings/keys", openRouterKeyPrefix)
	}
	for _, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return errors.New("an OpenRouter API key is letters, digits, '-' and '_', and this payload holds " +
				"something else — a space, a line break or a quote — so it was probably pasted with more " +
				"than the key")
		}
	}
	return nil
}

// OpenRouterKey opens an openrouter_api_key secret for the hub to ask
// OpenRouter about it on its owner's behalf — the key's credit and rate limit,
// and the model catalog (Task 20551) — and returns the bare key. The caller
// sends it to OpenRouter and nowhere else, and zeroes the slice.
//
// owner is whose behalf: a person's identity takes a secret they own, and ""
// — a hub without single sign-on, where there is nobody to own one — a shared
// one. Owned, not merely spendable: a key shared with the owner (Task 20533)
// is shared for their runs, and its credit and spend are its sharer's to see.
// Someone else's personal secret is answered as not found.
func (b *Broker) OpenRouterKey(ref, owner string) ([]byte, error) {
	if b == nil {
		return nil, fmt.Errorf("%w: no broker", ErrSecretNotFound)
	}
	sec, err := b.DescribeSecret(strings.TrimSpace(ref))
	if err != nil {
		return nil, err
	}
	owner = NormalizeOwner(owner)
	switch {
	case owner == "" && sec.Personal():
		return nil, fmt.Errorf("%w: %s belongs to %s, and the hub asks about only shared keys for nobody in "+
			"particular", ErrNotOwner, sec.Name, sec.Owner)
	case owner != "" && !sec.OwnedBy(owner):
		return nil, fmt.Errorf("%w: %q", ErrSecretNotFound, sec.Name)
	case sec.Kind != KindOpenRouterKey:
		return nil, fmt.Errorf("%w: %s is a %s secret, not an %s one", ErrInvalidKind, sec.Name, sec.Kind,
			KindOpenRouterKey)
	}
	plaintext, err := b.openSealed(sec, useOwnerQuery)
	if err != nil {
		return nil, err
	}
	key := append([]byte(nil), bytes.TrimSpace(plaintext)...)
	zero(plaintext)
	if err := ValidateOpenRouterKey(key); err != nil {
		zero(key)
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidSecret, sec.Name, err)
	}
	return key, nil
}
