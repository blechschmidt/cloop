package secretbroker

// openrouterkey.go: the openrouter_api_key kind's payload (Task 20550).

import (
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
