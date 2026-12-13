package wizard

import (
	"testing"

	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
)

// TestOpenRouterSampleModelsAreSlugs keeps the wizard from offering a model
// the provider would refuse.
func TestOpenRouterSampleModelsAreSlugs(t *testing.T) {
	models := OpenRouterSampleModels()
	if len(models) == 0 {
		t.Fatal("no sample models")
	}
	for _, m := range models {
		if err := openrouter.ValidateModel(m); err != nil {
			t.Errorf("sample %q: %v", m, err)
		}
	}
}

func TestKeyEnvVar(t *testing.T) {
	for provider, want := range map[string]string{
		"anthropic":  "ANTHROPIC_API_KEY",
		"openai":     "OPENAI_API_KEY",
		"openrouter": "OPENROUTER_API_KEY",
	} {
		if got, ok := keyEnvVar(provider); !ok || got != want {
			t.Errorf("keyEnvVar(%q) = %q, %v", provider, got, ok)
		}
	}
	for _, provider := range []string{"claudecode", "copilot", "ollama", "mock"} {
		if _, ok := keyEnvVar(provider); ok {
			t.Errorf("%s needs no key", provider)
		}
	}
}
