package configvalidate

// The openrouter section (Task 20549): a known provider, a model it cannot do
// without, and the strict check `cloop config set` and the provider use.

import (
	"context"
	"strings"
	"testing"
)

func openRouterFindings(t *testing.T, yaml, field string) []Finding {
	t.Helper()
	t.Setenv("OPENROUTER_API_KEY", "")
	t.Setenv("CLOOP_OPENROUTER_API_KEY", "")
	rep, err := Run(context.Background(), writeConfig(t, yaml), ValidateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out []Finding
	for _, f := range rep.Findings {
		if f.Field == field {
			out = append(out, f)
		}
	}
	return out
}

func TestOpenRouterIsAKnownProvider(t *testing.T) {
	if got := openRouterFindings(t, "provider: openrouter\nopenrouter:\n  model: anthropic/claude-opus-5.5\n", "config.provider"); len(got) != 0 {
		t.Errorf("provider openrouter reported: %+v", got)
	}
	if got := openRouterFindings(t, "router:\n  routes:\n    docs: openrouter\nopenrouter:\n  model: openai/gpt-5\n",
		"config.router.routes.docs"); len(got) != 0 {
		t.Errorf("a route to openrouter reported: %+v", got)
	}
	got := openRouterFindings(t, "provider: nosuch\n", "config.provider")
	if len(got) != 1 || !strings.Contains(got[0].Message, "openrouter") || !strings.Contains(got[0].Message, "copilot") {
		t.Errorf("the list of valid providers: %+v", got)
	}
}

func TestOpenRouterNeedsAModel(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		missing    bool
	}{
		{"the provider, with a model", "provider: openrouter\nopenrouter:\n  model: openai/gpt-5\n", false},
		{"the provider, without one", "provider: openrouter\n", true},
		{"a route, without one", "provider: anthropic\nrouter:\n  routes:\n    backend: openrouter\n", true},
		{"not used", "provider: anthropic\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := openRouterFindings(t, tc.yaml, "config.openrouter.model")
			if tc.missing != (len(got) == 1) {
				t.Fatalf("findings %+v, want missing=%v", got, tc.missing)
			}
			if tc.missing && (got[0].Severity != SeverityError || !strings.Contains(got[0].Message, "no default model")) {
				t.Errorf("finding %+v", got[0])
			}
		})
	}
}

func TestOpenRouterSectionIsCheckedStrictly(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, inMessage string
	}{
		{"plain http beyond the machine", "openrouter:\n  base_url: http://gateway.example/v1\n", "unencrypted"},
		{"a bare model", "openrouter:\n  model: claude-opus-5-5\n", "no author"},
		{"a fallback twice", "openrouter:\n  models: [openai/gpt-5, openai/gpt-5]\n", "twice"},
		{"data collection", "openrouter:\n  provider_prefs:\n    data_collection: sometimes\n", "data_collection"},
		{"a referer that is no URL", "openrouter:\n  referer: my app\n", "referer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := openRouterFindings(t, tc.yaml, "config.openrouter")
			if len(got) != 1 || got[0].Severity != SeverityError || !strings.Contains(got[0].Message, tc.inMessage) {
				t.Fatalf("findings %+v, want one error about %q", got, tc.inMessage)
			}
		})
	}
	if got := openRouterFindings(t, "openrouter:\n  model: openai/gpt-5\n  base_url: https://openrouter.ai/api/v1\n"+
		"  provider_prefs:\n    order: [anthropic]\n    allow_fallbacks: false\n    data_collection: deny\n", "config.openrouter"); len(got) != 0 {
		t.Errorf("a valid section reported: %+v", got)
	}
}
