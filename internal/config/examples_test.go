package config

import (
	"os"
	"strings"
	"testing"

	"llm-guard/internal/config/configtest"
)

func TestPublicExampleBlocksProviderCredentials(t *testing.T) {
	data, err := os.ReadFile("../../config.public.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Read(strings.NewReader(configtest.WithPublicIP(string(data))))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Bootstrap.ProviderCredentials != "block" || len(cfg.RuleSets) == 0 {
		t.Fatalf("provider_credentials = %q, rulesets %d", cfg.Bootstrap.ProviderCredentials, len(cfg.RuleSets))
	}
}
